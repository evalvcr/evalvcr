// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/interceptors/gemini.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | Google GenAI (`@google/genai`) VCR wrapper

import type {
  CassetteInteractionRequestV1,
  CassetteInteractionUsageV1,
  CassetteToolCall,
  VCRController,
} from "../types.js";
import {
  assertNoNonStreamSdkFault,
  beginRecordingAsyncStream,
  cloneReplayValue,
  collectAsyncChunks,
  getInterceptedOrFailClosed,
  getRecordedStreamChunks,
  getStreamFaultError,
  replayAsyncChunks,
  resolveEffectiveInterceptorMode,
  resolveStreamCaptureBounds,
  type StreamCaptureOptions,
} from "./stream-utils.js";

export interface GoogleGenAIModelsLike {
  // Method syntax keeps parameter checking bivariant for real @google/genai classes under strictFunctionTypes.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  generateContent(params: any, ...args: any[]): PromiseLike<unknown>;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  generateContentStream?(
    params: any,
    ...args: any[]
  ): PromiseLike<AsyncIterable<unknown>> | AsyncIterable<unknown>;
}

export interface GoogleGenAIClientLike {
  models: GoogleGenAIModelsLike;
}

function normalizeGeminiModel(rawModel: unknown): string {
  if (typeof rawModel !== "string" || rawModel.trim().length === 0) {
    return "gemini";
  }
  const trimmed = rawModel.trim();
  const stripped = trimmed.startsWith("models/") ? trimmed.slice(7).trim() : trimmed;
  return stripped.length > 0 ? stripped : "gemini";
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function safeReadProp(obj: Record<string, unknown>, key: string): unknown {
  try {
    return obj[key];
  } catch {
    return undefined;
  }
}

function extractGeminiUsage(
  resp: Record<string, unknown>
): CassetteInteractionUsageV1 | undefined {
  const usage = isRecord(resp.usageMetadata) ? resp.usageMetadata : undefined;
  if (!usage) return undefined;
  const inputTokens =
    typeof usage.promptTokenCount === "number" ? usage.promptTokenCount : undefined;
  const outputTokens =
    typeof usage.candidatesTokenCount === "number"
      ? usage.candidatesTokenCount
      : undefined;
  const totalTokens =
    typeof usage.totalTokenCount === "number"
      ? usage.totalTokenCount
      : inputTokens !== undefined && outputTokens !== undefined
        ? inputTokens + outputTokens
        : undefined;

  if (
    inputTokens === undefined &&
    outputTokens === undefined &&
    totalTokens === undefined
  ) {
    return undefined;
  }
  return {
    ...(inputTokens !== undefined ? { inputTokens } : {}),
    ...(outputTokens !== undefined ? { outputTokens } : {}),
    ...(totalTokens !== undefined ? { totalTokens } : {}),
  };
}

function extractPartsFromCandidates(resp: Record<string, unknown>): {
  texts: string[];
  toolCalls: CassetteToolCall[];
  finishReason?: string;
} {
  const candidates = Array.isArray(resp.candidates) ? resp.candidates : [];
  const first = isRecord(candidates[0]) ? candidates[0] : undefined;
  if (!first) return { texts: [], toolCalls: [] };
  const finishReason =
    typeof first.finishReason === "string" ? first.finishReason : undefined;
  const content = isRecord(first.content) ? first.content : undefined;
  const parts = content && Array.isArray(content.parts) ? content.parts : [];

  const texts: string[] = [];
  const toolCalls: CassetteToolCall[] = [];
  for (const part of parts) {
    if (!isRecord(part)) continue;
    if (typeof part.text === "string" && part.thought !== true) {
      texts.push(part.text);
    }
    if (isRecord(part.functionCall)) {
      const fc = part.functionCall;
      toolCalls.push({
        ...(typeof fc.id === "string" ? { id: fc.id } : {}),
        name: typeof fc.name === "string" ? fc.name : "unknown",
        args: fc.args ?? {},
      });
    }
  }
  return {
    texts,
    toolCalls,
    ...(finishReason !== undefined ? { finishReason } : {}),
  };
}

function extractFunctionCallsProp(resp: Record<string, unknown>): CassetteToolCall[] {
  const prop = safeReadProp(resp, "functionCalls");
  const rawCalls = Array.isArray(prop) ? prop : [];
  const calls: CassetteToolCall[] = [];
  for (const item of rawCalls) {
    if (!isRecord(item)) continue;
    calls.push({
      ...(typeof item.id === "string" ? { id: item.id } : {}),
      name: typeof item.name === "string" ? item.name : "unknown",
      args: item.args ?? {},
    });
  }
  return calls;
}

function extractGeminiSdkInfo(resp: Record<string, unknown>): {
  text?: string;
  toolCalls?: CassetteToolCall[];
  finishReason?: string;
} {
  const fromCandidates = extractPartsFromCandidates(resp);
  const rawDirect = safeReadProp(resp, "text");
  const directText = typeof rawDirect === "string" ? rawDirect : undefined;
  const text =
    directText !== undefined
      ? directText
      : fromCandidates.texts.length > 0
        ? fromCandidates.texts.join("")
        : undefined;

  const propCalls = extractFunctionCallsProp(resp);
  const toolCalls = propCalls.length > 0 ? propCalls : fromCandidates.toolCalls;

  return {
    ...(text !== undefined ? { text } : {}),
    ...(toolCalls.length > 0 ? { toolCalls } : {}),
    ...(fromCandidates.finishReason !== undefined
      ? { finishReason: fromCandidates.finishReason }
      : {}),
  };
}

function deepPlainify(value: unknown, ancestors = new Set<object>()): unknown {
  if (value === null || typeof value !== "object") return value;
  if (ancestors.has(value)) return "[CIRCULAR]";
  ancestors.add(value);
  try {
    if (Array.isArray(value)) return value.map((item) => deepPlainify(item, ancestors));
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      if (typeof v !== "function" && v !== undefined) {
        const plain = deepPlainify(v, ancestors);
        if (k === "__proto__") {
          Object.defineProperty(out, k, {
            value: plain,
            enumerable: true,
            writable: true,
            configurable: true,
          });
        } else {
          out[k] = plain;
        }
      }
    }
    return out;
  } finally {
    ancestors.delete(value);
  }
}

function serializeGeminiResponse(
  resp: Record<string, unknown>
): Record<string, unknown> {
  const out = deepPlainify(resp) as Record<string, unknown>;
  const sdkInfo = extractGeminiSdkInfo(resp);
  if (sdkInfo.text !== undefined && out.text === undefined) {
    out.text = sdkInfo.text;
  }
  if (
    sdkInfo.toolCalls &&
    sdkInfo.toolCalls.length > 0 &&
    out.functionCalls === undefined
  ) {
    out.functionCalls = sdkInfo.toolCalls;
  }
  return out;
}

function buildReplayFallback(
  model: string,
  sdkResp:
    | {
        text?: string;
        toolCalls?: CassetteToolCall[];
        finishReason?: string;
      }
    | undefined
): Record<string, unknown> {
  const parts: Array<Record<string, unknown>> = [];
  if (sdkResp?.text !== undefined) {
    parts.push({ text: sdkResp.text });
  }
  if (sdkResp?.toolCalls) {
    for (const tc of sdkResp.toolCalls) {
      parts.push({
        functionCall: {
          ...(tc.id ? { id: tc.id } : {}),
          name: tc.name,
          args: tc.args ?? {},
        },
      });
    }
  }
  return {
    modelVersion: model,
    text: sdkResp?.text ?? "",
    ...(sdkResp?.toolCalls && sdkResp.toolCalls.length > 0
      ? { functionCalls: sdkResp.toolCalls }
      : {}),
    candidates: [
      {
        content: { role: "model", parts },
        finishReason: sdkResp?.finishReason ?? "STOP",
      },
    ],
  };
}

function finalizeGeminiStreamChunks(
  chunks: Array<Record<string, unknown>>
): {
  response: {
    body: Array<Record<string, unknown>>;
    sdk: {
      text?: string;
      toolCalls?: CassetteToolCall[];
      finishReason?: string;
      chunks: Array<Record<string, unknown>>;
    };
  };
  usage?: CassetteInteractionUsageV1;
} {
  const texts: string[] = [];
  const toolCalls: CassetteToolCall[] = [];
  let finishReason: string | undefined;
  let usage: CassetteInteractionUsageV1 | undefined;

  for (const chunk of chunks) {
    const info = extractGeminiSdkInfo(chunk);
    if (typeof info.text === "string") texts.push(info.text);
    if (info.toolCalls) toolCalls.push(...info.toolCalls);
    if (info.finishReason) finishReason = info.finishReason;
    const chunkUsage = extractGeminiUsage(chunk);
    if (chunkUsage) usage = chunkUsage;
  }

  return {
    response: {
      body: chunks,
      sdk: {
        ...(texts.length > 0 ? { text: texts.join("") } : {}),
        ...(toolCalls.length > 0 ? { toolCalls } : {}),
        ...(finishReason !== undefined ? { finishReason } : {}),
        chunks,
      },
    },
    ...(usage ? { usage } : {}),
  };
}

export function wrapGoogleGenAI<T extends GoogleGenAIClientLike>(
  client: T,
  vcr: VCRController,
  captureOptions?: StreamCaptureOptions
): T {
  const bounds = resolveStreamCaptureBounds(captureOptions);
  const wrappedModels = new Proxy(client.models, {
    get(targetObj, prop, receiver) {
      if (prop === "generateContent") {
        const orig = targetObj.generateContent.bind(targetObj);
        return async (
          params: Record<string, unknown>
        ): Promise<Record<string, unknown>> => {
          const model = normalizeGeminiModel(params.model);
          const interaction = await vcr.interact({
            kind: "llm.chat",
            provider: "google",
            request: {
              method: "POST",
              target: `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent`,
              body: params,
              sdk: {
                adapter: "google-genai",
                model,
                operation: "models.generateContent",
              },
            },
            execute: async () => {
              const rawRes = await orig(params);
              const serialized = serializeGeminiResponse(
                (rawRes ?? {}) as Record<string, unknown>
              );
              const sdkInfo = extractGeminiSdkInfo(serialized);
              const usage = extractGeminiUsage(serialized);
              return {
                response: { body: serialized, sdk: sdkInfo },
                ...(usage ? { usage } : {}),
              };
            },
          });

          assertNoNonStreamSdkFault(interaction);
          if (isRecord(interaction.response.body)) {
            return cloneReplayValue(interaction.response.body);
          }
          return buildReplayFallback(model, interaction.response.sdk);
        };
      }

      if (
        prop === "generateContentStream" &&
        typeof targetObj.generateContentStream === "function"
      ) {
        const origStream = targetObj.generateContentStream.bind(targetObj);
        return async (
          params: Record<string, unknown>
        ): Promise<AsyncIterable<Record<string, unknown>>> => {
          const model = normalizeGeminiModel(params.model);
          const request: CassetteInteractionRequestV1 = {
            method: "POST",
            target: `https://generativelanguage.googleapis.com/v1beta/models/${model}:streamGenerateContent`,
            body: params,
            sdk: {
              adapter: "google-genai",
              model,
              operation: "models.generateContentStream",
            },
          };

          if (vcr.isRecordingMode?.() && vcr.beginRecordInteraction) {
            return beginRecordingAsyncStream<
              Record<string, unknown>,
              Record<string, unknown>
            >({
              vcr,
              input: { kind: "llm.chat", provider: "google", request },
              invoke: () => origStream(params),
              finalize: finalizeGeminiStreamChunks,
              options: bounds,
              transformChunk: (rawChunk) =>
                serializeGeminiResponse(
                  (rawChunk ?? {}) as Record<string, unknown>
                ),
            });
          }

          const interaction = await vcr.interact({
            kind: "llm.chat",
            provider: "google",
            request,
            execute: async () => {
              const iterable = await origStream(params);
              const chunks = await collectAsyncChunks<Record<string, unknown>>(
                iterable,
                bounds,
                (rawChunk) =>
                  serializeGeminiResponse(
                    (rawChunk ?? {}) as Record<string, unknown>
                  )
              );
              return finalizeGeminiStreamChunks(chunks);
            },
          });

          const truncErr = getStreamFaultError(interaction);
          return replayAsyncChunks<Record<string, unknown>>(
            getRecordedStreamChunks(interaction),
            truncErr
          );
        };
      }

      return getInterceptedOrFailClosed(
        targetObj,
        prop,
        receiver,
        resolveEffectiveInterceptorMode(vcr),
        "wrapGoogleGenAI",
        "models",
        "models.generateContent() or models.generateContentStream()"
      );
    },
  });

  return new Proxy(client, {
    get(targetObj, prop, receiver) {
      if (prop === "models") return wrappedModels;
      return getInterceptedOrFailClosed(
        targetObj,
        prop,
        receiver,
        resolveEffectiveInterceptorMode(vcr),
        "wrapGoogleGenAI",
        "client",
        "models.generateContent() or models.generateContentStream()"
      );
    },
  });
}
