// packages/core/src/interceptors/gemini.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | Google GenAI (`@google/genai`) VCR wrapper

import type {
  CassetteInteractionUsageV1,
  CassetteToolCall,
  VCRController,
} from "../types.js";

export interface GoogleGenAIModelsLike {
  generateContent: (
    params: Record<string, unknown>
  ) => Promise<Record<string, unknown>>;
  generateContentStream?: (
    params: Record<string, unknown>
  ) =>
    | Promise<AsyncIterable<Record<string, unknown>>>
    | AsyncIterable<Record<string, unknown>>;
  [key: string]: unknown;
}

export interface GoogleGenAIClientLike {
  models: GoogleGenAIModelsLike;
  [key: string]: unknown;
}

function normalizeGeminiModel(rawModel: unknown): string {
  if (typeof rawModel !== "string" || rawModel.trim().length === 0) {
    return "gemini";
  }
  const trimmed = rawModel.trim();
  return trimmed.startsWith("models/") ? trimmed.slice(7) : trimmed;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function extractGeminiUsage(
  resp: Record<string, unknown>
): CassetteInteractionUsageV1 | undefined {
  const usage = isRecord(resp.usageMetadata) ? resp.usageMetadata : undefined;
  if (!usage) {
    return undefined;
  }
  const inputTokens =
    typeof usage.promptTokenCount === "number"
      ? usage.promptTokenCount
      : undefined;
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

function extractPartsFromCandidates(
  resp: Record<string, unknown>
): {
  texts: string[];
  toolCalls: CassetteToolCall[];
  finishReason?: string;
} {
  const candidates = Array.isArray(resp.candidates) ? resp.candidates : [];
  const first = isRecord(candidates[0]) ? candidates[0] : undefined;
  if (!first) {
    return { texts: [], toolCalls: [] };
  }
  const finishReason =
    typeof first.finishReason === "string" ? first.finishReason : undefined;
  const content = isRecord(first.content) ? first.content : undefined;
  const parts = content && Array.isArray(content.parts) ? content.parts : [];

  const texts: string[] = [];
  const toolCalls: CassetteToolCall[] = [];
  for (const part of parts) {
    if (!isRecord(part)) {
      continue;
    }
    if (typeof part.text === "string") {
      texts.push(part.text);
    }
    if (isRecord(part.functionCall)) {
      const fc = part.functionCall;
      toolCalls.push({
        ...(typeof fc.id === "string" ? { id: fc.id } : {}),
        name: String(fc.name ?? "unknown"),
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
  const rawCalls = Array.isArray(resp.functionCalls) ? resp.functionCalls : [];
  const calls: CassetteToolCall[] = [];
  for (const item of rawCalls) {
    if (!isRecord(item)) {
      continue;
    }
    calls.push({
      ...(typeof item.id === "string" ? { id: item.id } : {}),
      name: String(item.name ?? "unknown"),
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
  const directText = typeof resp.text === "string" ? resp.text : undefined;
  const text =
    directText !== undefined
      ? directText
      : fromCandidates.texts.length > 0
        ? fromCandidates.texts.join("")
        : undefined;

  const propCalls = extractFunctionCallsProp(resp);
  const toolCalls =
    propCalls.length > 0 ? propCalls : fromCandidates.toolCalls;

  return {
    ...(text !== undefined ? { text } : {}),
    ...(toolCalls.length > 0 ? { toolCalls } : {}),
    ...(fromCandidates.finishReason !== undefined
      ? { finishReason: fromCandidates.finishReason }
      : {}),
  };
}

function serializeGeminiResponse(
  resp: Record<string, unknown>
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(resp)) {
    if (typeof val !== "function" && val !== undefined) {
      out[key] = val;
    }
  }
  // Preserve prototype getters (`text`, `functionCalls`) from `@google/genai` GenerateContentResponse
  const sdkInfo = extractGeminiSdkInfo(resp);
  if (sdkInfo.text !== undefined && out.text === undefined) {
    out.text = sdkInfo.text;
  }
  if (sdkInfo.toolCalls && sdkInfo.toolCalls.length > 0 && out.functionCalls === undefined) {
    out.functionCalls = sdkInfo.toolCalls;
  }
  return out;
}

function buildReplayFallback(
  model: string,
  sdkResp: {
    text?: string;
    toolCalls?: CassetteToolCall[];
    finishReason?: string;
  } | undefined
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

export function wrapGoogleGenAI<T extends GoogleGenAIClientLike>(
  client: T,
  vcr: VCRController
): T {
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
              const serialized = serializeGeminiResponse(rawRes);
              const sdkInfo = extractGeminiSdkInfo(serialized);
              const usage = extractGeminiUsage(serialized);
              return {
                response: {
                  body: serialized,
                  sdk: sdkInfo,
                },
                ...(usage ? { usage } : {}),
              };
            },
          });

          if (isRecord(interaction.response.body)) {
            return interaction.response.body;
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
          const interaction = await vcr.interact({
            kind: "llm.chat",
            provider: "google",
            request: {
              method: "POST",
              target: `https://generativelanguage.googleapis.com/v1beta/models/${model}:streamGenerateContent`,
              body: params,
              sdk: {
                adapter: "google-genai",
                model,
                operation: "models.generateContentStream",
              },
            },
            execute: async () => {
              const iterable = await origStream(params);
              const chunks: Array<Record<string, unknown>> = [];
              const texts: string[] = [];
              const toolCalls: CassetteToolCall[] = [];
              let finishReason: string | undefined;
              let usage: CassetteInteractionUsageV1 | undefined;

              for await (const rawChunk of iterable) {
                const chunk = serializeGeminiResponse(rawChunk);
                chunks.push(chunk);
                const info = extractGeminiSdkInfo(chunk);
                if (info.text) {
                  texts.push(info.text);
                }
                if (info.toolCalls) {
                  toolCalls.push(...info.toolCalls);
                }
                if (info.finishReason) {
                  finishReason = info.finishReason;
                }
                const chunkUsage = extractGeminiUsage(chunk);
                if (chunkUsage) {
                  usage = chunkUsage;
                }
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
            },
          });

          const recordedChunks = Array.isArray(interaction.response.sdk?.chunks)
            ? (interaction.response.sdk.chunks as Array<Record<string, unknown>>)
            : Array.isArray(interaction.response.body)
              ? (interaction.response.body as Array<Record<string, unknown>>)
              : [];

          async function* replayChunks(): AsyncIterable<Record<string, unknown>> {
            for (const chunk of recordedChunks) {
              yield chunk;
            }
          }
          return replayChunks();
        };
      }

      const value = Reflect.get(targetObj, prop, receiver);
      return typeof value === "function" ? value.bind(targetObj) : value;
    },
  });

  return new Proxy(client, {
    get(targetObj, prop, receiver) {
      if (prop === "models") {
        return wrappedModels;
      }
      const value = Reflect.get(targetObj, prop, receiver);
      return typeof value === "function" ? value.bind(targetObj) : value;
    },
  });
}
