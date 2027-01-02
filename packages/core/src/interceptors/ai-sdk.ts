// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/interceptors/ai-sdk.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | Vercel AI SDK LanguageModel VCR wrapper

import {
  assertNoNonStreamSdkFault,
  cloneReplayValue,
  createRecordingReadableStream,
  createTruncatedReadableStream,
  estimateChunkBytes,
  getInterceptedOrFailClosed,
  getStreamFaultError,
  parseToolArgsJson,
  resolveEffectiveInterceptorMode,
  resolveStreamCaptureBounds,
  type StreamCaptureOptions,
} from "./stream-utils.js";
import type {
  CassetteInteractionResponseV1,
  CassetteInteractionUsageV1,
  CassetteToolCall,
  VCRController,
} from "../types.js";

export interface AISDKModelLike {
  readonly provider?: string;
  readonly modelId?: string;
  readonly specificationVersion?: string;
  // Method syntax keeps parameter checking bivariant for real Vercel AI SDK LanguageModel types.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  doGenerate(options: any, ...args: any[]): PromiseLike<unknown>;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  doStream?(
    options: any,
    ...args: any[]
  ): PromiseLike<{ stream: ReadableStream<any> }>;
}

function nestedTokenTotal(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value !== "object" || value === null) return undefined;
  const total = (value as Record<string, unknown>).total;
  return typeof total === "number" && Number.isFinite(total) ? total : undefined;
}

function extractUsage(
  result: Record<string, unknown>
): CassetteInteractionUsageV1 | undefined {
  const usage = result.usage as Record<string, unknown> | undefined;
  if (!usage || typeof usage !== "object") {
    return undefined;
  }
  const inputTokens =
    typeof usage.inputTokens === "number"
      ? usage.inputTokens
      : nestedTokenTotal(usage.inputTokens) ??
        (typeof usage.promptTokens === "number" ? usage.promptTokens : undefined);
  const outputTokens =
    typeof usage.outputTokens === "number"
      ? usage.outputTokens
      : nestedTokenTotal(usage.outputTokens) ??
        (typeof usage.completionTokens === "number"
          ? usage.completionTokens
          : undefined);
  const totalTokens =
    typeof usage.totalTokens === "number"
      ? usage.totalTokens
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

function extractToolCalls(
  result: Record<string, unknown>
): CassetteToolCall[] | undefined {
  if (Array.isArray(result.toolCalls)) {
    return result.toolCalls.map((tc) => {
      const item = tc as Record<string, unknown>;
      return {
        ...(typeof item.toolCallId === "string"
          ? { id: item.toolCallId }
          : typeof item.id === "string"
            ? { id: item.id }
            : {}),
        name: String(item.toolName ?? item.name ?? "unknown"),
        args: parseToolArgsJson(item.args ?? item.input ?? {}),
      };
    });
  }
  if (Array.isArray(result.content)) {
    const calls: CassetteToolCall[] = [];
    for (const part of result.content) {
      if (
        typeof part === "object" &&
        part !== null &&
        (part as Record<string, unknown>).type === "tool-call"
      ) {
        const item = part as Record<string, unknown>;
        calls.push({
          ...(typeof item.toolCallId === "string" ? { id: item.toolCallId } : {}),
          name: String(item.toolName ?? item.name ?? "unknown"),
          args: parseToolArgsJson(item.args ?? item.input ?? {}),
        });
      }
    }
    return calls.length > 0 ? calls : undefined;
  }
  return undefined;
}

function recordedRequestBody(options: Record<string, unknown>): Record<string, unknown> {
  const body = { ...options };
  delete body.abortSignal;
  return body;
}

function textFromContent(result: Record<string, unknown>): string | undefined {
  if (typeof result.text === "string") return result.text;
  if (!Array.isArray(result.content)) return undefined;
  const parts: string[] = [];
  for (const part of result.content) {
    if (typeof part !== "object" || part === null) continue;
    const item = part as Record<string, unknown>;
    if (item.type === "text" && typeof item.text === "string") parts.push(item.text);
  }
  return parts.length > 0 ? parts.join("") : undefined;
}

function toolCallsFromChunks(chunks: ReadonlyArray<unknown>): CassetteToolCall[] | undefined {
  const calls: CassetteToolCall[] = [];
  for (const chunk of chunks) {
    if (typeof chunk !== "object" || chunk === null) continue;
    const rec = chunk as Record<string, unknown>;
    if (rec.type !== "tool-call") continue;
    calls.push({
      ...(typeof rec.toolCallId === "string" ? { id: rec.toolCallId } : {}),
      name: String(rec.toolName ?? rec.name ?? "unknown"),
      args: parseToolArgsJson(rec.args ?? rec.input ?? {}),
    });
  }
  return calls.length > 0 ? calls : undefined;
}

function finishReasonOf(value: unknown): string | undefined {
  if (typeof value === "string") return value;
  if (typeof value !== "object" || value === null) return undefined;
  const rec = value as Record<string, unknown>;
  if (typeof rec.unified === "string") return rec.unified;
  if (typeof rec.raw === "string") return rec.raw;
  return undefined;
}

const AI_SDK_METADATA_PROPS = new Set<string>([
  "specificationVersion",
  "provider",
  "modelId",
  "defaultObjectGenerationMode",
  "supportedUrls",
  "supportsStructuredOutputs",
  "supportsImageUrls",
]);

function finalizeStreamResult(
  restMeta: Record<string, unknown>,
  chunks: unknown[]
): {
  response: CassetteInteractionResponseV1;
  usage?: CassetteInteractionUsageV1;
} {
  let finishReason: string | undefined;
  let usage: CassetteInteractionUsageV1 | undefined;
  const textParts: string[] = [];
  const toolCalls = toolCallsFromChunks(chunks);
  for (const ch of chunks) {
    if (typeof ch === "object" && ch !== null) {
      const rec = ch as Record<string, unknown>;
      if (rec.type === "text-delta" && typeof rec.textDelta === "string") {
        textParts.push(rec.textDelta);
      } else if (rec.type === "text-delta" && typeof rec.delta === "string") {
        textParts.push(rec.delta);
      }
      if (rec.type === "finish") {
        if (finishReasonOf(rec.finishReason) !== undefined) {
          finishReason = finishReasonOf(rec.finishReason);
        }
        usage = extractUsage(rec);
      }
    }
  }
  return {
    response: {
      body: restMeta,
      sdk: {
        ...(textParts.length > 0 ? { text: textParts.join("") } : {}),
        ...(toolCalls ? { toolCalls } : {}),
        ...(finishReason !== undefined ? { finishReason } : {}),
        chunks,
      },
    },
    ...(usage ? { usage } : {}),
  };
}

export function wrapAISDKModel<T extends AISDKModelLike>(
  model: T,
  vcr: VCRController,
  captureOptions?: StreamCaptureOptions
): T {
  const captureBounds = resolveStreamCaptureBounds(captureOptions);
  const provider = model.provider ?? "vercel-ai";
  const modelId = model.modelId ?? "unknown-model";
  const target = `ai-sdk://${provider}/${modelId}`;

  return new Proxy(model, {
    get(targetObj, prop, receiver) {
      if (prop === "doGenerate") {
        const orig = targetObj.doGenerate.bind(targetObj);
        return async (
          options: Record<string, unknown>
        ): Promise<Record<string, unknown>> => {
          const interaction = await vcr.interact({
            kind: "llm.chat",
            provider,
            request: {
              method: "doGenerate",
              target,
              body: recordedRequestBody(options),
              sdk: {
                adapter: "vercel-ai",
                model: modelId,
                operation: "doGenerate",
              },
            },
            execute: async () => {
              const res = ((await orig(options)) ?? {}) as Record<string, unknown>;
              const text = textFromContent(res);
              const toolCalls = extractToolCalls(res);
              const finishReason = finishReasonOf(res.finishReason);
              const usage = extractUsage(res);
              return {
                response: {
                  body: res,
                  sdk: {
                    ...(text !== undefined ? { text } : {}),
                    ...(toolCalls ? { toolCalls } : {}),
                    ...(finishReason !== undefined ? { finishReason } : {}),
                  },
                },
                ...(usage ? { usage } : {}),
              };
            },
          });

          assertNoNonStreamSdkFault(interaction);
          if (
            interaction.response.body &&
            typeof interaction.response.body === "object"
          ) {
            return cloneReplayValue(interaction.response.body as Record<string, unknown>);
          }
          return {
            text: interaction.response.sdk?.text ?? "",
            finishReason: interaction.response.sdk?.finishReason ?? "stop",
            ...(interaction.response.sdk?.toolCalls
              ? { toolCalls: interaction.response.sdk.toolCalls }
              : {}),
            ...(interaction.usage ? { usage: interaction.usage } : {}),
          };
        };
      }

      if (prop === "doStream" && typeof targetObj.doStream === "function") {
        const orig = targetObj.doStream.bind(targetObj);
        return async (
          options: Record<string, unknown>
        ): Promise<{ stream: ReadableStream<unknown>; [key: string]: unknown }> => {
          const streamRequest = {
            kind: "llm.chat" as const,
            provider,
            request: {
              method: "doStream",
              target,
              body: recordedRequestBody(options),
              sdk: {
                adapter: "vercel-ai" as const,
                model: modelId,
                operation: "doStream",
              },
            },
          };

          if (
            vcr.isRecordingMode?.() &&
            typeof vcr.beginRecordInteraction === "function"
          ) {
            const handle = vcr.beginRecordInteraction(streamRequest);
            let res: { stream: ReadableStream<unknown>; [key: string]: unknown };
            try {
              res = await orig(options);
            } catch (err) {
              handle.abort();
              throw err;
            }
            if (!res || !res.stream || typeof res.stream.getReader !== "function") {
              handle.abort();
              throw new TypeError(
                "evalvcr wrapAISDKModel: doStream() did not return a ReadableStream"
              );
            }
            const restMeta: Record<string, unknown> = { ...res };
            delete restMeta.stream;
            const stream = createRecordingReadableStream<unknown>({
              upstream: res.stream,
              handle,
              options: captureOptions,
              finalize: (chunks) => finalizeStreamResult(restMeta, chunks),
            });
            return {
              ...restMeta,
              stream,
            };
          }

          const interaction = await vcr.interact({
            ...streamRequest,
            execute: async () => {
              const res = await orig(options);
              const chunks: unknown[] = [];
              let capturedBytes = 0;
              let reader: ReadableStreamDefaultReader<unknown> | undefined;
              try {
                reader = res.stream.getReader();
                while (true) {
                  const { done, value } = await reader.read();
                  if (done) break;
                  const recorded = cloneReplayValue(value);
                  const chunkBytes = estimateChunkBytes(recorded);
                  if (chunks.length + 1 > captureBounds.maxStreamChunks) {
                    try {
                      void reader.cancel().catch(() => {});
                    } catch {
                      // ignore cancel errors
                    }
                    throw new Error(
                      `evalvcr stream capture exceeded maxStreamChunks (${captureBounds.maxStreamChunks})`
                    );
                  }
                  if (capturedBytes + chunkBytes > captureBounds.maxCaptureBytes) {
                    try {
                      void reader.cancel().catch(() => {});
                    } catch {
                      // ignore cancel errors
                    }
                    throw new Error(
                      `evalvcr stream capture exceeded maxCaptureBytes (${captureBounds.maxCaptureBytes})`
                    );
                  }
                  chunks.push(recorded);
                  capturedBytes += chunkBytes;
                }
              } finally {
                try {
                  reader?.releaseLock();
                } catch {
                  // Lock may already be released.
                }
              }
              const restMeta: Record<string, unknown> = { ...res };
              delete restMeta.stream;
              return finalizeStreamResult(restMeta, chunks);
            },
          });

          const truncErr = getStreamFaultError(interaction);
          const chunks = Array.isArray(interaction.response.sdk?.chunks)
            ? interaction.response.sdk.chunks
            : [];
          const stream = createTruncatedReadableStream<unknown>(chunks, truncErr);

          const meta =
            interaction.response.body &&
            typeof interaction.response.body === "object"
              ? (interaction.response.body as Record<string, unknown>)
              : {};

          return {
            ...meta,
            stream,
          };
        };
      }

      if (typeof prop === "string" && AI_SDK_METADATA_PROPS.has(prop)) {
        const value = Reflect.get(targetObj, prop, targetObj);
        if (typeof value !== "function") {
          return value;
        }
      }
      return getInterceptedOrFailClosed(
        targetObj,
        prop,
        receiver,
        resolveEffectiveInterceptorMode(vcr),
        "wrapAISDKModel",
        "model",
        "doGenerate() or doStream()"
      );
    },
  });
}
