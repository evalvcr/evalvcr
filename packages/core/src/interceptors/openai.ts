// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/interceptors/openai.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | OpenAI Chat Completions & Responses VCR wrapper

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
  isAsyncIterable,
  parseToolArgsJson,
  rejectUninterceptedMethod,
  replayAsyncChunks,
  resolveEffectiveInterceptorMode,
  resolveStreamCaptureBounds,
  shouldReplayAsSdkStream,
  type ResolvedStreamCaptureBounds,
  type StreamCaptureOptions,
} from "./stream-utils.js";

export interface OpenAIClientLike {
  chat?: {
    completions: {
      // Method syntax keeps parameter checking bivariant for real OpenAI SDK classes under strictFunctionTypes.
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      create(params: any, ...args: any[]): PromiseLike<unknown>;
    };
  };
  responses?: {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    create(params: any, ...args: any[]): PromiseLike<unknown>;
  };
}

interface PendingToolCall {
  ids: Set<string>;
  id?: string;
  name: string;
  argsParts: string[];
}

function rememberToolId(entry: PendingToolCall, value: unknown): void {
  if (typeof value === "string" && value.length > 0) entry.ids.add(value);
}

function preferredToolId(entry: PendingToolCall): string | undefined {
  return entry.id;
}

function mergeDeltaToolCalls(
  delta: Record<string, unknown> | undefined,
  acc: Map<number, PendingToolCall>
): void {
  if (!delta || !Array.isArray(delta.tool_calls)) return;
  for (let i = 0; i < delta.tool_calls.length; i += 1) {
    const raw = delta.tool_calls[i];
    if (typeof raw !== "object" || raw === null) continue;
    const tc = raw as Record<string, unknown>;
    const idx = typeof tc.index === "number" ? tc.index : i;
    const entry = acc.get(idx) ?? { ids: new Set<string>(), name: "", argsParts: [] };
    rememberToolId(entry, tc.id);
    if (typeof tc.id === "string" && tc.id.length > 0) entry.id = tc.id;
    const fn = tc.function as Record<string, unknown> | undefined;
    if (fn && typeof fn.name === "string" && fn.name.length > 0) entry.name = fn.name;
    if (fn && typeof fn.arguments === "string") entry.argsParts.push(fn.arguments);
    acc.set(idx, entry);
  }
}

function mergeResponsesStreamToolCall(
  rec: Record<string, unknown>,
  toolAcc: Map<number, PendingToolCall>
): void {
  const item = (rec.item ?? rec) as Record<string, unknown>;
  if (!item || (item.type !== "function_call" && typeof item.arguments !== "string")) return;
  const aliases = [rec.call_id, rec.item_id, rec.id, item.call_id, item.item_id, item.id].filter(
    (value): value is string => typeof value === "string" && value.length > 0
  );
  const callKey =
    typeof item.call_id === "string"
      ? item.call_id
      : typeof rec.call_id === "string"
        ? rec.call_id
        : aliases[0];
  let idx = -1;
  for (const [k, existing] of toolAcc.entries()) {
    if (aliases.some((alias) => existing.ids.has(alias) || existing.id === alias)) {
      idx = k;
      break;
    }
  }
  if (idx === -1) idx = toolAcc.size;
  const entry = toolAcc.get(idx) ?? { ids: new Set<string>(), name: "", argsParts: [] };
  for (const alias of aliases) entry.ids.add(alias);
  if (typeof item.call_id === "string" && item.call_id.length > 0) entry.id = item.call_id;
  else if (typeof rec.call_id === "string" && rec.call_id.length > 0) entry.id = rec.call_id;
  else if (!entry.id && callKey) entry.id = callKey;
  if (typeof item.name === "string") entry.name = item.name;
  if (typeof item.arguments === "string") entry.argsParts = [item.arguments];
  toolAcc.set(idx, entry);
}

function extractOpenAIStreamChunk(
  rec: Record<string, unknown>,
  toolAcc: Map<number, PendingToolCall>
): {
  text?: string;
  fallbackText?: string;
  finishReason?: string;
  usage?: CassetteInteractionUsageV1;
} {
  let usage = extractOpenAIUsage(rec);
  const choices = Array.isArray(rec.choices) ? rec.choices : [];
  const first = choices[0] as Record<string, unknown> | undefined;
  let text: string | undefined;
  let fallbackText: string | undefined;
  let finishReason: string | undefined;

  if (first && typeof first === "object") {
    const delta = first.delta as Record<string, unknown> | undefined;
    if (delta && typeof delta.content === "string") text = delta.content;
    mergeDeltaToolCalls(delta, toolAcc);
    if (typeof first.finish_reason === "string") finishReason = first.finish_reason;
  }

  const evType = typeof rec.type === "string" ? rec.type : undefined;
  if (text === undefined) {
    if (
      typeof rec.delta === "string" &&
      (evType === undefined || evType === "response.output_text.delta")
    ) {
      text = rec.delta;
    } else if (typeof rec.output_text === "string") {
      fallbackText = rec.output_text;
    }
  }
  if (evType === "response.output_item.done" || evType === "response.function_call_arguments.done") {
    mergeResponsesStreamToolCall(rec, toolAcc);
  }
  if (typeof rec.status === "string") finishReason = rec.status;

  const nestedResp = rec.response as Record<string, unknown> | undefined;
  if (nestedResp && typeof nestedResp === "object") {
    if (typeof nestedResp.status === "string") finishReason = nestedResp.status;
    const nestedUsage = extractOpenAIUsage(nestedResp);
    if (nestedUsage) usage = nestedUsage;
  }

  return {
    ...(text !== undefined ? { text } : {}),
    ...(fallbackText !== undefined ? { fallbackText } : {}),
    ...(finishReason !== undefined ? { finishReason } : {}),
    ...(usage ? { usage } : {}),
  };
}

function finalizePendingToolCalls(acc: Map<number, PendingToolCall>): CassetteToolCall[] {
  const ordered = Array.from(acc.entries()).sort((a, b) => a[0] - b[0]);
  return ordered.map(([, item]) => {
    const emitted = preferredToolId(item);
    return {
      ...(emitted ? { id: emitted } : {}),
      name: item.name || "unknown",
      args: parseToolArgsJson(item.argsParts.join("")),
    };
  });
}

function extractStreamTextAndMeta(chunks: ReadonlyArray<unknown>): {
  text?: string;
  toolCalls?: CassetteToolCall[];
  finishReason?: string;
  usage?: CassetteInteractionUsageV1;
} {
  const texts: string[] = [];
  let fallbackText: string | undefined;
  let finishReason: string | undefined;
  let usage: CassetteInteractionUsageV1 | undefined;
  const toolAcc = new Map<number, PendingToolCall>();

  for (const raw of chunks) {
    if (typeof raw !== "object" || raw === null) continue;
    const item = extractOpenAIStreamChunk(raw as Record<string, unknown>, toolAcc);
    if (item.text !== undefined) texts.push(item.text);
    if (item.fallbackText !== undefined) fallbackText = item.fallbackText;
    if (item.finishReason !== undefined) finishReason = item.finishReason;
    if (item.usage) usage = item.usage;
  }

  const resolvedText = texts.length > 0 ? texts.join("") : fallbackText;
  const toolCalls = finalizePendingToolCalls(toolAcc);
  return {
    ...(resolvedText !== undefined ? { text: resolvedText } : {}),
    ...(toolCalls.length > 0 ? { toolCalls } : {}),
    ...(finishReason !== undefined ? { finishReason } : {}),
    ...(usage ? { usage } : {}),
  };
}

function finalizeOpenAIStreamChunks(chunks: unknown[]): {
  response: {
    body: unknown[];
    sdk: {
      text?: string;
      toolCalls?: CassetteToolCall[];
      finishReason?: string;
      chunks: unknown[];
    };
  };
  usage?: CassetteInteractionUsageV1;
} {
  const meta = extractStreamTextAndMeta(chunks);
  return {
    response: {
      body: chunks,
      sdk: {
        ...(meta.text !== undefined ? { text: meta.text } : {}),
        ...(meta.toolCalls ? { toolCalls: meta.toolCalls } : {}),
        ...(meta.finishReason !== undefined ? { finishReason: meta.finishReason } : {}),
        chunks,
      },
    },
    ...(meta.usage ? { usage: meta.usage } : {}),
  };
}

async function collectOpenAIStream(
  raw: unknown,
  bounds?: ResolvedStreamCaptureBounds
): Promise<ReturnType<typeof finalizeOpenAIStreamChunks>> {
  const chunks = await collectAsyncChunks(raw, bounds);
  return finalizeOpenAIStreamChunks(chunks);
}

async function recordOpenAIStream(params: {
  vcr: VCRController;
  kind: "llm.chat" | "llm.responses";
  request: CassetteInteractionRequestV1;
  invoke: () => PromiseLike<unknown>;
  bounds: ResolvedStreamCaptureBounds;
}): Promise<AsyncIterable<unknown>> {
  return beginRecordingAsyncStream({
    vcr: params.vcr,
    input: {
      kind: params.kind,
      provider: "openai",
      request: params.request,
    },
    invoke: params.invoke,
    finalize: finalizeOpenAIStreamChunks,
    options: params.bounds,
  });
}

function extractOpenAIUsage(
  resp: Record<string, unknown>
): CassetteInteractionUsageV1 | undefined {
  const usage = resp.usage as Record<string, unknown> | undefined;
  if (!usage || typeof usage !== "object") return undefined;
  const inputTokens =
    typeof usage.prompt_tokens === "number"
      ? usage.prompt_tokens
      : typeof usage.input_tokens === "number"
        ? usage.input_tokens
        : undefined;
  const outputTokens =
    typeof usage.completion_tokens === "number"
      ? usage.completion_tokens
      : typeof usage.output_tokens === "number"
        ? usage.output_tokens
        : undefined;
  const totalTokens =
    typeof usage.total_tokens === "number"
      ? usage.total_tokens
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

function extractChatResponse(resp: Record<string, unknown>): {
  text?: string;
  toolCalls?: CassetteToolCall[];
  finishReason?: string;
} {
  const choices = Array.isArray(resp.choices) ? resp.choices : [];
  const first = choices[0] as Record<string, unknown> | undefined;
  if (!first) return {};
  const msg = first.message as Record<string, unknown> | undefined;
  const text = msg && typeof msg.content === "string" ? msg.content : undefined;
  const finishReason =
    typeof first.finish_reason === "string" ? first.finish_reason : undefined;
  const rawCalls = msg && Array.isArray(msg.tool_calls) ? msg.tool_calls : [];
  const toolCalls: CassetteToolCall[] = [];
  for (const tc of rawCalls) {
    if (typeof tc !== "object" || tc === null) continue;
    const rec = tc as Record<string, unknown>;
    const fn = rec.function as Record<string, unknown> | undefined;
    toolCalls.push({
      ...(typeof rec.id === "string" ? { id: rec.id } : {}),
      name: String(fn?.name ?? rec.name ?? "unknown"),
      args: parseToolArgsJson(fn?.arguments),
    });
  }
  return {
    ...(text !== undefined ? { text } : {}),
    ...(toolCalls.length > 0 ? { toolCalls } : {}),
    ...(finishReason !== undefined ? { finishReason } : {}),
  };
}

function extractResponsesOutput(res: Record<string, unknown>): {
  text?: string;
  toolCalls?: CassetteToolCall[];
} {
  const texts: string[] = [];
  const toolCalls: CassetteToolCall[] = [];
  const output = Array.isArray(res.output) ? res.output : [];
  for (const item of output) {
    if (typeof item !== "object" || item === null) continue;
    const rec = item as Record<string, unknown>;
    if (rec.type === "function_call" || rec.type === "tool_call") {
      toolCalls.push({
        ...(typeof rec.call_id === "string"
          ? { id: rec.call_id }
          : typeof rec.id === "string"
            ? { id: rec.id }
            : {}),
        name: String(rec.name ?? rec.tool_name ?? "unknown"),
        args: parseToolArgsJson(rec.arguments ?? rec.input),
      });
    }
    if (typeof rec.text === "string") texts.push(rec.text);
    if (Array.isArray(rec.content)) {
      for (const part of rec.content) {
        if (typeof part !== "object" || part === null) continue;
        const p = part as Record<string, unknown>;
        if (typeof p.text === "string") texts.push(p.text);
      }
    }
  }
  if (texts.length === 0 && typeof res.output_text === "string" && res.output_text.length > 0) {
    texts.push(res.output_text);
  }
  return {
    ...(texts.length > 0 ? { text: texts.join("") } : {}),
    ...(toolCalls.length > 0 ? { toolCalls } : {}),
  };
}

function rejectUninterceptedOpenAIMethod(
  mode: string,
  namespace: string,
  method: string
): () => never {
  const hint =
    method === "stream"
      ? `${namespace}.create({ stream: true })`
      : namespace === "chat.completions" || namespace === "responses"
        ? `${namespace}.create()`
        : "chat.completions.create() or responses.create()";
  return rejectUninterceptedMethod(
    "wrapOpenAI",
    mode,
    `${namespace}.${method}`,
    hint
  );
}

export function wrapOpenAI<T extends OpenAIClientLike>(
  client: T,
  vcr: VCRController,
  captureOptions?: StreamCaptureOptions
): T {
  const bounds = resolveStreamCaptureBounds(captureOptions);
  const wrappedCompletions = client.chat?.completions
    ? new Proxy(client.chat.completions, {
        get(compTarget, compProp, compReceiver) {
          if (compProp === "create") {
            const orig = compTarget.create.bind(compTarget);
            return async (
              params: Record<string, unknown>,
              options?: unknown
            ): Promise<unknown> => {
              const model =
                typeof params.model === "string" ? params.model : "gpt";
              const isStream = params.stream === true;
              const request: CassetteInteractionRequestV1 = {
                method: "POST",
                target: "https://api.openai.com/v1/chat/completions",
                body: params,
                sdk: {
                  adapter: "openai",
                  model,
                  operation: isStream
                    ? "chat.completions.create.stream"
                    : "chat.completions.create",
                },
              };
              if (
                isStream &&
                vcr.isRecordingMode?.() &&
                vcr.beginRecordInteraction
              ) {
                return recordOpenAIStream({
                  vcr,
                  kind: "llm.chat",
                  request,
                  invoke: () => orig(params, options),
                  bounds,
                });
              }
              const interaction = await vcr.interact({
                kind: "llm.chat",
                provider: "openai",
                request,
                execute: async () => {
                  const raw = await orig(params, options);
                  if (isStream || isAsyncIterable(raw)) {
                    return collectOpenAIStream(raw, bounds);
                  }
                  const res = (raw ?? {}) as Record<string, unknown>;
                  const sdkInfo = extractChatResponse(res);
                  const usage = extractOpenAIUsage(res);
                  return {
                    response: { body: res, sdk: sdkInfo },
                    ...(usage ? { usage } : {}),
                  };
                },
              });

              if (shouldReplayAsSdkStream(interaction, isStream)) {
                const truncErr = getStreamFaultError(interaction);
                return replayAsyncChunks(
                  getRecordedStreamChunks(interaction),
                  truncErr
                );
              }
              assertNoNonStreamSdkFault(interaction);
              if (
                interaction.response.body &&
                typeof interaction.response.body === "object"
              ) {
                return cloneReplayValue(
                  interaction.response.body as Record<string, unknown>
                );
              }
              return {
                id: "chatcmpl_replay",
                object: "chat.completion",
                model,
                choices: [
                  {
                    index: 0,
                    message: {
                      role: "assistant",
                      content: interaction.response.sdk?.text ?? "",
                    },
                    finish_reason:
                      interaction.response.sdk?.finishReason ?? "stop",
                  },
                ],
              };
            };
          }
          const effectiveMode = resolveEffectiveInterceptorMode(vcr);
          if (
            (compProp === "stream" || compProp === "parse") &&
            (effectiveMode === "replay" || effectiveMode === "strict")
          ) {
            return rejectUninterceptedOpenAIMethod(
              effectiveMode,
              "chat.completions",
              String(compProp)
            );
          }
          return getInterceptedOrFailClosed(
            compTarget,
            compProp,
            compReceiver,
            effectiveMode,
            "wrapOpenAI",
            "chat.completions",
            "chat.completions.create()"
          );
        },
      })
    : undefined;

  const wrappedChat = client.chat
    ? new Proxy(client.chat, {
        get(chatTarget, chatProp, chatReceiver) {
          if (chatProp === "completions" && wrappedCompletions) {
            return wrappedCompletions;
          }
          return getInterceptedOrFailClosed(
            chatTarget,
            chatProp,
            chatReceiver,
            resolveEffectiveInterceptorMode(vcr),
            "wrapOpenAI",
            "chat",
            "chat.completions.create() or responses.create()"
          );
        },
      })
    : undefined;

  const wrappedResponses = client.responses
    ? new Proxy(client.responses, {
        get(respTarget, respProp, respReceiver) {
          if (respProp === "create") {
            const orig = respTarget.create.bind(respTarget);
            return async (
              params: Record<string, unknown>,
              options?: unknown
            ): Promise<unknown> => {
              const model =
                typeof params.model === "string" ? params.model : "gpt";
              const isStream = params.stream === true;
              const request: CassetteInteractionRequestV1 = {
                method: "POST",
                target: "https://api.openai.com/v1/responses",
                body: params,
                sdk: {
                  adapter: "openai",
                  model,
                  operation: isStream
                    ? "responses.create.stream"
                    : "responses.create",
                },
              };
              if (
                isStream &&
                vcr.isRecordingMode?.() &&
                vcr.beginRecordInteraction
              ) {
                return recordOpenAIStream({
                  vcr,
                  kind: "llm.responses",
                  request,
                  invoke: () => orig(params, options),
                  bounds,
                });
              }
              const interaction = await vcr.interact({
                kind: "llm.responses",
                provider: "openai",
                request,
                execute: async () => {
                  const raw = await orig(params, options);
                  if (isStream || isAsyncIterable(raw)) {
                    return collectOpenAIStream(raw, bounds);
                  }
                  const res = (raw ?? {}) as Record<string, unknown>;
                  const extracted = extractResponsesOutput(res);
                  const usage = extractOpenAIUsage(res);
                  return {
                    response: {
                      body: res,
                      sdk: {
                        ...extracted,
                        ...(typeof res.status === "string"
                          ? { finishReason: res.status }
                          : {}),
                      },
                    },
                    ...(usage ? { usage } : {}),
                  };
                },
              });

              if (shouldReplayAsSdkStream(interaction, isStream)) {
                const truncErr = getStreamFaultError(interaction);
                return replayAsyncChunks(
                  getRecordedStreamChunks(interaction),
                  truncErr
                );
              }
              assertNoNonStreamSdkFault(interaction);
              if (
                interaction.response.body &&
                typeof interaction.response.body === "object"
              ) {
                return cloneReplayValue(
                  interaction.response.body as Record<string, unknown>
                );
              }
              return {
                id: "resp_replay",
                object: "response",
                model,
                output_text: interaction.response.sdk?.text ?? "",
              };
            };
          }
          const effectiveMode = resolveEffectiveInterceptorMode(vcr);
          if (
            (respProp === "stream" || respProp === "parse") &&
            (effectiveMode === "replay" || effectiveMode === "strict")
          ) {
            return rejectUninterceptedOpenAIMethod(
              effectiveMode,
              "responses",
              String(respProp)
            );
          }
          return getInterceptedOrFailClosed(
            respTarget,
            respProp,
            respReceiver,
            effectiveMode,
            "wrapOpenAI",
            "responses",
            "responses.create()"
          );
        },
      })
    : undefined;

  return new Proxy(client, {
    get(targetObj, prop, receiver) {
      if (prop === "chat" && wrappedChat) return wrappedChat;
      if (prop === "responses" && wrappedResponses) return wrappedResponses;
      return getInterceptedOrFailClosed(
        targetObj,
        prop,
        receiver,
        resolveEffectiveInterceptorMode(vcr),
        "wrapOpenAI",
        "client",
        "chat.completions.create() or responses.create()"
      );
    },
  });
}
