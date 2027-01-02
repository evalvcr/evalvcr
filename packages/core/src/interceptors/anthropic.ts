// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/interceptors/anthropic.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | Anthropic SDK & Claude Agent SDK VCR wrappers

import type {
  CassetteInteractionRequestV1,
  CassetteInteractionUsageV1,
  CassetteInteractionV1,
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
  replayAsyncChunks,
  resolveEffectiveInterceptorMode,
  resolveStreamCaptureBounds,
  shouldReplayAsSdkStream,
  type ResolvedStreamCaptureBounds,
  type StreamCaptureOptions,
} from "./stream-utils.js";

export interface AnthropicClientLike {
  messages: {
    // Method syntax keeps parameter checking bivariant for real Anthropic SDK classes under strictFunctionTypes.
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    create(params: any, ...args: any[]): PromiseLike<unknown>;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    stream?(
      params: any,
      ...args: any[]
    ): AsyncIterable<unknown> | PromiseLike<AsyncIterable<unknown>>;
  };
}

interface PendingAnthropicTool {
  id?: string;
  name: string;
  initialInput?: unknown;
  jsonParts: string[];
}

function updateAnthropicToolAcc(
  ev: Record<string, unknown>,
  acc: Map<number, PendingAnthropicTool>
): void {
  const idx = typeof ev.index === "number" ? ev.index : 0;
  if (ev.type === "content_block_start") {
    const block = ev.content_block as Record<string, unknown> | undefined;
    if (block && block.type === "tool_use") {
      acc.set(idx, {
        ...(typeof block.id === "string" ? { id: block.id } : {}),
        name: typeof block.name === "string" ? block.name : "unknown",
        initialInput: block.input,
        jsonParts: [],
      });
    }
    return;
  }
  if (ev.type === "content_block_delta") {
    const delta = ev.delta as Record<string, unknown> | undefined;
    if (delta && delta.type === "input_json_delta" && typeof delta.partial_json === "string") {
      const entry = acc.get(idx);
      if (entry) entry.jsonParts.push(delta.partial_json);
    }
  }
}

function extractAnthropicStreamEvent(ev: Record<string, unknown>): {
  text?: string;
  finishReason?: string;
  inputTokens?: number;
  outputTokens?: number;
} {
  if (ev.type === "content_block_delta") {
    const delta = ev.delta as Record<string, unknown> | undefined;
    return typeof delta?.text === "string" ? { text: delta.text } : {};
  }
  if (ev.type === "message_start") {
    const msg = ev.message as Record<string, unknown> | undefined;
    const u = msg?.usage as Record<string, unknown> | undefined;
    return typeof u?.input_tokens === "number" ? { inputTokens: u.input_tokens } : {};
  }
  if (ev.type === "message_delta") {
    const delta = ev.delta as Record<string, unknown> | undefined;
    const u = ev.usage as Record<string, unknown> | undefined;
    return {
      ...(typeof delta?.stop_reason === "string" ? { finishReason: delta.stop_reason } : {}),
      ...(typeof u?.output_tokens === "number" ? { outputTokens: u.output_tokens } : {}),
    };
  }
  return {};
}

function finalizeAnthropicTools(acc: Map<number, PendingAnthropicTool>): CassetteToolCall[] {
  return Array.from(acc.entries())
    .sort((a, b) => a[0] - b[0])
    .map(([, item]) => {
      const joined = item.jsonParts.join("");
      const args = joined.length > 0 ? parseToolArgsJson(joined) : (item.initialInput ?? {});
      return {
        ...(item.id ? { id: item.id } : {}),
        name: item.name,
        args,
      };
    });
}

function extractAnthropicStreamMeta(chunks: ReadonlyArray<unknown>): {
  text?: string;
  toolCalls?: CassetteToolCall[];
  finishReason?: string;
  usage?: CassetteInteractionUsageV1;
} {
  const texts: string[] = [];
  let finishReason: string | undefined;
  let inputTokens: number | undefined;
  let outputTokens: number | undefined;
  const toolAcc = new Map<number, PendingAnthropicTool>();

  for (const raw of chunks) {
    if (typeof raw !== "object" || raw === null) continue;
    const ev = raw as Record<string, unknown>;
    updateAnthropicToolAcc(ev, toolAcc);
    const item = extractAnthropicStreamEvent(ev);
    if (item.text !== undefined) texts.push(item.text);
    if (item.finishReason !== undefined) finishReason = item.finishReason;
    if (item.inputTokens !== undefined) inputTokens = item.inputTokens;
    if (item.outputTokens !== undefined) outputTokens = item.outputTokens;
  }

  const totalTokens =
    inputTokens !== undefined && outputTokens !== undefined
      ? inputTokens + outputTokens
      : undefined;
  const usage =
    inputTokens !== undefined || outputTokens !== undefined
      ? {
          ...(inputTokens !== undefined ? { inputTokens } : {}),
          ...(outputTokens !== undefined ? { outputTokens } : {}),
          ...(totalTokens !== undefined ? { totalTokens } : {}),
        }
      : undefined;
  const toolCalls = finalizeAnthropicTools(toolAcc);

  return {
    ...(texts.length > 0 ? { text: texts.join("") } : {}),
    ...(toolCalls.length > 0 ? { toolCalls } : {}),
    ...(finishReason !== undefined ? { finishReason } : {}),
    ...(usage ? { usage } : {}),
  };
}

function finalizeAnthropicStreamChunks(chunks: unknown[]): {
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
  const meta = extractAnthropicStreamMeta(chunks);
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

async function collectAnthropicStream(
  raw: unknown,
  bounds?: ResolvedStreamCaptureBounds
): Promise<ReturnType<typeof finalizeAnthropicStreamChunks>> {
  const chunks = await collectAsyncChunks(raw, bounds);
  return finalizeAnthropicStreamChunks(chunks);
}

function buildFinalMessageFromInteraction(
  interaction: CassetteInteractionV1
): Record<string, unknown> {
  const recordedBody = interaction.response.body;
  if (
    recordedBody &&
    typeof recordedBody === "object" &&
    !Array.isArray(recordedBody) &&
    (recordedBody as { type?: unknown }).type === "message"
  ) {
    return cloneReplayValue(recordedBody as Record<string, unknown>);
  }
  const usage = interaction.usage;
  const toolCalls = interaction.response.sdk?.toolCalls ?? [];
  const content: Array<Record<string, unknown>> = [];
  if (interaction.response.sdk?.text) {
    content.push({ type: "text", text: interaction.response.sdk.text });
  }
  for (const call of toolCalls) {
    content.push({
      type: "tool_use",
      ...(call.id ? { id: call.id } : {}),
      name: call.name,
      input: call.args ?? {},
    });
  }
  if (content.length === 0) {
    content.push({ type: "text", text: "" });
  }
  return {
    id:
      recordedBody &&
      typeof recordedBody === "object" &&
      !Array.isArray(recordedBody) &&
      typeof (recordedBody as { id?: unknown }).id === "string"
        ? (recordedBody as { id: string }).id
        : "msg_replay",
    type: "message",
    role: "assistant",
    content,
    stop_reason: interaction.response.sdk?.finishReason ?? "end_turn",
    usage: {
      input_tokens: usage?.inputTokens ?? 0,
      output_tokens: usage?.outputTokens ?? 0,
    },
  };
}

function finalizeClaudeAgentEvents(events: Array<Record<string, unknown>>) {
  let finalText: string | undefined;
  for (const ev of events) {
    if (typeof ev.result === "string") {
      finalText = ev.result;
    } else if (ev.type === "text" && typeof ev.text === "string") {
      finalText = (finalText ?? "") + ev.text;
    }
  }
  return {
    response: {
      body: events,
      sdk: {
        ...(finalText !== undefined ? { text: finalText } : {}),
        chunks: events,
      },
    },
  };
}

export interface ClaudeAgentRunnerLike {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  query(params: any, ...args: any[]): AsyncIterable<unknown>;
}

function extractAnthropicUsage(
  resp: Record<string, unknown>
): CassetteInteractionUsageV1 | undefined {
  const usage = resp.usage as Record<string, unknown> | undefined;
  if (!usage || typeof usage !== "object") return undefined;
  const inputTokens =
    typeof usage.input_tokens === "number" ? usage.input_tokens : undefined;
  const outputTokens =
    typeof usage.output_tokens === "number" ? usage.output_tokens : undefined;
  const totalTokens =
    inputTokens !== undefined && outputTokens !== undefined
      ? inputTokens + outputTokens
      : undefined;
  if (inputTokens === undefined && outputTokens === undefined) return undefined;
  return {
    ...(inputTokens !== undefined ? { inputTokens } : {}),
    ...(outputTokens !== undefined ? { outputTokens } : {}),
    ...(totalTokens !== undefined ? { totalTokens } : {}),
  };
}

function extractAnthropicContent(resp: Record<string, unknown>): {
  text?: string;
  toolCalls?: CassetteToolCall[];
} {
  if (!Array.isArray(resp.content)) return {};
  const texts: string[] = [];
  const toolCalls: CassetteToolCall[] = [];
  for (const block of resp.content) {
    if (typeof block !== "object" || block === null) continue;
    const item = block as Record<string, unknown>;
    if (item.type === "text" && typeof item.text === "string") {
      texts.push(item.text);
    } else if (item.type === "tool_use") {
      toolCalls.push({
        ...(typeof item.id === "string" ? { id: item.id } : {}),
        name: String(item.name ?? "unknown"),
        args: item.input ?? {},
      });
    }
  }
  return {
    ...(texts.length > 0 ? { text: texts.join("") } : {}),
    ...(toolCalls.length > 0 ? { toolCalls } : {}),
  };
}

export function wrapAnthropic<T extends AnthropicClientLike>(
  client: T,
  vcr: VCRController,
  captureOptions?: StreamCaptureOptions
): T {
  const bounds = resolveStreamCaptureBounds(captureOptions);
  const wrappedMessages = new Proxy(client.messages, {
    get(targetObj, prop, receiver) {
      if (prop === "create") {
        const orig = targetObj.create.bind(targetObj);
        return async (
          params: Record<string, unknown>,
          options?: unknown
        ): Promise<unknown> => {
          const model =
            typeof params.model === "string" ? params.model : "claude";
          const isStream = params.stream === true;
          const request: CassetteInteractionRequestV1 = {
            method: "POST",
            target: "https://api.anthropic.com/v1/messages",
            body: params,
            sdk: {
              adapter: "anthropic",
              model,
              operation: isStream ? "messages.create.stream" : "messages.create",
            },
          };
          if (
            isStream &&
            vcr.isRecordingMode?.() &&
            vcr.beginRecordInteraction
          ) {
            return beginRecordingAsyncStream({
              vcr,
              input: { kind: "llm.chat", provider: "anthropic", request },
              invoke: () => orig(params, options),
              finalize: finalizeAnthropicStreamChunks,
              options: bounds,
            });
          }

          const interaction = await vcr.interact({
            kind: "llm.chat",
            provider: "anthropic",
            request,
            execute: async () => {
              const raw = await orig(params, options);
              if (isStream || isAsyncIterable(raw)) {
                return collectAnthropicStream(raw, bounds);
              }
              const res = (raw ?? {}) as Record<string, unknown>;
              const extracted = extractAnthropicContent(res);
              const usage = extractAnthropicUsage(res);
              const finishReason =
                typeof res.stop_reason === "string"
                  ? res.stop_reason
                  : undefined;
              return {
                response: {
                  body: res,
                  sdk: {
                    ...extracted,
                    ...(finishReason !== undefined ? { finishReason } : {}),
                  },
                },
                ...(usage ? { usage } : {}),
              };
            },
          });

          if (shouldReplayAsSdkStream(interaction, isStream)) {
            const truncErr = getStreamFaultError(interaction);
            return replayAsyncChunks<Record<string, unknown>>(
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
            id: "msg_replay",
            type: "message",
            role: "assistant",
            model,
            content: [
              { type: "text", text: interaction.response.sdk?.text ?? "" },
            ],
            stop_reason: interaction.response.sdk?.finishReason ?? "end_turn",
          };
        };
      }
      if (prop === "stream" && typeof targetObj.stream === "function") {
        const origStream = targetObj.stream.bind(targetObj);
        return (
          params: Record<string, unknown>,
          options?: unknown
        ): AsyncIterable<Record<string, unknown>> & {
          finalText: () => Promise<string>;
          finalMessage: () => Promise<Record<string, unknown>>;
        } => {
          const snapshot = cloneReplayValue(params);
          const forwardParams = { ...snapshot };
          if (forwardParams.stream === false) {
            delete forwardParams.stream;
          }
          const model =
            typeof snapshot.model === "string" ? snapshot.model : "claude";
          const streamRequest: CassetteInteractionRequestV1 = {
            method: "POST",
            target: "https://api.anthropic.com/v1/messages",
            body: { ...forwardParams, stream: true },
            sdk: {
              adapter: "anthropic",
              model,
              operation: "messages.stream",
            },
          };

          let pending: ReturnType<VCRController["interact"]> | undefined;
          const ensureInteraction = (): ReturnType<VCRController["interact"]> => {
            pending ??= vcr.interact({
              kind: "llm.chat",
              provider: "anthropic",
              request: streamRequest,
              execute: async () => {
                const raw = await origStream(forwardParams, options);
                return collectAnthropicStream(raw, bounds);
              },
            });
            return pending;
          };

          let liveStarted = false;
          let activeIterPromise:
            | Promise<AsyncIterator<Record<string, unknown>>>
            | undefined;
          let pullQueue: Promise<unknown> = Promise.resolve();
          let liveDrainPromise: Promise<CassetteInteractionV1> | undefined;
          let resolveCommitted!: (ix: CassetteInteractionV1) => void;
          let rejectCommitted!: (err: unknown) => void;
          const committedPromise = new Promise<CassetteInteractionV1>(
            (resolve, reject) => {
              resolveCommitted = resolve;
              rejectCommitted = reject;
            }
          );
          committedPromise.catch(() => {});

          const startLiveRecording = (): Promise<
            AsyncIterable<Record<string, unknown>>
          > =>
            beginRecordingAsyncStream<Record<string, unknown>>({
              vcr,
              input: {
                kind: "llm.chat",
                provider: "anthropic",
                request: streamRequest,
              },
              invoke: () => origStream(forwardParams, options),
              finalize: finalizeAnthropicStreamChunks,
              options: bounds,
              onCommitted: (ix) => resolveCommitted(ix),
              onAborted: (err) =>
                rejectCommitted(
                  err ?? new Error("Anthropic stream aborted before completion")
                ),
            });

          const ensureLiveIterator = (): Promise<
            AsyncIterator<Record<string, unknown>>
          > => {
            if (!activeIterPromise) {
              liveStarted = true;
              activeIterPromise = startLiveRecording().then((stream) =>
                stream[Symbol.asyncIterator]()
              );
              activeIterPromise.catch(() => {});
            }
            return activeIterPromise;
          };

          const pullNextSerialized = (): Promise<
            IteratorResult<Record<string, unknown>>
          > => {
            const nextOp = pullQueue.then(async () => {
              const iter = await ensureLiveIterator();
              return iter.next();
            });
            pullQueue = nextOp.then(
              () => undefined,
              () => undefined
            );
            return nextOp;
          };

          const drainRemainingLive = (): Promise<CassetteInteractionV1> => {
            liveDrainPromise ??= (async () => {
              while (true) {
                const step = await pullNextSerialized();
                if (step.done) break;
              }
              return committedPromise;
            })();
            return liveDrainPromise;
          };

          const resolveLiveOrReplayInteraction = (): Promise<CassetteInteractionV1> => {
            if (
              liveStarted ||
              (vcr.isRecordingMode?.() && vcr.beginRecordInteraction)
            ) {
              return drainRemainingLive();
            }
            return ensureInteraction();
          };

          return {
            [Symbol.asyncIterator](): AsyncIterator<Record<string, unknown>> {
              if (vcr.isRecordingMode?.() && vcr.beginRecordInteraction) {
                if (liveStarted) {
                  throw new Error(
                    "evalvcr: recording stream can only be iterated once"
                  );
                }
                const iterPromise = ensureLiveIterator();
                return {
                  next: () => pullNextSerialized(),
                  async return(value?: unknown) {
                    const iter = await iterPromise;
                    if (typeof iter.return === "function") {
                      await iter.return(value);
                    }
                    return { value: value as undefined, done: true };
                  },
                  async throw(err?: unknown) {
                    const iter = await iterPromise;
                    if (typeof iter.throw === "function") {
                      return iter.throw(err);
                    }
                    throw err;
                  },
                };
              }
              return (async function* () {
                const interaction = await ensureInteraction();
                const truncErr = getStreamFaultError(interaction);
                for await (const chunk of replayAsyncChunks<Record<string, unknown>>(
                  getRecordedStreamChunks(interaction),
                  truncErr
                )) {
                  yield chunk;
                }
              })();
            },
            async finalText(): Promise<string> {
              const interaction = await resolveLiveOrReplayInteraction();
              assertNoNonStreamSdkFault(interaction);
              return interaction.response.sdk?.text ?? "";
            },
            async finalMessage(): Promise<Record<string, unknown>> {
              const interaction = await resolveLiveOrReplayInteraction();
              assertNoNonStreamSdkFault(interaction);
              return buildFinalMessageFromInteraction(interaction);
            },
          };
        };
      }
      return getInterceptedOrFailClosed(
        targetObj,
        prop,
        receiver,
        resolveEffectiveInterceptorMode(vcr),
        "wrapAnthropic",
        "messages",
        "messages.create()"
      );
    },
  });

  return new Proxy(client, {
    get(targetObj, prop, receiver) {
      if (prop === "messages") return wrappedMessages;
      return getInterceptedOrFailClosed(
        targetObj,
        prop,
        receiver,
        resolveEffectiveInterceptorMode(vcr),
        "wrapAnthropic",
        "client",
        "messages.create()"
      );
    },
  });
}

export function wrapClaudeAgent<T extends ClaudeAgentRunnerLike>(
  runner: T,
  vcr: VCRController,
  captureOptions?: StreamCaptureOptions
): T {
  const bounds = resolveStreamCaptureBounds(captureOptions);
  return new Proxy(runner, {
    get(targetObj, prop, receiver) {
      if (prop === "query") {
        const orig = targetObj.query.bind(targetObj);
        return async function* (
          params: Record<string, unknown>
        ): AsyncIterable<Record<string, unknown>> {
          const model =
            typeof params.model === "string" ? params.model : "claude-agent";
          const request: CassetteInteractionRequestV1 = {
            method: "query",
            target: "claude-agent://query",
            body: params,
            sdk: {
              adapter: "claude-agent",
              model,
              operation: "query",
            },
          };

          if (vcr.isRecordingMode?.() && vcr.beginRecordInteraction) {
            const liveStream = await beginRecordingAsyncStream<
              Record<string, unknown>,
              Record<string, unknown>
            >({
              vcr,
              input: {
                kind: "agent.turn",
                provider: "claude-agent",
                request,
              },
              invoke: () => orig(params),
              finalize: finalizeClaudeAgentEvents,
              options: bounds,
              transformChunk: (rawEv) =>
                cloneReplayValue((rawEv ?? {}) as Record<string, unknown>),
            });
            for await (const ev of liveStream) {
              yield ev;
            }
            return;
          }

          const interaction = await vcr.interact({
            kind: "agent.turn",
            provider: "claude-agent",
            request,
            execute: async () => {
              const rawChunks = await collectAsyncChunks(orig(params), bounds);
              const events = rawChunks.map(
                (rawEv) => (rawEv ?? {}) as Record<string, unknown>
              );
              return finalizeClaudeAgentEvents(events);
            },
          });

          const truncErr = getStreamFaultError(interaction);
          for await (const ev of replayAsyncChunks<Record<string, unknown>>(
            getRecordedStreamChunks(interaction),
            truncErr
          )) {
            yield ev;
          }
        };
      }
      return getInterceptedOrFailClosed(
        targetObj,
        prop,
        receiver,
        resolveEffectiveInterceptorMode(vcr),
        "wrapClaudeAgent",
        "runner",
        "query()"
      );
    },
  });
}
