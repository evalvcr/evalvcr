// packages/core/src/interceptors/anthropic.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | Anthropic SDK & Claude Agent SDK VCR wrappers

import type {
  CassetteInteractionUsageV1,
  CassetteToolCall,
  VCRController,
} from "../types.js";
import {
  cloneReplayValue,
  collectAsyncChunks,
  getRecordedStreamChunks,
  isAsyncIterable,
  parseToolArgsJson,
  rejectUninterceptedMethod,
  replayAsyncChunks,
  wrapUninterceptedNamespace,
} from "./stream-utils.js";

export interface AnthropicClientLike {
  messages: {
    create: (
      params: Record<string, unknown>,
      options?: unknown
    ) => Promise<unknown>;
    stream?: (
      params: Record<string, unknown>,
      options?: unknown
    ) =>
      | AsyncIterable<Record<string, unknown>>
      | Promise<AsyncIterable<Record<string, unknown>>>;
    [key: string]: unknown;
  };
  [key: string]: unknown;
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

async function collectAnthropicStream(raw: unknown): Promise<{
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
}> {
  const chunks = await collectAsyncChunks(raw);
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

export interface ClaudeAgentRunnerLike {
  query: (
    params: Record<string, unknown>
  ) => AsyncIterable<Record<string, unknown>>;
  [key: string]: unknown;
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
  vcr: VCRController
): T {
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
          const interaction = await vcr.interact({
            kind: "llm.chat",
            provider: "anthropic",
            request: {
              method: "POST",
              target: "https://api.anthropic.com/v1/messages",
              body: params,
              sdk: {
                adapter: "anthropic",
                model,
                operation: isStream ? "messages.create.stream" : "messages.create",
              },
            },
            execute: async () => {
              const raw = await orig(params, options);
              if (isStream || isAsyncIterable(raw)) {
                return collectAnthropicStream(raw);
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

          if (isStream || Array.isArray(interaction.response.sdk?.chunks)) {
            return replayAsyncChunks<Record<string, unknown>>(
              getRecordedStreamChunks(interaction)
            );
          }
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
          let pending: ReturnType<VCRController["interact"]> | undefined;
          const ensureInteraction = (): ReturnType<VCRController["interact"]> => {
            pending ??= vcr.interact({
              kind: "llm.chat",
              provider: "anthropic",
              request: {
                method: "POST",
                target: "https://api.anthropic.com/v1/messages",
                body: { ...forwardParams, stream: true },
                sdk: {
                  adapter: "anthropic",
                  model,
                  operation: "messages.stream",
                },
              },
              execute: async () => {
                const raw = await origStream(forwardParams, options);
                return collectAnthropicStream(raw);
              },
            });
            return pending;
          };

          return {
            async *[Symbol.asyncIterator]() {
              const interaction = await ensureInteraction();
              for await (const chunk of replayAsyncChunks<Record<string, unknown>>(
                getRecordedStreamChunks(interaction)
              )) {
                yield chunk;
              }
            },
            async finalText(): Promise<string> {
              const interaction = await ensureInteraction();
              return interaction.response.sdk?.text ?? "";
            },
            async finalMessage(): Promise<Record<string, unknown>> {
              const interaction = await ensureInteraction();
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
            },
          };
        };
      }
      const value = Reflect.get(targetObj, prop, receiver);
      if (
        (vcr.mode === "replay" || vcr.mode === "strict") &&
        typeof prop === "string" &&
        prop !== "then" &&
        prop !== "toJSON" &&
        prop !== "constructor" &&
        prop !== "prototype" &&
        prop !== "valueOf"
      ) {
        if (typeof value === "function") {
          return rejectUninterceptedMethod(
            "wrapAnthropic",
            vcr.mode,
            `messages.${prop}`,
            "messages.create()"
          );
        }
        if (value && typeof value === "object") {
          return wrapUninterceptedNamespace(
            value as object,
            vcr.mode,
            "wrapAnthropic",
            `messages.${prop}`,
            "messages.create()"
          );
        }
      }
      return typeof value === "function" ? value.bind(targetObj) : value;
    },
  });

  return new Proxy(client, {
    get(targetObj, prop, receiver) {
      if (prop === "messages") return wrappedMessages;
      const value = Reflect.get(targetObj, prop, receiver);
      if (
        (vcr.mode === "replay" || vcr.mode === "strict") &&
        typeof prop === "string" &&
        prop !== "then" &&
        prop !== "toJSON" &&
        prop !== "constructor" &&
        prop !== "prototype" &&
        prop !== "valueOf"
      ) {
        if (typeof value === "function") {
          return rejectUninterceptedMethod(
            "wrapAnthropic",
            vcr.mode,
            `client.${prop}`,
            "messages.create()"
          );
        }
        if (value && typeof value === "object") {
          return wrapUninterceptedNamespace(
            value as object,
            vcr.mode,
            "wrapAnthropic",
            prop,
            "messages.create()"
          );
        }
      }
      return typeof value === "function" ? value.bind(targetObj) : value;
    },
  });
}

export function wrapClaudeAgent<T extends ClaudeAgentRunnerLike>(
  runner: T,
  vcr: VCRController
): T {
  return new Proxy(runner, {
    get(targetObj, prop, receiver) {
      if (prop === "query") {
        const orig = targetObj.query.bind(targetObj);
        return async function* (
          params: Record<string, unknown>
        ): AsyncIterable<Record<string, unknown>> {
          const model =
            typeof params.model === "string" ? params.model : "claude-agent";
          const interaction = await vcr.interact({
            kind: "agent.turn",
            provider: "claude-agent",
            request: {
              method: "query",
              target: "claude-agent://query",
              body: params,
              sdk: {
                adapter: "claude-agent",
                model,
                operation: "query",
              },
            },
            execute: async () => {
              const events: Array<Record<string, unknown>> = [];
              let finalText: string | undefined;
              for await (const ev of orig(params)) {
                events.push(ev);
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
            },
          });

          for await (const ev of replayAsyncChunks<Record<string, unknown>>(
            getRecordedStreamChunks(interaction)
          )) {
            yield ev;
          }
        };
      }
      const value = Reflect.get(targetObj, prop, receiver);
      if (
        (vcr.mode === "replay" || vcr.mode === "strict") &&
        typeof prop === "string" &&
        prop !== "then" &&
        prop !== "toJSON" &&
        prop !== "constructor" &&
        prop !== "prototype" &&
        prop !== "valueOf"
      ) {
        if (typeof value === "function") {
          return rejectUninterceptedMethod("wrapClaudeAgent", vcr.mode, `runner.${prop}`, "query()");
        }
        if (value && typeof value === "object") {
          return wrapUninterceptedNamespace(value as object, vcr.mode, "wrapClaudeAgent", prop, "query()");
        }
      }
      return typeof value === "function" ? value.bind(targetObj) : value;
    },
  });
}
