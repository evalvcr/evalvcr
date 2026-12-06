// packages/core/src/interceptors/anthropic.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | Anthropic SDK & Claude Agent SDK VCR wrappers

import type {
  CassetteInteractionUsageV1,
  CassetteToolCall,
  VCRController,
} from "../types.js";

export interface AnthropicClientLike {
  messages: {
    create: (
      params: Record<string, unknown>,
      options?: unknown
    ) => Promise<unknown>;
    stream?: (
      params: Record<string, unknown>,
      options?: unknown
    ) => AsyncIterable<Record<string, unknown>> | Promise<AsyncIterable<Record<string, unknown>>>;
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

function isAsyncIterable(value: unknown): value is AsyncIterable<unknown> {
  return (
    typeof value === "object" &&
    value !== null &&
    Symbol.asyncIterator in value &&
    typeof (value as Record<symbol, unknown>)[Symbol.asyncIterator] === "function"
  );
}

async function* replayAnthropicChunks(
  chunks: ReadonlyArray<unknown>
): AsyncIterable<Record<string, unknown>> {
  for (const chunk of chunks) {
    yield chunk as Record<string, unknown>;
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

function extractAnthropicStreamMeta(chunks: ReadonlyArray<unknown>): {
  text?: string;
  finishReason?: string;
  usage?: CassetteInteractionUsageV1;
} {
  const texts: string[] = [];
  let finishReason: string | undefined;
  let inputTokens: number | undefined;
  let outputTokens: number | undefined;

  for (const raw of chunks) {
    if (typeof raw !== "object" || raw === null) continue;
    const item = extractAnthropicStreamEvent(raw as Record<string, unknown>);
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

  return {
    ...(texts.length > 0 ? { text: texts.join("") } : {}),
    ...(finishReason !== undefined ? { finishReason } : {}),
    ...(usage ? { usage } : {}),
  };
}

async function collectAnthropicStream(raw: unknown): Promise<{
  response: {
    body: unknown[];
    sdk: {
      text?: string;
      finishReason?: string;
      chunks: unknown[];
    };
  };
  usage?: CassetteInteractionUsageV1;
}> {
  const chunks: unknown[] = [];
  if (isAsyncIterable(raw)) {
    for await (const chunk of raw) {
      chunks.push(chunk);
    }
  }
  const meta = extractAnthropicStreamMeta(chunks);
  return {
    response: {
      body: chunks,
      sdk: {
        ...(meta.text !== undefined ? { text: meta.text } : {}),
        ...(meta.finishReason !== undefined ? { finishReason: meta.finishReason } : {}),
        chunks,
      },
    },
    ...(meta.usage ? { usage: meta.usage } : {}),
  };
}

function getRecordedAnthropicChunks(interaction: {
  response: { body?: unknown; sdk?: { chunks?: unknown[] } };
}): ReadonlyArray<unknown> {
  if (Array.isArray(interaction.response.sdk?.chunks)) {
    return interaction.response.sdk.chunks;
  }
  if (Array.isArray(interaction.response.body)) {
    return interaction.response.body;
  }
  return [];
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
  if (!usage || typeof usage !== "object") {
    return undefined;
  }
  const inputTokens =
    typeof usage.input_tokens === "number" ? usage.input_tokens : undefined;
  const outputTokens =
    typeof usage.output_tokens === "number" ? usage.output_tokens : undefined;
  const totalTokens =
    inputTokens !== undefined && outputTokens !== undefined
      ? inputTokens + outputTokens
      : undefined;
  if (inputTokens === undefined && outputTokens === undefined) {
    return undefined;
  }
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
  if (!Array.isArray(resp.content)) {
    return {};
  }
  const texts: string[] = [];
  const toolCalls: CassetteToolCall[] = [];
  for (const block of resp.content) {
    if (typeof block !== "object" || block === null) {
      continue;
    }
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
            return replayAnthropicChunks(getRecordedAnthropicChunks(interaction));
          }

          if (
            interaction.response.body &&
            typeof interaction.response.body === "object"
          ) {
            return interaction.response.body as Record<string, unknown>;
          }
          return {
            id: "msg_replay",
            type: "message",
            role: "assistant",
            model,
            content: [
              {
                type: "text",
                text: interaction.response.sdk?.text ?? "",
              },
            ],
            stop_reason: interaction.response.sdk?.finishReason ?? "end_turn",
          };
        };
      }
      if (prop === "stream" && typeof targetObj.stream === "function") {
        const origStream = targetObj.stream.bind(targetObj);
        return async function* (
          params: Record<string, unknown>,
          options?: unknown
        ): AsyncIterable<Record<string, unknown>> {
          const model =
            typeof params.model === "string" ? params.model : "claude";
          const interaction = await vcr.interact({
            kind: "llm.chat",
            provider: "anthropic",
            request: {
              method: "POST",
              target: "https://api.anthropic.com/v1/messages",
              body: { ...params, stream: true },
              sdk: {
                adapter: "anthropic",
                model,
                operation: "messages.stream",
              },
            },
            execute: async () => {
              const raw = await origStream(params, options);
              return collectAnthropicStream(raw);
            },
          });
          for (const chunk of getRecordedAnthropicChunks(interaction)) {
            yield chunk as Record<string, unknown>;
          }
        };
      }
      const value = Reflect.get(targetObj, prop, receiver);
      return typeof value === "function" ? value.bind(targetObj) : value;
    },
  });

  return new Proxy(client, {
    get(targetObj, prop, receiver) {
      if (prop === "messages") {
        return wrappedMessages;
      }
      const value = Reflect.get(targetObj, prop, receiver);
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
                } else if (
                  ev.type === "text" &&
                  typeof ev.text === "string"
                ) {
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

          const events = Array.isArray(interaction.response.sdk?.chunks)
            ? (interaction.response.sdk.chunks as Array<Record<string, unknown>>)
            : Array.isArray(interaction.response.body)
              ? (interaction.response.body as Array<Record<string, unknown>>)
              : [];
          for (const ev of events) {
            yield ev;
          }
        };
      }
      const value = Reflect.get(targetObj, prop, receiver);
      return typeof value === "function" ? value.bind(targetObj) : value;
    },
  });
}
