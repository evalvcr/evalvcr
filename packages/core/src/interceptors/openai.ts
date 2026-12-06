// packages/core/src/interceptors/openai.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | OpenAI Chat Completions & Responses VCR wrapper

import type {
  CassetteInteractionUsageV1,
  CassetteToolCall,
  VCRController,
} from "../types.js";

export interface OpenAIClientLike {
  chat?: {
    completions: {
      create: (
        params: Record<string, unknown>,
        options?: unknown
      ) => Promise<unknown>;
      [key: string]: unknown;
    };
    [key: string]: unknown;
  };
  responses?: {
    create: (
      params: Record<string, unknown>,
      options?: unknown
    ) => Promise<unknown>;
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

async function* replayAsyncChunks(
  chunks: ReadonlyArray<unknown>
): AsyncIterable<unknown> {
  for (const chunk of chunks) {
    yield chunk;
  }
}

function extractOpenAIStreamChunk(rec: Record<string, unknown>): {
  text?: string;
  finishReason?: string;
  usage?: CassetteInteractionUsageV1;
} {
  const usage = extractOpenAIUsage(rec);
  const choices = Array.isArray(rec.choices) ? rec.choices : [];
  const first = choices[0] as Record<string, unknown> | undefined;
  let text: string | undefined;
  let finishReason: string | undefined;

  if (first && typeof first === "object") {
    const delta = first.delta as Record<string, unknown> | undefined;
    if (delta && typeof delta.content === "string") text = delta.content;
    if (typeof first.finish_reason === "string") finishReason = first.finish_reason;
  }
  if (text === undefined) {
    if (typeof rec.delta === "string") text = rec.delta;
    else if (typeof rec.output_text === "string") text = rec.output_text;
  }
  if (typeof rec.status === "string") finishReason = rec.status;

  return {
    ...(text !== undefined ? { text } : {}),
    ...(finishReason !== undefined ? { finishReason } : {}),
    ...(usage ? { usage } : {}),
  };
}

function extractStreamTextAndMeta(chunks: ReadonlyArray<unknown>): {
  text?: string;
  finishReason?: string;
  usage?: CassetteInteractionUsageV1;
} {
  const texts: string[] = [];
  let finishReason: string | undefined;
  let usage: CassetteInteractionUsageV1 | undefined;

  for (const raw of chunks) {
    if (typeof raw !== "object" || raw === null) continue;
    const item = extractOpenAIStreamChunk(raw as Record<string, unknown>);
    if (item.text !== undefined) texts.push(item.text);
    if (item.finishReason !== undefined) finishReason = item.finishReason;
    if (item.usage) usage = item.usage;
  }

  return {
    ...(texts.length > 0 ? { text: texts.join("") } : {}),
    ...(finishReason !== undefined ? { finishReason } : {}),
    ...(usage ? { usage } : {}),
  };
}

async function collectOpenAIStream(raw: unknown): Promise<{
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
  const meta = extractStreamTextAndMeta(chunks);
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

function getRecordedChunks(interaction: {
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

function extractOpenAIUsage(
  resp: Record<string, unknown>
): CassetteInteractionUsageV1 | undefined {
  const usage = resp.usage as Record<string, unknown> | undefined;
  if (!usage || typeof usage !== "object") {
    return undefined;
  }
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
  if (!first) {
    return {};
  }
  const msg = first.message as Record<string, unknown> | undefined;
  const text =
    msg && typeof msg.content === "string" ? msg.content : undefined;
  const finishReason =
    typeof first.finish_reason === "string" ? first.finish_reason : undefined;
  const rawCalls = msg && Array.isArray(msg.tool_calls) ? msg.tool_calls : [];
  const toolCalls: CassetteToolCall[] = [];
  for (const tc of rawCalls) {
    if (typeof tc !== "object" || tc === null) {
      continue;
    }
    const rec = tc as Record<string, unknown>;
    const fn = rec.function as Record<string, unknown> | undefined;
    let parsedArgs: unknown = fn?.arguments ?? {};
    if (typeof parsedArgs === "string") {
      try {
        parsedArgs = JSON.parse(parsedArgs);
      } catch {
        // Keep raw string if non-JSON
      }
    }
    toolCalls.push({
      ...(typeof rec.id === "string" ? { id: rec.id } : {}),
      name: String(fn?.name ?? rec.name ?? "unknown"),
      args: parsedArgs,
    });
  }
  return {
    ...(text !== undefined ? { text } : {}),
    ...(toolCalls.length > 0 ? { toolCalls } : {}),
    ...(finishReason !== undefined ? { finishReason } : {}),
  };
}

export function wrapOpenAI<T extends OpenAIClientLike>(
  client: T,
  vcr: VCRController
): T {
  const wrappedChat = client.chat
    ? new Proxy(client.chat, {
        get(chatTarget, chatProp, chatReceiver) {
          if (chatProp === "completions" && chatTarget.completions) {
            return new Proxy(chatTarget.completions, {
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
                    const interaction = await vcr.interact({
                      kind: "llm.chat",
                      provider: "openai",
                      request: {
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
                      },
                      execute: async () => {
                        const raw = await orig(params, options);
                        if (isStream || isAsyncIterable(raw)) {
                          return collectOpenAIStream(raw);
                        }
                        const res = (raw ?? {}) as Record<string, unknown>;
                        const sdkInfo = extractChatResponse(res);
                        const usage = extractOpenAIUsage(res);
                        return {
                          response: {
                            body: res,
                            sdk: sdkInfo,
                          },
                          ...(usage ? { usage } : {}),
                        };
                      },
                    });

                    if (isStream || Array.isArray(interaction.response.sdk?.chunks)) {
                      return replayAsyncChunks(getRecordedChunks(interaction));
                    }

                    if (
                      interaction.response.body &&
                      typeof interaction.response.body === "object"
                    ) {
                      return interaction.response.body as Record<
                        string,
                        unknown
                      >;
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
                const val = Reflect.get(compTarget, compProp, compReceiver);
                return typeof val === "function" ? val.bind(compTarget) : val;
              },
            });
          }
          const val = Reflect.get(chatTarget, chatProp, chatReceiver);
          return typeof val === "function" ? val.bind(chatTarget) : val;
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
              const interaction = await vcr.interact({
                kind: "llm.responses",
                provider: "openai",
                request: {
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
                },
                execute: async () => {
                  const raw = await orig(params, options);
                  if (isStream || isAsyncIterable(raw)) {
                    return collectOpenAIStream(raw);
                  }
                  const res = (raw ?? {}) as Record<string, unknown>;
                  const text =
                    typeof res.output_text === "string"
                      ? res.output_text
                      : undefined;
                  const usage = extractOpenAIUsage(res);
                  return {
                    response: {
                      body: res,
                      sdk: {
                        ...(text !== undefined ? { text } : {}),
                        ...(typeof res.status === "string"
                          ? { finishReason: res.status }
                          : {}),
                      },
                    },
                    ...(usage ? { usage } : {}),
                  };
                },
              });

              if (isStream || Array.isArray(interaction.response.sdk?.chunks)) {
                return replayAsyncChunks(getRecordedChunks(interaction));
              }

              if (
                interaction.response.body &&
                typeof interaction.response.body === "object"
              ) {
                return interaction.response.body as Record<string, unknown>;
              }
              return {
                id: "resp_replay",
                object: "response",
                model,
                output_text: interaction.response.sdk?.text ?? "",
              };
            };
          }
          const val = Reflect.get(respTarget, respProp, respReceiver);
          return typeof val === "function" ? val.bind(respTarget) : val;
        },
      })
    : undefined;

  return new Proxy(client, {
    get(targetObj, prop, receiver) {
      if (prop === "chat" && wrappedChat) {
        return wrappedChat;
      }
      if (prop === "responses" && wrappedResponses) {
        return wrappedResponses;
      }
      const value = Reflect.get(targetObj, prop, receiver);
      return typeof value === "function" ? value.bind(targetObj) : value;
    },
  });
}
