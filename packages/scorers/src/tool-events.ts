// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/scorers/src/tool-events.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | typed multi-SDK tool event parser with fail-closed classification

import type { TraceSpanV1 } from "evalvcr/types";

export type ParsedToolEventStatus =
  | "parsed"
  | "no_tool_calls"
  | "unsupported"
  | "malformed";

export type ToolEventFormat =
  | "evalvcr"
  | "openai-chat"
  | "openai-responses"
  | "anthropic"
  | "gemini"
  | "vercel-ai"
  | "mcp"
  | "traces"
  | "text"
  | "empty"
  | "unknown";

export interface ExtractedToolCall {
  name: string;
  args?: unknown;
  rawArguments?: string;
  callId?: string;
}

export interface ParsedToolEvents {
  status: ParsedToolEventStatus;
  format: ToolEventFormat;
  calls: ExtractedToolCall[];
  malformedCount: number;
  reason?: string;
}

const KNOWN_NON_TOOL_KEYS: ReadonlySet<string> = new Set([
  "text",
  "content",
  "usage",
  "model",
  "id",
  "object",
  "created",
  "created_at",
  "finishReason",
  "finish_reason",
  "stop_reason",
  "stop_sequence",
  "status",
  "durationMs",
  "metadata",
  "role",
  "refusal",
  "system_fingerprint",
  "service_tier",
  "response_id",
  "modelVersion",
  "usageMetadata",
  "warnings",
  "providerMetadata",
  "experimental_providerMetadata",
  "sources",
  "reasoning",
  "reasoningText",
  "files",
  "toolResults",
  "toolOrder",
]);

const OPENAI_RESPONSES_TOOL_TYPES: ReadonlySet<string> = new Set([
  "function_call",
  "mcp_call",
  "custom_tool_call",
  "tool_call",
]);

const ANTHROPIC_TOOL_BLOCK_TYPES: ReadonlySet<string> = new Set([
  "tool_use",
  "server_tool_use",
  "mcp_tool_use",
  "tool-call",
]);

const VERCEL_TOOL_PART_TYPES: ReadonlySet<string> = new Set([
  "tool-call",
  "tool_use",
  "server_tool_use",
  "mcp_tool_use",
]);

const MCP_DISCOVERY_METHODS: ReadonlySet<string> = new Set([
  "initialize",
  "notifications/initialized",
  "tools/list",
  "resources/list",
  "resources/read",
  "resources/templates/list",
  "prompts/list",
  "prompts/get",
  "ping",
]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function firstNonEmptyString(...values: unknown[]): string | null {
  for (const val of values) {
    if (typeof val === "string" && val.length > 0) return val;
  }
  return null;
}

function parseOpenAiArguments(raw: unknown): unknown {
  if (typeof raw !== "string") return raw;
  const trimmed = raw.trim();
  if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return raw;
  try {
    return JSON.parse(trimmed) as unknown;
  } catch {
    return raw;
  }
}

function parseJsonObjectString(raw: unknown): unknown {
  if (typeof raw !== "string") return raw;
  const trimmed = raw.trim();
  if (!trimmed.startsWith("{")) return raw;
  try {
    const parsed = JSON.parse(trimmed) as unknown;
    if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed;
    }
    return raw;
  } catch {
    return raw;
  }
}

export function normalizeToolArgs(args: unknown): unknown {
  if (args === undefined || args === null) return {};
  return parseJsonObjectString(args);
}

export function parseToolCallRecord(
  rec: Record<string, unknown>
): ExtractedToolCall | null {
  const fnRec = isPlainObject(rec.function) ? rec.function : undefined;
  const customRec = isPlainObject(rec.custom) ? rec.custom : undefined;
  const geminiRec = isPlainObject(rec.functionCall)
    ? rec.functionCall
    : isPlainObject(rec.function_call)
      ? rec.function_call
      : undefined;

  if (
    rec.function !== undefined &&
    !fnRec &&
    rec.name === undefined &&
    rec.toolName === undefined
  ) {
    return null;
  }

  const rawName =
    rec.name ??
    rec.toolName ??
    fnRec?.name ??
    customRec?.name ??
    geminiRec?.name;
  if (typeof rawName !== "string" || rawName.length === 0) return null;

  const call: ExtractedToolCall = { name: rawName };
  const rawId = firstNonEmptyString(
    rec.call_id,
    rec.callId,
    rec.toolCallId,
    rec.tool_call_id,
    rec.id
  );
  if (rawId) call.callId = rawId;

  if (fnRec && "arguments" in fnRec) {
    call.args = parseOpenAiArguments(fnRec.arguments);
    if (typeof fnRec.arguments === "string") call.rawArguments = fnRec.arguments;
  } else if (customRec && "input" in customRec && customRec.input !== undefined) {
    call.args = parseJsonObjectString(customRec.input);
    if (typeof customRec.input === "string") call.rawArguments = customRec.input;
  } else if (
    geminiRec &&
    "args" in geminiRec &&
    geminiRec.args !== null &&
    geminiRec.args !== undefined
  ) {
    call.args = parseJsonObjectString(geminiRec.args);
  } else if ("args" in rec && rec.args !== null && rec.args !== undefined) {
    call.args = parseJsonObjectString(rec.args);
  } else if (
    "arguments" in rec &&
    rec.arguments !== null &&
    rec.arguments !== undefined
  ) {
    call.args = parseOpenAiArguments(rec.arguments);
    if (typeof rec.arguments === "string") call.rawArguments = rec.arguments;
  } else if ("input" in rec) {
    call.args = parseJsonObjectString(rec.input);
    if (typeof rec.input === "string") call.rawArguments = rec.input;
  }

  return call;
}

function parseCallsFromTraces(
  traces?: ReadonlyArray<TraceSpanV1>
): ExtractedToolCall[] {
  if (!Array.isArray(traces)) return [];
  const calls: ExtractedToolCall[] = [];
  for (const span of traces) {
    if (!span || (span.kind !== "tool" && span.kind !== "mcp")) continue;
    const attrs = isPlainObject(span.attributes) ? span.attributes : undefined;
    if (
      span.kind === "mcp" &&
      typeof attrs?.mcpMethod === "string" &&
      attrs.mcpMethod !== "tools/call"
    ) {
      continue;
    }
    const name = firstNonEmptyString(attrs?.toolName, attrs?.name, span.name);
    if (!name) continue;
    const fromAttrs = attrs ? parseToolCallRecord({ ...attrs, name }) : null;
    calls.push(fromAttrs ?? { name });
  }
  return calls;
}

function finishWithTracesFallback(
  format: ToolEventFormat,
  traces?: ReadonlyArray<TraceSpanV1>
): ParsedToolEvents {
  const traceCalls = parseCallsFromTraces(traces);
  if (traceCalls.length > 0) {
    return {
      status: "parsed",
      format: "traces",
      calls: traceCalls,
      malformedCount: 0,
    };
  }
  return {
    status: "no_tool_calls",
    format,
    calls: [],
    malformedCount: 0,
  };
}

function finalizeContainerResult(
  format: ToolEventFormat,
  calls: ExtractedToolCall[],
  malformedCount: number,
  reason: string | undefined,
  traces?: ReadonlyArray<TraceSpanV1>
): ParsedToolEvents {
  const defaultReason =
    reason ??
    `Malformed tool event envelope: ${malformedCount} invalid tool call entry(s) in ${format}.`;
  if (calls.length > 0) {
    return {
      status: "parsed",
      format,
      calls,
      malformedCount,
      ...(malformedCount > 0 ? { reason: defaultReason } : {}),
    };
  }
  if (malformedCount > 0) {
    return {
      status: "malformed",
      format,
      calls: [],
      malformedCount,
      reason: defaultReason,
    };
  }
  return finishWithTracesFallback(format, traces);
}

function parseListEntries(
  items: readonly unknown[],
  allowStrings: boolean,
  calls: ExtractedToolCall[]
): number {
  let malformedCount = 0;
  for (const item of items) {
    if (allowStrings && typeof item === "string") {
      if (item.length > 0) {
        calls.push({ name: item });
      } else {
        malformedCount += 1;
      }
      continue;
    }
    if (isPlainObject(item)) {
      const call = parseToolCallRecord(item);
      if (call) {
        calls.push(call);
      } else {
        malformedCount += 1;
      }
      continue;
    }
    malformedCount += 1;
  }
  return malformedCount;
}

function parseOptionalToolLists(
  container: Record<string, unknown>,
  keys: readonly string[],
  allowStrings: boolean,
  calls: ExtractedToolCall[]
): { malformedCount: number; reason?: string } {
  let malformedCount = 0;
  let reason: string | undefined;
  for (const key of keys) {
    if (!(key in container)) continue;
    const rawList = container[key];
    if (rawList === undefined || rawList === null) continue;
    if (!Array.isArray(rawList)) {
      malformedCount += 1;
      reason ??= `Malformed tool event envelope: "${key}" must be an array.`;
    } else {
      malformedCount += parseListEntries(rawList, allowStrings, calls);
    }
  }
  return { malformedCount, reason };
}

function parseOptionalFunctionCall(
  container: Record<string, unknown>,
  calls: ExtractedToolCall[]
): { malformedCount: number; reason?: string } {
  if (!("function_call" in container)) return { malformedCount: 0 };
  const rawFn = container.function_call;
  if (rawFn === undefined || rawFn === null) return { malformedCount: 0 };
  if (!isPlainObject(rawFn)) {
    return {
      malformedCount: 1,
      reason: 'Malformed tool event envelope: "function_call" must be an object.',
    };
  }
  const call = parseToolCallRecord(rawFn);
  if (call) {
    calls.push(call);
    return { malformedCount: 0 };
  }
  return { malformedCount: 1 };
}

function parseOpenAiChat(
  rec: Record<string, unknown>,
  traces?: ReadonlyArray<TraceSpanV1>
): ParsedToolEvents {
  if (!Array.isArray(rec.choices)) {
    return {
      status: "malformed",
      format: "openai-chat",
      calls: [],
      malformedCount: 1,
      reason: 'Malformed tool event envelope: "choices" must be an array.',
    };
  }
  const calls: ExtractedToolCall[] = [];
  let malformedCount = 0;
  let explicitReason: string | undefined;

  for (const choice of rec.choices) {
    if (!isPlainObject(choice)) {
      malformedCount += 1;
      continue;
    }
    for (const containerKey of ["message", "delta"] as const) {
      const container = choice[containerKey];
      if (container === undefined || container === null) continue;
      if (!isPlainObject(container)) {
        malformedCount += 1;
        continue;
      }
      const listRes = parseOptionalToolLists(
        container,
        ["tool_calls", "toolCalls"],
        false,
        calls
      );
      malformedCount += listRes.malformedCount;
      explicitReason ??= listRes.reason;

      const fnRes = parseOptionalFunctionCall(container, calls);
      malformedCount += fnRes.malformedCount;
      explicitReason ??= fnRes.reason;
    }
  }

  return finalizeContainerResult(
    "openai-chat",
    calls,
    malformedCount,
    explicitReason,
    traces
  );
}

function parseGemini(
  rec: Record<string, unknown>,
  traces?: ReadonlyArray<TraceSpanV1>
): ParsedToolEvents {
  const calls: ExtractedToolCall[] = [];
  let malformedCount = 0;
  let explicitReason: string | undefined;

  if ("candidates" in rec && rec.candidates !== undefined && rec.candidates !== null) {
    if (!Array.isArray(rec.candidates)) {
      malformedCount += 1;
      explicitReason ??=
        'Malformed tool event envelope: "candidates" must be an array.';
    } else {
      for (const cand of rec.candidates) {
        if (!isPlainObject(cand)) {
          malformedCount += 1;
          continue;
        }
        const content = cand.content;
        if (content === undefined || content === null) continue;
        if (!isPlainObject(content)) {
          malformedCount += 1;
          continue;
        }
        const parts = content.parts;
        if (parts === undefined || parts === null) continue;
        if (!Array.isArray(parts)) {
          malformedCount += 1;
          explicitReason ??=
            'Malformed tool event envelope: "parts" must be an array.';
          continue;
        }
        for (const part of parts) {
          if (!isPlainObject(part)) {
            malformedCount += 1;
            continue;
          }
          if ("functionCall" in part || "function_call" in part) {
            const fc =
              "functionCall" in part ? part.functionCall : part.function_call;
            if (fc === undefined || fc === null) continue;
            if (!isPlainObject(fc)) {
              malformedCount += 1;
            } else {
              const call = parseToolCallRecord(fc);
              if (call) calls.push(call);
              else malformedCount += 1;
            }
          }
        }
      }
    }
  }

  const topLists = parseOptionalToolLists(
    rec,
    ["functionCalls", "function_calls"],
    false,
    calls
  );
  malformedCount += topLists.malformedCount;
  explicitReason ??= topLists.reason;

  return finalizeContainerResult(
    "gemini",
    calls,
    malformedCount,
    explicitReason,
    traces
  );
}

function isOpenAiResponsesEnvelope(rec: Record<string, unknown>): boolean {
  if (rec.object === "response") return true;
  if (!("output" in rec) || !Array.isArray(rec.output)) return false;
  if (rec.output.length === 0) return true;
  return rec.output.some(
    (item) => isPlainObject(item) && typeof item.type === "string"
  );
}

function parseOpenAiResponses(
  rec: Record<string, unknown>,
  traces?: ReadonlyArray<TraceSpanV1>
): ParsedToolEvents {
  if (!Array.isArray(rec.output)) {
    return {
      status: "malformed",
      format: "openai-responses",
      calls: [],
      malformedCount: 1,
      reason: 'Malformed tool event envelope: "output" must be an array.',
    };
  }
  const calls: ExtractedToolCall[] = [];
  let malformedCount = 0;

  for (const item of rec.output) {
    if (!isPlainObject(item)) {
      malformedCount += 1;
      continue;
    }
    const itemType = item.type;
    if (typeof itemType !== "string") {
      malformedCount += 1;
      continue;
    }
    if (OPENAI_RESPONSES_TOOL_TYPES.has(itemType)) {
      const call = parseToolCallRecord(item);
      if (call) calls.push(call);
      else malformedCount += 1;
    }
  }

  return finalizeContainerResult(
    "openai-responses",
    calls,
    malformedCount,
    undefined,
    traces
  );
}

function parseAnthropicContent(
  rec: Record<string, unknown>,
  traces?: ReadonlyArray<TraceSpanV1>
): ParsedToolEvents {
  if (!Array.isArray(rec.content)) {
    return {
      status: "malformed",
      format: "anthropic",
      calls: [],
      malformedCount: 1,
      reason: 'Malformed tool event envelope: "content" must be an array or string.',
    };
  }
  const calls: ExtractedToolCall[] = [];
  let malformedCount = 0;

  for (const block of rec.content) {
    if (!isPlainObject(block)) {
      malformedCount += 1;
      continue;
    }
    const blockType = block.type;
    if (typeof blockType !== "string") {
      malformedCount += 1;
      continue;
    }
    if (ANTHROPIC_TOOL_BLOCK_TYPES.has(blockType)) {
      const call = parseToolCallRecord(block);
      if (call) calls.push(call);
      else malformedCount += 1;
    }
  }

  return finalizeContainerResult(
    "anthropic",
    calls,
    malformedCount,
    undefined,
    traces
  );
}

function parseMessagesList(
  messages: unknown,
  calls: ExtractedToolCall[]
): { malformedCount: number; reason?: string } {
  if (!Array.isArray(messages)) {
    return {
      malformedCount: 1,
      reason: 'Malformed tool event envelope: "messages" must be an array.',
    };
  }
  let malformedCount = 0;
  let explicitReason: string | undefined;

  for (const msg of messages) {
    if (!isPlainObject(msg)) {
      malformedCount += 1;
      continue;
    }
    const listRes = parseOptionalToolLists(
      msg,
      ["tool_calls", "toolCalls"],
      false,
      calls
    );
    malformedCount += listRes.malformedCount;
    explicitReason ??= listRes.reason;
    if (Array.isArray(msg.content)) {
      for (const part of msg.content) {
        if (!isPlainObject(part)) {
          malformedCount += 1;
          continue;
        }
        if (typeof part.type === "string" && VERCEL_TOOL_PART_TYPES.has(part.type)) {
          const call = parseToolCallRecord(part);
          if (call) calls.push(call);
          else malformedCount += 1;
        }
      }
    }
  }
  return { malformedCount, reason: explicitReason };
}

function parseVercelAi(
  rec: Record<string, unknown>,
  traces?: ReadonlyArray<TraceSpanV1>
): ParsedToolEvents {
  const calls: ExtractedToolCall[] = [];
  let malformedCount = 0;
  let explicitReason: string | undefined;

  if ("steps" in rec && rec.steps !== undefined && rec.steps !== null) {
    if (!Array.isArray(rec.steps)) {
      return {
        status: "malformed",
        format: "vercel-ai",
        calls: [],
        malformedCount: 1,
        reason: 'Malformed tool event envelope: "steps" must be an array.',
      };
    }
    for (const step of rec.steps) {
      if (!isPlainObject(step)) {
        malformedCount += 1;
        continue;
      }
      const listRes = parseOptionalToolLists(
        step,
        ["toolCalls", "tool_calls"],
        true,
        calls
      );
      malformedCount += listRes.malformedCount;
      explicitReason ??= listRes.reason;
    }
  }

  if (calls.length === 0 && malformedCount === 0) {
    if (isPlainObject(rec.response) && "messages" in rec.response) {
      const res = parseMessagesList(rec.response.messages, calls);
      malformedCount += res.malformedCount;
      explicitReason ??= res.reason;
    } else if ("messages" in rec && rec.messages !== undefined && rec.messages !== null) {
      const res = parseMessagesList(rec.messages, calls);
      malformedCount += res.malformedCount;
      explicitReason ??= res.reason;
    }
  }

  if (calls.length === 0 && malformedCount === 0) {
    const listRes = parseOptionalToolLists(
      rec,
      ["toolCalls", "tool_calls"],
      true,
      calls
    );
    malformedCount += listRes.malformedCount;
    explicitReason ??= listRes.reason;
  }

  return finalizeContainerResult(
    "vercel-ai",
    calls,
    malformedCount,
    explicitReason,
    traces
  );
}

function parseEvalvcrObject(
  rec: Record<string, unknown>,
  traces?: ReadonlyArray<TraceSpanV1>
): ParsedToolEvents {
  const calls: ExtractedToolCall[] = [];
  const listRes = parseOptionalToolLists(
    rec,
    ["toolCalls", "tool_calls"],
    true,
    calls
  );
  const fnRes = parseOptionalFunctionCall(rec, calls);
  return finalizeContainerResult(
    "evalvcr",
    calls,
    listRes.malformedCount + fnRes.malformedCount,
    listRes.reason ?? fnRes.reason,
    traces
  );
}

export function parseToolEvents(
  source: unknown,
  traces?: ReadonlyArray<TraceSpanV1>
): ParsedToolEvents {
  if (source === null || source === undefined) {
    return finishWithTracesFallback("empty", traces);
  }
  if (typeof source === "string") {
    return finishWithTracesFallback("text", traces);
  }
  if (Array.isArray(source)) {
    if (source.length === 0) {
      return finishWithTracesFallback("evalvcr", traces);
    }
    const calls: ExtractedToolCall[] = [];
    const malformedCount = parseListEntries(source, true, calls);
    return finalizeContainerResult("evalvcr", calls, malformedCount, undefined, traces);
  }
  if (!isPlainObject(source)) {
    const traceCalls = parseCallsFromTraces(traces);
    if (traceCalls.length > 0) {
      return {
        status: "parsed",
        format: "traces",
        calls: traceCalls,
        malformedCount: 0,
      };
    }
    return {
      status: "unsupported",
      format: "unknown",
      calls: [],
      malformedCount: 0,
      reason: "Unsupported tool event envelope: unrecognized output shape.",
    };
  }

  const keys = Object.keys(source);
  if (keys.length === 0) {
    return finishWithTracesFallback("empty", traces);
  }

  // 1. OpenAI Chat Completions
  if ("choices" in source) {
    return parseOpenAiChat(source, traces);
  }

  // 2. Google Gemini
  if (
    "candidates" in source ||
    "functionCalls" in source ||
    "function_calls" in source
  ) {
    return parseGemini(source, traces);
  }

  // 3. OpenAI Responses API
  if (isOpenAiResponsesEnvelope(source)) {
    return parseOpenAiResponses(source, traces);
  }

  // 4. Vercel AI SDK (steps / response.messages / messages)
  if (
    "steps" in source ||
    (isPlainObject(source.response) && "messages" in source.response) ||
    "messages" in source
  ) {
    return parseVercelAi(source, traces);
  }

  // 5. Anthropic Messages API (content block array or type: "message" with invalid content)
  if (
    Array.isArray(source.content) ||
    (source.type === "message" &&
      "content" in source &&
      source.content !== null &&
      source.content !== undefined &&
      typeof source.content !== "string")
  ) {
    return parseAnthropicContent(source, traces);
  }

  // 6. MCP JSON-RPC
  if (typeof source.method === "string") {
    if (source.method === "tools/call") {
      if (!isPlainObject(source.params)) {
        return {
          status: "malformed",
          format: "mcp",
          calls: [],
          malformedCount: 1,
          reason:
            "Malformed tool event envelope: MCP tools/call requires params.name.",
        };
      }
      const call = parseToolCallRecord(source.params);
      if (!call) {
        return {
          status: "malformed",
          format: "mcp",
          calls: [],
          malformedCount: 1,
          reason:
            "Malformed tool event envelope: MCP tools/call requires params.name.",
        };
      }
      return {
        status: "parsed",
        format: "mcp",
        calls: [call],
        malformedCount: 0,
      };
    }
    if (MCP_DISCOVERY_METHODS.has(source.method)) {
      return finishWithTracesFallback("mcp", traces);
    }
  }

  // 7. Direct evalvcr toolContainers (toolCalls / tool_calls / function_call)
  if (
    "toolCalls" in source ||
    "tool_calls" in source ||
    "function_call" in source
  ) {
    return parseEvalvcrObject(source, traces);
  }

  // 8. Known non-tool text / metadata plain object
  if (
    keys.every((key) => KNOWN_NON_TOOL_KEYS.has(key)) &&
    (!("content" in source) ||
      source.content === null ||
      source.content === undefined ||
      typeof source.content === "string")
  ) {
    return finishWithTracesFallback("text", traces);
  }

  // 9. Fallback to traces if present, otherwise fail-closed unsupported
  const traceCalls = parseCallsFromTraces(traces);
  if (traceCalls.length > 0) {
    return {
      status: "parsed",
      format: "traces",
      calls: traceCalls,
      malformedCount: 0,
    };
  }
  return {
    status: "unsupported",
    format: "unknown",
    calls: [],
    malformedCount: 0,
    reason: "Unsupported tool event envelope: unrecognized output shape.",
  };
}
