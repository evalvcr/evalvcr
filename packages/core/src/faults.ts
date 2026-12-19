// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/faults.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | deterministic fault-injection & chaos replay engine

import { scrubHeaders, scrubText, scrubValue } from "./scrub.js";
import type {
  CassetteInteractionRequestV1,
  CassetteInteractionV1,
  InteractionKind,
} from "./types.js";

export const DEFAULT_FAULT_SEED = 0x6d2b79f5;

const VALID_INTERACTION_KINDS: ReadonlySet<string> = new Set<InteractionKind>([
  "llm.chat",
  "llm.responses",
  "mcp.stdio",
  "mcp.http",
  "http.fetch",
  "agent.turn",
]);

const VALID_MATCHER_KEYS: ReadonlySet<string> = new Set([
  "seq",
  "kind",
  "provider",
  "httpMethod",
  "targetIncludes",
  "mcpMethod",
  "mcpToolName",
  "occurrence",
  "probability",
]);

const DANGEROUS_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

export type FaultActionType =
  | "http_status"
  | "timeout"
  | "truncated_stream"
  | "mcp_error"
  | "malformed_json";

export interface FaultMatcher {
  seq?: number | readonly number[];
  kind?: InteractionKind | readonly InteractionKind[];
  provider?: string;
  httpMethod?: string;
  targetIncludes?: string;
  mcpMethod?: string;
  mcpToolName?: string;
  occurrence?: number | readonly number[];
  probability?: number;
}

export interface HttpStatusFaultAction {
  type: "http_status";
  status: number;
  headers?: Record<string, string>;
  body?: unknown;
}

export interface TimeoutFaultAction {
  type: "timeout";
  message?: string;
  delayMs?: number;
}

export interface TruncatedStreamFaultAction {
  type: "truncated_stream";
  keepChunks: number;
  errorMessage?: string;
}

export interface McpErrorFaultAction {
  type: "mcp_error";
  code: number;
  message: string;
  data?: unknown;
}

export interface MalformedJsonFaultAction {
  type: "malformed_json";
  rawBody?: string;
}

export type FaultAction =
  | HttpStatusFaultAction
  | TimeoutFaultAction
  | TruncatedStreamFaultAction
  | McpErrorFaultAction
  | MalformedJsonFaultAction;

export interface FaultRule {
  id?: string;
  match: FaultMatcher;
  action: FaultAction;
  consumeInteraction?: boolean;
  seed?: number;
}

export interface FaultEvent {
  attempt: number;
  ruleId: string;
  faultType: FaultActionType;
  kind: InteractionKind;
  provider: string;
  target: string;
  consumedInteraction: boolean;
}

export interface AppliedFaultMeta {
  event: FaultEvent;
  action: FaultAction;
}

const APPLIED_FAULTS = new WeakMap<object, AppliedFaultMeta>();

/** Attach fault metadata to a synthetic interaction without mutating enumerable keys or schemas. */
export function attachAppliedFaultMeta(
  interaction: CassetteInteractionV1,
  meta: AppliedFaultMeta
): CassetteInteractionV1 {
  APPLIED_FAULTS.set(interaction, meta);
  return interaction;
}

/** Retrieve fault metadata attached to a synthetic interaction, if any. */
export function getAppliedFaultMeta(
  interaction: unknown
): AppliedFaultMeta | undefined {
  if (typeof interaction !== "object" || interaction === null) {
    return undefined;
  }
  return APPLIED_FAULTS.get(interaction);
}

/** Error raised when a deterministic fault rule aborts or truncates a replayed interaction. */
export class EvalVCRFaultError extends Error {
  readonly faultId: string;
  readonly faultType: FaultActionType;
  readonly status?: number;
  readonly code?: number | string;
  readonly data?: unknown;
  readonly headers?: Record<string, string>;
  readonly body?: unknown;

  constructor(params: {
    faultId: string;
    faultType: FaultActionType;
    message: string;
    status?: number;
    code?: number | string;
    data?: unknown;
    headers?: Record<string, string>;
    body?: unknown;
  }) {
    super(scrubText(params.message));
    this.name =
      params.faultType === "timeout" ? "TimeoutError" : "EvalVCRFaultError";
    this.faultId = scrubText(params.faultId);
    this.faultType = params.faultType;
    if (params.status !== undefined) {
      this.status = params.status;
    }
    if (params.code !== undefined) {
      this.code = params.code;
    }
    if (params.data !== undefined) {
      this.data = scrubValue(params.data);
    }
    if (params.headers !== undefined) {
      this.headers = scrubFaultHeaders(params.headers);
    }
    if (params.body !== undefined) {
      this.body = scrubValue(params.body);
    }
  }
}

/** Build an EvalVCRFaultError matching an applied synthetic fault. */
export function createFaultError(meta: AppliedFaultMeta): EvalVCRFaultError {
  const { event, action } = meta;
  switch (action.type) {
    case "http_status": {
      const bodyMsg =
        isPlainObject(action.body) &&
        isPlainObject(ownProp(action.body, "error")) &&
        typeof ownProp(ownProp(action.body, "error"), "message") === "string"
          ? String(ownProp(ownProp(action.body, "error"), "message"))
          : undefined;
      const msg = bodyMsg
        ? `Injected HTTP ${action.status} fault (${event.ruleId}): ${bodyMsg}`
        : `Injected HTTP ${action.status} fault (${event.ruleId})`;
      return new EvalVCRFaultError({
        faultId: event.ruleId,
        faultType: "http_status",
        message: msg,
        status: action.status,
        ...(action.headers !== undefined ? { headers: action.headers } : {}),
        ...(action.body !== undefined ? { body: action.body } : {}),
      });
    }
    case "timeout":
      return new EvalVCRFaultError({
        faultId: event.ruleId,
        faultType: "timeout",
        message: action.message ?? "Injected timeout fault",
        code: "ETIMEDOUT",
      });
    case "truncated_stream":
      return new EvalVCRFaultError({
        faultId: event.ruleId,
        faultType: "truncated_stream",
        message:
          action.errorMessage ??
          `Stream truncated after ${action.keepChunks} chunk(s)`,
      });
    case "mcp_error":
      return new EvalVCRFaultError({
        faultId: event.ruleId,
        faultType: "mcp_error",
        message: action.message,
        code: action.code,
        ...(action.data !== undefined ? { data: action.data } : {}),
      });
    case "malformed_json":
      return new EvalVCRFaultError({
        faultId: event.ruleId,
        faultType: "malformed_json",
        message: `Injected malformed JSON fault (${event.ruleId})`,
        body: action.rawBody ?? "{truncated",
      });
  }
}

/** Deterministic Mulberry32 PRNG using explicit 32-bit unsigned masking (matches Python 1:1). */
export function createSeededRng(seed: number = DEFAULT_FAULT_SEED): () => number {
  if (
    typeof seed !== "number" ||
    !Number.isFinite(seed) ||
    !Number.isInteger(seed)
  ) {
    throw new Error(
      `Invalid fault seed: expected a finite integer, got ${String(seed)}`
    );
  }
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state) >>> 0;
    t = (((t + Math.imul(t ^ (t >>> 7), 61 | t)) >>> 0) ^ t) >>> 0;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function hasOwn(obj: object, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

function ownProp(obj: unknown, key: string): unknown {
  if (typeof obj !== "object" || obj === null) {
    return undefined;
  }
  if (!hasOwn(obj, key)) {
    return undefined;
  }
  return (obj as Record<string, unknown>)[key];
}

function safeAssignHeader(
  target: Record<string, string>,
  key: string,
  value: string
): void {
  const lower = key.toLowerCase();
  if (DANGEROUS_KEYS.has(lower)) {
    return;
  }
  Object.defineProperty(target, lower, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  });
}

function scrubFaultHeaders(headers: Record<string, string>): Record<string, string> {
  const normalized: Record<string, string> = {};
  for (const key of Object.keys(headers)) {
    if (DANGEROUS_KEYS.has(key.toLowerCase())) {
      continue;
    }
    const rawVal = headers[key];
    if (typeof rawVal === "string") {
      safeAssignHeader(normalized, key, rawVal);
    }
  }
  const scrubbed = scrubHeaders(normalized);
  const out: Record<string, string> = {};
  for (const key of Object.keys(scrubbed)) {
    if (DANGEROUS_KEYS.has(key.toLowerCase())) {
      continue;
    }
    safeAssignHeader(out, key, scrubbed[key]!);
  }
  return out;
}

function validateIntList(
  value: unknown,
  field: string,
  minValue: number
): Set<number> {
  const items = Array.isArray(value) ? value : [value];
  if (items.length === 0) {
    throw new Error(`Invalid fault matcher "${field}": array must not be empty`);
  }
  const out = new Set<number>();
  for (const item of items) {
    if (
      typeof item !== "number" ||
      !Number.isSafeInteger(item) ||
      item < minValue
    ) {
      throw new Error(
        `Invalid fault matcher "${field}": expected integer >= ${minValue}, got ${String(item)}`
      );
    }
    out.add(item);
  }
  return out;
}

function validateKindList(value: unknown): Set<InteractionKind> {
  const items = Array.isArray(value) ? value : [value];
  if (items.length === 0) {
    throw new Error('Invalid fault matcher "kind": array must not be empty');
  }
  const out = new Set<InteractionKind>();
  for (const item of items) {
    if (typeof item !== "string" || !VALID_INTERACTION_KINDS.has(item)) {
      throw new Error(
        `Invalid fault matcher "kind": unsupported interaction kind ${String(item)}`
      );
    }
    out.add(item as InteractionKind);
  }
  return out;
}

function validateNonEmptyString(value: unknown, label: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new Error(`Invalid ${label}: expected a non-empty string`);
  }
  return value;
}

interface CompiledFaultMatcher {
  seq?: Set<number>;
  kind?: Set<InteractionKind>;
  provider?: string;
  httpMethod?: string;
  targetIncludes?: string;
  mcpMethod?: string;
  mcpToolName?: string;
  occurrence?: Set<number>;
  probability?: number;
}

interface CompiledFaultRule {
  id: string;
  match: CompiledFaultMatcher;
  action: FaultAction;
  consumeInteraction: boolean;
  rng?: () => number;
  matchCount: number;
}

function compileMatcher(rawMatch: unknown, ruleIndex: number): CompiledFaultMatcher {
  if (!isPlainObject(rawMatch)) {
    throw new Error(
      `Invalid fault rule at index ${ruleIndex}: "match" must be a plain object`
    );
  }
  const keys = Object.keys(rawMatch);
  for (const key of keys) {
    if (DANGEROUS_KEYS.has(key)) {
      throw new Error(
        `Invalid fault rule at index ${ruleIndex}: forbidden matcher key "${key}"`
      );
    }
    if (!VALID_MATCHER_KEYS.has(key)) {
      throw new Error(
        `Invalid fault rule at index ${ruleIndex}: unknown matcher key "${key}"`
      );
    }
  }
  if (keys.length === 0) {
    throw new Error(
      `Invalid fault rule at index ${ruleIndex}: "match" must specify at least one predicate`
    );
  }

  const compiled: CompiledFaultMatcher = {};
  if (hasOwn(rawMatch, "seq") && rawMatch.seq !== undefined) {
    compiled.seq = validateIntList(rawMatch.seq, "seq", 0);
  }
  if (hasOwn(rawMatch, "kind") && rawMatch.kind !== undefined) {
    compiled.kind = validateKindList(rawMatch.kind);
  }
  if (hasOwn(rawMatch, "provider") && rawMatch.provider !== undefined) {
    compiled.provider = validateNonEmptyString(
      rawMatch.provider,
      'fault matcher "provider"'
    );
  }
  if (hasOwn(rawMatch, "httpMethod") && rawMatch.httpMethod !== undefined) {
    compiled.httpMethod = validateNonEmptyString(
      rawMatch.httpMethod,
      'fault matcher "httpMethod"'
    ).toUpperCase();
  }
  if (
    hasOwn(rawMatch, "targetIncludes") &&
    rawMatch.targetIncludes !== undefined
  ) {
    compiled.targetIncludes = validateNonEmptyString(
      rawMatch.targetIncludes,
      'fault matcher "targetIncludes"'
    );
  }
  if (hasOwn(rawMatch, "mcpMethod") && rawMatch.mcpMethod !== undefined) {
    compiled.mcpMethod = validateNonEmptyString(
      rawMatch.mcpMethod,
      'fault matcher "mcpMethod"'
    );
  }
  if (hasOwn(rawMatch, "mcpToolName") && rawMatch.mcpToolName !== undefined) {
    compiled.mcpToolName = validateNonEmptyString(
      rawMatch.mcpToolName,
      'fault matcher "mcpToolName"'
    );
  }
  if (hasOwn(rawMatch, "occurrence") && rawMatch.occurrence !== undefined) {
    compiled.occurrence = validateIntList(rawMatch.occurrence, "occurrence", 1);
  }
  if (hasOwn(rawMatch, "probability") && rawMatch.probability !== undefined) {
    const prob = rawMatch.probability;
    if (
      typeof prob !== "number" ||
      !Number.isFinite(prob) ||
      prob < 0 ||
      prob > 1
    ) {
      throw new Error(
        `Invalid fault matcher "probability": expected finite number in [0, 1], got ${String(prob)}`
      );
    }
    compiled.probability = prob;
  }

  const hasPredicate =
    compiled.seq !== undefined ||
    compiled.kind !== undefined ||
    compiled.provider !== undefined ||
    compiled.httpMethod !== undefined ||
    compiled.targetIncludes !== undefined ||
    compiled.mcpMethod !== undefined ||
    compiled.mcpToolName !== undefined ||
    compiled.occurrence !== undefined ||
    compiled.probability !== undefined;
  if (!hasPredicate) {
    throw new Error(
      `Invalid fault rule at index ${ruleIndex}: "match" must specify at least one predicate`
    );
  }

  // Default occurrence to [1] when neither occurrence nor probability is set
  // so retry attempts recover cleanly unless configured otherwise.
  if (compiled.occurrence === undefined && compiled.probability === undefined) {
    compiled.occurrence = new Set([1]);
  }

  return compiled;
}

function compileAction(rawAction: unknown, ruleIndex: number): FaultAction {
  if (!isPlainObject(rawAction)) {
    throw new Error(
      `Invalid fault rule at index ${ruleIndex}: "action" must be a plain object`
    );
  }
  const type = ownProp(rawAction, "type");
  switch (type) {
    case "http_status": {
      const status = ownProp(rawAction, "status");
      if (
        typeof status !== "number" ||
        !Number.isInteger(status) ||
        status < 100 ||
        status > 599
      ) {
        throw new Error(
          `Invalid http_status fault at index ${ruleIndex}: status must be an integer between 100 and 599`
        );
      }
      const rawHeaders = ownProp(rawAction, "headers");
      let headers: Record<string, string> | undefined;
      if (rawHeaders !== undefined) {
        if (!isPlainObject(rawHeaders)) {
          throw new Error(
            `Invalid http_status fault at index ${ruleIndex}: headers must be a plain object`
          );
        }
        const validated: Record<string, string> = {};
        for (const key of Object.keys(rawHeaders)) {
          if (DANGEROUS_KEYS.has(key.toLowerCase())) {
            throw new Error(
              `Invalid http_status fault at index ${ruleIndex}: forbidden header key "${key}"`
            );
          }
          const val = rawHeaders[key];
          if (typeof val !== "string") {
            throw new Error(
              `Invalid http_status fault at index ${ruleIndex}: header "${key}" must be a string`
            );
          }
          safeAssignHeader(validated, key, val);
        }
        headers = scrubFaultHeaders(validated);
      }
      const rawBody = ownProp(rawAction, "body");
      const body = rawBody !== undefined ? scrubValue(rawBody) : undefined;
      return {
        type: "http_status",
        status,
        ...(headers !== undefined ? { headers } : {}),
        ...(body !== undefined ? { body } : {}),
      };
    }
    case "timeout": {
      const rawDelay = ownProp(rawAction, "delayMs");
      let delayMs = 0;
      if (rawDelay !== undefined) {
        if (
          typeof rawDelay !== "number" ||
          !Number.isFinite(rawDelay) ||
          rawDelay < 0
        ) {
          throw new Error(
            `Invalid timeout fault at index ${ruleIndex}: delayMs must be a finite number >= 0`
          );
        }
        delayMs = rawDelay;
      }
      const rawMessage = ownProp(rawAction, "message");
      if (rawMessage !== undefined && typeof rawMessage !== "string") {
        throw new Error(
          `Invalid timeout fault at index ${ruleIndex}: message must be a string`
        );
      }
      return {
        type: "timeout",
        delayMs,
        ...(rawMessage !== undefined ? { message: scrubText(rawMessage) } : {}),
      };
    }
    case "truncated_stream": {
      const keepChunks = ownProp(rawAction, "keepChunks");
      if (
        typeof keepChunks !== "number" ||
        !Number.isSafeInteger(keepChunks) ||
        keepChunks < 0
      ) {
        throw new Error(
          `Invalid truncated_stream fault at index ${ruleIndex}: keepChunks must be a non-negative integer`
        );
      }
      const rawErrMsg = ownProp(rawAction, "errorMessage");
      if (rawErrMsg !== undefined && typeof rawErrMsg !== "string") {
        throw new Error(
          `Invalid truncated_stream fault at index ${ruleIndex}: errorMessage must be a string`
        );
      }
      return {
        type: "truncated_stream",
        keepChunks,
        ...(rawErrMsg !== undefined
          ? { errorMessage: scrubText(rawErrMsg) }
          : {}),
      };
    }
    case "mcp_error": {
      const code = ownProp(rawAction, "code");
      if (typeof code !== "number" || !Number.isSafeInteger(code)) {
        throw new Error(
          `Invalid mcp_error fault at index ${ruleIndex}: code must be an integer`
        );
      }
      const message = ownProp(rawAction, "message");
      if (typeof message !== "string") {
        throw new Error(
          `Invalid mcp_error fault at index ${ruleIndex}: message must be a string`
        );
      }
      const rawData = ownProp(rawAction, "data");
      return {
        type: "mcp_error",
        code,
        message: scrubText(message),
        ...(rawData !== undefined ? { data: scrubValue(rawData) } : {}),
      };
    }
    case "malformed_json": {
      const rawBody = ownProp(rawAction, "rawBody");
      if (rawBody !== undefined && typeof rawBody !== "string") {
        throw new Error(
          `Invalid malformed_json fault at index ${ruleIndex}: rawBody must be a string`
        );
      }
      return {
        type: "malformed_json",
        rawBody: scrubText(rawBody ?? "{truncated"),
      };
    }
    default:
      throw new Error(
        `Invalid fault rule at index ${ruleIndex}: unsupported action type ${String(type)}`
      );
  }
}

function compileRule(rawRule: unknown, index: number): CompiledFaultRule {
  if (!isPlainObject(rawRule)) {
    throw new Error(`Invalid fault rule at index ${index}: expected a plain object`);
  }
  const rawId = ownProp(rawRule, "id");
  let id: string;
  if (rawId === undefined) {
    id = `fault-${index}`;
  } else {
    id = scrubText(validateNonEmptyString(rawId, `fault rule id at index ${index}`));
  }

  const rawConsume = ownProp(rawRule, "consumeInteraction");
  if (rawConsume !== undefined && typeof rawConsume !== "boolean") {
    throw new Error(
      `Invalid fault rule at index ${index}: consumeInteraction must be a boolean`
    );
  }

  const rawSeed = ownProp(rawRule, "seed");
  let rng: (() => number) | undefined;
  if (rawSeed !== undefined) {
    rng = createSeededRng(rawSeed as number);
  }

  return {
    id,
    match: compileMatcher(ownProp(rawRule, "match"), index),
    action: compileAction(ownProp(rawRule, "action"), index),
    consumeInteraction: rawConsume ?? false,
    ...(rng ? { rng } : {}),
    matchCount: 0,
  };
}

/** Eagerly validate an array of fault rules without mutating inputs. */
export function validateFaultRules(rules: readonly FaultRule[]): void {
  if (!Array.isArray(rules)) {
    throw new Error("Invalid faults configuration: expected an array of FaultRule objects");
  }
  for (let i = 0; i < rules.length; i += 1) {
    compileRule(rules[i], i);
  }
}

function matchCompiledRule(
  rule: CompiledFaultRule,
  slotIndex: number,
  kind: InteractionKind,
  provider: string,
  request: CassetteInteractionRequestV1,
  scrubbedTarget: string,
  fallbackRng: () => number
): boolean {
  const m = rule.match;
  if (m.seq !== undefined && !m.seq.has(slotIndex)) {
    return false;
  }
  if (m.kind !== undefined && !m.kind.has(kind)) {
    return false;
  }
  if (m.provider !== undefined && provider !== m.provider) {
    return false;
  }
  if (m.httpMethod !== undefined) {
    const reqMethod = ownProp(request, "method");
    if (typeof reqMethod !== "string" || reqMethod.toUpperCase() !== m.httpMethod) {
      return false;
    }
  }
  if (m.targetIncludes !== undefined && !scrubbedTarget.includes(m.targetIncludes)) {
    return false;
  }

  const mcp = ownProp(request, "mcp");
  const mcpMethod =
    typeof mcp === "object" && mcp !== null ? ownProp(mcp, "method") : undefined;
  if (m.mcpMethod !== undefined && mcpMethod !== m.mcpMethod) {
    return false;
  }
  if (m.mcpToolName !== undefined) {
    if (mcpMethod !== "tools/call") {
      return false;
    }
    const mcpParams =
      typeof mcp === "object" && mcp !== null ? ownProp(mcp, "params") : undefined;
    const toolName =
      typeof mcpParams === "object" && mcpParams !== null
        ? ownProp(mcpParams, "name")
        : undefined;
    if (toolName !== m.mcpToolName) {
      return false;
    }
  }

  rule.matchCount += 1;

  if (m.occurrence !== undefined && !m.occurrence.has(rule.matchCount)) {
    return false;
  }
  if (m.probability !== undefined) {
    if (m.probability === 0) {
      return false;
    }
    if (m.probability < 1) {
      const draw = rule.rng ? rule.rng() : fallbackRng();
      if (!(draw < m.probability)) {
        return false;
      }
    }
  }
  return true;
}

function buildSyntheticInteraction(
  recorded: CassetteInteractionV1,
  request: CassetteInteractionRequestV1,
  event: FaultEvent,
  action: FaultAction
): CassetteInteractionV1 {
  const base: CassetteInteractionV1 = {
    seq: recorded.seq,
    kind: recorded.kind,
    provider: recorded.provider,
    fingerprint: recorded.fingerprint,
    timestamp: recorded.timestamp,
    durationMs: 0,
    request: recorded.request,
    response: {},
  };

  if (action.type === "http_status") {
    const headers: Record<string, string> = action.headers
      ? scrubFaultHeaders(action.headers)
      : {};
    if (
      action.body !== undefined &&
      typeof action.body !== "string" &&
      !hasOwn(headers, "content-type")
    ) {
      safeAssignHeader(headers, "content-type", "application/json");
    }
    base.response = {
      status: action.status,
      ...(Object.keys(headers).length > 0 ? { headers } : {}),
      ...(action.body !== undefined ? { body: scrubValue(action.body) } : {}),
    };
  } else if (action.type === "malformed_json") {
    base.response = {
      status: 200,
      headers: { "content-type": "application/json" },
      body: scrubText(action.rawBody ?? "{truncated"),
    };
  } else if (action.type === "mcp_error") {
    const mcpReq = ownProp(request, "mcp");
    const reqId =
      typeof mcpReq === "object" && mcpReq !== null
        ? (ownProp(mcpReq, "id") as string | number | null | undefined)
        : undefined;
    base.response = {
      mcp: {
        jsonrpc: "2.0",
        id: reqId ?? null,
        error: {
          code: action.code,
          message: scrubText(action.message),
          ...(action.data !== undefined ? { data: scrubValue(action.data) } : {}),
        },
      },
    };
  } else if (action.type === "truncated_stream") {
    const recResp = recorded.response;
    const origChunks = Array.isArray(recResp.sdk?.chunks)
      ? recResp.sdk.chunks
      : Array.isArray(recResp.body)
        ? recResp.body
        : [];
    const sliced = origChunks.slice(0, action.keepChunks);
    const nextResp: CassetteInteractionV1["response"] = {
      ...recResp,
      ...(recResp.headers ? { headers: { ...recResp.headers } } : {}),
      ...(Array.isArray(recResp.body) ? { body: sliced } : {}),
      sdk: {
        ...(recResp.sdk ? { ...recResp.sdk } : {}),
        chunks: sliced,
      },
    };
    base.response = nextResp;
  }

  return attachAppliedFaultMeta(base, { event, action });
}

export interface FaultMatchOutcome {
  event: FaultEvent;
  action: FaultAction;
  consumeInteraction: boolean;
  syntheticInteraction?: CassetteInteractionV1;
}

/** Stateful deterministic fault evaluator scoped to a single VCR engine instance. */
export class FaultEngine {
  private readonly rules: CompiledFaultRule[];
  private readonly rng: () => number;
  private readonly history: FaultEvent[] = [];
  private attemptCounter = 0;

  constructor(
    rules: readonly FaultRule[] = [],
    seed: number = DEFAULT_FAULT_SEED
  ) {
    if (!Array.isArray(rules)) {
      throw new Error(
        "Invalid faults configuration: expected an array of FaultRule objects"
      );
    }
    this.rng = createSeededRng(seed);
    this.rules = rules.map((rule, idx) => compileRule(rule, idx));
  }

  get hasRules(): boolean {
    return this.rules.length > 0;
  }

  evaluate(params: {
    slotIndex: number;
    kind: InteractionKind;
    provider: string;
    request: CassetteInteractionRequestV1;
    recorded: CassetteInteractionV1;
  }): FaultMatchOutcome | null {
    const attempt = this.attemptCounter;
    this.attemptCounter += 1;
    if (this.rules.length === 0) {
      return null;
    }

    const rawTarget = ownProp(params.request, "target");
    const scrubbedTarget = scrubText(
      typeof rawTarget === "string" ? rawTarget : String(rawTarget ?? "")
    );
    const scrubbedProvider = scrubText(params.provider);

    for (const rule of this.rules) {
      if (
        matchCompiledRule(
          rule,
          params.slotIndex,
          params.kind,
          params.provider,
          params.request,
          scrubbedTarget,
          this.rng
        )
      ) {
        const event: FaultEvent = {
          attempt,
          ruleId: rule.id,
          faultType: rule.action.type,
          kind: params.kind,
          provider: scrubbedProvider,
          target: scrubbedTarget,
          consumedInteraction: rule.consumeInteraction,
        };
        this.history.push(event);
        if (rule.action.type === "timeout") {
          return {
            event,
            action: rule.action,
            consumeInteraction: rule.consumeInteraction,
          };
        }
        return {
          event,
          action: rule.action,
          consumeInteraction: rule.consumeInteraction,
          syntheticInteraction: buildSyntheticInteraction(
            params.recorded,
            params.request,
            event,
            rule.action
          ),
        };
      }
    }
    return null;
  }

  getHistory(): FaultEvent[] {
    return this.history.map((event) => ({ ...event }));
  }
}

export interface HttpFaultFactoryOptions {
  id?: string;
  headers?: Record<string, string>;
  body?: unknown;
  message?: string;
  retryAfter?: string;
  consumeInteraction?: boolean;
  seed?: number;
}

function buildRuleBase(
  match: FaultMatcher,
  options?: { id?: string; consumeInteraction?: boolean; seed?: number }
): Omit<FaultRule, "action"> {
  return {
    ...(options?.id !== undefined ? { id: options.id } : {}),
    match,
    ...(options?.consumeInteraction !== undefined
      ? { consumeInteraction: options.consumeInteraction }
      : {}),
    ...(options?.seed !== undefined ? { seed: options.seed } : {}),
  };
}

function mergeHttpHeaders(
  defaults: Record<string, string>,
  overrides?: Record<string, string>
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const key of Object.keys(defaults)) {
    safeAssignHeader(out, key, defaults[key]!);
  }
  if (overrides) {
    for (const key of Object.keys(overrides)) {
      if (DANGEROUS_KEYS.has(key.toLowerCase())) {
        continue;
      }
      safeAssignHeader(out, key, overrides[key]!);
    }
  }
  return out;
}

/** Built-in HTTP 429 rate-limit fault rule factory. */
export function rateLimitFault(
  match: FaultMatcher,
  options?: HttpFaultFactoryOptions
): FaultRule {
  const message = options?.message ?? "Rate limit exceeded";
  return {
    ...buildRuleBase(match, options),
    action: {
      type: "http_status",
      status: 429,
      headers: mergeHttpHeaders(
        {
          "content-type": "application/json",
          "retry-after": options?.retryAfter ?? "1",
        },
        options?.headers
      ),
      body:
        options?.body !== undefined
          ? options.body
          : { error: { type: "rate_limit_error", message } },
    },
  };
}

/** Built-in HTTP 503 service-unavailable fault rule factory. */
export function serviceUnavailableFault(
  match: FaultMatcher,
  options?: HttpFaultFactoryOptions
): FaultRule {
  const message = options?.message ?? "Service temporarily unavailable";
  return {
    ...buildRuleBase(match, options),
    action: {
      type: "http_status",
      status: 503,
      headers: mergeHttpHeaders(
        { "content-type": "application/json" },
        options?.headers
      ),
      body:
        options?.body !== undefined
          ? options.body
          : { error: { type: "service_unavailable", message } },
    },
  };
}

/** Built-in deterministic timeout fault rule factory (default delayMs=0). */
export function timeoutFault(
  match: FaultMatcher,
  options?: {
    id?: string;
    message?: string;
    delayMs?: number;
    consumeInteraction?: boolean;
    seed?: number;
  }
): FaultRule {
  return {
    ...buildRuleBase(match, options),
    action: {
      type: "timeout",
      delayMs: options?.delayMs ?? 0,
      ...(options?.message !== undefined ? { message: options.message } : {}),
    },
  };
}

/** Built-in mid-stream truncation fault rule factory. */
export function truncatedStreamFault(
  match: FaultMatcher,
  keepChunks: number,
  options?: {
    id?: string;
    errorMessage?: string;
    consumeInteraction?: boolean;
    seed?: number;
  }
): FaultRule {
  return {
    ...buildRuleBase(match, options),
    action: {
      type: "truncated_stream",
      keepChunks,
      ...(options?.errorMessage !== undefined
        ? { errorMessage: options.errorMessage }
        : {}),
    },
  };
}

/** Built-in MCP JSON-RPC 2.0 tool error fault rule factory. */
export function mcpToolErrorFault(
  match: FaultMatcher,
  message: string,
  options?: {
    id?: string;
    code?: number;
    data?: unknown;
    consumeInteraction?: boolean;
    seed?: number;
  }
): FaultRule {
  return {
    ...buildRuleBase(match, options),
    action: {
      type: "mcp_error",
      code: options?.code ?? -32000,
      message,
      ...(options?.data !== undefined ? { data: options.data } : {}),
    },
  };
}

/** Built-in malformed JSON body fault rule factory. */
export function malformedJsonFault(
  match: FaultMatcher,
  options?: {
    id?: string;
    rawBody?: string;
    consumeInteraction?: boolean;
    seed?: number;
  }
): FaultRule {
  return {
    ...buildRuleBase(match, options),
    action: {
      type: "malformed_json",
      rawBody: options?.rawBody ?? "{truncated",
    },
  };
}
