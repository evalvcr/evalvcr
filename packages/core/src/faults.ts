// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/faults.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | deterministic fault-injection & chaos replay engine

import { scrubHeaders, scrubText, scrubValue } from "./scrub.js";
import type {
  CassetteInteractionRequestV1,
  CassetteInteractionResponseV1,
  CassetteInteractionV1,
  InteractionKind,
} from "./types.js";

export const DEFAULT_FAULT_SEED = 0x6d2b79f5;
export const MAX_FAULT_DELAY_MS = 60_000;
export const DEFAULT_MAX_TOTAL_DELAY_MS = 120_000;

const VALID_INTERACTION_KINDS: ReadonlySet<string> = new Set<InteractionKind>([
  "llm.chat",
  "llm.responses",
  "mcp.stdio",
  "mcp.http",
  "http.fetch",
  "agent.turn",
]);

const VALID_RULE_KEYS: ReadonlySet<string> = new Set([
  "id",
  "match",
  "action",
  "consumeInteraction",
  "seed",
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

const VALID_ACTION_KEYS: Readonly<Record<FaultActionType, ReadonlySet<string>>> = {
  http_status: new Set(["type", "status", "headers", "body"]),
  timeout: new Set(["type", "message", "delayMs"]),
  truncated_stream: new Set(["type", "keepChunks", "errorMessage"]),
  mcp_error: new Set(["type", "code", "message", "data"]),
  malformed_json: new Set(["type", "rawBody"]),
};

const DANGEROUS_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

const HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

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
const FAULT_ERROR_EVENTS = new WeakMap<Error, FaultEvent>();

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

/** Retrieve the FaultEvent associated with a thrown EvalVCRFaultError, if any. */
export function getFaultEventFromError(err: unknown): FaultEvent | undefined {
  if (err instanceof Error) {
    const event = FAULT_ERROR_EVENTS.get(err);
    return event ? { ...event } : undefined;
  }
  return undefined;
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

function extractBodyErrorMessage(body: unknown): string | undefined {
  if (!isPlainObject(body)) {
    return undefined;
  }
  const errObj = ownProp(body, "error");
  if (!isPlainObject(errObj)) {
    return undefined;
  }
  const msg = ownProp(errObj, "message");
  return typeof msg === "string" ? msg : undefined;
}

/** Build an EvalVCRFaultError matching an applied synthetic fault. */
export function createFaultError(meta: AppliedFaultMeta): EvalVCRFaultError {
  const { event, action } = meta;
  let err: EvalVCRFaultError;
  switch (action.type) {
    case "http_status": {
      const bodyMsg = extractBodyErrorMessage(action.body);
      const msg = bodyMsg
        ? `Injected HTTP ${action.status} fault (${event.ruleId}): ${bodyMsg}`
        : `Injected HTTP ${action.status} fault (${event.ruleId})`;
      err = new EvalVCRFaultError({
        faultId: event.ruleId,
        faultType: "http_status",
        message: msg,
        status: action.status,
        ...(action.headers !== undefined ? { headers: action.headers } : {}),
        ...(action.body !== undefined ? { body: action.body } : {}),
      });
      break;
    }
    case "timeout":
      err = new EvalVCRFaultError({
        faultId: event.ruleId,
        faultType: "timeout",
        message: action.message ?? "Injected timeout fault",
        code: "ETIMEDOUT",
      });
      break;
    case "truncated_stream":
      err = new EvalVCRFaultError({
        faultId: event.ruleId,
        faultType: "truncated_stream",
        message:
          action.errorMessage ??
          `Stream truncated after ${action.keepChunks} chunk(s)`,
      });
      break;
    case "mcp_error":
      err = new EvalVCRFaultError({
        faultId: event.ruleId,
        faultType: "mcp_error",
        message: action.message,
        code: action.code,
        ...(action.data !== undefined ? { data: action.data } : {}),
      });
      break;
    case "malformed_json":
      err = new EvalVCRFaultError({
        faultId: event.ruleId,
        faultType: "malformed_json",
        message: `Injected malformed JSON fault (${event.ruleId})`,
        body: action.rawBody ?? "{truncated",
      });
      break;
  }
  FAULT_ERROR_EVENTS.set(err, { ...event });
  return err;
}

/** Deterministic Mulberry32 PRNG using explicit 32-bit unsigned masking (matches Python 1:1). */
export function createSeededRng(seed: number = DEFAULT_FAULT_SEED): () => number {
  if (typeof seed !== "number" || !Number.isSafeInteger(seed)) {
    throw new Error(
      `Invalid fault seed: expected a safe integer, got ${String(seed)}`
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
  if (typeof obj !== "object" || obj === null || !hasOwn(obj, key)) {
    return undefined;
  }
  return (obj as Record<string, unknown>)[key];
}

function cloneFaultValue<T>(value: T): T {
  if (value === null || typeof value !== "object") {
    return value;
  }
  try {
    return structuredClone(value);
  } catch {
    try {
      return JSON.parse(JSON.stringify(value)) as T;
    } catch {
      return value;
    }
  }
}

function isValidHeaderValue(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code === 0x09) {
      continue;
    }
    if (code < 0x20 || code === 0x7f || code > 0xff) {
      return false;
    }
  }
  return true;
}

function assertAllowedKeys(
  obj: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  label: string
): void {
  for (const key of Object.keys(obj)) {
    if (DANGEROUS_KEYS.has(key)) {
      throw new Error(`Invalid ${label}: forbidden key "${key}"`);
    }
    if (!allowed.has(key)) {
      throw new Error(`Invalid ${label}: unknown key "${key}"`);
    }
  }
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

function validateHeaderEntries(
  rawHeaders: unknown,
  label: string
): Record<string, string> {
  if (!isPlainObject(rawHeaders)) {
    throw new Error(`Invalid ${label}: headers must be a plain object`);
  }
  const validated: Record<string, string> = {};
  for (const key of Object.keys(rawHeaders)) {
    if (DANGEROUS_KEYS.has(key.toLowerCase())) {
      throw new Error(`Invalid ${label}: forbidden header key "${key}"`);
    }
    if (!HEADER_NAME_RE.test(key)) {
      throw new Error(`Invalid ${label}: invalid header name "${key}"`);
    }
    const val = rawHeaders[key];
    if (typeof val !== "string") {
      throw new Error(`Invalid ${label}: header "${key}" must be a string`);
    }
    if (!isValidHeaderValue(val)) {
      throw new Error(
        `Invalid ${label}: header "${key}" contains disallowed control or non-Latin-1 characters`
      );
    }
    safeAssignHeader(validated, key, val);
  }
  return validated;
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
    const val = scrubbed[key];
    if (typeof val === "string" && !DANGEROUS_KEYS.has(key.toLowerCase())) {
      safeAssignHeader(out, key, val);
    }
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

function validateProbability(prob: unknown): number {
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
  return prob;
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

function compileMatcherStrings(
  rawMatch: Record<string, unknown>,
  compiled: CompiledFaultMatcher
): boolean {
  let count = 0;
  const provider = ownProp(rawMatch, "provider");
  if (provider !== undefined) {
    compiled.provider = validateNonEmptyString(provider, 'fault matcher "provider"');
    count += 1;
  }
  const httpMethod = ownProp(rawMatch, "httpMethod");
  if (httpMethod !== undefined) {
    compiled.httpMethod = validateNonEmptyString(
      httpMethod,
      'fault matcher "httpMethod"'
    ).toUpperCase();
    count += 1;
  }
  const targetIncludes = ownProp(rawMatch, "targetIncludes");
  if (targetIncludes !== undefined) {
    compiled.targetIncludes = validateNonEmptyString(
      targetIncludes,
      'fault matcher "targetIncludes"'
    );
    count += 1;
  }
  const mcpMethod = ownProp(rawMatch, "mcpMethod");
  if (mcpMethod !== undefined) {
    compiled.mcpMethod = validateNonEmptyString(mcpMethod, 'fault matcher "mcpMethod"');
    count += 1;
  }
  const mcpToolName = ownProp(rawMatch, "mcpToolName");
  if (mcpToolName !== undefined) {
    compiled.mcpToolName = validateNonEmptyString(
      mcpToolName,
      'fault matcher "mcpToolName"'
    );
    count += 1;
  }
  return count > 0;
}

function compileMatcher(rawMatch: unknown, ruleIndex: number): CompiledFaultMatcher {
  if (!isPlainObject(rawMatch)) {
    throw new Error(
      `Invalid fault rule at index ${ruleIndex}: "match" must be a plain object`
    );
  }
  assertAllowedKeys(rawMatch, VALID_MATCHER_KEYS, `fault rule matcher at index ${ruleIndex}`);

  const compiled: CompiledFaultMatcher = {};
  let hasPredicate = compileMatcherStrings(rawMatch, compiled);

  const seq = ownProp(rawMatch, "seq");
  if (seq !== undefined) {
    compiled.seq = validateIntList(seq, "seq", 0);
    hasPredicate = true;
  }
  const kind = ownProp(rawMatch, "kind");
  if (kind !== undefined) {
    compiled.kind = validateKindList(kind);
    hasPredicate = true;
  }
  const occurrence = ownProp(rawMatch, "occurrence");
  if (occurrence !== undefined) {
    compiled.occurrence = validateIntList(occurrence, "occurrence", 1);
    hasPredicate = true;
  }
  const probability = ownProp(rawMatch, "probability");
  if (probability !== undefined) {
    compiled.probability = validateProbability(probability);
    hasPredicate = true;
  }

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

function compileHttpStatusAction(
  rawAction: Record<string, unknown>,
  ruleIndex: number
): HttpStatusFaultAction {
  const label = `http_status fault at index ${ruleIndex}`;
  assertAllowedKeys(rawAction, VALID_ACTION_KEYS.http_status, label);
  const status = ownProp(rawAction, "status");
  if (
    typeof status !== "number" ||
    !Number.isInteger(status) ||
    status < 100 ||
    status > 599
  ) {
    throw new Error(
      `Invalid ${label}: status must be an integer between 100 and 599`
    );
  }
  const rawHeaders = ownProp(rawAction, "headers");
  const headers =
    rawHeaders !== undefined
      ? scrubFaultHeaders(validateHeaderEntries(rawHeaders, label))
      : undefined;
  const rawBody = ownProp(rawAction, "body");
  const body = rawBody !== undefined ? scrubValue(rawBody) : undefined;
  return {
    type: "http_status",
    status,
    ...(headers !== undefined ? { headers } : {}),
    ...(body !== undefined ? { body } : {}),
  };
}

function compileTimeoutAction(
  rawAction: Record<string, unknown>,
  ruleIndex: number
): TimeoutFaultAction {
  const label = `timeout fault at index ${ruleIndex}`;
  assertAllowedKeys(rawAction, VALID_ACTION_KEYS.timeout, label);
  const rawDelay = ownProp(rawAction, "delayMs");
  let delayMs = 0;
  if (rawDelay !== undefined) {
    if (
      typeof rawDelay !== "number" ||
      !Number.isFinite(rawDelay) ||
      rawDelay < 0 ||
      rawDelay > MAX_FAULT_DELAY_MS
    ) {
      throw new Error(
        `Invalid ${label}: delayMs must be a finite number between 0 and ${MAX_FAULT_DELAY_MS}`
      );
    }
    delayMs = rawDelay;
  }
  const rawMessage = ownProp(rawAction, "message");
  if (rawMessage !== undefined && typeof rawMessage !== "string") {
    throw new Error(`Invalid ${label}: message must be a string`);
  }
  return {
    type: "timeout",
    delayMs,
    ...(rawMessage !== undefined ? { message: scrubText(rawMessage) } : {}),
  };
}

function compileTruncatedStreamAction(
  rawAction: Record<string, unknown>,
  ruleIndex: number
): TruncatedStreamFaultAction {
  const label = `truncated_stream fault at index ${ruleIndex}`;
  assertAllowedKeys(rawAction, VALID_ACTION_KEYS.truncated_stream, label);
  const keepChunks = ownProp(rawAction, "keepChunks");
  if (
    typeof keepChunks !== "number" ||
    !Number.isSafeInteger(keepChunks) ||
    keepChunks < 0
  ) {
    throw new Error(`Invalid ${label}: keepChunks must be a non-negative integer`);
  }
  const rawErrMsg = ownProp(rawAction, "errorMessage");
  if (rawErrMsg !== undefined && typeof rawErrMsg !== "string") {
    throw new Error(`Invalid ${label}: errorMessage must be a string`);
  }
  return {
    type: "truncated_stream",
    keepChunks,
    ...(rawErrMsg !== undefined ? { errorMessage: scrubText(rawErrMsg) } : {}),
  };
}

function compileMcpErrorAction(
  rawAction: Record<string, unknown>,
  ruleIndex: number
): McpErrorFaultAction {
  const label = `mcp_error fault at index ${ruleIndex}`;
  assertAllowedKeys(rawAction, VALID_ACTION_KEYS.mcp_error, label);
  const code = ownProp(rawAction, "code");
  if (typeof code !== "number" || !Number.isSafeInteger(code)) {
    throw new Error(`Invalid ${label}: code must be an integer`);
  }
  const message = ownProp(rawAction, "message");
  if (typeof message !== "string") {
    throw new Error(`Invalid ${label}: message must be a string`);
  }
  const rawData = ownProp(rawAction, "data");
  return {
    type: "mcp_error",
    code,
    message: scrubText(message),
    ...(rawData !== undefined ? { data: scrubValue(rawData) } : {}),
  };
}

function compileMalformedJsonAction(
  rawAction: Record<string, unknown>,
  ruleIndex: number
): MalformedJsonFaultAction {
  const label = `malformed_json fault at index ${ruleIndex}`;
  assertAllowedKeys(rawAction, VALID_ACTION_KEYS.malformed_json, label);
  const rawBody = ownProp(rawAction, "rawBody");
  if (rawBody !== undefined && typeof rawBody !== "string") {
    throw new Error(`Invalid ${label}: rawBody must be a string`);
  }
  return {
    type: "malformed_json",
    rawBody: scrubText(rawBody ?? "{truncated"),
  };
}

function compileAction(rawAction: unknown, ruleIndex: number): FaultAction {
  if (!isPlainObject(rawAction)) {
    throw new Error(
      `Invalid fault rule at index ${ruleIndex}: "action" must be a plain object`
    );
  }
  const type = ownProp(rawAction, "type");
  switch (type) {
    case "http_status":
      return compileHttpStatusAction(rawAction, ruleIndex);
    case "timeout":
      return compileTimeoutAction(rawAction, ruleIndex);
    case "truncated_stream":
      return compileTruncatedStreamAction(rawAction, ruleIndex);
    case "mcp_error":
      return compileMcpErrorAction(rawAction, ruleIndex);
    case "malformed_json":
      return compileMalformedJsonAction(rawAction, ruleIndex);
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
  assertAllowedKeys(rawRule, VALID_RULE_KEYS, `fault rule at index ${index}`);

  const rawId = ownProp(rawRule, "id");
  const id =
    rawId === undefined
      ? `fault-${index}`
      : scrubText(validateNonEmptyString(rawId, `fault rule id at index ${index}`));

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

function matchesStaticPredicates(
  m: CompiledFaultMatcher,
  slotIndex: number,
  kind: InteractionKind,
  provider: string,
  request: CassetteInteractionRequestV1,
  scrubbedTarget: string
): boolean {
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
  return true;
}

function matchesMcpPredicates(
  m: CompiledFaultMatcher,
  request: CassetteInteractionRequestV1
): boolean {
  if (m.mcpMethod === undefined && m.mcpToolName === undefined) {
    return true;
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
  return true;
}

function passesDynamicGates(
  rule: CompiledFaultRule,
  fallbackRng: () => number
): boolean {
  const m = rule.match;
  if (m.occurrence !== undefined && !m.occurrence.has(rule.matchCount)) {
    return false;
  }
  if (m.probability !== undefined) {
    if (m.probability === 0) {
      return false;
    }
    if (m.probability < 1) {
      const draw = rule.rng ? rule.rng() : fallbackRng();
      if (draw >= m.probability) {
        return false;
      }
    }
  }
  return true;
}

function buildHttpStatusResponse(
  action: HttpStatusFaultAction
): CassetteInteractionResponseV1 {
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
  return {
    status: action.status,
    ...(Object.keys(headers).length > 0 ? { headers } : {}),
    ...(action.body !== undefined ? { body: scrubValue(action.body) } : {}),
  };
}

function buildMcpErrorResponse(
  request: CassetteInteractionRequestV1,
  action: McpErrorFaultAction
): CassetteInteractionResponseV1 {
  const mcpReq = ownProp(request, "mcp");
  const rawId =
    typeof mcpReq === "object" && mcpReq !== null ? ownProp(mcpReq, "id") : undefined;
  const reqId: string | number | null =
    typeof rawId === "string" ||
    (typeof rawId === "number" && Number.isSafeInteger(rawId))
      ? rawId
      : null;
  return {
    mcp: {
      jsonrpc: "2.0",
      id: reqId,
      error: {
        code: action.code,
        message: scrubText(action.message),
        ...(action.data !== undefined ? { data: scrubValue(action.data) } : {}),
      },
    },
  };
}

function splitSseEventFrames(raw: string): string[] | null {
  const frames: string[] = [];
  let cursor = 0;
  const sepRe = /\r?\n\r?\n/g;
  let match: RegExpExecArray | null;
  while ((match = sepRe.exec(raw)) !== null) {
    const end = match.index + match[0].length;
    frames.push(raw.slice(cursor, end));
    cursor = end;
  }
  if (cursor < raw.length) {
    frames.push(raw.slice(cursor));
  }
  return frames.length > 1 ? frames : null;
}

function hasEventStreamHeader(headers: Record<string, string> | undefined): boolean {
  if (!headers) return false;
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === "content-type") {
      const val = headers[key];
      if (typeof val === "string" && val.toLowerCase().includes("text/event-stream")) {
        return true;
      }
    }
  }
  return false;
}

function buildTruncatedStreamResponse(
  recorded: CassetteInteractionV1,
  action: TruncatedStreamFaultAction
): CassetteInteractionResponseV1 {
  const recResp = recorded.response;
  const sdkChunks = recResp.sdk?.chunks;
  const hasSdkChunks = Array.isArray(sdkChunks);
  const hasBodyChunks = Array.isArray(recResp.body);
  const nextResp: CassetteInteractionResponseV1 = {
    ...(recResp.status !== undefined ? { status: recResp.status } : {}),
    ...(recResp.headers ? { headers: { ...recResp.headers } } : {}),
  };

  if (hasSdkChunks || hasBodyChunks) {
    const origChunks = hasSdkChunks ? sdkChunks : (recResp.body as unknown[]);
    const sliced = origChunks
      .slice(0, action.keepChunks)
      .map((item) => cloneFaultValue(item));
    if (hasBodyChunks) {
      nextResp.body = sliced.map((item) => cloneFaultValue(item));
    } else if (recResp.body !== undefined) {
      nextResp.body = cloneFaultValue(recResp.body);
    }
    nextResp.sdk = { chunks: sliced };
    return nextResp;
  }

  if (typeof recResp.body === "string") {
    const isSse =
      hasEventStreamHeader(recResp.headers) || recResp.body.includes("data:");
    const sseFrames = isSse ? splitSseEventFrames(recResp.body) : null;
    if (sseFrames !== null) {
      const sliced = sseFrames.slice(0, action.keepChunks);
      nextResp.body = sliced.join("");
      nextResp.sdk = { chunks: sliced };
      return nextResp;
    }
    if (action.keepChunks === 0) {
      nextResp.body = "";
      nextResp.sdk = { chunks: [] };
      return nextResp;
    }
  }

  if (recResp.body !== undefined) {
    nextResp.body = cloneFaultValue(recResp.body);
  }
  return nextResp;
}

function buildSyntheticInteraction(
  recorded: CassetteInteractionV1,
  request: CassetteInteractionRequestV1,
  event: FaultEvent,
  action: FaultAction
): CassetteInteractionV1 {
  let response: CassetteInteractionResponseV1 = {};
  if (action.type === "http_status") {
    response = buildHttpStatusResponse(action);
  } else if (action.type === "malformed_json") {
    response = {
      status: 200,
      headers: { "content-type": "application/json" },
      body: scrubText(action.rawBody ?? "{truncated"),
    };
  } else if (action.type === "mcp_error") {
    response = buildMcpErrorResponse(request, action);
  } else if (action.type === "truncated_stream") {
    response = buildTruncatedStreamResponse(recorded, action);
  }

  const base: CassetteInteractionV1 = {
    seq: recorded.seq,
    kind: recorded.kind,
    provider: recorded.provider,
    fingerprint: recorded.fingerprint,
    timestamp: recorded.timestamp,
    durationMs: 0,
    request: cloneFaultValue(recorded.request),
    response,
  };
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
  private readonly maxTotalDelayMs: number;
  private totalDelayMs = 0;
  private readonly history: FaultEvent[] = [];
  private attemptCounter = 0;

  constructor(
    rules: readonly FaultRule[] = [],
    seed: number = DEFAULT_FAULT_SEED,
    maxTotalDelayMs: number = DEFAULT_MAX_TOTAL_DELAY_MS
  ) {
    if (!Array.isArray(rules)) {
      throw new Error(
        "Invalid faults configuration: expected an array of FaultRule objects"
      );
    }
    if (
      typeof maxTotalDelayMs !== "number" ||
      !Number.isFinite(maxTotalDelayMs) ||
      maxTotalDelayMs < 0
    ) {
      throw new Error(
        `Invalid maxTotalDelayMs: expected a finite number >= 0, got ${String(maxTotalDelayMs)}`
      );
    }
    this.rng = createSeededRng(seed);
    this.maxTotalDelayMs = maxTotalDelayMs;
    this.rules = rules.map((rule, idx) => compileRule(rule, idx));
  }

  get hasRules(): boolean {
    return this.rules.length > 0;
  }

  consumeDelayBudget(requestedDelayMs: number): number {
    if (!Number.isFinite(requestedDelayMs) || requestedDelayMs <= 0) {
      return 0;
    }
    const remaining = Math.max(0, this.maxTotalDelayMs - this.totalDelayMs);
    const granted = Math.min(requestedDelayMs, remaining);
    this.totalDelayMs += granted;
    return granted;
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
        !matchesStaticPredicates(
          rule.match,
          params.slotIndex,
          params.kind,
          params.provider,
          params.request,
          scrubbedTarget
        )
      ) {
        continue;
      }
      if (!matchesMcpPredicates(rule.match, params.request)) {
        continue;
      }
      rule.matchCount += 1;
      if (!passesDynamicGates(rule, this.rng)) {
        continue;
      }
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
  const out = validateHeaderEntries(defaults, "http_status fault");
  if (overrides !== undefined) {
    const validatedOverrides = validateHeaderEntries(overrides, "http_status fault");
    for (const key of Object.keys(validatedOverrides)) {
      const val = validatedOverrides[key];
      if (val !== undefined) {
        safeAssignHeader(out, key, val);
      }
    }
  }
  return out;
}

function buildHttpFaultRule(
  status: number,
  errorType: string,
  defaultMessage: string,
  defaultHeaders: Record<string, string>,
  match: FaultMatcher,
  options?: HttpFaultFactoryOptions
): FaultRule {
  const message = options?.message ?? defaultMessage;
  return {
    ...buildRuleBase(match, options),
    action: {
      type: "http_status",
      status,
      headers: mergeHttpHeaders(defaultHeaders, options?.headers),
      body:
        options?.body !== undefined
          ? options.body
          : { error: { type: errorType, message } },
    },
  };
}

/** Built-in HTTP 429 rate-limit fault rule factory. */
export function rateLimitFault(
  match: FaultMatcher,
  options?: HttpFaultFactoryOptions
): FaultRule {
  return buildHttpFaultRule(
    429,
    "rate_limit_error",
    "Rate limit exceeded",
    {
      "content-type": "application/json",
      "retry-after": options?.retryAfter ?? "1",
    },
    match,
    options
  );
}

/** Built-in HTTP 503 service-unavailable fault rule factory. */
export function serviceUnavailableFault(
  match: FaultMatcher,
  options?: HttpFaultFactoryOptions
): FaultRule {
  return buildHttpFaultRule(
    503,
    "service_unavailable",
    "Service temporarily unavailable",
    { "content-type": "application/json" },
    match,
    options
  );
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
