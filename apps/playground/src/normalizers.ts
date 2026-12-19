// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/src/normalizers.ts
// language: TypeScript | runtime: Browser SPA (ES2022) | volatile-field normalizers (#161) & closest-candidate miss diff (#162)

import { canonicalJson, diffValues } from "./schema";
import { scrubText, scrubValue } from "./scrub";
import { sha256Hex } from "./sha256";
import type {
  CassetteInteractionRequestV1,
  CassetteInteractionV1,
  CassetteV1,
  DriftDiffItem,
  InteractionDriftEntry,
  InteractionKind,
} from "./types";

export interface RequestNormalizerContext {
  kind: InteractionKind;
  provider: string;
}

export interface ValueNormalizerContext extends RequestNormalizerContext {
  path: string;
  propertyKey?: string;
}

export type ValueNormalizer = (
  value: unknown,
  context: ValueNormalizerContext
) => unknown;

export type RequestNormalizer = (
  request: CassetteInteractionRequestV1,
  context: RequestNormalizerContext
) => CassetteInteractionRequestV1;

export interface ShapeNormalizerOptions {
  paths?: string[];
  placeholder?: string;
  inline?: boolean;
}

export interface UnixTimestampNormalizerOptions {
  paths?: string[];
  unit?: "auto" | "seconds" | "milliseconds";
  secondsPlaceholder?: string;
  millisecondsPlaceholder?: string;
}

export interface VolatileFieldsPresetOptions {
  keys?: readonly string[];
  extraKeys?: readonly string[];
  paths?: readonly string[];
}

export const DEFAULT_VOLATILE_KEYS: readonly string[] = [
  "id",
  "created",
  "request_id",
  "timestamp",
];

const MAX_WALK_DEPTH = 64;

const UUID_EXACT_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const UUID_INLINE_RE =
  /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi;

const ISO8601_EXACT_RE =
  /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(?:[Zz]|[+-](\d{2}):(\d{2}))$/;
const ISO8601_INLINE_RE =
  /\b(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(?:[Zz]|[+-](\d{2}):(\d{2}))(?![0-9A-Za-z])/g;

const UNIX_SECONDS_MIN = 1_000_000_000;
const UNIX_SECONDS_MAX = 9_999_999_999;
const UNIX_MILLIS_MIN = 1_000_000_000_000;
const UNIX_MILLIS_MAX = 9_999_999_999_999;

function tokenizePath(path: string): string[] {
  if (!path) return [];
  const tokens: string[] = [];
  let i = 0;
  let start = 0;
  while (i < path.length) {
    const ch = path[i];
    if (ch === ".") {
      if (i > start) tokens.push(path.slice(start, i));
      i += 1;
      start = i;
    } else if (ch === "[") {
      if (i > start) tokens.push(path.slice(start, i));
      const close = path.indexOf("]", i + 1);
      if (close === -1) {
        tokens.push(path.slice(i));
        return tokens;
      }
      if (close > i + 1) tokens.push(path.slice(i + 1, close));
      i = close + 1;
      start = i;
    } else {
      i += 1;
    }
  }
  if (start < path.length) tokens.push(path.slice(start));
  return tokens;
}

export function matchesNormalizerPath(
  path: string,
  patterns?: readonly string[]
): boolean {
  if (!patterns || patterns.length === 0) return true;
  const pathTokens = tokenizePath(path);
  for (const pattern of patterns) {
    const patternTokens = tokenizePath(pattern);
    if (patternTokens.length !== pathTokens.length) continue;
    let matched = true;
    for (let i = 0; i < patternTokens.length; i += 1) {
      if (patternTokens[i] !== "*" && patternTokens[i] !== pathTokens[i]) {
        matched = false;
        break;
      }
    }
    if (matched) return true;
  }
  return false;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function setSafeProp(
  obj: Record<string, unknown>,
  key: string,
  value: unknown
): void {
  Object.defineProperty(obj, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  });
}

function cloneAndWalkValue(
  node: unknown,
  path: string,
  depth: number,
  ancestors: WeakSet<object>,
  context: RequestNormalizerContext,
  transform: ValueNormalizer,
  propertyKey?: string
): unknown {
  if (depth >= MAX_WALK_DEPTH) return node;
  if (node === null || typeof node !== "object") {
    return transform(node, {
      kind: context.kind,
      provider: context.provider,
      path,
      propertyKey,
    });
  }
  if (ancestors.has(node)) return "[CIRCULAR]";

  ancestors.add(node);
  try {
    if (Array.isArray(node)) {
      const mapped = node.map((item, idx) =>
        cloneAndWalkValue(
          item,
          `${path}[${idx}]`,
          depth + 1,
          ancestors,
          context,
          transform
        )
      );
      return transform(mapped, {
        kind: context.kind,
        provider: context.provider,
        path,
      });
    }
    if (isPlainObject(node)) {
      const out: Record<string, unknown> = {};
      for (const key of Object.keys(node)) {
        const nextPath = path ? `${path}.${key}` : key;
        setSafeProp(
          out,
          key,
          cloneAndWalkValue(
            node[key],
            nextPath,
            depth + 1,
            ancestors,
            context,
            transform,
            key
          )
        );
      }
      return transform(out, {
        kind: context.kind,
        provider: context.provider,
        path,
      });
    }
    return transform(node, {
      kind: context.kind,
      provider: context.provider,
      path,
    });
  } finally {
    ancestors.delete(node);
  }
}

export function mapRequestValues(
  request: CassetteInteractionRequestV1,
  context: RequestNormalizerContext,
  transform: ValueNormalizer
): CassetteInteractionRequestV1 {
  const ancestors = new WeakSet<object>();
  const rawTarget = cloneAndWalkValue(
    request.target,
    "target",
    0,
    ancestors,
    context,
    transform
  );
  const nextTarget =
    typeof rawTarget === "string"
      ? rawTarget
      : rawTarget === undefined || rawTarget === null
        ? request.target
        : String(rawTarget);

  const out: CassetteInteractionRequestV1 = {
    ...(request.method !== undefined ? { method: request.method } : {}),
    target: nextTarget,
    ...(request.headers !== undefined ? { headers: { ...request.headers } } : {}),
  };

  if (request.body !== undefined) {
    out.body = cloneAndWalkValue(
      request.body,
      "body",
      0,
      ancestors,
      context,
      transform
    );
  }

  if (request.mcp !== undefined) {
    out.mcp = {
      ...request.mcp,
      ...(request.mcp.params !== undefined
        ? {
            params: cloneAndWalkValue(
              request.mcp.params,
              "mcp.params",
              0,
              ancestors,
              context,
              transform
            ),
          }
        : {}),
    };
  }

  if (request.sdk !== undefined) {
    out.sdk = { ...request.sdk };
  }

  return out;
}

function isLeapYear(year: number): boolean {
  return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
}

function daysInMonth(year: number, month: number): number {
  switch (month) {
    case 2:
      return isLeapYear(year) ? 29 : 28;
    case 4:
    case 6:
    case 9:
    case 11:
      return 30;
    default:
      return 31;
  }
}

function isValidIsoParts(match: RegExpExecArray | RegExpMatchArray): boolean {
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  if (month < 1 || month > 12) return false;
  if (day < 1 || day > daysInMonth(year, month)) return false;
  if (hour < 0 || hour > 23) return false;
  if (minute < 0 || minute > 59) return false;
  if (second < 0 || second > 60) return false;
  if (match[7] !== undefined && match[8] !== undefined) {
    const offHour = Number(match[7]);
    const offMinute = Number(match[8]);
    if (offHour < 0 || offHour > 23 || offMinute < 0 || offMinute > 59) {
      return false;
    }
  }
  return true;
}

export function uuidNormalizer(
  options: ShapeNormalizerOptions = {}
): RequestNormalizer {
  const placeholder = options.placeholder ?? "<uuid>";
  const inline = options.inline ?? false;
  const paths = options.paths;
  return (request, context) =>
    mapRequestValues(request, context, (value, ctx) => {
      if (typeof value !== "string" || !matchesNormalizerPath(ctx.path, paths)) {
        return value;
      }
      if (inline) {
        return value.replace(UUID_INLINE_RE, () => placeholder);
      }
      return UUID_EXACT_RE.test(value) ? placeholder : value;
    });
}

export function iso8601Normalizer(
  options: ShapeNormalizerOptions = {}
): RequestNormalizer {
  const placeholder = options.placeholder ?? "<iso8601>";
  const inline = options.inline ?? false;
  const paths = options.paths;
  return (request, context) =>
    mapRequestValues(request, context, (value, ctx) => {
      if (typeof value !== "string" || !matchesNormalizerPath(ctx.path, paths)) {
        return value;
      }
      if (inline) {
        return value.replace(ISO8601_INLINE_RE, (...args) => {
          const full = args[0] as string;
          const match = ISO8601_EXACT_RE.exec(full);
          return match && isValidIsoParts(match) ? placeholder : full;
        });
      }
      const match = ISO8601_EXACT_RE.exec(value);
      return match && isValidIsoParts(match) ? placeholder : value;
    });
}

export function unixTimestampNormalizer(
  options: UnixTimestampNormalizerOptions = {}
): RequestNormalizer {
  const unit = options.unit ?? "auto";
  const secondsPlaceholder = options.secondsPlaceholder ?? "<unix-s>";
  const millisecondsPlaceholder = options.millisecondsPlaceholder ?? "<unix-ms>";
  const paths = options.paths;
  return (request, context) =>
    mapRequestValues(request, context, (value, ctx) => {
      if (
        typeof value !== "number" ||
        !Number.isSafeInteger(value) ||
        !matchesNormalizerPath(ctx.path, paths)
      ) {
        return value;
      }
      if (
        (unit === "auto" || unit === "seconds") &&
        value >= UNIX_SECONDS_MIN &&
        value <= UNIX_SECONDS_MAX
      ) {
        return secondsPlaceholder;
      }
      if (
        (unit === "auto" || unit === "milliseconds") &&
        value >= UNIX_MILLIS_MIN &&
        value <= UNIX_MILLIS_MAX
      ) {
        return millisecondsPlaceholder;
      }
      return value;
    });
}

function normalizeVolatileScalar(value: unknown): unknown {
  if (typeof value === "string") {
    if (
      ["<uuid>", "<iso8601>", "<unix-s>", "<unix-ms>", "<int>", "<string>"].includes(
        value
      )
    ) {
      return value;
    }
    if (UUID_EXACT_RE.test(value)) {
      return "<uuid>";
    }
    const isoMatch = ISO8601_EXACT_RE.exec(value);
    if (isoMatch && isValidIsoParts(isoMatch)) {
      return "<iso8601>";
    }
    return "<string>";
  }
  if (typeof value === "number" && Number.isSafeInteger(value)) {
    if (value >= UNIX_SECONDS_MIN && value <= UNIX_SECONDS_MAX) {
      return "<unix-s>";
    }
    if (value >= UNIX_MILLIS_MIN && value <= UNIX_MILLIS_MAX) {
      return "<unix-ms>";
    }
    return "<int>";
  }
  return value;
}

export function volatileFieldsPreset(
  options: VolatileFieldsPresetOptions = {}
): RequestNormalizer {
  const keySet = new Set<string>(options.keys ?? DEFAULT_VOLATILE_KEYS);
  for (const extra of options.extraKeys ?? []) {
    if (extra.trim()) {
      keySet.add(extra.trim());
    }
  }
  const paths = options.paths?.length ? [...options.paths] : undefined;

  return (request, context) =>
    mapRequestValues(request, context, (value, ctx) => {
      const leaf = ctx.propertyKey;
      if (leaf === undefined || !keySet.has(leaf)) {
        return value;
      }
      if (!matchesNormalizerPath(ctx.path, paths)) {
        return value;
      }
      return normalizeVolatileScalar(value);
    });
}

export function applyRequestNormalizers(
  request: CassetteInteractionRequestV1,
  normalizers: readonly RequestNormalizer[],
  context: RequestNormalizerContext
): CassetteInteractionRequestV1 {
  let current = mapRequestValues(request, context, (val) => val);
  for (const normalizer of normalizers) {
    current = normalizer(current, context);
  }
  return current;
}

export interface NormalizerSandboxConfig {
  uuid: boolean;
  iso8601: boolean;
  unixTimestamp: boolean;
  volatileFieldsPreset: boolean;
  inline: boolean;
  extraKeys: string[];
}

export const DEFAULT_NORMALIZER_SANDBOX_CONFIG: NormalizerSandboxConfig = {
  uuid: false,
  iso8601: false,
  unixTimestamp: false,
  volatileFieldsPreset: false,
  inline: false,
  extraKeys: [],
};

export function hasActiveNormalizers(config: NormalizerSandboxConfig): boolean {
  return (
    config.uuid ||
    config.iso8601 ||
    config.unixTimestamp ||
    config.volatileFieldsPreset
  );
}

export function buildNormalizersFromConfig(
  config: NormalizerSandboxConfig
): RequestNormalizer[] {
  const normalizers: RequestNormalizer[] = [];
  if (config.uuid) {
    normalizers.push(uuidNormalizer({ inline: config.inline }));
  }
  if (config.iso8601) {
    normalizers.push(iso8601Normalizer({ inline: config.inline }));
  }
  if (config.unixTimestamp) {
    normalizers.push(unixTimestampNormalizer());
  }
  if (config.volatileFieldsPreset) {
    normalizers.push(volatileFieldsPreset({ extraKeys: config.extraKeys }));
  }
  return normalizers;
}

export function describeActiveNormalizers(
  config: NormalizerSandboxConfig
): string[] {
  const names: string[] = [];
  if (config.uuid) {
    names.push(config.inline ? "uuidNormalizer({ inline: true })" : "uuidNormalizer()");
  }
  if (config.iso8601) {
    names.push(
      config.inline ? "iso8601Normalizer({ inline: true })" : "iso8601Normalizer()"
    );
  }
  if (config.unixTimestamp) {
    names.push("unixTimestampNormalizer()");
  }
  if (config.volatileFieldsPreset) {
    names.push(
      config.extraKeys.length > 0
        ? `volatileFieldsPreset({ extraKeys: ${JSON.stringify(config.extraKeys)} })`
        : "volatileFieldsPreset()"
    );
  }
  return names;
}

export function buildComparableEnvelopeFromRequest(
  kind: InteractionKind,
  provider: string,
  request: CassetteInteractionRequestV1
): Record<string, unknown> {
  return {
    kind,
    provider,
    method: request.method ?? "",
    target: request.target,
    body: request.body ?? null,
    mcp: request.mcp
      ? {
          jsonrpc: "2.0",
          method: request.mcp.method,
          params: request.mcp.params ?? null,
          transport: request.mcp.transport,
        }
      : null,
    sdk: request.sdk
      ? {
          adapter: request.sdk.adapter,
          model: request.sdk.model ?? null,
          operation: request.sdk.operation ?? null,
        }
      : null,
  };
}

function buildComparableResponse(
  response: CassetteInteractionV1["response"]
): Record<string, unknown> {
  const scrubbed = scrubValue(response);
  if (!scrubbed.mcp) {
    return scrubbed as unknown as Record<string, unknown>;
  }
  const { id: _ignoredId, ...mcpRest } = scrubbed.mcp;
  return {
    ...scrubbed,
    mcp: mcpRest,
  };
}

export function computeNormalizedInteractionEnvelope(
  interaction: CassetteInteractionV1,
  normalizers: readonly RequestNormalizer[]
): {
  request: CassetteInteractionRequestV1;
  envelope: Record<string, unknown>;
  fingerprint: string;
} {
  const scrubbedReq = scrubValue(interaction.request);
  const normalizedReq =
    normalizers.length > 0
      ? scrubValue(
          applyRequestNormalizers(scrubbedReq, normalizers, {
            kind: interaction.kind,
            provider: interaction.provider,
          })
        )
      : scrubbedReq;
  const envelope = buildComparableEnvelopeFromRequest(
    interaction.kind,
    interaction.provider,
    normalizedReq
  );
  const fingerprint =
    normalizers.length > 0
      ? sha256Hex(canonicalJson(envelope))
      : interaction.fingerprint;
  return { request: normalizedReq, envelope, fingerprint };
}

function collectLeafFields(
  value: unknown,
  prefix: string,
  out: Map<string, string>,
  ancestors = new WeakSet<object>(),
  depth = 0
): void {
  if (depth > 32) {
    if (prefix) out.set(prefix, '"[MAX_DEPTH]"');
    return;
  }
  if (typeof value !== "object" || value === null) {
    if (prefix) out.set(prefix, canonicalJson(value));
    return;
  }
  if (ancestors.has(value)) {
    if (prefix) out.set(prefix, '"[CIRCULAR]"');
    return;
  }
  ancestors.add(value);
  try {
    if (Array.isArray(value)) {
      for (let i = 0; i < value.length; i += 1) {
        collectLeafFields(value[i], `${prefix}[${i}]`, out, ancestors, depth + 1);
      }
      return;
    }
    if (isPlainObject(value)) {
      for (const key of Object.keys(value)) {
        const nextPath = prefix ? `${prefix}.${key}` : key;
        collectLeafFields(value[key], nextPath, out, ancestors, depth + 1);
      }
      return;
    }
    if (prefix) out.set(prefix, canonicalJson(value));
  } finally {
    ancestors.delete(value);
  }
}

export function fieldOverlapScore(
  expectedEnv: unknown,
  actualEnv: unknown
): { exactMatches: number; keyMatches: number } {
  const expLeaves = new Map<string, string>();
  const actLeaves = new Map<string, string>();
  collectLeafFields(expectedEnv, "", expLeaves);
  collectLeafFields(actualEnv, "", actLeaves);
  let exactMatches = 0;
  let keyMatches = 0;
  for (const [path, actVal] of actLeaves) {
    const expVal = expLeaves.get(path);
    if (expVal !== undefined) {
      keyMatches += 1;
      if (expVal === actVal) {
        exactMatches += 1;
      }
    }
  }
  return { exactMatches, keyMatches };
}

function readValueAtPath(root: unknown, path: string): unknown {
  const tokens = tokenizePath(path);
  let current: unknown = root;
  for (const token of tokens) {
    if (current === null || current === undefined || typeof current !== "object") {
      return undefined;
    }
    if (Array.isArray(current)) {
      const idx = Number(token);
      if (!Number.isInteger(idx) || idx < 0 || idx >= current.length) {
        return undefined;
      }
      current = current[idx];
    } else {
      current = (current as Record<string, unknown>)[token];
    }
  }
  return current;
}

export interface ResolvedVolatileDiff {
  path: string;
  rawExpected: unknown;
  rawActual: unknown;
  normalizedValue: unknown;
}

export interface ClosestCandidateMatch {
  candidateIndex: number;
  candidateSeq: number;
  candidateProvider: string;
  candidateKind: InteractionKind;
  candidateTarget: string;
  providerMatch: boolean;
  targetMatch: boolean;
  exactMatches: number;
  keyMatches: number;
  expectedFingerprint: string;
  actualFingerprint: string;
  normalizedExpectedFingerprint: string;
  normalizedActualFingerprint: string;
  exactRawMatch: boolean;
  normalizedMatch: boolean;
  rawDiffs: DriftDiffItem[];
  normalizedDiffs: DriftDiffItem[];
  resolvedPaths: ResolvedVolatileDiff[];
}

function scrubDiffItem(item: DriftDiffItem): DriftDiffItem {
  return {
    path: scrubText(item.path || "<root>"),
    expected: scrubValue(item.expected),
    actual: scrubValue(item.actual),
  };
}

/**
 * Mirrors VCREngine replay-miss closest-candidate selection from packages/core/src/cassette.ts (#162),
 * paired with live before/after normalization impact from packages/core/src/normalizers.ts (#161).
 */
export function findClosestCandidate(
  recorded: readonly CassetteInteractionV1[],
  actual: CassetteInteractionV1,
  config: NormalizerSandboxConfig = DEFAULT_NORMALIZER_SANDBOX_CONFIG
): ClosestCandidateMatch | null {
  if (recorded.length === 0) return null;

  const normalizers = buildNormalizersFromConfig(config);
  const actualRaw = computeNormalizedInteractionEnvelope(actual, []);
  const actualNorm = computeNormalizedInteractionEnvelope(actual, normalizers);

  const hasSameKind = recorded.some((item) => item.kind === actual.kind);
  const candidateIndices: number[] = [];
  for (let i = 0; i < recorded.length; i += 1) {
    if (!hasSameKind || recorded[i]!.kind === actual.kind) {
      candidateIndices.push(i);
    }
  }

  let bestIndex = -1;
  let bestProv = -1;
  let bestTarget = -1;
  let bestExact = -1;
  let bestKey = -1;
  let bestNormComp: ReturnType<typeof computeNormalizedInteractionEnvelope> | null =
    null;

  for (const idx of candidateIndices) {
    const item = recorded[idx]!;
    const itemNorm = computeNormalizedInteractionEnvelope(item, normalizers);
    const { exactMatches, keyMatches } = fieldOverlapScore(
      itemNorm.envelope,
      actualNorm.envelope
    );
    const provScore = item.provider === actual.provider ? 1 : 0;
    const targetScore = itemNorm.request.target === actualNorm.request.target ? 1 : 0;
    const isBetter =
      bestIndex === -1 ||
      provScore > bestProv ||
      (provScore === bestProv &&
        (targetScore > bestTarget ||
          (targetScore === bestTarget &&
            (exactMatches > bestExact ||
              (exactMatches === bestExact && keyMatches > bestKey)))));
    if (isBetter) {
      bestIndex = idx;
      bestProv = provScore;
      bestTarget = targetScore;
      bestExact = exactMatches;
      bestKey = keyMatches;
      bestNormComp = itemNorm;
    }
  }

  if (bestIndex === -1 || !bestNormComp) return null;

  const candidate = recorded[bestIndex]!;
  const candidateRaw = computeNormalizedInteractionEnvelope(candidate, []);

  const rawDiffs = diffValues(candidateRaw.envelope, actualRaw.envelope).map(
    scrubDiffItem
  );
  if (rawDiffs.length === 0 && candidateRaw.fingerprint !== actualRaw.fingerprint) {
    rawDiffs.push({
      path: "fingerprint",
      expected: candidateRaw.fingerprint,
      actual: actualRaw.fingerprint,
    });
  }

  const normalizedDiffs = diffValues(
    bestNormComp.envelope,
    actualNorm.envelope
  ).map(scrubDiffItem);
  if (
    normalizedDiffs.length === 0 &&
    bestNormComp.fingerprint !== actualNorm.fingerprint
  ) {
    normalizedDiffs.push({
      path: "fingerprint",
      expected: bestNormComp.fingerprint,
      actual: actualNorm.fingerprint,
    });
  }

  const remainingPaths = new Set(normalizedDiffs.map((d) => d.path));
  const resolvedPaths: ResolvedVolatileDiff[] = [];
  if (normalizers.length > 0) {
    for (const diff of rawDiffs) {
      if (diff.path !== "fingerprint" && !remainingPaths.has(diff.path)) {
        resolvedPaths.push({
          path: diff.path,
          rawExpected: diff.expected,
          rawActual: diff.actual,
          normalizedValue: readValueAtPath(actualNorm.envelope, diff.path),
        });
      }
    }
  }

  return {
    candidateIndex: bestIndex,
    candidateSeq: candidate.seq,
    candidateProvider: candidate.provider,
    candidateKind: candidate.kind,
    candidateTarget: scrubText(bestNormComp.request.target),
    providerMatch: bestProv === 1,
    targetMatch: bestTarget === 1,
    exactMatches: bestExact,
    keyMatches: bestKey,
    expectedFingerprint: candidateRaw.fingerprint,
    actualFingerprint: actualRaw.fingerprint,
    normalizedExpectedFingerprint: bestNormComp.fingerprint,
    normalizedActualFingerprint: actualNorm.fingerprint,
    exactRawMatch:
      rawDiffs.length === 0 && candidateRaw.fingerprint === actualRaw.fingerprint,
    normalizedMatch:
      normalizedDiffs.length === 0 &&
      bestNormComp.fingerprint === actualNorm.fingerprint,
    rawDiffs,
    normalizedDiffs,
    resolvedPaths,
  };
}

export interface NormalizedInteractionDriftEntry extends InteractionDriftEntry {
  rawStatus: InteractionDriftEntry["status"];
  resolvedByNormalizer: boolean;
  normalizedExpectedFingerprint?: string;
  normalizedActualFingerprint?: string;
  rawDiffCount: number;
  resolvedDiffs: ResolvedVolatileDiff[];
  closestCandidate?: ClosestCandidateMatch | null;
}

export interface NormalizedCassetteDriftReport {
  hasDrift: boolean;
  rawHasDrift: boolean;
  matchedCount: number;
  normalizedMatchedCount: number;
  driftedCount: number;
  rawDriftedCount: number;
  missingCount: number;
  extraCount: number;
  rawTotalDiffs: number;
  normalizedTotalDiffs: number;
  resolvedDiffsCount: number;
  activeNormalizerNames: string[];
  entries: NormalizedInteractionDriftEntry[];
}

export function computeNormalizedCassetteDrift(
  expected: CassetteV1,
  actual: CassetteV1,
  options: {
    ignoreResponse?: boolean;
    normalizers?: NormalizerSandboxConfig;
  } = {}
): NormalizedCassetteDriftReport {
  const ignoreResponse = options.ignoreResponse === true;
  const config = options.normalizers ?? DEFAULT_NORMALIZER_SANDBOX_CONFIG;
  const activeNormalizers = buildNormalizersFromConfig(config);
  const activeNormalizerNames = describeActiveNormalizers(config);
  const maxLen = Math.max(expected.interactions.length, actual.interactions.length);

  const entries: NormalizedInteractionDriftEntry[] = [];
  let matchedCount = 0;
  let normalizedMatchedCount = 0;
  let driftedCount = 0;
  let rawDriftedCount = 0;
  let missingCount = 0;
  let extraCount = 0;
  let rawTotalDiffs = 0;
  let normalizedTotalDiffs = 0;
  let resolvedDiffsCount = 0;

  for (let i = 0; i < maxLen; i += 1) {
    const exp = expected.interactions[i];
    const act = actual.interactions[i];

    if (exp && !act) {
      missingCount += 1;
      const expComp = computeNormalizedInteractionEnvelope(exp, activeNormalizers);
      const diffItem: DriftDiffItem = {
        path: `interactions[${i}]`,
        expected: expComp.envelope,
        actual: undefined,
      };
      rawTotalDiffs += 1;
      normalizedTotalDiffs += 1;
      entries.push({
        seq: i,
        status: "missing",
        rawStatus: "missing",
        resolvedByNormalizer: false,
        expectedFingerprint: exp.fingerprint,
        normalizedExpectedFingerprint: expComp.fingerprint,
        expectedKind: exp.kind,
        expectedTarget: scrubText(expComp.request.target),
        rawDiffCount: 1,
        resolvedDiffs: [],
        diffs: [diffItem],
        closestCandidate: null,
      });
      continue;
    }

    if (!exp && act) {
      extraCount += 1;
      const actComp = computeNormalizedInteractionEnvelope(act, activeNormalizers);
      const closest = findClosestCandidate(expected.interactions, act, config);
      const diffItem: DriftDiffItem = {
        path: `interactions[${i}]`,
        expected: undefined,
        actual: actComp.envelope,
      };
      rawTotalDiffs += 1;
      normalizedTotalDiffs += 1;
      entries.push({
        seq: i,
        status: "extra",
        rawStatus: "extra",
        resolvedByNormalizer: false,
        actualFingerprint: act.fingerprint,
        normalizedActualFingerprint: actComp.fingerprint,
        actualKind: act.kind,
        actualTarget: scrubText(actComp.request.target),
        rawDiffCount: 1,
        resolvedDiffs: [],
        diffs: [diffItem],
        closestCandidate: closest,
      });
      continue;
    }

    if (exp && act) {
      const expRaw = computeNormalizedInteractionEnvelope(exp, []);
      const actRaw = computeNormalizedInteractionEnvelope(act, []);
      const expNorm = computeNormalizedInteractionEnvelope(exp, activeNormalizers);
      const actNorm = computeNormalizedInteractionEnvelope(act, activeNormalizers);

      const rawEnvDiffs = diffValues(expRaw.envelope, actRaw.envelope).map(
        scrubDiffItem
      );
      const normEnvDiffs = diffValues(expNorm.envelope, actNorm.envelope).map(
        scrubDiffItem
      );
      const responseDiffs = ignoreResponse
        ? []
        : diffValues(
            buildComparableResponse(exp.response),
            buildComparableResponse(act.response),
            "response"
          ).map(scrubDiffItem);

      const rawFpMismatch = expRaw.fingerprint !== actRaw.fingerprint;
      const rawCombined = [...rawEnvDiffs, ...responseDiffs];
      if (rawFpMismatch && rawEnvDiffs.length === 0) {
        rawCombined.unshift({
          path: "fingerprint",
          expected: expRaw.fingerprint,
          actual: actRaw.fingerprint,
        });
      }
      const rawDrifted = rawFpMismatch || rawCombined.length > 0;
      if (rawDrifted) rawDriftedCount += 1;

      const normFpMismatch = expNorm.fingerprint !== actNorm.fingerprint;
      const normCombined = [...normEnvDiffs, ...responseDiffs];
      if (normFpMismatch && normEnvDiffs.length === 0) {
        normCombined.unshift({
          path: "fingerprint",
          expected: expNorm.fingerprint,
          actual: actNorm.fingerprint,
        });
      }
      const normDrifted = normFpMismatch || normCombined.length > 0;

      const remainingPaths = new Set(normEnvDiffs.map((d) => d.path));
      const resolvedDiffs: ResolvedVolatileDiff[] = [];
      if (activeNormalizers.length > 0) {
        for (const diff of rawEnvDiffs) {
          if (!remainingPaths.has(diff.path)) {
            resolvedDiffs.push({
              path: diff.path,
              rawExpected: diff.expected,
              rawActual: diff.actual,
              normalizedValue: readValueAtPath(actNorm.envelope, diff.path),
            });
          }
        }
      }

      rawTotalDiffs += rawCombined.length;
      normalizedTotalDiffs += normCombined.length;
      resolvedDiffsCount += resolvedDiffs.length;

      const resolvedByNormalizer = rawDrifted && !normDrifted;
      if (normDrifted) {
        driftedCount += 1;
      } else {
        matchedCount += 1;
        if (resolvedByNormalizer) {
          normalizedMatchedCount += 1;
        }
      }

      const closestCandidate = rawDrifted
        ? findClosestCandidate(expected.interactions, act, config)
        : null;

      entries.push({
        seq: i,
        status: normDrifted ? "drifted" : "match",
        rawStatus: rawDrifted ? "drifted" : "match",
        resolvedByNormalizer,
        expectedFingerprint: exp.fingerprint,
        actualFingerprint: act.fingerprint,
        normalizedExpectedFingerprint: expNorm.fingerprint,
        normalizedActualFingerprint: actNorm.fingerprint,
        expectedKind: exp.kind,
        actualKind: act.kind,
        expectedTarget: scrubText(expNorm.request.target),
        actualTarget: scrubText(actNorm.request.target),
        rawDiffCount: rawCombined.length,
        resolvedDiffs,
        diffs: normCombined,
        closestCandidate,
      });
    }
  }

  return {
    hasDrift: driftedCount > 0 || missingCount > 0 || extraCount > 0,
    rawHasDrift: rawDriftedCount > 0 || missingCount > 0 || extraCount > 0,
    matchedCount,
    normalizedMatchedCount,
    driftedCount,
    rawDriftedCount,
    missingCount,
    extraCount,
    rawTotalDiffs,
    normalizedTotalDiffs,
    resolvedDiffsCount,
    activeNormalizerNames,
    entries,
  };
}

function mutateVolatileValue(value: unknown, propertyKey?: string): { value: unknown; mutated: boolean } {
  if (typeof value === "string") {
    if (UUID_EXACT_RE.test(value)) {
      return {
        value: "f47ac10b-58cc-4372-a567-0e02b2c3d479",
        mutated: value.toLowerCase() !== "f47ac10b-58cc-4372-a567-0e02b2c3d479",
      };
    }
    const iso = ISO8601_EXACT_RE.exec(value);
    if (iso && isValidIsoParts(iso)) {
      return { value: "2026-12-19T18:30:45.000Z", mutated: value !== "2026-12-19T18:30:45.000Z" };
    }
    if (propertyKey && DEFAULT_VOLATILE_KEYS.includes(propertyKey)) {
      return { value: `${value}-replay-2`, mutated: true };
    }
    return { value, mutated: false };
  }
  if (typeof value === "number" && Number.isSafeInteger(value)) {
    if (value >= UNIX_SECONDS_MIN && value <= UNIX_SECONDS_MAX) {
      return { value: value + 3600, mutated: true };
    }
    if (value >= UNIX_MILLIS_MIN && value <= UNIX_MILLIS_MAX) {
      return { value: value + 60_000, mutated: true };
    }
    if (propertyKey && DEFAULT_VOLATILE_KEYS.includes(propertyKey)) {
      return { value: value + 1, mutated: true };
    }
  }
  return { value, mutated: false };
}

/**
 * Generates a realistic volatile-drifted probe copy of a cassette interaction
 * so users can exercise live volatile-field normalization (#161) and
 * closest-candidate miss diffing (#162) on any single loaded cassette.
 */
export function createVolatileProbeCassette(cassette: CassetteV1): CassetteV1 {
  const probe: CassetteV1 = structuredClone(cassette);
  probe.name = `${cassette.name}-replay-probe`;
  let anyMutated = false;

  for (const ix of probe.interactions) {
    let ixMutated = false;
    ix.request = mapRequestValues(
      ix.request,
      { kind: ix.kind, provider: ix.provider },
      (val, ctx) => {
        const res = mutateVolatileValue(val, ctx.propertyKey);
        if (res.mutated) {
          ixMutated = true;
          anyMutated = true;
        }
        return res.value;
      }
    );
    if (ixMutated) {
      const env = buildComparableEnvelopeFromRequest(ix.kind, ix.provider, scrubValue(ix.request));
      ix.fingerprint = sha256Hex(canonicalJson(env));
    }
  }

  if (!anyMutated && probe.interactions.length > 0) {
    const targetIx =
      probe.interactions.find((item) => item.kind === "llm.chat" || item.kind === "agent.turn") ??
      probe.interactions[0]!;
    const baseBody: Record<string, unknown> = isPlainObject(targetIx.request.body)
      ? { ...targetIx.request.body }
      : { payload: targetIx.request.body ?? null };
    baseBody.request_id = "f47ac10b-58cc-4372-a567-0e02b2c3d479";
    baseBody.timestamp = "2026-12-19T18:30:45.000Z";
    baseBody.created = 1797705045;
    targetIx.request = { ...targetIx.request, body: baseBody };
    const env = buildComparableEnvelopeFromRequest(
      targetIx.kind,
      targetIx.provider,
      scrubValue(targetIx.request)
    );
    targetIx.fingerprint = sha256Hex(canonicalJson(env));
  }

  return probe;
}
