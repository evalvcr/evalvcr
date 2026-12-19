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

export type ShapeNormalizerOptions = {
  inline?: boolean;
  paths?: string[];
  placeholder?: string;
};

export type UnixTimestampNormalizerOptions = {
  millisecondsPlaceholder?: string;
  paths?: string[];
  secondsPlaceholder?: string;
  unit?: "auto" | "seconds" | "milliseconds";
};

export type VolatileFieldsPresetOptions = {
  extraKeys?: readonly string[];
  keys?: readonly string[];
  paths?: readonly string[];
};

export const DEFAULT_VOLATILE_KEYS: readonly string[] = "id created request_id timestamp".split(" ");

const WALK_DEPTH_CAP = 64;

const PATTERNS = {
  uuidExact: /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
  uuidInline: /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi,
  isoExact: /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(?:[Zz]|[+-](\d{2}):(\d{2}))$/,
  isoInline: /\b(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(?:[Zz]|[+-](\d{2}):(\d{2}))(?![0-9A-Za-z])/g,
  pathSegment: /\[[^\]]*\]?|[^.[\]]+/g,
} as const;

const EPOCH_BOUNDS = {
  seconds: [1_000_000_000, 9_999_999_999] as const,
  milliseconds: [1_000_000_000_000, 9_999_999_999_999] as const,
};

const KNOWN_PLACEHOLDERS: ReadonlySet<string> = new Set(
  "<uuid> <iso8601> <unix-s> <unix-ms> <int> <string>".split(" ")
);

function splitPathSegments(rawPath: string): string[] {
  if (!rawPath) return [];
  const segments: string[] = [];
  for (const hit of rawPath.matchAll(PATTERNS.pathSegment)) {
    const token = hit[0];
    const seg =
      token.startsWith("[") && token.endsWith("]")
        ? token.slice(1, -1).trim()
        : token;
    if (seg) segments.push(seg);
  }
  return segments;
}

export function matchesNormalizerPath(
  path: string,
  patterns?: readonly string[]
): boolean {
  if (!patterns || patterns.length === 0) return true;
  const targetSegs = splitPathSegments(path);
  return patterns.some((pattern) => {
    const patSegs = splitPathSegments(pattern);
    return (
      patSegs.length === targetSegs.length &&
      patSegs.every((seg, idx) => seg === "*" || seg === targetSegs[idx])
    );
  });
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function rewriteNode(
  node: unknown,
  path: string,
  propertyKey: string | undefined,
  depth: number,
  seen: WeakSet<object>,
  ctx: RequestNormalizerContext,
  fn: ValueNormalizer
): unknown {
  if (depth >= WALK_DEPTH_CAP) return node;
  if (node === null || typeof node !== "object") {
    return fn(node, { kind: ctx.kind, provider: ctx.provider, path, propertyKey });
  }
  if (seen.has(node)) return "[CIRCULAR]";

  seen.add(node);
  try {
    let rewritten: unknown = node;
    if (Array.isArray(node)) {
      rewritten = node.map((item, idx) =>
        rewriteNode(item, `${path}[${idx}]`, undefined, depth + 1, seen, ctx, fn)
      );
    } else if (isPlainRecord(node)) {
      const nextObj: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(node)) {
        const childPath = path ? `${path}.${k}` : k;
        Object.defineProperty(nextObj, k, {
          value: rewriteNode(v, childPath, k, depth + 1, seen, ctx, fn),
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
      rewritten = nextObj;
    }
    return fn(rewritten, { kind: ctx.kind, provider: ctx.provider, path });
  } finally {
    seen.delete(node);
  }
}

export function mapRequestValues(
  request: CassetteInteractionRequestV1,
  context: RequestNormalizerContext,
  transform: ValueNormalizer
): CassetteInteractionRequestV1 {
  const seen = new WeakSet<object>();
  const targetVal = rewriteNode(request.target, "target", undefined, 0, seen, context, transform);
  const resolvedTarget =
    typeof targetVal === "string"
      ? targetVal
      : targetVal == null
        ? request.target
        : String(targetVal);

  const clone: CassetteInteractionRequestV1 = { target: resolvedTarget };
  if (request.method !== undefined) clone.method = request.method;
  if (request.headers !== undefined) clone.headers = { ...request.headers };
  if (request.sdk !== undefined) clone.sdk = { ...request.sdk };
  if (request.body !== undefined) {
    clone.body = rewriteNode(request.body, "body", undefined, 0, seen, context, transform);
  }
  if (request.mcp !== undefined) {
    clone.mcp = { ...request.mcp };
    if (request.mcp.params !== undefined) {
      clone.mcp.params = rewriteNode(
        request.mcp.params,
        "mcp.params",
        undefined,
        0,
        seen,
        context,
        transform
      );
    }
  }
  return clone;
}

function isCalendarIsoTimestamp(candidate: string): boolean {
  const m = PATTERNS.isoExact.exec(candidate);
  if (!m) return false;
  const [year, month, day, hour, minute, second] = m.slice(1, 7).map(Number) as [
    number,
    number,
    number,
    number,
    number,
    number,
  ];
  if (month < 1 || month > 12 || hour > 23 || minute > 59 || second > 60) return false;
  const check = new Date(Date.UTC(year, month - 1, day));
  if (
    check.getUTCFullYear() !== year ||
    check.getUTCMonth() !== month - 1 ||
    check.getUTCDate() !== day
  ) {
    return false;
  }
  if (m[7] !== undefined && m[8] !== undefined) {
    return Number(m[7]) <= 23 && Number(m[8]) <= 59;
  }
  return true;
}

function classifyUnixEpoch(
  value: number,
  unit: "auto" | "seconds" | "milliseconds",
  secTag: string,
  msTag: string
): string | null {
  if (!Number.isSafeInteger(value)) return null;
  const [secMin, secMax] = EPOCH_BOUNDS.seconds;
  if ((unit === "auto" || unit === "seconds") && value >= secMin && value <= secMax) {
    return secTag;
  }
  const [msMin, msMax] = EPOCH_BOUNDS.milliseconds;
  if ((unit === "auto" || unit === "milliseconds") && value >= msMin && value <= msMax) {
    return msTag;
  }
  return null;
}

function createStringShapeNormalizer(
  exactTest: (text: string) => boolean,
  inlineRx: RegExp,
  defaultTag: string,
  options: ShapeNormalizerOptions
): RequestNormalizer {
  const tag = options.placeholder ?? defaultTag;
  const inlineMode = options.inline === true;
  const scopedPaths = options.paths;
  return (request, ctx) =>
    mapRequestValues(request, ctx, (value, valCtx) => {
      if (typeof value !== "string" || !matchesNormalizerPath(valCtx.path, scopedPaths)) {
        return value;
      }
      if (!inlineMode) {
        return exactTest(value) ? tag : value;
      }
      return value.replace(inlineRx, (matched) => (exactTest(matched) ? tag : matched));
    });
}

export function uuidNormalizer(options: ShapeNormalizerOptions = {}): RequestNormalizer {
  return createStringShapeNormalizer(
    (s) => PATTERNS.uuidExact.test(s),
    PATTERNS.uuidInline,
    "<uuid>",
    options
  );
}

export function iso8601Normalizer(options: ShapeNormalizerOptions = {}): RequestNormalizer {
  return createStringShapeNormalizer(isCalendarIsoTimestamp, PATTERNS.isoInline, "<iso8601>", options);
}

export function unixTimestampNormalizer(
  options: UnixTimestampNormalizerOptions = {}
): RequestNormalizer {
  const unit = options.unit ?? "auto";
  const secTag = options.secondsPlaceholder ?? "<unix-s>";
  const msTag = options.millisecondsPlaceholder ?? "<unix-ms>";
  const scopedPaths = options.paths;
  return (request, ctx) =>
    mapRequestValues(request, ctx, (value, valCtx) => {
      if (typeof value !== "number" || !matchesNormalizerPath(valCtx.path, scopedPaths)) {
        return value;
      }
      return classifyUnixEpoch(value, unit, secTag, msTag) ?? value;
    });
}

function classifyVolatileScalar(value: unknown): unknown {
  if (typeof value === "string") {
    if (KNOWN_PLACEHOLDERS.has(value)) return value;
    if (PATTERNS.uuidExact.test(value)) return "<uuid>";
    if (isCalendarIsoTimestamp(value)) return "<iso8601>";
    return "<string>";
  }
  if (typeof value === "number" && Number.isSafeInteger(value)) {
    return classifyUnixEpoch(value, "auto", "<unix-s>", "<unix-ms>") ?? "<int>";
  }
  return value;
}

export function volatileFieldsPreset(
  options: VolatileFieldsPresetOptions = {}
): RequestNormalizer {
  const volatileKeys = new Set<string>(options.keys ?? DEFAULT_VOLATILE_KEYS);
  for (const extra of options.extraKeys ?? []) {
    const trimmed = extra.trim();
    if (trimmed) volatileKeys.add(trimmed);
  }
  const scopedPaths = options.paths?.length ? [...options.paths] : undefined;
  return (request, ctx) =>
    mapRequestValues(request, ctx, (value, valCtx) => {
      if (!valCtx.propertyKey || !volatileKeys.has(valCtx.propertyKey)) return value;
      if (!matchesNormalizerPath(valCtx.path, scopedPaths)) return value;
      return classifyVolatileScalar(value);
    });
}

export function applyRequestNormalizers(
  request: CassetteInteractionRequestV1,
  normalizers: readonly RequestNormalizer[],
  context: RequestNormalizerContext
): CassetteInteractionRequestV1 {
  const initial = mapRequestValues(request, context, (val) => val);
  return normalizers.reduce((acc, fn) => fn(acc, context), initial);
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
  if (config.uuid) normalizers.push(uuidNormalizer({ inline: config.inline }));
  if (config.iso8601) normalizers.push(iso8601Normalizer({ inline: config.inline }));
  if (config.unixTimestamp) normalizers.push(unixTimestampNormalizer());
  if (config.volatileFieldsPreset) {
    normalizers.push(volatileFieldsPreset({ extraKeys: config.extraKeys }));
  }
  return normalizers;
}

export function describeActiveNormalizers(config: NormalizerSandboxConfig): string[] {
  const labels: string[] = [];
  if (config.uuid) {
    labels.push(config.inline ? "uuidNormalizer({ inline: true })" : "uuidNormalizer()");
  }
  if (config.iso8601) {
    labels.push(
      config.inline ? "iso8601Normalizer({ inline: true })" : "iso8601Normalizer()"
    );
  }
  if (config.unixTimestamp) {
    labels.push("unixTimestampNormalizer()");
  }
  if (config.volatileFieldsPreset) {
    labels.push(
      config.extraKeys.length > 0
        ? `volatileFieldsPreset({ extraKeys: ${JSON.stringify(config.extraKeys)} })`
        : "volatileFieldsPreset()"
    );
  }
  return labels;
}

function projectMcpEnvelope(mcp: CassetteInteractionRequestV1["mcp"]): Record<string, unknown> | null {
  if (!mcp) return null;
  return { jsonrpc: "2.0", method: mcp.method, params: mcp.params ?? null, transport: mcp.transport };
}

function projectSdkEnvelope(sdk: CassetteInteractionRequestV1["sdk"]): Record<string, unknown> | null {
  if (!sdk) return null;
  return { adapter: sdk.adapter, model: sdk.model ?? null, operation: sdk.operation ?? null };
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
    mcp: projectMcpEnvelope(request.mcp),
    sdk: projectSdkEnvelope(request.sdk),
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
  return { ...scrubbed, mcp: mcpRest };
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
    normalizers.length > 0 ? sha256Hex(canonicalJson(envelope)) : interaction.fingerprint;
  return { request: normalizedReq, envelope, fingerprint };
}

function flattenLeafValues(root: unknown): Map<string, string> {
  const leaves = new Map<string, string>();
  const active = new WeakSet<object>();
  type Frame = { node: unknown; path: string; depth: number; leaving?: boolean };
  const stack: Frame[] = [{ node: root, path: "", depth: 0 }];

  while (stack.length > 0) {
    const frame = stack.pop()!;
    const { node, path, depth, leaving } = frame;
    if (leaving) {
      if (typeof node === "object" && node !== null) active.delete(node);
      continue;
    }
    if (depth > 32) {
      if (path) leaves.set(path, '"[MAX_DEPTH]"');
      continue;
    }
    if (typeof node !== "object" || node === null) {
      if (path) leaves.set(path, canonicalJson(node));
      continue;
    }
    if (active.has(node)) {
      if (path) leaves.set(path, '"[CIRCULAR]"');
      continue;
    }
    if (Array.isArray(node)) {
      active.add(node);
      stack.push({ node, path, depth, leaving: true });
      for (let i = node.length - 1; i >= 0; i -= 1) {
        stack.push({ node: node[i], path: `${path}[${i}]`, depth: depth + 1 });
      }
      continue;
    }
    if (isPlainRecord(node)) {
      active.add(node);
      stack.push({ node, path, depth, leaving: true });
      const entries = Object.entries(node);
      for (let i = entries.length - 1; i >= 0; i -= 1) {
        const [k, v] = entries[i]!;
        stack.push({ node: v, path: path ? `${path}.${k}` : k, depth: depth + 1 });
      }
      continue;
    }
    if (path) leaves.set(path, canonicalJson(node));
  }
  return leaves;
}

export function fieldOverlapScore(
  expectedEnv: unknown,
  actualEnv: unknown
): { exactMatches: number; keyMatches: number } {
  const baselineLeaves = flattenLeafValues(expectedEnv);
  const candidateLeaves = flattenLeafValues(actualEnv);
  let exactMatches = 0;
  let keyMatches = 0;
  candidateLeaves.forEach((actualSerialized, leafPath) => {
    if (!baselineLeaves.has(leafPath)) return;
    keyMatches += 1;
    if (baselineLeaves.get(leafPath) === actualSerialized) {
      exactMatches += 1;
    }
  });
  return { exactMatches, keyMatches };
}

function readValueAtPath(root: unknown, path: string): unknown {
  let cursor: unknown = root;
  for (const segment of splitPathSegments(path)) {
    if (cursor === null || cursor === undefined || typeof cursor !== "object") {
      return undefined;
    }
    if (Array.isArray(cursor)) {
      const idx = Number(segment);
      if (!Number.isInteger(idx) || idx < 0 || idx >= cursor.length) return undefined;
      cursor = cursor[idx];
    } else if (Object.prototype.hasOwnProperty.call(cursor, segment)) {
      cursor = (cursor as Record<string, unknown>)[segment];
    } else {
      return undefined;
    }
  }
  return cursor;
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

export function findClosestCandidate(
  recorded: readonly CassetteInteractionV1[],
  actual: CassetteInteractionV1,
  config: NormalizerSandboxConfig = DEFAULT_NORMALIZER_SANDBOX_CONFIG
): ClosestCandidateMatch | null {
  if (recorded.length === 0) return null;

  const normalizers = buildNormalizersFromConfig(config);
  const actualRaw = computeNormalizedInteractionEnvelope(actual, []);
  const actualNorm = computeNormalizedInteractionEnvelope(actual, normalizers);

  const sameKindExists = recorded.some((item) => item.kind === actual.kind);
  const ranked = recorded
    .map((item, idx) => ({ item, idx }))
    .filter(({ item }) => !sameKindExists || item.kind === actual.kind)
    .map(({ item, idx }) => {
      const norm = computeNormalizedInteractionEnvelope(item, normalizers);
      const overlap = fieldOverlapScore(norm.envelope, actualNorm.envelope);
      return {
        idx,
        item,
        norm,
        provScore: item.provider === actual.provider ? 1 : 0,
        targetScore: norm.request.target === actualNorm.request.target ? 1 : 0,
        exactMatches: overlap.exactMatches,
        keyMatches: overlap.keyMatches,
      };
    });

  const best = ranked.slice(1).reduce((winner, current) => {
    const scoreTuple = (x: typeof current) => [
      x.provScore,
      x.targetScore,
      x.exactMatches,
      x.keyMatches,
    ];
    const w = scoreTuple(winner);
    const c = scoreTuple(current);
    for (let i = 0; i < w.length; i += 1) {
      if (c[i]! !== w[i]!) return c[i]! > w[i]! ? current : winner;
    }
    return winner;
  }, ranked[0]!);

  const candidateRaw = computeNormalizedInteractionEnvelope(best.item, []);
  const rawDiffs = diffValues(candidateRaw.envelope, actualRaw.envelope).map(scrubDiffItem);
  if (rawDiffs.length === 0 && candidateRaw.fingerprint !== actualRaw.fingerprint) {
    rawDiffs.push({
      path: "fingerprint",
      expected: candidateRaw.fingerprint,
      actual: actualRaw.fingerprint,
    });
  }

  const normalizedDiffs = diffValues(best.norm.envelope, actualNorm.envelope).map(scrubDiffItem);
  if (normalizedDiffs.length === 0 && best.norm.fingerprint !== actualNorm.fingerprint) {
    normalizedDiffs.push({
      path: "fingerprint",
      expected: best.norm.fingerprint,
      actual: actualNorm.fingerprint,
    });
  }

  const remainingSet = new Set(normalizedDiffs.map((d) => d.path));
  const resolvedPaths: ResolvedVolatileDiff[] =
    normalizers.length > 0
      ? rawDiffs
          .filter((d) => d.path !== "fingerprint" && !remainingSet.has(d.path))
          .map((d) => ({
            path: d.path,
            rawExpected: d.expected,
            rawActual: d.actual,
            normalizedValue: readValueAtPath(actualNorm.envelope, d.path),
          }))
      : [];

  return {
    candidateIndex: best.idx,
    candidateSeq: best.item.seq,
    candidateProvider: best.item.provider,
    candidateKind: best.item.kind,
    candidateTarget: scrubText(best.norm.request.target),
    providerMatch: best.provScore === 1,
    targetMatch: best.targetScore === 1,
    exactMatches: best.exactMatches,
    keyMatches: best.keyMatches,
    expectedFingerprint: candidateRaw.fingerprint,
    actualFingerprint: actualRaw.fingerprint,
    normalizedExpectedFingerprint: best.norm.fingerprint,
    normalizedActualFingerprint: actualNorm.fingerprint,
    exactRawMatch: rawDiffs.length === 0 && candidateRaw.fingerprint === actualRaw.fingerprint,
    normalizedMatch:
      normalizedDiffs.length === 0 && best.norm.fingerprint === actualNorm.fingerprint,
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
        diffs: [{ path: `interactions[${i}]`, expected: expComp.envelope, actual: undefined }],
        closestCandidate: null,
      });
      continue;
    }

    if (!exp && act) {
      extraCount += 1;
      const actComp = computeNormalizedInteractionEnvelope(act, activeNormalizers);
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
        diffs: [{ path: `interactions[${i}]`, expected: undefined, actual: actComp.envelope }],
        closestCandidate: findClosestCandidate(expected.interactions, act, config),
      });
      continue;
    }

    if (exp && act) {
      const expRaw = computeNormalizedInteractionEnvelope(exp, []);
      const actRaw = computeNormalizedInteractionEnvelope(act, []);
      const expNorm = computeNormalizedInteractionEnvelope(exp, activeNormalizers);
      const actNorm = computeNormalizedInteractionEnvelope(act, activeNormalizers);

      const rawEnvDiffs = diffValues(expRaw.envelope, actRaw.envelope).map(scrubDiffItem);
      const normEnvDiffs = diffValues(expNorm.envelope, actNorm.envelope).map(scrubDiffItem);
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
      const resolvedDiffs: ResolvedVolatileDiff[] =
        activeNormalizers.length > 0
          ? rawEnvDiffs
              .filter((d) => !remainingPaths.has(d.path))
              .map((d) => ({
                path: d.path,
                rawExpected: d.expected,
                rawActual: d.actual,
                normalizedValue: readValueAtPath(actNorm.envelope, d.path),
              }))
          : [];

      rawTotalDiffs += rawCombined.length;
      normalizedTotalDiffs += normCombined.length;
      resolvedDiffsCount += resolvedDiffs.length;

      const resolvedByNormalizer = rawDrifted && !normDrifted;
      if (normDrifted) {
        driftedCount += 1;
      } else {
        matchedCount += 1;
        if (resolvedByNormalizer) normalizedMatchedCount += 1;
      }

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
        closestCandidate: rawDrifted
          ? findClosestCandidate(expected.interactions, act, config)
          : null,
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

function mutateVolatileValue(
  value: unknown,
  propertyKey?: string
): { value: unknown; mutated: boolean } {
  if (typeof value === "string") {
    if (PATTERNS.uuidExact.test(value)) {
      const nextUuid = "f47ac10b-58cc-4372-a567-0e02b2c3d479";
      return { value: nextUuid, mutated: value.toLowerCase() !== nextUuid };
    }
    if (isCalendarIsoTimestamp(value)) {
      const nextIso = "2026-12-19T18:30:45.000Z";
      return { value: nextIso, mutated: value !== nextIso };
    }
    if (propertyKey && DEFAULT_VOLATILE_KEYS.includes(propertyKey)) {
      return { value: `${value}-replay-2`, mutated: true };
    }
    return { value, mutated: false };
  }
  if (typeof value === "number" && Number.isSafeInteger(value)) {
    const [secMin, secMax] = EPOCH_BOUNDS.seconds;
    if (value >= secMin && value <= secMax) return { value: value + 3600, mutated: true };
    const [msMin, msMax] = EPOCH_BOUNDS.milliseconds;
    if (value >= msMin && value <= msMax) return { value: value + 60_000, mutated: true };
    if (propertyKey && DEFAULT_VOLATILE_KEYS.includes(propertyKey)) {
      return { value: value + 1, mutated: true };
    }
  }
  return { value, mutated: false };
}

export interface VolatileProbePair {
  baseline: CassetteV1;
  probe: CassetteV1;
  syntheticBaseline: boolean;
}

function attachSyntheticVolatileFields(
  interaction: CassetteInteractionV1,
  fields: { request_id: string; timestamp: string; created: number }
): void {
  const baseBody: Record<string, unknown> = isPlainRecord(interaction.request.body)
    ? { ...interaction.request.body }
    : { payload: interaction.request.body ?? null };
  baseBody.request_id = fields.request_id;
  baseBody.timestamp = fields.timestamp;
  baseBody.created = fields.created;
  interaction.request = { ...interaction.request, body: baseBody };
  const env = buildComparableEnvelopeFromRequest(
    interaction.kind,
    interaction.provider,
    scrubValue(interaction.request)
  );
  interaction.fingerprint = sha256Hex(canonicalJson(env));
}

export function createVolatileProbePair(cassette: CassetteV1): VolatileProbePair {
  const baseline: CassetteV1 = structuredClone(cassette);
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
    const preferredIdx = probe.interactions.findIndex(
      (item) => item.kind === "llm.chat" || item.kind === "agent.turn"
    );
    const targetIdx = preferredIdx >= 0 ? preferredIdx : 0;
    attachSyntheticVolatileFields(baseline.interactions[targetIdx]!, {
      request_id: "11111111-2222-4333-8444-555555555555",
      timestamp: "2026-12-19T17:30:45.000Z",
      created: 1797701445,
    });
    attachSyntheticVolatileFields(probe.interactions[targetIdx]!, {
      request_id: "f47ac10b-58cc-4372-a567-0e02b2c3d479",
      timestamp: "2026-12-19T18:30:45.000Z",
      created: 1797705045,
    });
    return { baseline, probe, syntheticBaseline: true };
  }

  return { baseline, probe, syntheticBaseline: false };
}

export function createVolatileProbeCassette(cassette: CassetteV1): CassetteV1 {
  return createVolatileProbePair(cassette).probe;
}
