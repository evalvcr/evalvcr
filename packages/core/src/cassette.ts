// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/cassette.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | deterministic VCR cassette engine

import { createHash, randomUUID } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { atomicWriteFile, withFileLock } from "./file-lock.js";
import {
  buildFingerprintEnvelope,
  buildFingerprintEnvelopeFromScrubbed,
  canonicalJson,
  computeCassetteIntegrityDigest,
  computeFingerprint,
  computeFingerprintFromScrubbed,
  normalizeSemanticHeaderAllowlist,
  validateCassetteV1,
  type FingerprintOptions,
} from "./schemas.js";
import { applyRequestNormalizers } from "./normalizers.js";
import {
  createFaultError,
  DEFAULT_FAULT_SEED,
  FaultEngine,
  type FaultEvent,
  type FaultRule,
} from "./faults.js";
import { scrubText, scrubTextDetailed, scrubValue, scrubValueDetailed } from "./scrub.js";
import type {
  CassetteInteractionRequestV1,
  CassetteInteractionV1,
  CassetteV1,
  ConcurrentWritePolicy,
  DriftDiffItem,
  FallbackMatchEvent,
  InteractionKind,
  RequestNormalizer,
  ScrubCollisionEvent,
  VCRController,
  VCRInteractionInput,
  VCRMode,
  VCRProfile,
  VCRStreamRecordHandle,
  VerifyIntegrityMode,
} from "./types.js";
import { EVALVCR_VERSION } from "./version.js";

export type { ConcurrentWritePolicy, FallbackMatchEvent, ScrubCollisionEvent };

export interface VCREngineOptions {
  name: string;
  cassettePath?: string;
  cassetteDir?: string;
  mode?: VCRMode;
  /** Assurance profile. "strict" defaults onScrubCollision="error" and verifyIntegrity="strict". Default: "standard". */
  profile?: VCRProfile;
  scrub?: boolean;
  saveOnError?: boolean;
  allowFallbackMatch?: boolean;
  /** Policy when distinct pre-scrub requests collapse to the same post-scrub fingerprint during recording. Default: "error" in strict profile, "warn" in standard profile. */
  onScrubCollision?: "warn" | "error" | "ignore";
  /** Policy when the cassette file on disk changes concurrently between load and save(). Default: "error" (fail-closed CAS). */
  onConcurrentWrite?: ConcurrentWritePolicy;
  /** Opt-in non-sensitive header names included in request fingerprint envelopes. Sensitive auth/cookie/secret headers are rejected. */
  semanticHeaderAllowlist?: readonly string[];
  /** Integrity digest verification mode when loading cassettes from disk. Default: "strict" in strict profile, "if-present" in standard profile. */
  verifyIntegrity?: VerifyIntegrityMode;
  requestNormalizers?: RequestNormalizer[];
  faults?: readonly FaultRule[];
  faultSeed?: number;
  maxTotalDelayMs?: number;
  sdkVersion?: string;
  metadata?: Record<string, unknown>;
}

function diagnosticString(value: unknown, canonical = false): string {
  try {
    if (canonical) return canonicalJson(value);
    return JSON.stringify(value, (_, v) => typeof v === "bigint" ? String(v) : v) ?? "undefined";
  } catch {
    return "[unserializable]";
  }
}

function sliceCenteredAround(raw: string, diffIdx: number, maxLen: number): string {
  if (raw.length <= maxLen) return raw;
  if (diffIdx < maxLen - 12) {
    return `${raw.slice(0, maxLen - 3)}...`;
  }
  const innerLen = Math.max(16, maxLen - 6);
  const contextBefore = Math.floor(innerLen / 3);
  const start = Math.max(0, Math.min(diffIdx - contextBefore, raw.length - innerLen));
  const end = Math.min(raw.length, start + innerLen);
  const prefix = start > 0 ? "..." : "";
  const suffix = end < raw.length ? "..." : "";
  return `${prefix}${raw.slice(start, end)}${suffix}`;
}

function formatCenteredDiffPair(
  expected: unknown,
  actual: unknown,
  maxLen = 80
): [string, string] {
  const expRaw = scrubText(diagnosticString(scrubValue(expected)));
  const actRaw = scrubText(diagnosticString(scrubValue(actual)));
  if (expRaw.length <= maxLen && actRaw.length <= maxLen) {
    return [expRaw, actRaw];
  }
  const minLen = Math.min(expRaw.length, actRaw.length);
  let diffIdx = 0;
  while (diffIdx < minLen && expRaw.charCodeAt(diffIdx) === actRaw.charCodeAt(diffIdx)) {
    diffIdx += 1;
  }
  return [
    sliceCenteredAround(expRaw, diffIdx, maxLen),
    sliceCenteredAround(actRaw, diffIdx, maxLen),
  ];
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
    if (prefix) out.set(prefix, diagnosticString(value, true));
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
    if (prefix) out.set(prefix, diagnosticString(value, true));
  } finally {
    ancestors.delete(value);
  }
}

function fieldOverlapScore(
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

export class CassetteMissError extends Error {
  readonly cassetteName: string;
  readonly kind: InteractionKind;
  readonly provider: string;
  readonly target: string;
  readonly fingerprint: string;
  readonly candidateIndex?: number;
  readonly diffs?: DriftDiffItem[];

  constructor(params: {
    cassetteName: string;
    kind: InteractionKind;
    provider: string;
    target: string;
    fingerprint: string;
    candidateIndex?: number;
    diffs?: DriftDiffItem[];
    message?: string;
  }) {
    const diffSummary = (params.diffs ?? [])
      .slice(0, 3)
      .map((d) => {
        const [expStr, actStr] = formatCenteredDiffPair(d.expected, d.actual, 80);
        return `${scrubText(d.path || "<root>")}: expected=${expStr} actual=${actStr}`;
      })
      .join("; ");
    const candidateTag =
      params.candidateIndex !== undefined
        ? ` [closest candidate index=${params.candidateIndex}]`
        : "";
    super(
      params.message ??
        `Cassette miss in "${params.cassetteName}" for ${params.kind} (${params.provider}) target "${scrubText(params.target)}" [fingerprint=${params.fingerprint}]${candidateTag}${diffSummary ? `: ${diffSummary}` : ""}`
    );
    this.name = "CassetteMissError";
    this.cassetteName = params.cassetteName;
    this.kind = params.kind;
    this.provider = params.provider;
    this.target = scrubText(params.target);
    this.fingerprint = params.fingerprint;
    if (params.candidateIndex !== undefined) {
      this.candidateIndex = params.candidateIndex;
    }
    if (params.diffs !== undefined) {
      this.diffs = params.diffs.map((d) => ({
        path: scrubText(d.path || "<root>"),
        expected: scrubValue(d.expected),
        actual: scrubValue(d.actual),
      }));
    }
  }
}

export class CassetteDriftError extends Error {
  readonly cassetteName: string;
  readonly seq: number;
  readonly diffs: DriftDiffItem[];

  constructor(params: {
    cassetteName: string;
    seq: number;
    diffs: DriftDiffItem[];
    message?: string;
  }) {
    const summary = params.diffs
      .slice(0, 5)
      .map((d) => {
        const [expStr, actStr] = formatCenteredDiffPair(d.expected, d.actual, 160);
        return `${d.path}: expected=${expStr} actual=${actStr}`;
      })
      .join("; ");
    super(
      params.message ??
        `Cassette strict drift in "${params.cassetteName}" at seq=${params.seq}: ${summary}`
    );
    this.name = "CassetteDriftError";
    this.cassetteName = params.cassetteName;
    this.seq = params.seq;
    this.diffs = params.diffs;
  }
}

export class InvalidCassetteError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InvalidCassetteError";
  }
}

export class CassetteConcurrentWriteError extends Error {
  readonly cassetteName: string;
  readonly cassettePath: string;

  constructor(cassetteName: string, cassettePath: string, message?: string) {
    super(
      message ??
        `Concurrent write detected for cassette "${scrubText(cassetteName)}" at "${scrubText(cassettePath)}". Re-run with onConcurrentWrite: "merge" or "overwrite" if shared-cassette recording is intentional.`
    );
    this.name = "CassetteConcurrentWriteError";
    this.cassetteName = cassetteName;
    this.cassettePath = cassettePath;
  }
}

export class CassetteScrubCollisionError extends Error {
  readonly cassetteName: string;
  readonly event: ScrubCollisionEvent;

  constructor(cassetteName: string, event: ScrubCollisionEvent) {
    super(
      `Cassette scrub collision in "${scrubText(cassetteName)}" at seq=${event.seq} (matches earlier seq=${event.firstSeq}): distinct pre-scrub requests collapsed to identical post-scrub fingerprint=${event.fingerprint} for ${event.kind} (${event.provider}) target "${scrubText(event.target)}"`
    );
    this.name = "CassetteScrubCollisionError";
    this.cassetteName = cassetteName;
    this.event = event;
  }
}

const WINDOWS_RESERVED_NAME_RE = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i;
const CASSETTE_NAME_MAX_LEN = 100;

function trimDashesAndDots(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && (value[start] === "-" || value[start] === ".")) start += 1;
  while (end > start && (value[end - 1] === "-" || value[end - 1] === ".")) end -= 1;
  return value.slice(start, end);
}

export function sanitizeCassetteName(name: string): string {
  let hasNonAscii = false;
  for (let i = 0; i < name.length; i += 1) {
    if (name.charCodeAt(i) > 127) {
      hasNonAscii = true;
      break;
    }
  }
  const cleaned = trimDashesAndDots(
    name
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9._-]+/g, "-")
  );
  let base = cleaned || "default";
  const isReserved = WINDOWS_RESERVED_NAME_RE.test(base);
  if (isReserved) {
    base = `cassette-${base}`;
  }
  if (hasNonAscii || isReserved || base.length > CASSETTE_NAME_MAX_LEN) {
    const digest = createHash("sha256").update(name, "utf8").digest("hex").slice(0, 8);
    let prefix = base.slice(0, CASSETTE_NAME_MAX_LEN - 9);
    while (prefix.length > 0 && (prefix.endsWith("-") || prefix.endsWith("."))) {
      prefix = prefix.slice(0, -1);
    }
    if (!prefix) prefix = "default";
    return `${prefix}-${digest}`;
  }
  return base;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function sanitizeDiffValue(value: unknown, ancestors: Map<object, number>): unknown {
  if (typeof value !== "object" || value === null) return value;
  if (ancestors.has(value)) return "[CIRCULAR]";
  if (value instanceof Date) return value;
  ancestors.set(value, ancestors.size);
  try {
    if (Array.isArray(value)) {
      return value.map((item) => sanitizeDiffValue(item, ancestors));
    }
    if (isPlainObject(value)) {
      const out: Record<string, unknown> = {};
      for (const key of Object.keys(value)) {
        Object.defineProperty(out, key, {
          value: sanitizeDiffValue(value[key], ancestors),
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
      return out;
    }
    return value;
  } finally {
    ancestors.delete(value);
  }
}

export function diffValues(
  expected: unknown,
  actual: unknown,
  path = ""
): DriftDiffItem[] {
  return compareDiffValues(expected, actual, path, new Map(), new Map(), 0);
}

function compareDiffValues(
  expected: unknown,
  actual: unknown,
  path: string,
  expectedAncestors: Map<object, number>,
  actualAncestors: Map<object, number>,
  depth: number
): DriftDiffItem[] {
  const expDepth = typeof expected === "object" && expected !== null ? expectedAncestors.get(expected) : undefined;
  const actDepth = typeof actual === "object" && actual !== null ? actualAncestors.get(actual) : undefined;
  if (expDepth !== undefined || actDepth !== undefined) {
    if (expDepth !== undefined && actDepth !== undefined && expDepth === actDepth) {
      return [];
    }
    const safeExp = expDepth !== undefined ? "[CIRCULAR]" : sanitizeDiffValue(expected, expectedAncestors);
    const safeAct = actDepth !== undefined ? "[CIRCULAR]" : sanitizeDiffValue(actual, actualAncestors);
    return [{ path: path || "<root>", expected: safeExp, actual: safeAct }];
  }

  if (Array.isArray(expected) && Array.isArray(actual)) {
    expectedAncestors.set(expected, depth);
    actualAncestors.set(actual, depth);
    try {
      const diffs: DriftDiffItem[] = [];
      const maxLen = Math.max(expected.length, actual.length);
      if (expected.length !== actual.length) {
        diffs.push({
          path: `${path}.length`,
          expected: expected.length,
          actual: actual.length,
        });
      }
      for (let i = 0; i < maxLen; i += 1) {
        if (i >= expected.length) {
          diffs.push({
            path: `${path}[${i}]`,
            expected: undefined,
            actual: sanitizeDiffValue(actual[i], actualAncestors),
          });
        } else if (i >= actual.length) {
          diffs.push({
            path: `${path}[${i}]`,
            expected: sanitizeDiffValue(expected[i], expectedAncestors),
            actual: undefined,
          });
        } else {
          diffs.push(...compareDiffValues(expected[i], actual[i], `${path}[${i}]`, expectedAncestors, actualAncestors, depth + 1));
        }
      }
      return diffs;
    } finally {
      expectedAncestors.delete(expected);
      actualAncestors.delete(actual);
    }
  }

  if (isPlainObject(expected) && isPlainObject(actual)) {
    expectedAncestors.set(expected, depth);
    actualAncestors.set(actual, depth);
    try {
      const diffs: DriftDiffItem[] = [];
      const keys = Array.from(
        new Set([...Object.keys(expected), ...Object.keys(actual)])
      ).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      for (const key of keys) {
        const nextPath = path ? `${path}.${key}` : key;
        const expHas = Object.prototype.hasOwnProperty.call(expected, key) && expected[key] !== undefined && typeof expected[key] !== "function" && typeof expected[key] !== "symbol";
        const actHas = Object.prototype.hasOwnProperty.call(actual, key) && actual[key] !== undefined && typeof actual[key] !== "function" && typeof actual[key] !== "symbol";
        if (!expHas && !actHas) continue;
        if (!expHas) {
          diffs.push({ path: nextPath, expected: undefined, actual: sanitizeDiffValue(actual[key], actualAncestors) });
        } else if (!actHas) {
          diffs.push({ path: nextPath, expected: sanitizeDiffValue(expected[key], expectedAncestors), actual: undefined });
        } else {
          diffs.push(...compareDiffValues(expected[key], actual[key], nextPath, expectedAncestors, actualAncestors, depth + 1));
        }
      }
      return diffs;
    } finally {
      expectedAncestors.delete(expected);
      actualAncestors.delete(actual);
    }
  }

  try {
    if (canonicalJson(expected) === canonicalJson(actual)) return [];
  } catch {
    // Non-JSON values still deserve a diff when equality cannot be established.
  }

  return [{
    path: path || "<root>",
    expected: sanitizeDiffValue(expected, expectedAncestors),
    actual: sanitizeDiffValue(actual, actualAncestors),
  }];
}

export class VCREngine implements VCRController {
  readonly name: string;
  readonly mode: VCRMode;
  readonly cassettePath: string;
  private readonly profile: VCRProfile;
  private readonly scrubEnabled: boolean;
  private readonly saveOnError: boolean;
  private readonly allowFallbackMatch: boolean;
  private readonly onScrubCollision: "warn" | "error" | "ignore";
  private readonly onConcurrentWrite: ConcurrentWritePolicy;
  private readonly verifyIntegrity: VerifyIntegrityMode;
  private readonly hasExplicitAllowlist: boolean;
  private semanticHeaderAllowlist: string[];
  private readonly requestNormalizers: readonly RequestNormalizer[];
  private readonly faultEngine: FaultEngine;
  private readonly sdkVersion: string;
  private readonly metadata?: Record<string, unknown>;

  private fileExistedOnLoad = false;
  private hadExistingFileOnDisk = false;
  private loadedDiskDigest: string | null = null;
  private loadedCassette: CassetteV1 | null = null;
  private recorded: CassetteInteractionV1[] = [];
  private captured: CassetteInteractionV1[] = [];
  private savedCapturedCount = 0;
  private savedRedactedCount = 0;
  private consumedIndices = new Set<number>();
  private firstStrictDrift: CassetteDriftError | null = null;
  private cursor = 0;
  private unorderedGroupActive = false;
  private activeUnorderedGroup: {
    start: number;
    end: number;
    expectedSize: number | undefined;
    consumed: number;
    maxIndex: number;
  } | null = null;
  private dirty = false;
  private totalRedactedCount = 0;
  private rulesApplied: string[] = [];
  /** Ephemeral in-RAM map (never persisted): post-scrub fingerprint -> first recorded pre-scrub normalized envelope digest + seq. */
  private recordedRawByFingerprint = new Map<
    string,
    { seq: number; rawEnvelopeHashes: Set<string> }
  >();
  private scrubCollisions: ScrubCollisionEvent[] = [];
  private fallbackMatches: FallbackMatchEvent[] = [];

  constructor(options: VCREngineOptions) {
    this.name = options.name;
    this.mode = options.mode ?? "replay";
    const profile = options.profile ?? "standard";
    if (profile !== "standard" && profile !== "strict") {
      throw new RangeError(
        `Invalid VCR profile: ${String(profile)} (expected "standard" or "strict")`
      );
    }
    this.profile = profile;
    this.scrubEnabled = options.scrub ?? true;
    this.saveOnError = options.saveOnError ?? false;
    this.allowFallbackMatch = options.allowFallbackMatch ?? false;
    const onScrubCollision =
      options.onScrubCollision ?? (profile === "strict" ? "error" : "warn");
    if (
      onScrubCollision !== "warn" &&
      onScrubCollision !== "error" &&
      onScrubCollision !== "ignore"
    ) {
      throw new RangeError(
        `Invalid onScrubCollision policy: ${String(onScrubCollision)} (expected "warn", "error", or "ignore")`
      );
    }
    this.onScrubCollision = onScrubCollision;
    const onConcurrentWrite = options.onConcurrentWrite ?? "error";
    if (
      onConcurrentWrite !== "error" &&
      onConcurrentWrite !== "merge" &&
      onConcurrentWrite !== "overwrite"
    ) {
      throw new RangeError(
        `Invalid onConcurrentWrite policy: ${String(onConcurrentWrite)} (expected "error", "merge", or "overwrite")`
      );
    }
    this.onConcurrentWrite = onConcurrentWrite;
    const verifyIntegrity =
      options.verifyIntegrity ??
      (profile === "strict" ? "strict" : "if-present");
    if (
      verifyIntegrity !== "if-present" &&
      verifyIntegrity !== "strict" &&
      verifyIntegrity !== "off"
    ) {
      throw new RangeError(
        `Invalid verifyIntegrity mode: ${String(verifyIntegrity)} (expected "if-present", "strict", or "off")`
      );
    }
    this.verifyIntegrity = verifyIntegrity;
    this.hasExplicitAllowlist = options.semanticHeaderAllowlist !== undefined;
    this.semanticHeaderAllowlist = normalizeSemanticHeaderAllowlist(
      options.semanticHeaderAllowlist
    );
    this.requestNormalizers = options.requestNormalizers
      ? [...options.requestNormalizers]
      : [];
    this.faultEngine = new FaultEngine(
      options.faults ?? [],
      options.faultSeed ?? DEFAULT_FAULT_SEED,
      options.maxTotalDelayMs
    );
    this.sdkVersion = options.sdkVersion ?? EVALVCR_VERSION;
    this.metadata = options.metadata;

    const cassetteDir = options.cassetteDir ?? ".evalvcr/cassettes";
    if (cassetteDir.includes("\0")) {
      throw new Error("Cassette directory must not contain null bytes");
    }
    if (options.cassettePath !== undefined && options.cassettePath.includes("\0")) {
      throw new Error("Cassette path must not contain null bytes");
    }
    this.cassettePath =
      options.cassettePath ??
      join(cassetteDir, `${sanitizeCassetteName(options.name)}.evalvcr.json`);

    this.loadFromDisk();
  }

  getProfile(): VCRProfile {
    return this.profile;
  }

  private fingerprintOptions(): FingerprintOptions | undefined {
    return this.semanticHeaderAllowlist.length > 0
      ? { semanticHeaderAllowlist: this.semanticHeaderAllowlist }
      : undefined;
  }

  private static computeRawBytesDigest(bytes: Uint8Array): string {
    return createHash("sha256").update(bytes).digest("hex");
  }

  private static attachCassetteIntegrity(baseCassette: CassetteV1): CassetteV1 {
    let digestSource: CassetteV1 = baseCassette;
    try {
      digestSource = JSON.parse(JSON.stringify(baseCassette)) as CassetteV1;
    } catch {
      digestSource = baseCassette;
    }
    return {
      ...baseCassette,
      integrity: {
        algorithm: "sha256",
        digest: computeCassetteIntegrityDigest(digestSource),
      },
    };
  }

  private readRawFileFromDisk(): { bytes: Buffer; digest: string } | null {
    if (!existsSync(this.cassettePath)) {
      return null;
    }
    const bytes = readFileSync(this.cassettePath);
    return { bytes, digest: VCREngine.computeRawBytesDigest(bytes) };
  }

  private parseAndVerifyCassetteBytes(
    rawBytes: Uint8Array,
    checkIntegrity: boolean
  ): CassetteV1 {
    const rawText = new TextDecoder("utf-8", { fatal: true })
      .decode(rawBytes)
      .replace(/^\uFEFF/, "");
    const parsed: unknown = JSON.parse(rawText);
    const validated = validateCassetteV1(parsed);
    if (!validated.valid) {
      throw new InvalidCassetteError(
        `Invalid cassette file "${scrubText(this.cassettePath)}": ${validated.errors.join("; ")}`
      );
    }

    if (checkIntegrity && this.verifyIntegrity !== "off") {
      const rawIntegrity = (parsed as Record<string, unknown>).integrity;
      if (rawIntegrity !== undefined) {
        const intObj =
          typeof rawIntegrity === "object" &&
          rawIntegrity !== null &&
          !Array.isArray(rawIntegrity)
            ? (rawIntegrity as Record<string, unknown>)
            : null;
        const alg = intObj?.algorithm;
        const digest = intObj?.digest;
        if (
          !intObj ||
          alg !== "sha256" ||
          typeof digest !== "string" ||
          !/^[0-9a-f]{64}$/.test(digest)
        ) {
          throw new InvalidCassetteError(
            `Invalid cassette file "${scrubText(this.cassettePath)}": integrity must be an object with algorithm "sha256" and 64-char hex digest`
          );
        }
        const expectedDigest = computeCassetteIntegrityDigest(validated.data);
        if (digest !== expectedDigest) {
          throw new InvalidCassetteError(
            `Invalid cassette file "${scrubText(this.cassettePath)}": Cassette integrity digest mismatch (cassette content may have been tampered)`
          );
        }
      } else if (this.verifyIntegrity === "strict") {
        throw new InvalidCassetteError(
          `Invalid cassette file "${scrubText(this.cassettePath)}": Cassette missing required integrity.digest in strict verification mode`
        );
      }
    }

    return validated.data;
  }

  private loadFromDisk(): void {
    const disk = this.readRawFileFromDisk();
    if (!disk) {
      this.fileExistedOnLoad = false;
      this.loadedDiskDigest = null;
      this.recorded = [];
      return;
    }

    if (this.mode === "record") {
      // record mode overwrites existing cassette cleanly, but only after a successful run
      this.fileExistedOnLoad = false;
      this.hadExistingFileOnDisk = true;
      this.loadedDiskDigest = disk.digest;
      this.recorded = [];
      return;
    }

    const validatedData = this.parseAndVerifyCassetteBytes(disk.bytes, true);

    const rawMatchingAllowlist = validatedData.matching?.semanticHeaderAllowlist;
    if (rawMatchingAllowlist !== undefined) {
      let loadedAllowlist: string[];
      try {
        loadedAllowlist = normalizeSemanticHeaderAllowlist(rawMatchingAllowlist);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        throw new InvalidCassetteError(
          `Invalid cassette file "${scrubText(this.cassettePath)}": ${scrubText(msg)}`
        );
      }
      if (!this.hasExplicitAllowlist && loadedAllowlist.length > 0) {
        this.semanticHeaderAllowlist = loadedAllowlist;
      }
    }

    this.fileExistedOnLoad = true;
    this.loadedDiskDigest = disk.digest;
    this.loadedCassette = validatedData;
    this.recorded = validatedData.interactions;
  }

  private isRecordingEffectiveMode(): boolean {
    if (this.mode === "record") {
      return true;
    }
    if (this.mode === "auto" && !this.fileExistedOnLoad) {
      return true;
    }
    return false;
  }

  private normalizeRequestForMatching(
    kind: InteractionKind,
    provider: string,
    request: CassetteInteractionRequestV1
  ): CassetteInteractionRequestV1 {
    if (this.requestNormalizers.length === 0) {
      return request;
    }
    const normalized = applyRequestNormalizers(request, this.requestNormalizers, {
      kind,
      provider,
    });
    return this.scrubEnabled ? scrubValue(normalized) : normalized;
  }

  private recordedComparison(recordedItem: CassetteInteractionV1): {
    request: CassetteInteractionRequestV1;
    fingerprint: string;
  } {
    if (this.requestNormalizers.length === 0) {
      return {
        request: recordedItem.request,
        fingerprint: recordedItem.fingerprint,
      };
    }
    const baseReq = this.scrubEnabled
      ? scrubValue(recordedItem.request)
      : recordedItem.request;
    const normalized = this.normalizeRequestForMatching(
      recordedItem.kind,
      recordedItem.provider,
      baseReq
    );
    return {
      request: normalized,
      fingerprint: computeFingerprintFromScrubbed(
        recordedItem.kind,
        recordedItem.provider,
        normalized,
        this.fingerprintOptions()
      ),
    };
  }

  private async evaluateReplayFault(params: {
    slotIndex: number;
    kind: InteractionKind;
    provider: string;
    request: CassetteInteractionRequestV1;
    recorded: CassetteInteractionV1;
    strict: boolean;
  }): Promise<CassetteInteractionV1 | null> {
    const fault = this.faultEngine.evaluate({
      slotIndex: params.slotIndex,
      kind: params.kind,
      provider: params.provider,
      request: params.request,
      recorded: params.recorded,
    });
    if (!fault) {
      return null;
    }
    const originatingGroup = this.activeUnorderedGroup;
    const releaseGroupSlotIfNonConsuming = (): void => {
      if (!originatingGroup || fault.consumeInteraction) {
        return;
      }
      if (this.consumedIndices.delete(params.slotIndex)) {
        originatingGroup.consumed = Math.max(0, originatingGroup.consumed - 1);
        let maxIdx = originatingGroup.start - 1;
        for (let i = originatingGroup.start; i < originatingGroup.end; i += 1) {
          if (this.consumedIndices.has(i)) {
            maxIdx = i;
          }
        }
        originatingGroup.maxIndex = maxIdx;
      }
    };
    if (fault.consumeInteraction) {
      if (params.strict && !originatingGroup) {
        this.cursor += 1;
      }
      this.consumedIndices.add(params.slotIndex);
    } else {
      // Release the unordered-group reservation synchronously against its
      // originating group before awaiting any timeout delay so an early group
      // exit or replacement group cannot retain or corrupt group counts.
      releaseGroupSlotIfNonConsuming();
    }
    if (fault.action.type === "timeout") {
      const requestedDelayMs = fault.action.delayMs ?? 0;
      const delayMs = this.faultEngine.consumeDelayBudget(requestedDelayMs);
      if (delayMs > 0) {
        await new Promise<void>((resolve) => setTimeout(resolve, delayMs));
      }
      throw createFaultError({ event: fault.event, action: fault.action });
    }
    if (!fault.syntheticInteraction) {
      throw new Error(`Fault rule "${fault.event.ruleId}" produced no synthetic interaction`);
    }
    return fault.syntheticInteraction;
  }

  private static clonePreservingTypes<T>(
    val: T,
    ancestors = new WeakMap<object, unknown>(),
    depth = 0
  ): T {
    if (val === null || val === undefined || typeof val !== "object") {
      return val;
    }
    if (depth >= 64) {
      return val;
    }
    const obj = val as object;
    const seen = ancestors.get(obj);
    if (seen !== undefined) {
      return seen as T;
    }
    if (typeof Buffer !== "undefined" && Buffer.isBuffer(obj)) {
      return Buffer.from(obj) as unknown as T;
    }
    if (ArrayBuffer.isView(obj)) {
      const view = obj as ArrayBufferView;
      const copyBuf = new Uint8Array(view.byteLength);
      copyBuf.set(new Uint8Array(view.buffer, view.byteOffset, view.byteLength));
      return copyBuf as unknown as T;
    }
    if (obj instanceof Date) {
      return new Date(obj.getTime()) as unknown as T;
    }
    if (obj instanceof URL) {
      return new URL(obj.toString()) as unknown as T;
    }
    if (obj instanceof Set) {
      const outSet = new Set<unknown>();
      ancestors.set(obj, outSet);
      for (const item of obj) {
        outSet.add(VCREngine.clonePreservingTypes(item, ancestors, depth + 1));
      }
      return outSet as unknown as T;
    }
    if (obj instanceof Map) {
      const outMap = new Map<unknown, unknown>();
      ancestors.set(obj, outMap);
      for (const [k, v] of obj.entries()) {
        outMap.set(
          VCREngine.clonePreservingTypes(k, ancestors, depth + 1),
          VCREngine.clonePreservingTypes(v, ancestors, depth + 1)
        );
      }
      return outMap as unknown as T;
    }
    if (Array.isArray(obj)) {
      const outArr: unknown[] = [];
      ancestors.set(obj, outArr);
      for (const item of obj) {
        outArr.push(VCREngine.clonePreservingTypes(item, ancestors, depth + 1));
      }
      return outArr as unknown as T;
    }
    const proto = Object.getPrototypeOf(obj);
    if (proto === Object.prototype || proto === null) {
      const outObj: Record<string, unknown> = proto === null ? Object.create(null) : {};
      ancestors.set(obj, outObj);
      for (const key of Object.keys(obj)) {
        const clonedVal = VCREngine.clonePreservingTypes(
          (obj as Record<string, unknown>)[key],
          ancestors,
          depth + 1
        );
        if (key === "__proto__") {
          Object.defineProperty(outObj, key, {
            value: clonedVal,
            enumerable: true,
            writable: true,
            configurable: true,
          });
        } else {
          outObj[key] = clonedVal;
        }
      }
      return outObj as unknown as T;
    }
    try {
      return structuredClone(val);
    } catch {
      return val;
    }
  }

  private static snapshotRequestPreservingTypes<T>(val: T): T {
    try {
      return VCREngine.clonePreservingTypes(val);
    } catch {
      try {
        return structuredClone(val);
      } catch {
        try {
          return JSON.parse(JSON.stringify(val)) as T;
        } catch {
          return val;
        }
      }
    }
  }

  private static normalizePreScrubValue(
    value: unknown,
    ancestors = new Set<object>(),
    depth = 0
  ): unknown {
    if (value === null || value === undefined || typeof value !== "object") {
      return value;
    }
    if (value instanceof URL) {
      return value.toString();
    }
    if (value instanceof Date) {
      return value;
    }
    if (ArrayBuffer.isView(value)) {
      const view = value as ArrayBufferView;
      const u8 = new Uint8Array(view.buffer, view.byteOffset, view.byteLength);
      return Buffer.from(u8).toString("base64");
    }
    if (value instanceof Error) {
      return { name: value.name, message: value.message };
    }
    if (depth >= 64) {
      return `[MAX_DEPTH:${createHash("sha256").update(canonicalJson(value), "utf8").digest("hex")}]`;
    }
    if (ancestors.has(value)) {
      return "[CIRCULAR]";
    }
    ancestors.add(value);
    try {
      if (value instanceof Map) {
        return Array.from(value.entries()).map(([k, v]) => [
          VCREngine.normalizePreScrubValue(k, ancestors, depth + 1),
          VCREngine.normalizePreScrubValue(v, ancestors, depth + 1),
        ]);
      }
      if (value instanceof Set) {
        return Array.from(value).map((item) =>
          VCREngine.normalizePreScrubValue(item, ancestors, depth + 1)
        );
      }
      if (Array.isArray(value)) {
        return value.map((item) =>
          VCREngine.normalizePreScrubValue(item, ancestors, depth + 1)
        );
      }
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        const normalizedVal = VCREngine.normalizePreScrubValue(v, ancestors, depth + 1);
        if (k === "__proto__") {
          Object.defineProperty(out, k, {
            value: normalizedVal,
            enumerable: true,
            writable: true,
            configurable: true,
          });
        } else {
          out[k] = normalizedVal;
        }
      }
      return out;
    } finally {
      ancestors.delete(value);
    }
  }

  private computePreScrubNormalizedDigest(
    kind: InteractionKind,
    provider: string,
    rawRequest: CassetteInteractionRequestV1
  ): string {
    const normalizedPreScrub =
      this.requestNormalizers.length > 0
        ? applyRequestNormalizers(rawRequest, this.requestNormalizers, {
            kind,
            provider,
          })
        : rawRequest;
    const rawEnvelope = buildFingerprintEnvelopeFromScrubbed(
      kind,
      provider,
      VCREngine.normalizePreScrubValue(
        normalizedPreScrub
      ) as CassetteInteractionRequestV1,
      this.fingerprintOptions()
    );
    return createHash("sha256")
      .update(canonicalJson(rawEnvelope), "utf8")
      .digest("hex");
  }

  private checkRecordScrubCollision(params: {
    slotIndex: number;
    kind: InteractionKind;
    provider: string;
    rawRequest: CassetteInteractionRequestV1;
    effectiveReq: CassetteInteractionRequestV1;
    fingerprint: string;
    scrubbedFields: string[];
  }): void {
    if (!this.scrubEnabled) {
      return;
    }
    const rawEnvelopeHash = this.computePreScrubNormalizedDigest(
      params.kind,
      params.provider,
      params.rawRequest
    );
    const prev = this.recordedRawByFingerprint.get(params.fingerprint);
    if (!prev) {
      this.recordedRawByFingerprint.set(params.fingerprint, {
        seq: params.slotIndex,
        rawEnvelopeHashes: new Set([rawEnvelopeHash]),
      });
      return;
    }
    if (prev.rawEnvelopeHashes.has(rawEnvelopeHash)) {
      // Identical pre-scrub (post-normalizer) request: legitimate retry/polling or intentional opt-in normalizer collapse.
      return;
    }
    const event: ScrubCollisionEvent = {
      seq: params.slotIndex,
      firstSeq: prev.seq,
      kind: params.kind,
      provider: params.provider,
      target: scrubText(String(params.effectiveReq.target)),
      fingerprint: params.fingerprint,
      scrubbedFields: [...params.scrubbedFields],
    };
    this.scrubCollisions.push(event);
    if (this.onScrubCollision === "error") {
      throw new CassetteScrubCollisionError(this.name, event);
    }
    prev.rawEnvelopeHashes.add(rawEnvelopeHash);
    if (this.onScrubCollision === "warn") {
      console.warn(
        `[evalvcr] Warning: record-time scrub collision in "${scrubText(this.name)}" at seq=${event.seq} (matches seq=${event.firstSeq}, fingerprint=${event.fingerprint.slice(0, 12)}...). Distinct pre-scrub requests collapsed after redaction; replay cannot distinguish them under zero-secret Cassette v1.`
      );
    }
  }

  isRecordingMode(): boolean {
    return this.isRecordingEffectiveMode();
  }

  async withUnorderedGroup<T>(
    fn: () => Promise<T> | T,
    options?: { size?: number }
  ): Promise<T> {
    if (this.unorderedGroupActive) {
      throw new Error("Nested withUnorderedGroup() calls are not supported");
    }
    const expectedSize = options?.size;
    if (
      expectedSize !== undefined &&
      (typeof expectedSize !== "number" ||
        !Number.isInteger(expectedSize) ||
        expectedSize < 0)
    ) {
      throw new RangeError(
        `Invalid withUnorderedGroup size: ${String(expectedSize)} (expected a non-negative integer)`
      );
    }
    if (this.mode !== "strict") {
      this.unorderedGroupActive = true;
      try {
        return await fn();
      } finally {
        this.unorderedGroupActive = false;
      }
    }

    const groupStart = this.cursor;
    const groupEnd =
      expectedSize !== undefined
        ? Math.min(this.recorded.length, groupStart + expectedSize)
        : this.recorded.length;
    const group = {
      start: groupStart,
      end: groupEnd,
      expectedSize,
      consumed: 0,
      maxIndex: groupStart - 1,
    };

    this.unorderedGroupActive = true;
    this.activeUnorderedGroup = group;
    let result!: T;
    let bodySucceeded = false;
    try {
      result = await fn();
      bodySucceeded = true;
    } finally {
      this.activeUnorderedGroup = null;
      this.unorderedGroupActive = false;
      if (!bodySucceeded && group.consumed > 0) {
        let contiguous = groupStart;
        while (
          contiguous < groupEnd &&
          this.consumedIndices.has(contiguous)
        ) {
          contiguous += 1;
        }
        this.cursor = contiguous;
        const partialNonContiguous =
          group.maxIndex >= contiguous ||
          contiguous - groupStart !== group.consumed ||
          (expectedSize !== undefined && group.consumed > expectedSize);
        if (partialNonContiguous && !this.firstStrictDrift) {
          this.firstStrictDrift = new CassetteDriftError({
            cassetteName: this.name,
            seq: groupStart,
            diffs: [
              {
                path: `unorderedGroup[${groupStart}].partial`,
                expected: groupStart + group.consumed - 1,
                actual: group.maxIndex,
              },
            ],
            message: `Cassette strict drift in "${this.name}" at seq=${groupStart}: unordered group failed after non-contiguous consumption (consumed=${group.consumed}, maxIndex=${group.maxIndex})`,
          });
        }
      }
    }

    const missingIndices: number[] = [];
    const contiguousEnd = groupStart + group.consumed;
    for (let k = groupStart; k < contiguousEnd; k += 1) {
      if (!this.consumedIndices.has(k)) {
        missingIndices.push(k);
      }
    }

    const sizeMismatch =
      expectedSize !== undefined && group.consumed !== expectedSize;
    const nonContiguous =
      missingIndices.length > 0 ||
      (group.consumed > 0 && group.maxIndex !== contiguousEnd - 1);

    if (sizeMismatch || nonContiguous) {
      const diffs: DriftDiffItem[] = [];
      if (sizeMismatch) {
        diffs.push({
          path: `unorderedGroup[${groupStart}].size`,
          expected: expectedSize,
          actual: group.consumed,
        });
      }
      const scanEnd = Math.min(
        this.recorded.length,
        Math.max(
          group.maxIndex + 1,
          expectedSize !== undefined ? groupStart + expectedSize : contiguousEnd
        )
      );
      for (let k = groupStart; k < scanEnd; k += 1) {
        if (!this.consumedIndices.has(k)) {
          diffs.push({
            path: `interactions[${k}]`,
            expected: {
              kind: this.recorded[k].kind,
              provider: this.recorded[k].provider,
              target: this.recorded[k].request.target,
            },
            actual: undefined,
          });
        }
      }
      const detail = sizeMismatch
        ? `expected ${expectedSize} interaction(s) in unordered group, consumed ${group.consumed}`
        : `unordered group consumed non-contiguous indices (start=${groupStart}, consumed=${group.consumed}, maxIndex=${group.maxIndex})`;
      const driftErr = new CassetteDriftError({
        cassetteName: this.name,
        seq: groupStart,
        diffs,
        message: `Cassette strict drift in "${this.name}" at seq=${groupStart}: ${detail}`,
      });
      if (!this.firstStrictDrift) {
        this.firstStrictDrift = driftErr;
      }
      throw driftErr;
    }

    this.cursor = groupStart + group.consumed;
    return result;
  }

  private prepareInteractionRequest(
    input: Omit<VCRInteractionInput, "execute">,
    isRecording: boolean
  ): {
    rawReqSnapshot: CassetteInteractionRequestV1;
    scrubbedReq: {
      value: CassetteInteractionRequestV1;
      redactedCount: number;
      rulesApplied: string[];
      scrubbedFields: string[];
    };
    effectiveReq: CassetteInteractionRequestV1;
    fpOpts: FingerprintOptions | undefined;
    fingerprint: string;
  } {
    const rawReqSnapshot = isRecording
      ? VCREngine.snapshotRequestPreservingTypes(input.request)
      : input.request;
    const scrubbedReq = this.scrubEnabled
      ? scrubValueDetailed(rawReqSnapshot, "request")
      : {
          value: rawReqSnapshot,
          redactedCount: 0,
          rulesApplied: [] as string[],
          scrubbedFields: [] as string[],
        };
    const effectiveReq = this.normalizeRequestForMatching(
      input.kind,
      input.provider,
      scrubbedReq.value
    );
    const fpOpts = this.fingerprintOptions();
    const fingerprint =
      this.requestNormalizers.length > 0
        ? computeFingerprintFromScrubbed(
            input.kind,
            input.provider,
            effectiveReq,
            fpOpts
          )
        : this.scrubEnabled
          ? computeFingerprintFromScrubbed(
              input.kind,
              input.provider,
              scrubbedReq.value,
              fpOpts
            )
          : computeFingerprint(input.kind, input.provider, input.request, fpOpts);
    return {
      rawReqSnapshot,
      scrubbedReq,
      effectiveReq,
      fpOpts,
      fingerprint,
    };
  }

  private createRecordSlotHandle(
    input: Omit<VCRInteractionInput, "execute">,
    prepared: {
      rawReqSnapshot: CassetteInteractionRequestV1;
      scrubbedReq: {
        value: CassetteInteractionRequestV1;
        redactedCount: number;
        rulesApplied: string[];
        scrubbedFields: string[];
      };
      effectiveReq: CassetteInteractionRequestV1;
      fingerprint: string;
    }
  ): VCRStreamRecordHandle {
    const start = performance.now();
    const slotIndex = this.captured.length;
    this.captured.push(undefined as unknown as CassetteInteractionV1);
    let settled = false;

    return {
      commit: (result): CassetteInteractionV1 => {
        if (settled) {
          throw new Error(
            `VCR recording handle for slot ${slotIndex} has already been settled`
          );
        }
        settled = true;
        const durationMs = Math.max(
          0,
          Math.round((performance.now() - start) * 100) / 100
        );

        this.checkRecordScrubCollision({
          slotIndex,
          kind: input.kind,
          provider: input.provider,
          rawRequest: prepared.rawReqSnapshot,
          effectiveReq: prepared.effectiveReq,
          fingerprint: prepared.fingerprint,
          scrubbedFields: prepared.scrubbedReq.scrubbedFields,
        });

        const scrubbedResp = this.scrubEnabled
          ? scrubValueDetailed(result.response, "response")
          : {
              value: result.response,
              redactedCount: 0,
              rulesApplied: [] as string[],
              scrubbedFields: [] as string[],
            };

        this.totalRedactedCount +=
          prepared.scrubbedReq.redactedCount + scrubbedResp.redactedCount;
        for (const r of [
          ...prepared.scrubbedReq.rulesApplied,
          ...scrubbedResp.rulesApplied,
        ]) {
          if (!this.rulesApplied.includes(r)) {
            this.rulesApplied.push(r);
          }
        }

        const scrubbedFields = Array.from(
          new Set([
            ...prepared.scrubbedReq.scrubbedFields,
            ...scrubbedResp.scrubbedFields,
          ])
        );

        const interaction: CassetteInteractionV1 = {
          seq: slotIndex,
          kind: input.kind,
          provider: input.provider,
          fingerprint: prepared.fingerprint,
          timestamp: new Date().toISOString(),
          durationMs,
          request: prepared.effectiveReq,
          response: scrubbedResp.value,
          ...(result.usage !== undefined ? { usage: result.usage } : {}),
          ...(scrubbedFields.length > 0 ? { scrubbedFields } : {}),
        };

        this.captured[slotIndex] = interaction;
        this.dirty = true;
        return interaction;
      },
      abort: (): void => {
        settled = true;
      },
    };
  }

  beginRecordInteraction(
    input: Omit<VCRInteractionInput, "execute">
  ): VCRStreamRecordHandle {
    if (!this.isRecordingEffectiveMode()) {
      throw new Error(
        `beginRecordInteraction() is only available in recording mode (current mode: "${this.mode}")`
      );
    }
    const prepared = this.prepareInteractionRequest(input, true);
    return this.createRecordSlotHandle(input, prepared);
  }

  async interact(input: VCRInteractionInput): Promise<CassetteInteractionV1> {
    const isRecording = this.isRecordingEffectiveMode();
    const prepared = this.prepareInteractionRequest(input, isRecording);
    const { effectiveReq, fpOpts, fingerprint } = prepared;

    if (isRecording) {
      const handle = this.createRecordSlotHandle(input, prepared);
      let result: Awaited<ReturnType<VCRInteractionInput["execute"]>>;
      try {
        result = await input.execute();
      } catch (err) {
        // Leave the reserved undefined tombstone so concurrent captures keep their slots.
        handle.abort();
        throw err;
      }
      return handle.commit(result);
    }

    if (!this.fileExistedOnLoad) {
      throw new CassetteMissError({
        cassetteName: this.name,
        kind: input.kind,
        provider: input.provider,
        target: effectiveReq.target,
        fingerprint,
        message: `Cassette file not found on disk: ${this.cassettePath}. Use --mode auto or --mode record to create it.`,
      });
    }

    if (this.mode === "strict") {
      const group = this.activeUnorderedGroup;
      if (group !== null) {
        let matchedIndex = -1;
        for (let i = group.start; i < group.end; i += 1) {
          if (
            !this.consumedIndices.has(i) &&
            this.recordedComparison(this.recorded[i]).fingerprint ===
              fingerprint
          ) {
            matchedIndex = i;
            break;
          }
        }

        if (matchedIndex === -1) {
          const actualEnv =
            this.requestNormalizers.length > 0
              ? buildFingerprintEnvelopeFromScrubbed(
                  input.kind,
                  input.provider,
                  effectiveReq,
                  fpOpts
                )
              : buildFingerprintEnvelope(
                  input.kind,
                  input.provider,
                  input.request,
                  fpOpts
                );
          let bestIndex = -1;
          let bestDiffs: DriftDiffItem[] = [];
          for (let i = group.start; i < group.end; i += 1) {
            if (this.consumedIndices.has(i)) continue;
            const item = this.recorded[i];
            const comp = this.recordedComparison(item);
            const itemEnv =
              this.requestNormalizers.length > 0
                ? buildFingerprintEnvelopeFromScrubbed(
                    item.kind,
                    item.provider,
                    comp.request,
                    fpOpts
                  )
                : buildFingerprintEnvelope(
                    item.kind,
                    item.provider,
                    comp.request,
                    fpOpts
                  );
            const diffs = diffValues(itemEnv, actualEnv);
            if (bestIndex === -1 || diffs.length < bestDiffs.length) {
              bestIndex = i;
              bestDiffs = diffs;
            }
          }
          const driftSeq = bestIndex >= 0 ? bestIndex : group.end;
          const diffs: DriftDiffItem[] =
            bestIndex >= 0
              ? bestDiffs.length > 0
                ? bestDiffs
                : [
                    {
                      path: "fingerprint",
                      expected: this.recordedComparison(
                        this.recorded[bestIndex]
                      ).fingerprint,
                      actual: fingerprint,
                    },
                  ]
              : [
                  {
                    path: `interactions[${driftSeq}]`,
                    expected: undefined,
                    actual: actualEnv,
                  },
                ];
          const driftErr = new CassetteDriftError({
            cassetteName: this.name,
            seq: driftSeq,
            diffs,
            ...(bestIndex === -1
              ? {
                  message: `Cassette strict drift in "${this.name}" at seq=${driftSeq}: unexpected interaction outside unordered group window [${group.start}, ${group.end})`,
                }
              : {}),
          });
          if (!this.firstStrictDrift) {
            this.firstStrictDrift = driftErr;
          }
          throw driftErr;
        }

        const recordedItem = this.recorded[matchedIndex];
        this.consumedIndices.add(matchedIndex);
        group.consumed += 1;
        if (matchedIndex > group.maxIndex) {
          group.maxIndex = matchedIndex;
        }

        const faulted = await this.evaluateReplayFault({
          slotIndex: matchedIndex,
          kind: input.kind,
          provider: input.provider,
          request: effectiveReq,
          recorded: recordedItem,
          strict: true,
        });
        if (faulted) {
          return faulted;
        }

        return recordedItem;
      }

      const seq = this.cursor;

      if (seq >= this.recorded.length) {
        this.cursor += 1;
        const driftErr = new CassetteDriftError({
          cassetteName: this.name,
          seq,
          diffs: [
            {
              path: `interactions[${seq}]`,
              expected: undefined,
              actual: buildFingerprintEnvelopeFromScrubbed(
                input.kind,
                input.provider,
                effectiveReq,
                fpOpts
              ),
            },
          ],
          message: `Cassette strict drift in "${this.name}" at seq=${seq}: unexpected interaction beyond ${this.recorded.length} recorded interaction(s)`,
        });
        if (!this.firstStrictDrift) {
          this.firstStrictDrift = driftErr;
        }
        throw driftErr;
      }

      const recordedItem = this.recorded[seq];
      const expectedComp = this.recordedComparison(recordedItem);

      if (expectedComp.fingerprint !== fingerprint) {
        this.cursor += 1;
        const expectedEnv =
          this.requestNormalizers.length > 0
            ? buildFingerprintEnvelopeFromScrubbed(
                recordedItem.kind,
                recordedItem.provider,
                expectedComp.request,
                fpOpts
              )
            : buildFingerprintEnvelope(
                recordedItem.kind,
                recordedItem.provider,
                expectedComp.request,
                fpOpts
              );
        const actualEnv =
          this.requestNormalizers.length > 0
            ? buildFingerprintEnvelopeFromScrubbed(
                input.kind,
                input.provider,
                effectiveReq,
                fpOpts
              )
            : buildFingerprintEnvelope(
                input.kind,
                input.provider,
                input.request,
                fpOpts
              );
        const diffs = diffValues(expectedEnv, actualEnv);
        if (diffs.length === 0) {
          diffs.push({
            path: "fingerprint",
            expected: expectedComp.fingerprint,
            actual: fingerprint,
          });
        }
        const driftErr = new CassetteDriftError({
          cassetteName: this.name,
          seq,
          diffs,
        });
        if (!this.firstStrictDrift) {
          this.firstStrictDrift = driftErr;
        }
        throw driftErr;
      }

      const faulted = await this.evaluateReplayFault({
        slotIndex: seq,
        kind: input.kind,
        provider: input.provider,
        request: effectiveReq,
        recorded: recordedItem,
        strict: true,
      });
      if (faulted) {
        return faulted;
      }

      this.cursor += 1;
      this.consumedIndices.add(seq);
      return recordedItem;
    }

    // replay or auto (when cassette existed on disk): FIFO unconsumed match
    let matchedIndex = -1;
    for (let i = 0; i < this.recorded.length; i += 1) {
      if (
        !this.consumedIndices.has(i) &&
        this.recordedComparison(this.recorded[i]).fingerprint === fingerprint
      ) {
        matchedIndex = i;
        break;
      }
    }

    let usedFallbackMatch = false;
    if (matchedIndex === -1 && this.allowFallbackMatch) {
      const scrubbedTarget = scrubValue(effectiveReq.target);
      for (let i = 0; i < this.recorded.length; i += 1) {
        if (
          !this.consumedIndices.has(i) &&
          this.recorded[i].kind === input.kind &&
          this.recordedComparison(this.recorded[i]).request.target ===
            scrubbedTarget
        ) {
          matchedIndex = i;
          usedFallbackMatch = true;
          break;
        }
      }
    }

    if (matchedIndex === -1) {
      const actualEnv = scrubValue(
        this.scrubEnabled || this.requestNormalizers.length > 0
          ? buildFingerprintEnvelopeFromScrubbed(
              input.kind,
              input.provider,
              effectiveReq,
              fpOpts
            )
          : buildFingerprintEnvelope(
              input.kind,
              input.provider,
              input.request,
              fpOpts
            )
      );
      const unconsumedIndices: number[] = [];
      let hasSameKind = false;
      for (let i = 0; i < this.recorded.length; i += 1) {
        if (this.consumedIndices.has(i)) continue;
        unconsumedIndices.push(i);
        if (this.recorded[i].kind === input.kind) {
          hasSameKind = true;
        }
      }
      const candidatePool = hasSameKind
        ? unconsumedIndices.filter((i) => this.recorded[i].kind === input.kind)
        : unconsumedIndices;

      let bestIndex = -1;
      let bestExpectedEnv: Record<string, unknown> | undefined;
      let bestExact = -1;
      let bestKey = -1;
      let bestProv = -1;
      let bestTarget = -1;
      for (const i of candidatePool) {
        const item = this.recorded[i];
        const comp = this.recordedComparison(item);
        const itemEnv = scrubValue(
          this.requestNormalizers.length > 0
            ? buildFingerprintEnvelopeFromScrubbed(
                item.kind,
                item.provider,
                comp.request,
                fpOpts
              )
            : buildFingerprintEnvelope(
                item.kind,
                item.provider,
                comp.request,
                fpOpts
              )
        );
        const { exactMatches, keyMatches } = fieldOverlapScore(
          itemEnv,
          actualEnv
        );
        const provScore = item.provider === input.provider ? 1 : 0;
        const targetScore = comp.request.target === effectiveReq.target ? 1 : 0;
        const isBetter =
          bestIndex === -1 ||
          provScore > bestProv ||
          (provScore === bestProv &&
            (targetScore > bestTarget ||
              (targetScore === bestTarget &&
                (exactMatches > bestExact ||
                  (exactMatches === bestExact && keyMatches > bestKey)))));
        if (isBetter) {
          bestIndex = i;
          bestExpectedEnv = itemEnv;
          bestExact = exactMatches;
          bestKey = keyMatches;
          bestProv = provScore;
          bestTarget = targetScore;
        }
      }
      const rawDiffs =
        bestIndex >= 0 && bestExpectedEnv !== undefined
          ? diffValues(bestExpectedEnv, actualEnv)
          : [];
      if (bestIndex >= 0 && rawDiffs.length === 0) {
        rawDiffs.push({
          path: "fingerprint",
          expected: this.recordedComparison(this.recorded[bestIndex]).fingerprint,
          actual: fingerprint,
        });
      }
      const diffs: DriftDiffItem[] = rawDiffs.map((d) => ({
        path: d.path,
        expected: scrubValue(d.expected),
        actual: scrubValue(d.actual),
      }));
      throw new CassetteMissError({
        cassetteName: this.name,
        kind: input.kind,
        provider: input.provider,
        target: scrubText(String(scrubValue(effectiveReq.target))),
        fingerprint,
        ...(bestIndex >= 0 ? { candidateIndex: bestIndex } : {}),
        diffs,
      });
    }

    if (usedFallbackMatch) {
      const matchedItem = this.recorded[matchedIndex];
      const fallbackEvent: FallbackMatchEvent = {
        seq: matchedItem.seq,
        matchedIndex,
        kind: input.kind,
        provider: input.provider,
        recordedProvider: matchedItem.provider,
        target: scrubText(String(scrubValue(effectiveReq.target))),
        fingerprint,
        recordedFingerprint: this.recordedComparison(matchedItem).fingerprint,
        degraded: true,
        reason: "kind-and-target-fallback",
      };
      this.fallbackMatches.push(fallbackEvent);
      console.warn(
        `[evalvcr] Warning: degraded fallback match in "${scrubText(this.name)}" (${this.mode} mode, allowFallbackMatch=true) matched recorded index=${matchedIndex} by (kind=${input.kind}, target="${fallbackEvent.target}") ignoring provider/body/MCP params. Do not treat fallback-matched runs as assured replay.`
      );
    }

    const faulted = await this.evaluateReplayFault({
      slotIndex: matchedIndex,
      kind: input.kind,
      provider: input.provider,
      request: effectiveReq,
      recorded: this.recorded[matchedIndex],
      strict: false,
    });
    if (faulted) {
      return faulted;
    }

    this.consumedIndices.add(matchedIndex);
    return this.recorded[matchedIndex];
  }

  getFaultHistory(): FaultEvent[] {
    return this.faultEngine.getHistory();
  }

  getScrubCollisions(): ScrubCollisionEvent[] {
    return this.scrubCollisions.map((e) => ({
      ...e,
      scrubbedFields: [...e.scrubbedFields],
    }));
  }

  getFallbackMatches(): FallbackMatchEvent[] {
    return this.fallbackMatches.map((e) => ({ ...e }));
  }

  verifyComplete(): void {
    if (this.mode !== "strict") {
      return;
    }
    if (this.firstStrictDrift) {
      throw this.firstStrictDrift;
    }
    if (this.consumedIndices.size < this.recorded.length) {
      const unconsumed: DriftDiffItem[] = [];
      for (let i = 0; i < this.recorded.length; i += 1) {
        if (!this.consumedIndices.has(i)) {
          unconsumed.push({
            path: `interactions[${i}]`,
            expected: {
              kind: this.recorded[i].kind,
              provider: this.recorded[i].provider,
              target: this.recorded[i].request.target,
            },
            actual: undefined,
          });
        }
      }
      throw new CassetteDriftError({
        cassetteName: this.name,
        seq: this.cursor,
        diffs: unconsumed,
        message: `Cassette strict drift in "${this.name}": ${unconsumed.length} unconsumed trailing interaction(s)`,
      });
    }
  }

  getCassette(): CassetteV1 {
    const now = new Date().toISOString();
    const interactions = this.isRecordingEffectiveMode()
      ? this.captured
          .filter((item): item is CassetteInteractionV1 => item !== undefined)
          .map((item, index) => ({ ...item, seq: index }))
      : this.recorded;

    let cassetteName = this.name;
    let cassetteMetadata = this.metadata;
    let redactedCount = this.totalRedactedCount;
    const rulesApplied = [...this.rulesApplied];

    if (this.scrubEnabled) {
      const nameRes = scrubTextDetailed(this.name);
      cassetteName = nameRes.text;
      redactedCount += nameRes.redactedCount;
      for (const r of nameRes.rulesApplied) {
        if (!rulesApplied.includes(r)) rulesApplied.push(r);
      }
      if (this.metadata !== undefined) {
        const metaRes = scrubValueDetailed(this.metadata, "metadata");
        cassetteMetadata = metaRes.value as Record<string, unknown>;
        redactedCount += metaRes.redactedCount;
        for (const r of metaRes.rulesApplied) {
          if (!rulesApplied.includes(r)) rulesApplied.push(r);
        }
      }
    }

    const baseCassette: CassetteV1 = {
      schemaVersion: "evalvcr.cassette.v1",
      id: this.loadedCassette?.id ?? randomUUID(),
      name: cassetteName,
      createdAt: this.loadedCassette?.createdAt ?? now,
      updatedAt: now,
      runtime: {
        language: "typescript",
        sdkVersion: this.sdkVersion,
        nodeVersion: process.version,
      },
      scrubbing: {
        enabled: this.scrubEnabled,
        redactedCount,
        rulesApplied,
      },
      ...(this.semanticHeaderAllowlist.length > 0
        ? {
            matching: {
              semanticHeaderAllowlist: [...this.semanticHeaderAllowlist],
            },
          }
        : {}),
      ...(cassetteMetadata !== undefined ? { metadata: cassetteMetadata } : {}),
      interactions,
    };
    return VCREngine.attachCassetteIntegrity(baseCassette);
  }

  private mergeWithOnDiskCassette(
    existing: CassetteV1,
    local: CassetteV1
  ): CassetteV1 {
    const newlyCaptured = this.captured
      .slice(this.savedCapturedCount)
      .filter((item): item is CassetteInteractionV1 => item !== undefined);
    const mergedInteractions = [...existing.interactions, ...newlyCaptured].map(
      (item, index) => ({ ...item, seq: index })
    );

    const existingTs = Date.parse(existing.createdAt);
    const localTs = Date.parse(local.createdAt);
    const earliestCreatedAt =
      Number.isFinite(existingTs) && Number.isFinite(localTs)
        ? existingTs <= localTs
          ? existing.createdAt
          : local.createdAt
        : existing.createdAt;

    const mergedRules = Array.from(
      new Set([
        ...existing.scrubbing.rulesApplied,
        ...local.scrubbing.rulesApplied,
      ])
    );
    const deltaRedacted = Math.max(
      0,
      local.scrubbing.redactedCount - this.savedRedactedCount
    );

    const mergedAllowlist = normalizeSemanticHeaderAllowlist([
      ...(existing.matching?.semanticHeaderAllowlist ?? []),
      ...(local.matching?.semanticHeaderAllowlist ?? []),
    ]);

    const mergedMetadata =
      existing.metadata !== undefined || local.metadata !== undefined
        ? { ...(existing.metadata ?? {}), ...(local.metadata ?? {}) }
        : undefined;

    const baseMerged: CassetteV1 = {
      schemaVersion: "evalvcr.cassette.v1",
      id: existing.id,
      name: local.name,
      createdAt: earliestCreatedAt,
      updatedAt: local.updatedAt,
      runtime: local.runtime,
      scrubbing: {
        enabled: existing.scrubbing.enabled && local.scrubbing.enabled,
        redactedCount: existing.scrubbing.redactedCount + deltaRedacted,
        rulesApplied: mergedRules,
      },
      ...(mergedAllowlist.length > 0
        ? { matching: { semanticHeaderAllowlist: mergedAllowlist } }
        : {}),
      ...(mergedMetadata !== undefined ? { metadata: mergedMetadata } : {}),
      interactions: mergedInteractions,
    };
    return VCREngine.attachCassetteIntegrity(baseMerged);
  }

  getStats(): {
    recordedCount: number;
    capturedCount: number;
    consumedCount: number;
    cursor: number;
    dirty: boolean;
  } {
    return {
      recordedCount: this.recorded.length,
      capturedCount: this.captured.filter((item) => item !== undefined).length,
      consumedCount: this.consumedIndices.size,
      cursor: this.cursor,
      dirty: this.dirty,
    };
  }

  /** Package-visible: whether a failed `withVCR` callback should still persist. */
  shouldSaveOnError(): boolean {
    return this.saveOnError;
  }

  async save(): Promise<string> {
    return withFileLock(this.cassettePath, async () => {
      const localCassette = this.getCassette();
      const disk = this.readRawFileFromDisk();
      const diskDigest = disk?.digest ?? null;

      let cassetteToWrite = localCassette;
      if (this.onConcurrentWrite === "merge" && disk !== null) {
        const existing = this.parseAndVerifyCassetteBytes(disk.bytes, true);
        cassetteToWrite = this.mergeWithOnDiskCassette(
          existing,
          localCassette
        );
      } else if (diskDigest !== this.loadedDiskDigest) {
        if (this.onConcurrentWrite === "error") {
          throw new CassetteConcurrentWriteError(this.name, this.cassettePath);
        }
      }

      const serialized = `${JSON.stringify(cassetteToWrite, null, 2)}\n`;
      await atomicWriteFile(this.cassettePath, serialized);

      this.loadedDiskDigest = createHash("sha256")
        .update(serialized, "utf8")
        .digest("hex");
      this.loadedCassette = cassetteToWrite;
      this.recorded = cassetteToWrite.interactions;
      this.savedCapturedCount = this.captured.length;
      this.savedRedactedCount = localCassette.scrubbing.redactedCount;
      this.fileExistedOnLoad = true;
      this.hadExistingFileOnDisk = true;
      this.dirty = false;
      return this.cassettePath;
    });
  }

  async saveIfDirty(): Promise<void> {
    if (this.dirty || (this.mode === "record" && !this.hadExistingFileOnDisk)) {
      await this.save();
    }
  }

  /** Package-visible: releases ephemeral in-RAM pre-scrub tracking state. */
  clearEphemeralState(): void {
    this.recordedRawByFingerprint.clear();
  }

  async close(): Promise<void> {
    await this.saveIfDirty();
    this.verifyComplete();
  }
}

export async function withVCR<T>(
  options: VCREngineOptions,
  fn: (vcr: VCREngine) => Promise<T>
): Promise<T> {
  const vcr = new VCREngine(options);
  let fnError: unknown;
  try {
    return await fn(vcr);
  } catch (err) {
    fnError = err;
    throw err;
  } finally {
    try {
      if (fnError === undefined || vcr.shouldSaveOnError()) {
        await vcr.saveIfDirty();
      }
      if (fnError === undefined) {
        vcr.verifyComplete();
      }
    } finally {
      vcr.clearEphemeralState();
    }
  }
}
