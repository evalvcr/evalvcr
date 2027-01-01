// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/doctor.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | read-only cassette hygiene & volatility linter

import { readFileSync } from "node:fs";
import {
  classifyUnixTimestamp,
  DEFAULT_VOLATILE_KEYS,
  hasInlineIso8601,
  hasInlineUuid,
  isExactIso8601,
  isExactUuid,
  MAX_WALK_DEPTH,
} from "./normalizers.js";
import {
  mapSeverityToSarifLevel,
  normalizeSarifUri,
  primaryLocationLineHash,
  SARIF_SCHEMA_URL,
  stableRuleText,
  type SarifLog,
} from "./reporters/sarif.js";
import { EvalVCRInputError } from "./runner.js";
import { computeCassetteIntegrityDigest, validateCassetteV1 } from "./schemas.js";
import { scrubCassetteDetailed, scrubText } from "./scrub.js";
import type { CassetteV1, FailOnLevel, FindingSeverity } from "./types.js";
import { discoverVerifyTargets, displayVerifyPath } from "./verify.js";
import { EVALVCR_VERSION } from "./version.js";

export const DEFAULT_MAX_CASSETTE_BYTES = 524288;
export const DEFAULT_MAX_CASSETTE_INTERACTIONS = 100;
const MAX_VOLATILE_FINDINGS_PER_CASSETTE = 100;
const MS_PER_DAY = 86_400_000;

const NORMALIZED_PLACEHOLDERS = new Set<string>([
  "<uuid>",
  "<iso8601>",
  "<unix-s>",
  "<unix-ms>",
  "<int>",
  "<string>",
  "<volatile>",
  "[REDACTED:SECRET]",
  "[REDACTED:PII]",
]);

const VOLATILE_KEY_SET = new Set<string>(DEFAULT_VOLATILE_KEYS);

export interface DoctorFindingV1 {
  ruleId: string;
  severity: FindingSeverity;
  file: string;
  interactionSeq?: number;
  path?: string;
  message: string;
  remediation: string;
  suggestedNormalizer?: string;
}

export interface DoctorSummaryV1 {
  schemaVersion: "evalvcr.doctor.v1";
  ok: boolean;
  checked: number;
  counts: {
    error: number;
    warning: number;
    info: number;
  };
  findings: DoctorFindingV1[];
}

export interface DoctorOptions {
  failOn?: FailOnLevel;
  maxBytes?: number;
  maxInteractions?: number;
  maxAgeDays?: number;
  now?: Date | string | number;
  cwd?: string;
}

interface ResolvedDoctorOptions {
  failOn: FailOnLevel;
  maxBytes: number;
  maxInteractions: number;
  maxAgeDays?: number;
  nowMs: number;
  cwd: string;
}

function validatePositiveSafeInt(value: unknown, name: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1) {
    throw new EvalVCRInputError(
      `Invalid ${name}: expected positive finite integer.`
    );
  }
  return value;
}

function parseNowMs(now: Date | string | number | undefined): number {
  if (now === undefined) {
    return Date.now();
  }
  if (now instanceof Date) {
    const ms = now.getTime();
    if (!Number.isFinite(ms)) {
      throw new EvalVCRInputError("Invalid now option: invalid Date.");
    }
    return Math.trunc(ms);
  }
  if (typeof now === "number") {
    if (!Number.isFinite(now)) {
      throw new EvalVCRInputError("Invalid now option: non-finite number.");
    }
    return Math.trunc(now);
  }
  if (typeof now === "string") {
    const trimmed = now.trim();
    if (!isExactIso8601(trimmed)) {
      throw new EvalVCRInputError(
        "Invalid now option: expected valid ISO-8601 timestamp."
      );
    }
    const ms = Date.parse(trimmed);
    if (!Number.isFinite(ms)) {
      throw new EvalVCRInputError(
        "Invalid now option: unable to parse ISO-8601 timestamp."
      );
    }
    return Math.trunc(ms);
  }
  throw new EvalVCRInputError("Invalid now option.");
}

function resolveDoctorOptions(options: DoctorOptions = {}): ResolvedDoctorOptions {
  const failOn = options.failOn ?? "error";
  if (failOn !== "error" && failOn !== "warning" && failOn !== "off") {
    throw new EvalVCRInputError(
      `Invalid failOn "${String(failOn)}". Expected error|warning|off.`
    );
  }
  const maxBytes =
    options.maxBytes !== undefined
      ? validatePositiveSafeInt(options.maxBytes, "maxBytes")
      : DEFAULT_MAX_CASSETTE_BYTES;
  const maxInteractions =
    options.maxInteractions !== undefined
      ? validatePositiveSafeInt(options.maxInteractions, "maxInteractions")
      : DEFAULT_MAX_CASSETTE_INTERACTIONS;
  const maxAgeDays =
    options.maxAgeDays !== undefined
      ? validatePositiveSafeInt(options.maxAgeDays, "maxAgeDays")
      : undefined;
  const nowMs = parseNowMs(options.now);
  const cwd = options.cwd ?? process.cwd();
  return { failOn, maxBytes, maxInteractions, maxAgeDays, nowMs, cwd };
}

function makeFinding(params: {
  ruleId: string;
  severity: FindingSeverity;
  file: string;
  interactionSeq?: number;
  path?: string;
  message: string;
  remediation: string;
  suggestedNormalizer?: string;
}): DoctorFindingV1 {
  const out: DoctorFindingV1 = {
    ruleId: params.ruleId,
    severity: params.severity,
    file: scrubText(params.file),
    ...(params.interactionSeq !== undefined
      ? { interactionSeq: params.interactionSeq }
      : {}),
    ...(params.path !== undefined ? { path: scrubText(params.path) } : {}),
    message: scrubText(params.message),
    remediation: scrubText(params.remediation),
    ...(params.suggestedNormalizer !== undefined
      ? { suggestedNormalizer: scrubText(params.suggestedNormalizer) }
      : {}),
  };
  return out;
}

function computeDoctorOk(
  counts: { error: number; warning: number; info: number },
  failOn: FailOnLevel
): boolean {
  if (failOn === "off") return true;
  if (failOn === "warning") return counts.error === 0 && counts.warning === 0;
  return counts.error === 0;
}

function summarizeFindings(
  checked: number,
  findings: DoctorFindingV1[],
  failOn: FailOnLevel
): DoctorSummaryV1 {
  const counts = { error: 0, warning: 0, info: 0 };
  for (const f of findings) {
    if (f.severity === "error") counts.error += 1;
    else if (f.severity === "warning") counts.warning += 1;
    else counts.info += 1;
  }
  return {
    schemaVersion: "evalvcr.doctor.v1",
    ok: computeDoctorOk(counts, failOn),
    checked,
    counts,
    findings,
  };
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function inspectVolatileLeaf(
  value: unknown,
  normPath: string,
  propertyKey: string | undefined,
  file: string,
  seq: number,
  out: DoctorFindingV1[]
): void {
  if (out.length >= MAX_VOLATILE_FINDINGS_PER_CASSETTE) return;
  if (typeof value === "string" && (value === "" || NORMALIZED_PLACEHOLDERS.has(value))) {
    return;
  }

  const cleanNormPath = scrubText(normPath);
  const fullPath = `request.${cleanNormPath}`;
  const jsonPath = JSON.stringify(cleanNormPath);

  if (propertyKey !== undefined && VOLATILE_KEY_SET.has(propertyKey)) {
    const isVolatileScalar =
      typeof value === "string" ||
      (typeof value === "number" && Number.isSafeInteger(value));
    if (isVolatileScalar) {
      const cleanKey = scrubText(propertyKey);
      const suggested = "volatileFieldsPreset()";
      out.push(
        makeFinding({
          ruleId: "evalvcr/doctor-volatile-field",
          severity: "warning",
          file,
          interactionSeq: seq,
          path: fullPath,
          message: `Unnormalized volatile key "${cleanKey}" detected at ${fullPath}.`,
          remediation: `Normalize ${fullPath} with ${suggested} to prevent brittle strict-replay misses.`,
          suggestedNormalizer: suggested,
        })
      );
      return;
    }
  }

  if (typeof value === "string") {
    if (isExactUuid(value)) {
      const suggested = `uuidNormalizer({ paths: [${jsonPath}] })`;
      out.push(
        makeFinding({
          ruleId: "evalvcr/doctor-volatile-field",
          severity: "warning",
          file,
          interactionSeq: seq,
          path: fullPath,
          message: `Unnormalized UUID detected at ${fullPath}.`,
          remediation: `Normalize ${fullPath} with ${suggested} to prevent brittle strict-replay misses.`,
          suggestedNormalizer: suggested,
        })
      );
      return;
    }
    if (isExactIso8601(value)) {
      const suggested = `iso8601Normalizer({ paths: [${jsonPath}] })`;
      out.push(
        makeFinding({
          ruleId: "evalvcr/doctor-volatile-field",
          severity: "warning",
          file,
          interactionSeq: seq,
          path: fullPath,
          message: `Unnormalized ISO-8601 timestamp detected at ${fullPath}.`,
          remediation: `Normalize ${fullPath} with ${suggested} to prevent brittle strict-replay misses.`,
          suggestedNormalizer: suggested,
        })
      );
      return;
    }
    if (hasInlineUuid(value)) {
      const suggested = `uuidNormalizer({ paths: [${jsonPath}], inline: true })`;
      out.push(
        makeFinding({
          ruleId: "evalvcr/doctor-volatile-field",
          severity: "warning",
          file,
          interactionSeq: seq,
          path: fullPath,
          message: `Unnormalized inline UUID detected at ${fullPath}.`,
          remediation: `Normalize ${fullPath} with ${suggested} to prevent brittle strict-replay misses.`,
          suggestedNormalizer: suggested,
        })
      );
    }
    if (out.length < MAX_VOLATILE_FINDINGS_PER_CASSETTE && hasInlineIso8601(value)) {
      const suggested = `iso8601Normalizer({ paths: [${jsonPath}], inline: true })`;
      out.push(
        makeFinding({
          ruleId: "evalvcr/doctor-volatile-field",
          severity: "warning",
          file,
          interactionSeq: seq,
          path: fullPath,
          message: `Unnormalized inline ISO-8601 timestamp detected at ${fullPath}.`,
          remediation: `Normalize ${fullPath} with ${suggested} to prevent brittle strict-replay misses.`,
          suggestedNormalizer: suggested,
        })
      );
    }
    return;
  }

  const unixUnit = classifyUnixTimestamp(value);
  if (unixUnit !== null) {
    const suggested = `unixTimestampNormalizer({ paths: [${jsonPath}], unit: "${unixUnit}" })`;
    out.push(
      makeFinding({
        ruleId: "evalvcr/doctor-volatile-field",
        severity: "warning",
        file,
        interactionSeq: seq,
        path: fullPath,
        message: `Unnormalized Unix timestamp (${unixUnit}) detected at ${fullPath}.`,
        remediation: `Normalize ${fullPath} with ${suggested} to prevent brittle strict-replay misses.`,
        suggestedNormalizer: suggested,
      })
    );
  }
}

function walkVolatileValues(
  node: unknown,
  normPath: string,
  depth: number,
  ancestors: WeakSet<object>,
  file: string,
  seq: number,
  out: DoctorFindingV1[],
  propertyKey?: string
): void {
  if (out.length >= MAX_VOLATILE_FINDINGS_PER_CASSETTE) return;
  if (depth >= MAX_WALK_DEPTH) return;
  if (node === null || typeof node !== "object") {
    inspectVolatileLeaf(node, normPath, propertyKey, file, seq, out);
    return;
  }
  if (ancestors.has(node)) return;
  ancestors.add(node);
  try {
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) {
        if (out.length >= MAX_VOLATILE_FINDINGS_PER_CASSETTE) break;
        walkVolatileValues(
          node[i],
          `${normPath}[${i}]`,
          depth + 1,
          ancestors,
          file,
          seq,
          out
        );
      }
      return;
    }
    if (isPlainRecord(node)) {
      const keys = Object.keys(node).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      for (const key of keys) {
        if (out.length >= MAX_VOLATILE_FINDINGS_PER_CASSETTE) break;
        const nextPath = normPath ? `${normPath}.${key}` : key;
        walkVolatileValues(
          node[key],
          nextPath,
          depth + 1,
          ancestors,
          file,
          seq,
          out,
          key
        );
      }
    }
  } finally {
    ancestors.delete(node);
  }
}

function inspectCassetteObject(
  rawObj: Record<string, unknown>,
  cassette: CassetteV1,
  file: string,
  byteSize: number | undefined,
  opts: ResolvedDoctorOptions
): DoctorFindingV1[] {
  const findings: DoctorFindingV1[] = [];

  if (!cassette.scrubbing.enabled) {
    findings.push(
      makeFinding({
        ruleId: "evalvcr/doctor-unscrubbed-secret",
        severity: "error",
        file,
        path: "scrubbing.enabled",
        message: "Cassette scrubbing is disabled (scrubbing.enabled is false).",
        remediation: "Run 'evalvcr scrub <path> --write' and keep scrubbing enabled.",
      })
    );
  }

  const { cassette: scrubbed, deltaRedacted } = scrubCassetteDetailed(cassette);
  if (deltaRedacted > 0) {
    findings.push(
      makeFinding({
        ruleId: "evalvcr/doctor-unscrubbed-secret",
        severity: "error",
        file,
        message: `Unscrubbed secret or PII detected (${deltaRedacted} new redaction(s)).`,
        remediation: "Run 'evalvcr scrub <path> --write' and keep scrubbing enabled.",
      })
    );
  }

  for (let i = 0; i < cassette.interactions.length; i += 1) {
    const ix = cassette.interactions[i]!;
    const expectedFp = scrubbed.interactions[i]?.fingerprint;
    if (expectedFp !== ix.fingerprint) {
      findings.push(
        makeFinding({
          ruleId: "evalvcr/doctor-fingerprint-mismatch",
          severity: "error",
          file,
          interactionSeq: ix.seq,
          path: `interactions[${i}].fingerprint`,
          message:
            "Stored fingerprint does not match canonical SHA-256 request envelope.",
          remediation: "Run 'evalvcr scrub <path> --write' to recompute fingerprints.",
        })
      );
    }
  }

  const rawIntegrity = rawObj.integrity;
  if (rawIntegrity !== undefined) {
    const intObj = isPlainRecord(rawIntegrity) ? rawIntegrity : null;
    const alg = intObj?.algorithm;
    const digest = intObj?.digest;
    const validIntegrity =
      intObj !== null &&
      alg === "sha256" &&
      typeof digest === "string" &&
      /^[0-9a-f]{64}$/.test(digest) &&
      digest === computeCassetteIntegrityDigest(cassette);
    if (!validIntegrity) {
      findings.push(
        makeFinding({
          ruleId: "evalvcr/doctor-fingerprint-mismatch",
          severity: "error",
          file,
          path: "integrity.digest",
          message:
            "Cassette integrity digest does not match canonical cassette content.",
          remediation: "Run 'evalvcr scrub <path> --write' to recompute fingerprints.",
        })
      );
    }
  }

  for (let i = 0; i < cassette.interactions.length; i += 1) {
    const ix = cassette.interactions[i]!;
    if (ix.seq !== i) {
      findings.push(
        makeFinding({
          ruleId: "evalvcr/doctor-seq-non-monotonic",
          severity: "warning",
          file,
          interactionSeq: ix.seq,
          path: `interactions[${i}].seq`,
          message: `Interaction at index ${i} has non-monotonic seq ${ix.seq} (expected ${i}).`,
          remediation: "Re-save or re-scrub cassette to normalize sequence indices.",
        })
      );
    }
  }

  const firstSeen = new Map<string, { index: number; seq: number }>();
  for (let i = 0; i < cassette.interactions.length; i += 1) {
    const ix = cassette.interactions[i]!;
    const prev = firstSeen.get(ix.fingerprint);
    if (prev !== undefined) {
      findings.push(
        makeFinding({
          ruleId: "evalvcr/doctor-duplicate-fingerprint",
          severity: "info",
          file,
          interactionSeq: ix.seq,
          path: `interactions[${i}].fingerprint`,
          message: `Duplicate request fingerprint matches earlier interaction at index ${prev.index} (seq ${prev.seq}).`,
          remediation: "Review for accidental retry loops or verify strict ordering.",
        })
      );
    } else {
      firstSeen.set(ix.fingerprint, { index: i, seq: ix.seq });
    }
  }

  for (let i = 0; i < cassette.interactions.length; i += 1) {
    const ix = cassette.interactions[i]!;
    const chunks = ix.response.sdk?.chunks;
    if (!Array.isArray(chunks)) continue;
    const hasOpaqueBinary = chunks.some(
      (chunk) =>
        isPlainRecord(chunk) &&
        (chunk.encoding === "base64" || chunk.opaqueBinary === true)
    );
    if (hasOpaqueBinary) {
      findings.push(
        makeFinding({
          ruleId: "evalvcr/doctor-opaque-binary-payload",
          severity: "info",
          file,
          interactionSeq: ix.seq,
          path: `interactions[${i}].response.sdk.chunks`,
          message:
            "Interaction contains an opaque binary/base64 payload that pattern-based secret/PII scrubbing cannot deeply inspect.",
          remediation:
            "Verify the binary payload contains no sensitive data, or disable binary capture with allowBinaryCapture: false (default in strict profile).",
        })
      );
    }
  }

  if (byteSize !== undefined && byteSize > opts.maxBytes) {
    findings.push(
      makeFinding({
        ruleId: "evalvcr/doctor-oversized-cassette",
        severity: "warning",
        file,
        message: `Cassette file size (${byteSize} bytes) exceeds limit (${opts.maxBytes} bytes).`,
        remediation: "Trim fixtures or split eval cases into focused cassettes.",
      })
    );
  }
  if (cassette.interactions.length > opts.maxInteractions) {
    findings.push(
      makeFinding({
        ruleId: "evalvcr/doctor-oversized-cassette",
        severity: "warning",
        file,
        path: "interactions",
        message: `Cassette interaction count (${cassette.interactions.length}) exceeds limit (${opts.maxInteractions}).`,
        remediation: "Trim fixtures or split eval cases into focused cassettes.",
      })
    );
  }

  if (opts.maxAgeDays !== undefined) {
    const updatedAt = cassette.updatedAt;
    const updatedMs =
      typeof updatedAt === "string" && isExactIso8601(updatedAt)
        ? Date.parse(updatedAt)
        : Number.NaN;
    if (!Number.isFinite(updatedMs)) {
      findings.push(
        makeFinding({
          ruleId: "evalvcr/doctor-stale-cassette",
          severity: "warning",
          file,
          path: "updatedAt",
          message:
            "Cassette updatedAt timestamp is not a valid ISO-8601 timestamp for --max-age-days check.",
          remediation:
            "Refresh cassette with '--mode record' against the current API contract.",
        })
      );
    } else {
      const ageMs = opts.nowMs - updatedMs;
      if (ageMs > opts.maxAgeDays * MS_PER_DAY) {
        const ageDays = Math.floor(ageMs / MS_PER_DAY);
        const msg =
          ageDays > opts.maxAgeDays
            ? `Cassette updatedAt is ${ageDays} day(s) old (exceeds --max-age-days ${opts.maxAgeDays}).`
            : `Cassette updatedAt is over ${opts.maxAgeDays} day(s) old (exceeds --max-age-days ${opts.maxAgeDays}).`;
        findings.push(
          makeFinding({
            ruleId: "evalvcr/doctor-stale-cassette",
            severity: "warning",
            file,
            path: "updatedAt",
            message: msg,
            remediation:
              "Refresh cassette with '--mode record' against the current API contract.",
          })
        );
      }
    }
  }

  const volatileFindings: DoctorFindingV1[] = [];
  const ancestors = new WeakSet<object>();
  for (const ix of scrubbed.interactions) {
    if (volatileFindings.length >= MAX_VOLATILE_FINDINGS_PER_CASSETTE) break;
    walkVolatileValues(
      ix.request.target,
      "target",
      0,
      ancestors,
      file,
      ix.seq,
      volatileFindings
    );
    if (ix.request.body !== undefined) {
      walkVolatileValues(
        ix.request.body,
        "body",
        0,
        ancestors,
        file,
        ix.seq,
        volatileFindings
      );
    }
    if (ix.request.mcp?.params !== undefined) {
      walkVolatileValues(
        ix.request.mcp.params,
        "mcp.params",
        0,
        ancestors,
        file,
        ix.seq,
        volatileFindings
      );
    }
  }
  findings.push(...volatileFindings);

  return findings;
}

export function doctorCassette(
  cassetteInput: unknown,
  file = "cassette.evalvcr.json",
  options: DoctorOptions = {}
): DoctorSummaryV1 {
  const opts = resolveDoctorOptions(options);
  const displayFile = scrubText(file.replace(/\\/g, "/"));

  if (!isPlainRecord(cassetteInput)) {
    return summarizeFindings(
      1,
      [
        makeFinding({
          ruleId: "evalvcr/doctor-schema-invalid",
          severity: "error",
          file: displayFile,
          message: "Root JSON value must be an object.",
          remediation: "Fix or re-record malformed cassette.",
        }),
      ],
      opts.failOn
    );
  }

  const validated = validateCassetteV1(cassetteInput);
  if (!validated.valid) {
    return summarizeFindings(
      1,
      [
        makeFinding({
          ruleId: "evalvcr/doctor-schema-invalid",
          severity: "error",
          file: displayFile,
          message: `Invalid Cassette v1: ${validated.errors.join("; ")}`,
          remediation: "Fix or re-record malformed cassette.",
        }),
      ],
      opts.failOn
    );
  }

  let byteSize: number | undefined;
  try {
    byteSize = Buffer.byteLength(JSON.stringify(cassetteInput), "utf8");
  } catch {
    byteSize = undefined;
  }
  const findings = inspectCassetteObject(
    cassetteInput,
    validated.data,
    displayFile,
    byteSize,
    opts
  );
  return summarizeFindings(1, findings, opts.failOn);
}

function doctorFileInternal(
  filePath: string,
  opts: ResolvedDoctorOptions
): DoctorFindingV1[] {
  const displayFile = displayVerifyPath(filePath, opts.cwd);
  let rawBytes: Buffer;
  let rawText: string;
  try {
    rawBytes = readFileSync(filePath);
    rawText = new TextDecoder("utf-8", { fatal: true })
      .decode(rawBytes)
      .replace(/^\uFEFF/, "");
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return [
      makeFinding({
        ruleId: "evalvcr/doctor-schema-invalid",
        severity: "error",
        file: displayFile,
        message: `Failed to read file: ${msg}`,
        remediation: "Fix or re-record malformed cassette.",
      }),
    ];
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return [
      makeFinding({
        ruleId: "evalvcr/doctor-schema-invalid",
        severity: "error",
        file: displayFile,
        message: `Invalid JSON: ${msg}`,
        remediation: "Fix or re-record malformed cassette.",
      }),
    ];
  }

  if (!isPlainRecord(parsed)) {
    return [
      makeFinding({
        ruleId: "evalvcr/doctor-schema-invalid",
        severity: "error",
        file: displayFile,
        message: "Root JSON value must be an object.",
        remediation: "Fix or re-record malformed cassette.",
      }),
    ];
  }

  const validated = validateCassetteV1(parsed);
  if (!validated.valid) {
    return [
      makeFinding({
        ruleId: "evalvcr/doctor-schema-invalid",
        severity: "error",
        file: displayFile,
        message: `Invalid Cassette v1: ${validated.errors.join("; ")}`,
        remediation: "Fix or re-record malformed cassette.",
      }),
    ];
  }

  return inspectCassetteObject(
    parsed,
    validated.data,
    displayFile,
    rawBytes.byteLength,
    opts
  );
}

export function doctorFile(
  filePath: string,
  options: DoctorOptions = {}
): DoctorSummaryV1 {
  const opts = resolveDoctorOptions(options);
  const findings = doctorFileInternal(filePath, opts);
  return summarizeFindings(1, findings, opts.failOn);
}

export function doctorCassettes(
  paths: readonly string[],
  options: DoctorOptions = {},
  preDiscoveredTargets?: readonly string[]
): DoctorSummaryV1 {
  const opts = resolveDoctorOptions(options);
  const targets = preDiscoveredTargets ?? discoverVerifyTargets(paths);
  const findings: DoctorFindingV1[] = [];
  for (const target of targets) {
    findings.push(...doctorFileInternal(target, opts));
  }
  return summarizeFindings(targets.length, findings, opts.failOn);
}

export function formatDoctorPretty(summary: DoctorSummaryV1): string {
  const lines: string[] = [];
  for (const finding of summary.findings) {
    const sev = finding.severity.toUpperCase().padEnd(7);
    const seqSuffix =
      finding.interactionSeq !== undefined ? `#${finding.interactionSeq}` : "";
    const pathSuffix = finding.path ? ` (${finding.path})` : "";
    lines.push(
      `${sev} [${finding.ruleId}] ${finding.file}${seqSuffix}${pathSuffix}: ${finding.message}`
    );
    lines.push(`  Remediation: ${finding.remediation}`);
    if (finding.suggestedNormalizer) {
      lines.push(`  Suggested: ${finding.suggestedNormalizer}`);
    }
  }
  lines.push(
    `evalvcr doctor: ${summary.checked} cassette(s) checked, ${summary.counts.error} error(s), ${summary.counts.warning} warning(s), ${summary.counts.info} info(s) [${summary.ok ? "PASS" : "FAIL"}]`
  );
  return `${lines.join("\n")}\n`;
}

const DOCTOR_RULE_METADATA: Record<
  string,
  { tags: string[]; securitySeverity: string; helpText: string }
> = {
  "evalvcr/doctor-schema-invalid": {
    tags: ["correctness", "schema"],
    securitySeverity: "5.0",
    helpText: "Fix or re-record malformed cassette.",
  },
  "evalvcr/doctor-unscrubbed-secret": {
    tags: ["security", "secrets"],
    securitySeverity: "8.5",
    helpText: "Run 'evalvcr scrub <path> --write' and keep scrubbing enabled.",
  },
  "evalvcr/doctor-fingerprint-mismatch": {
    tags: ["security", "integrity"],
    securitySeverity: "6.5",
    helpText: "Run 'evalvcr scrub <path> --write' to recompute fingerprints.",
  },
  "evalvcr/doctor-volatile-field": {
    tags: ["reliability", "determinism"],
    securitySeverity: "4.0",
    helpText:
      "Add opt-in requestNormalizers (volatileFieldsPreset, uuidNormalizer, iso8601Normalizer, or unixTimestampNormalizer).",
  },
  "evalvcr/doctor-oversized-cassette": {
    tags: ["maintainability", "performance"],
    securitySeverity: "3.0",
    helpText: "Trim fixtures or split eval cases into focused cassettes.",
  },
  "evalvcr/doctor-duplicate-fingerprint": {
    tags: ["maintainability", "reliability"],
    securitySeverity: "2.0",
    helpText: "Review for accidental retry loops or verify strict ordering.",
  },
  "evalvcr/doctor-seq-non-monotonic": {
    tags: ["correctness", "reliability"],
    securitySeverity: "4.0",
    helpText: "Re-save or re-scrub cassette to normalize sequence indices.",
  },
  "evalvcr/doctor-stale-cassette": {
    tags: ["maintainability", "freshness"],
    securitySeverity: "3.0",
    helpText:
      "Refresh cassette with '--mode record' against the current API contract.",
  },
  "evalvcr/doctor-opaque-binary-payload": {
    tags: ["security", "privacy"],
    securitySeverity: "2.0",
    helpText:
      "Verify the binary payload contains no sensitive data, or disable binary capture with allowBinaryCapture: false (default in strict profile).",
  },
};

export function doctorSummaryToSarif(
  summary: DoctorSummaryV1,
  version = EVALVCR_VERSION
): SarifLog {
  const rulesMap = new Map<
    string,
    SarifLog["runs"][0]["tool"]["driver"]["rules"][0]
  >();
  const results: SarifLog["runs"][0]["results"] = [];

  for (const finding of summary.findings) {
    const cleanRuleId = scrubText(finding.ruleId);
    const level = mapSeverityToSarifLevel(finding.severity);
    const meta = Object.hasOwn(DOCTOR_RULE_METADATA, cleanRuleId)
      ? DOCTOR_RULE_METADATA[cleanRuleId]!
      : {
          tags: ["maintainability"],
          securitySeverity: "4.0",
          helpText: scrubText(finding.remediation),
        };
    if (!rulesMap.has(cleanRuleId)) {
      rulesMap.set(cleanRuleId, {
        id: cleanRuleId,
        name: cleanRuleId,
        shortDescription: { text: stableRuleText(cleanRuleId) },
        help: { text: meta.helpText },
        defaultConfiguration: { level },
        properties: {
          tags: meta.tags,
          "security-severity": meta.securitySeverity,
        },
      });
    }

    const uri = normalizeSarifUri(scrubText(finding.file));
    const cleanMsg = scrubText(finding.message);
    const cleanRem = scrubText(finding.remediation);
    const fullText = `${cleanMsg} Remediation: ${cleanRem}`;
    const lineHash = primaryLocationLineHash(
      cleanRuleId,
      uri,
      "doctor",
      finding.path ? scrubText(finding.path) : "",
      cleanMsg
    );

    const hasProps =
      finding.interactionSeq !== undefined ||
      finding.path !== undefined ||
      finding.suggestedNormalizer !== undefined;

    results.push({
      ruleId: cleanRuleId,
      level,
      message: { text: fullText },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri },
            region: { startLine: 1 },
          },
        },
      ],
      partialFingerprints: { primaryLocationLineHash: lineHash },
      ...(hasProps
        ? {
            properties: {
              ...(finding.interactionSeq !== undefined
                ? { interactionSeq: finding.interactionSeq }
                : {}),
              ...(finding.path !== undefined
                ? { path: scrubText(finding.path) }
                : {}),
              ...(finding.suggestedNormalizer !== undefined
                ? { suggestedNormalizer: scrubText(finding.suggestedNormalizer) }
                : {}),
            },
          }
        : {}),
    });
  }

  return {
    $schema: SARIF_SCHEMA_URL,
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "evalvcr",
            version,
            informationUri: "https://github.com/evalvcr/evalvcr",
            rules: Array.from(rulesMap.values()),
          },
        },
        results,
      },
    ],
  };
}
