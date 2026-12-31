// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/src/doctor.ts
// language: TypeScript | runtime: Browser SPA (ES2022) | read-only cassette hygiene & volatility linter

import { buildComparableEnvelopeFromRequest, DEFAULT_VOLATILE_KEYS } from "./normalizers";
import { canonicalJson } from "./schema";
import { scrubText, scrubValue } from "./scrub";
import { sha256Hex } from "./sha256";
import type {
  CassetteInteractionV1,
  CassetteV1,
  DoctorFindingV1,
  DoctorSummaryV1,
  FindingSeverity,
} from "./types";

export const DEFAULT_MAX_CASSETTE_BYTES = 524288;
export const DEFAULT_MAX_CASSETTE_INTERACTIONS = 100;
const MAX_VOLATILE_FINDINGS_PER_CASSETTE = 100;
const MAX_WALK_DEPTH = 64;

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

const UUID_EXACT_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const UUID_INLINE_RE = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/i;
const ISO_EXACT_RE =
  /^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:[Zz]|[+-]\d{2}:\d{2})$/;
const ISO_INLINE_RE =
  /\b\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:[Zz]|[+-]\d{2}:\d{2})(?![0-9A-Za-z])/;

export interface DoctorOptions {
  failOn?: "error" | "warning" | "off";
  maxBytes?: number;
  maxInteractions?: number;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function classifyUnixTimestamp(value: unknown): "seconds" | "milliseconds" | null {
  if (typeof value !== "number" || !Number.isSafeInteger(value)) return null;
  if (value >= 1_000_000_000 && value <= 9_999_999_999) return "seconds";
  if (value >= 1_000_000_000_000 && value <= 9_999_999_999_999) return "milliseconds";
  return null;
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
  return {
    ruleId: params.ruleId,
    severity: params.severity,
    file: scrubText(params.file),
    ...(params.interactionSeq !== undefined ? { interactionSeq: params.interactionSeq } : {}),
    ...(params.path !== undefined ? { path: scrubText(params.path) } : {}),
    message: scrubText(params.message),
    remediation: scrubText(params.remediation),
    ...(params.suggestedNormalizer !== undefined
      ? { suggestedNormalizer: scrubText(params.suggestedNormalizer) }
      : {}),
  };
}

function computeInteractionFingerprint(ix: CassetteInteractionV1): string {
  return sha256Hex(
    canonicalJson(buildComparableEnvelopeFromRequest(ix.kind, ix.provider, ix.request))
  );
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
      typeof value === "string" || (typeof value === "number" && Number.isSafeInteger(value));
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
    if (UUID_EXACT_RE.test(value)) {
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
    if (ISO_EXACT_RE.test(value)) {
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
    if (UUID_INLINE_RE.test(value)) {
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
    if (out.length < MAX_VOLATILE_FINDINGS_PER_CASSETTE && ISO_INLINE_RE.test(value)) {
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
  if (out.length >= MAX_VOLATILE_FINDINGS_PER_CASSETTE || depth >= MAX_WALK_DEPTH) return;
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
        walkVolatileValues(node[i], `${normPath}[${i}]`, depth + 1, ancestors, file, seq, out);
      }
      return;
    }
    if (isPlainRecord(node)) {
      const keys = Object.keys(node).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      for (const key of keys) {
        if (out.length >= MAX_VOLATILE_FINDINGS_PER_CASSETTE) break;
        const nextPath = normPath ? `${normPath}.${key}` : key;
        walkVolatileValues(node[key], nextPath, depth + 1, ancestors, file, seq, out, key);
      }
    }
  } finally {
    ancestors.delete(node);
  }
}

export function doctorCassetteInBrowser(
  cassette: CassetteV1,
  file = "cassette.evalvcr.json",
  options: DoctorOptions = {}
): DoctorSummaryV1 {
  const failOn = options.failOn ?? "error";
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_CASSETTE_BYTES;
  const maxInteractions = options.maxInteractions ?? DEFAULT_MAX_CASSETTE_INTERACTIONS;
  const displayFile = scrubText(file.replace(/\\/g, "/"));
  const findings: DoctorFindingV1[] = [];

  if (!cassette.scrubbing?.enabled) {
    findings.push(
      makeFinding({
        ruleId: "evalvcr/doctor-unscrubbed-secret",
        severity: "error",
        file: displayFile,
        path: "scrubbing.enabled",
        message: "Cassette scrubbing is disabled (scrubbing.enabled is false).",
        remediation: "Run 'evalvcr scrub <path> --write' and keep scrubbing enabled.",
      })
    );
  }

  const scrubbedCassette = scrubValue(cassette);
  const rawCanonical = canonicalJson(cassette);
  const scrubbedCanonical = canonicalJson(scrubbedCassette);
  if (rawCanonical !== scrubbedCanonical) {
    findings.push(
      makeFinding({
        ruleId: "evalvcr/doctor-unscrubbed-secret",
        severity: "error",
        file: displayFile,
        message: "Unscrubbed secret or PII detected in cassette.",
        remediation: "Run 'evalvcr scrub <path> --write' and keep scrubbing enabled.",
      })
    );
  }

  const interactions = cassette.interactions ?? [];
  for (let i = 0; i < interactions.length; i += 1) {
    const ix = interactions[i]!;
    const expectedFp = computeInteractionFingerprint(ix);
    if (ix.fingerprint !== expectedFp) {
      findings.push(
        makeFinding({
          ruleId: "evalvcr/doctor-fingerprint-mismatch",
          severity: "error",
          file: displayFile,
          interactionSeq: ix.seq,
          path: `interactions[${i}].fingerprint`,
          message: "Stored fingerprint does not match canonical SHA-256 request envelope.",
          remediation: "Run 'evalvcr scrub <path> --write' to recompute fingerprints.",
        })
      );
    }
  }

  const rawRec = cassette as unknown as Record<string, unknown>;
  const rawIntegrity = rawRec.integrity;
  if (rawIntegrity !== undefined) {
    const intObj = isPlainRecord(rawIntegrity) ? rawIntegrity : null;
    const alg = intObj?.algorithm;
    const digest = intObj?.digest;
    const bodyWithoutIntegrity: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
    for (const [k, v] of Object.entries(rawRec)) {
      if (k !== "integrity") {
        Object.defineProperty(bodyWithoutIntegrity, k, {
          value: v,
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
    }
    const expectedDigest = sha256Hex(canonicalJson(bodyWithoutIntegrity));
    const validIntegrity =
      intObj !== null &&
      alg === "sha256" &&
      typeof digest === "string" &&
      /^[0-9a-f]{64}$/.test(digest) &&
      digest === expectedDigest;
    if (!validIntegrity) {
      findings.push(
        makeFinding({
          ruleId: "evalvcr/doctor-fingerprint-mismatch",
          severity: "error",
          file: displayFile,
          path: "integrity.digest",
          message: "Cassette integrity digest does not match canonical cassette content.",
          remediation: "Run 'evalvcr scrub <path> --write' to recompute fingerprints.",
        })
      );
    }
  }

  for (let i = 0; i < interactions.length; i += 1) {
    const ix = interactions[i]!;
    if (ix.seq !== i) {
      findings.push(
        makeFinding({
          ruleId: "evalvcr/doctor-seq-non-monotonic",
          severity: "warning",
          file: displayFile,
          interactionSeq: ix.seq,
          path: `interactions[${i}].seq`,
          message: `Interaction at index ${i} has non-monotonic seq ${ix.seq} (expected ${i}).`,
          remediation: "Re-save or re-scrub cassette to normalize sequence indices.",
        })
      );
    }
  }

  const firstSeen = new Map<string, { index: number; seq: number }>();
  for (let i = 0; i < interactions.length; i += 1) {
    const ix = interactions[i]!;
    const prev = firstSeen.get(ix.fingerprint);
    if (prev !== undefined) {
      findings.push(
        makeFinding({
          ruleId: "evalvcr/doctor-duplicate-fingerprint",
          severity: "info",
          file: displayFile,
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

  const estimatedBytes = new TextEncoder().encode(JSON.stringify(cassette)).length;
  if (estimatedBytes > maxBytes) {
    findings.push(
      makeFinding({
        ruleId: "evalvcr/doctor-oversized-cassette",
        severity: "warning",
        file: displayFile,
        message: `Cassette payload size (${estimatedBytes} bytes) exceeds limit (${maxBytes} bytes).`,
        remediation: "Trim fixtures or split eval cases into focused cassettes.",
      })
    );
  }
  if (interactions.length > maxInteractions) {
    findings.push(
      makeFinding({
        ruleId: "evalvcr/doctor-oversized-cassette",
        severity: "warning",
        file: displayFile,
        path: "interactions",
        message: `Cassette interaction count (${interactions.length}) exceeds limit (${maxInteractions}).`,
        remediation: "Trim fixtures or split eval cases into focused cassettes.",
      })
    );
  }

  const volatileFindings: DoctorFindingV1[] = [];
  const ancestors = new WeakSet<object>();
  for (const ix of scrubbedCassette.interactions ?? []) {
    if (volatileFindings.length >= MAX_VOLATILE_FINDINGS_PER_CASSETTE) break;
    walkVolatileValues(ix.request.target, "target", 0, ancestors, displayFile, ix.seq, volatileFindings);
    if (ix.request.body !== undefined) {
      walkVolatileValues(ix.request.body, "body", 0, ancestors, displayFile, ix.seq, volatileFindings);
    }
    if (ix.request.mcp?.params !== undefined) {
      walkVolatileValues(
        ix.request.mcp.params,
        "mcp.params",
        0,
        ancestors,
        displayFile,
        ix.seq,
        volatileFindings
      );
    }
  }
  findings.push(...volatileFindings);

  const counts = { error: 0, warning: 0, info: 0 };
  for (const f of findings) {
    if (f.severity === "error") counts.error += 1;
    else if (f.severity === "warning") counts.warning += 1;
    else counts.info += 1;
  }
  const ok =
    failOn === "off"
      ? true
      : failOn === "warning"
        ? counts.error === 0 && counts.warning === 0
        : counts.error === 0;

  return {
    schemaVersion: "evalvcr.doctor.v1",
    ok,
    checked: 1,
    counts,
    findings,
  };
}
