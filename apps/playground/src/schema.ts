// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/src/schema.ts
// language: TypeScript | runtime: Browser SPA (ES2022) | zero-dependency validation & strict drift diffing

import {
  boundedCloneIterative,
  resolveTraversalBudget,
  type ResolvedTraversalBudget,
  type TraversalBudget,
} from "./complexity";
import { diffReportsInBrowser } from "./report-diff";
import type {
  CassetteDriftReport,
  CassetteInteractionV1,
  CassetteV1,
  DoctorSummaryV1,
  DriftDiffItem,
  DriftPairPayload,
  EvalVcrDiffV1,
  InteractionDriftEntry,
  LoadedArtifact,
  ReportDiffPairPayload,
  ReportDiffV1,
  ReportV1,
  VerifySummaryV1,
} from "./types";

const VALID_INTERACTION_KINDS: ReadonlySet<string> = new Set([
  "llm.chat",
  "llm.responses",
  "mcp.stdio",
  "mcp.http",
  "http.fetch",
  "agent.turn",
]);

const VALID_MODES: ReadonlySet<string> = new Set([
  "record",
  "replay",
  "auto",
  "strict",
]);

const VALID_REPORT_STATUSES: ReadonlySet<string> = new Set([
  "passed",
  "failed",
  "error",
]);

const VALID_SPAN_KINDS: ReadonlySet<string> = new Set([
  "eval",
  "llm",
  "mcp",
  "http",
  "tool",
  "custom",
]);

const VALID_SPAN_STATUSES: ReadonlySet<string> = new Set(["ok", "error"]);

const VALID_SEVERITIES: ReadonlySet<string> = new Set([
  "info",
  "warning",
  "error",
]);

function isFiniteNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}

export type ValidationResult<T> =
  | { valid: true; data: T; errors: [] }
  | { valid: false; errors: string[] };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (!isRecord(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function serializeCanonical(
  root: unknown,
  resolved: ResolvedTraversalBudget
): string {
  const out: string[] = [];
  const ancestors = new Set<object>();
  let nodesVisited = 0;
  // Stack tags: 0 = value+depth, 1 = literal token, 2 = pop object ancestor
  const stack: Array<[0, unknown, number] | [1, string] | [2, object]> = [
    [0, root, 0],
  ];

  while (stack.length > 0) {
    const frame = stack.pop()!;
    if (frame[0] === 1) {
      out.push(frame[1]);
      continue;
    }
    if (frame[0] === 2) {
      ancestors.delete(frame[1]);
      continue;
    }
    const value = frame[1];
    const depth = frame[2];
    nodesVisited += 1;
    if (nodesVisited > resolved.maxNodes) {
      out.push('"[MAX_NODES]"');
      continue;
    }
    if (
      value === null ||
      value === undefined ||
      typeof value === "function" ||
      typeof value === "symbol"
    ) {
      out.push("null");
      continue;
    }
    if (typeof value === "bigint") {
      out.push(JSON.stringify(value.toString()));
      continue;
    }
    if (typeof value === "number") {
      out.push(Number.isFinite(value) ? JSON.stringify(value) : "null");
      continue;
    }
    if (typeof value === "string" || typeof value === "boolean") {
      out.push(JSON.stringify(value));
      continue;
    }
    if (value instanceof Date) {
      out.push(
        Number.isFinite(value.getTime())
          ? JSON.stringify(value.toISOString())
          : "null"
      );
      continue;
    }
    if (typeof value !== "object") {
      out.push("null");
      continue;
    }
    if (ancestors.has(value)) {
      out.push('"[CIRCULAR]"');
      continue;
    }
    if (depth >= resolved.maxDepth) {
      out.push('"[MAX_DEPTH]"');
      continue;
    }
    ancestors.add(value);
    const remaining = Math.max(0, resolved.maxNodes - nodesVisited);
    if (Array.isArray(value)) {
      out.push("[");
      stack.push([2, value]);
      stack.push([1, "]"]);
      const truncated = value.length > remaining;
      const limit = truncated ? remaining : value.length;
      if (truncated) {
        stack.push([1, '"[MAX_NODES]"']);
        if (limit > 0) {
          stack.push([1, ","]);
        }
      }
      for (let i = limit - 1; i >= 0; i -= 1) {
        stack.push([0, value[i], depth + 1]);
        if (i > 0) {
          stack.push([1, ","]);
        }
      }
      continue;
    }
    const obj = value as Record<string, unknown>;
    const allKeys = Object.keys(obj);
    const sortedKeys: string[] = [];
    for (let i = 0; i < allKeys.length; i += 1) {
      const key = allKeys[i]!;
      const prop = obj[key];
      if (
        prop !== undefined &&
        typeof prop !== "function" &&
        typeof prop !== "symbol"
      ) {
        sortedKeys.push(key);
      }
    }
    sortedKeys.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    out.push("{");
    stack.push([2, value]);
    stack.push([1, "}"]);
    const truncated = sortedKeys.length > remaining;
    const limit = truncated ? remaining : sortedKeys.length;
    if (truncated) {
      stack.push([1, '"__truncated__":"[MAX_NODES]"']);
      if (limit > 0) {
        stack.push([1, ","]);
      }
    }
    for (let i = limit - 1; i >= 0; i -= 1) {
      const key = sortedKeys[i]!;
      stack.push([0, obj[key], depth + 1]);
      stack.push([1, `${JSON.stringify(key)}:`]);
      if (i > 0) {
        stack.push([1, ","]);
      }
    }
  }

  return out.join("");
}

export function canonicalJson(
  value: unknown,
  budget?: TraversalBudget
): string {
  return serializeCanonical(value, resolveTraversalBudget(budget));
}

const MAX_NON_FINITE_DEPTH = 16_384;

function collectNonFinite(
  root: unknown,
  errors: string[],
  budget?: TraversalBudget
): void {
  const resolved = resolveTraversalBudget(budget);
  const maxDepth =
    budget?.maxDepth !== undefined ? resolved.maxDepth : MAX_NON_FINITE_DEPTH;
  const seen = new WeakSet<object>();
  const stack: Array<[unknown, string, number]> = [[root, "$", 0]];
  let nodesVisited = 0;
  let reportedDepth = false;

  while (stack.length > 0) {
    const [value, path, depth] = stack.pop()!;
    nodesVisited += 1;
    if (nodesVisited > resolved.maxNodes) {
      errors.push(
        `Payload exceeded maximum traversal node budget (${resolved.maxNodes})`
      );
      break;
    }
    if (typeof value === "number") {
      if (!Number.isFinite(value)) {
        errors.push(`${path} must be a finite number`);
      }
      continue;
    }
    if (value === null || typeof value !== "object" || seen.has(value)) {
      continue;
    }
    if (depth >= maxDepth) {
      if (!reportedDepth) {
        reportedDepth = true;
        errors.push(
          `${path} exceeded maximum nesting depth (${maxDepth})`
        );
      }
      continue;
    }
    seen.add(value);
    const remaining = Math.max(0, resolved.maxNodes - nodesVisited);
    if (Array.isArray(value)) {
      const limit = Math.min(value.length, remaining + 1);
      for (let i = limit - 1; i >= 0; i -= 1) {
        stack.push([value[i], `${path}[${i}]`, depth + 1]);
      }
    } else {
      const keys = Object.keys(value);
      const limit = Math.min(keys.length, remaining + 1);
      for (let i = limit - 1; i >= 0; i -= 1) {
        const key = keys[i]!;
        stack.push([
          (value as Record<string, unknown>)[key],
          `${path}.${key}`,
          depth + 1,
        ]);
      }
    }
  }
}

export function validateCassetteV1(input: unknown): ValidationResult<CassetteV1> {
  const errors: string[] = [];
  if (!isRecord(input)) {
    return { valid: false, errors: ["Cassette must be a JSON object"] };
  }
  if (input.schemaVersion !== "evalvcr.cassette.v1") {
    errors.push('schemaVersion must equal "evalvcr.cassette.v1"');
  }
  if (typeof input.id !== "string" || input.id.length === 0) {
    errors.push("id must be a non-empty string");
  }
  if (typeof input.name !== "string" || input.name.length === 0) {
    errors.push("name must be a non-empty string");
  }
  if (typeof input.createdAt !== "string") {
    errors.push("createdAt must be an ISO-8601 string");
  }
  if (typeof input.updatedAt !== "string") {
    errors.push("updatedAt must be an ISO-8601 string");
  }
  if (!isRecord(input.runtime)) {
    errors.push("runtime must be an object");
  } else {
    if (
      input.runtime.language !== "typescript" &&
      input.runtime.language !== "python"
    ) {
      errors.push('runtime.language must be "typescript" or "python"');
    }
    if (typeof input.runtime.sdkVersion !== "string") {
      errors.push("runtime.sdkVersion must be a string");
    }
  }
  if (!isRecord(input.scrubbing)) {
    errors.push("scrubbing must be an object");
  } else {
    if (typeof input.scrubbing.enabled !== "boolean") {
      errors.push("scrubbing.enabled must be a boolean");
    }
    if (
      typeof input.scrubbing.redactedCount !== "number" ||
      !Number.isInteger(input.scrubbing.redactedCount) ||
      input.scrubbing.redactedCount < 0 ||
      input.scrubbing.redactedCount > Number.MAX_SAFE_INTEGER
    ) {
      errors.push("scrubbing.redactedCount must be a non-negative safe integer");
    }
    if (!Array.isArray(input.scrubbing.rulesApplied)) {
      errors.push("scrubbing.rulesApplied must be an array");
    }
  }
  if (input.matching !== undefined) {
    if (!isRecord(input.matching)) {
      errors.push("matching must be an object");
    } else if (input.matching.semanticHeaderAllowlist !== undefined) {
      if (
        !Array.isArray(input.matching.semanticHeaderAllowlist) ||
        input.matching.semanticHeaderAllowlist.some(
          (header) => typeof header !== "string" || header.trim().length === 0
        )
      ) {
        errors.push(
          "matching.semanticHeaderAllowlist must be an array of non-empty strings"
        );
      }
    }
  }
  if (!Array.isArray(input.interactions)) {
    errors.push("interactions must be an array");
  } else {
    input.interactions.forEach((item, idx) => {
      const prefix = `interactions[${idx}]`;
      if (!isRecord(item)) {
        errors.push(`${prefix} must be an object`);
        return;
      }
      if (typeof item.seq !== "number" || !Number.isInteger(item.seq) || item.seq < 0) {
        errors.push(`${prefix}.seq must be a non-negative integer`);
      }
      if (typeof item.kind !== "string" || !VALID_INTERACTION_KINDS.has(item.kind)) {
        errors.push(`${prefix}.kind is invalid`);
      }
      if (typeof item.provider !== "string" || item.provider.length === 0) {
        errors.push(`${prefix}.provider must be a non-empty string`);
      }
      if (
        typeof item.fingerprint !== "string" ||
        !/^[0-9a-f]{64}$/.test(item.fingerprint)
      ) {
        errors.push(`${prefix}.fingerprint must be a 64-char lowercase hex SHA-256`);
      }
      if (typeof item.timestamp !== "string") {
        errors.push(`${prefix}.timestamp must be a string`);
      }
      if (typeof item.durationMs !== "number" || !Number.isFinite(item.durationMs) || item.durationMs < 0) {
        errors.push(`${prefix}.durationMs must be a non-negative number`);
      }
      if (!isRecord(item.request) || typeof item.request.target !== "string") {
        errors.push(`${prefix}.request.target must be a string`);
      }
      if (!isRecord(item.response)) {
        errors.push(`${prefix}.response must be an object`);
      }
      if (Array.isArray(item.scrubbedFields) && item.scrubbedFields.some((field) => typeof field !== "string")) {
        errors.push(`${prefix}.scrubbedFields must be an array of strings`);
      }
      if (item.usage !== undefined) {
        if (!isRecord(item.usage)) {
          errors.push(`${prefix}.usage must be an object`);
        } else {
          for (const key of ["inputTokens", "outputTokens", "totalTokens", "costUsd"] as const) {
            if (item.usage[key] !== undefined && !isFiniteNumber(item.usage[key])) {
              errors.push(`${prefix}.usage.${key} must be a finite number`);
            }
          }
        }
      }
      if (isRecord(item.response) && isRecord(item.response.sdk) && item.response.sdk.toolCalls !== undefined) {
        if (!Array.isArray(item.response.sdk.toolCalls)) {
          errors.push(`${prefix}.response.sdk.toolCalls must be an array`);
        }
      }
    });
  }

  if (errors.length > 0) {
    return { valid: false, errors };
  }
  collectNonFinite(input, errors);
  if (errors.length > 0) {
    return { valid: false, errors };
  }
  return { valid: true, data: input as unknown as CassetteV1, errors: [] };
}

export function validateReportV1(input: unknown): ValidationResult<ReportV1> {
  const errors: string[] = [];
  if (!isRecord(input)) {
    return { valid: false, errors: ["Report must be a JSON object"] };
  }
  if (input.schemaVersion !== "evalvcr.report.v1") {
    errors.push('schemaVersion must equal "evalvcr.report.v1"');
  }
  if (typeof input.runId !== "string" || input.runId.length === 0) {
    errors.push("runId must be a non-empty string");
  }
  if (typeof input.createdAt !== "string") {
    errors.push("createdAt must be an ISO-8601 string");
  }
  if (typeof input.durationMs !== "number" || !Number.isFinite(input.durationMs) || input.durationMs < 0) {
    errors.push("durationMs must be a non-negative number");
  }
  if (typeof input.mode !== "string" || !VALID_MODES.has(input.mode)) {
    errors.push("mode must be one of record|replay|auto|strict");
  }
  if (!isRecord(input.runtime)) {
    errors.push("runtime must be an object");
  } else {
    if (
      input.runtime.language !== "typescript" &&
      input.runtime.language !== "python"
    ) {
      errors.push('runtime.language must be "typescript" or "python"');
    }
    if (typeof input.runtime.version !== "string") {
      errors.push("runtime.version must be a string");
    }
  }
  if (typeof input.threshold !== "number" || !Number.isFinite(input.threshold)) {
    errors.push("threshold must be a number");
  }
  if (
    typeof input.status !== "string" ||
    !VALID_REPORT_STATUSES.has(input.status)
  ) {
    errors.push('status must be "passed", "failed", or "error"');
  }
  if (input.exitCode !== 0 && input.exitCode !== 1 && input.exitCode !== 2) {
    errors.push("exitCode must be 0, 1, or 2");
  }
  if (!isRecord(input.summary)) {
    errors.push("summary must be an object");
  } else {
    const requiredNums = [
      "suitesTotal",
      "suitesPassed",
      "casesTotal",
      "casesPassed",
      "casesFailed",
      "trialsTotal",
      "averageScore",
      "passRate",
      "totalDurationMs",
      "totalTokens",
      "totalCostUsd",
      "findingsCount",
    ];
    for (const key of requiredNums) {
      if (!isFiniteNumber(input.summary[key])) {
        errors.push(`summary.${key} must be a finite number`);
      }
    }
    if (!isRecord(input.summary.findingsBySeverity)) {
      errors.push("summary.findingsBySeverity must be an object");
    } else {
      for (const sev of ["error", "warning", "info"]) {
        if (!isFiniteNumber(input.summary.findingsBySeverity[sev])) {
          errors.push(`summary.findingsBySeverity.${sev} must be a finite number`);
        }
      }
    }
  }
  if (!Array.isArray(input.suites)) {
    errors.push("suites must be an array");
  } else {
    input.suites.forEach((suite, sIdx) => {
      const sp = `suites[${sIdx}]`;
      if (!isRecord(suite)) {
        errors.push(`${sp} must be an object`);
        return;
      }
      if (typeof suite.name !== "string" || suite.name.length === 0) {
        errors.push(`${sp}.name must be a non-empty string`);
      }
      if (!isFiniteNumber(suite.threshold) || !isFiniteNumber(suite.averageScore) || !isFiniteNumber(suite.durationMs)) {
        errors.push(`${sp} numeric metrics must be finite numbers`);
      }
      if (typeof suite.passed !== "boolean") {
        errors.push(`${sp}.passed must be a boolean`);
      }
      if (!Array.isArray(suite.cases)) {
        errors.push(`${sp}.cases must be an array`);
        return;
      }
      suite.cases.forEach((c, cIdx) => {
        const cp = `${sp}.cases[${cIdx}]`;
        if (!isRecord(c)) {
          errors.push(`${cp} must be an object`);
          return;
        }
        if (typeof c.id !== "string" || typeof c.name !== "string") {
          errors.push(`${cp}.id and ${cp}.name must be strings`);
        }
        if (typeof c.passed !== "boolean" || !isFiniteNumber(c.averageScore) || !isFiniteNumber(c.durationMs)) {
          errors.push(`${cp} passed/averageScore/durationMs are invalid`);
        }
        if (!Array.isArray(c.trials)) {
          errors.push(`${cp}.trials must be an array`);
          return;
        }
        c.trials.forEach((t, tIdx) => {
          const tp = `${cp}.trials[${tIdx}]`;
          if (!isRecord(t)) {
            errors.push(`${tp} must be an object`);
            return;
          }
          if (!isFiniteNumber(t.trialIndex) || !isFiniteNumber(t.score) || !isFiniteNumber(t.durationMs) || typeof t.passed !== "boolean") {
            errors.push(`${tp} trial metrics are invalid`);
          }
          if (!Array.isArray(t.scores)) {
            errors.push(`${tp}.scores must be an array`);
          } else {
            t.scores.forEach((score, scoreIdx) => {
              const spath = `${tp}.scores[${scoreIdx}]`;
              if (!isRecord(score)) {
                errors.push(`${spath} must be an object`);
                return;
              }
              if (typeof score.name !== "string" || score.name.length === 0) {
                errors.push(`${spath}.name must be a non-empty string`);
              }
              if (!isFiniteNumber(score.score)) {
                errors.push(`${spath}.score must be a finite number`);
              }
            });
          }
          if (!Array.isArray(t.traces)) {
            errors.push(`${tp}.traces must be an array`);
          } else {
            t.traces.forEach((tr, trIdx) => {
              const trp = `${tp}.traces[${trIdx}]`;
              if (!isRecord(tr)) {
                errors.push(`${trp} must be an object`);
                return;
              }
              if (typeof tr.spanId !== "string" || typeof tr.name !== "string") {
                errors.push(`${trp}.spanId and ${trp}.name must be strings`);
              }
              if (typeof tr.kind !== "string" || !VALID_SPAN_KINDS.has(tr.kind)) {
                errors.push(`${trp}.kind is invalid`);
              }
              if (typeof tr.status !== "string" || !VALID_SPAN_STATUSES.has(tr.status)) {
                errors.push(`${trp}.status must be "ok" or "error"`);
              }
              if (!isFiniteNumber(tr.startMs) || !isFiniteNumber(tr.durationMs)) {
                errors.push(`${trp}.startMs and ${trp}.durationMs must be finite numbers`);
              }
            });
          }
        });
      });
    });
  }
  if (!Array.isArray(input.findings)) {
    errors.push("findings must be an array");
  } else {
    input.findings.forEach((f, fIdx) => {
      const fp = `findings[${fIdx}]`;
      if (!isRecord(f)) {
        errors.push(`${fp} must be an object`);
        return;
      }
      if (typeof f.ruleId !== "string" || typeof f.message !== "string" || typeof f.remediation !== "string") {
        errors.push(`${fp} ruleId/message/remediation must be strings`);
      }
      if (typeof f.severity !== "string" || !VALID_SEVERITIES.has(f.severity)) {
        errors.push(`${fp}.severity must be info|warning|error`);
      }
    });
  }

  if (errors.length > 0) {
    return { valid: false, errors };
  }
  collectNonFinite(input, errors);
  if (errors.length > 0) {
    return { valid: false, errors };
  }
  return { valid: true, data: input as unknown as ReportV1, errors: [] };
}

export function validateDriftPair(
  input: unknown
): ValidationResult<DriftPairPayload> {
  if (!isRecord(input)) {
    return { valid: false, errors: ["Drift pair payload must be a JSON object"] };
  }
  const errors: string[] = [];
  if (input.schemaVersion !== "evalvcr.drift-pair.v1") {
    errors.push('schemaVersion must equal "evalvcr.drift-pair.v1"');
  }
  if (typeof input.name !== "string" || input.name.length === 0) {
    errors.push("name must be a non-empty string");
  }
  const expectedResult = validateCassetteV1(input.expected);
  if (!expectedResult.valid) {
    errors.push(...expectedResult.errors.map((err) => `expected.${err}`));
  }
  const actualResult = validateCassetteV1(input.actual);
  if (!actualResult.valid) {
    errors.push(...actualResult.errors.map((err) => `actual.${err}`));
  }
  if (errors.length > 0) {
    return { valid: false, errors };
  }
  return {
    valid: true,
    data: input as unknown as DriftPairPayload,
    errors: [],
  };
}

const VALID_DIFF_STATUSES: ReadonlySet<string> = new Set([
  "match",
  "drifted",
  "missing",
  "extra",
]);

export function validateDiffV1(input: unknown): ValidationResult<EvalVcrDiffV1> {
  const errors: string[] = [];
  if (!isRecord(input)) {
    return { valid: false, errors: ["Diff report must be a JSON object"] };
  }
  if (input.schemaVersion !== "evalvcr.diff.v1") {
    errors.push('schemaVersion must equal "evalvcr.diff.v1"');
  }
  if (typeof input.hasDrift !== "boolean") {
    errors.push("hasDrift must be a boolean");
  }
  if (typeof input.ignoreResponse !== "boolean") {
    errors.push("ignoreResponse must be a boolean");
  }
  for (const side of ["baseline", "actual"] as const) {
    const meta = input[side];
    if (!isRecord(meta)) {
      errors.push(`${side} must be an object`);
      continue;
    }
    if (typeof meta.name !== "string" || meta.name.length === 0) {
      errors.push(`${side}.name must be a non-empty string`);
    }
    if (typeof meta.language !== "string") {
      errors.push(`${side}.language must be a string`);
    }
    if (typeof meta.sdkVersion !== "string") {
      errors.push(`${side}.sdkVersion must be a string`);
    }
    if (!isFiniteNumber(meta.interactions)) {
      errors.push(`${side}.interactions must be a finite number`);
    }
  }
  if (!isRecord(input.summary)) {
    errors.push("summary must be an object");
  } else {
    for (const key of [
      "baselineInteractions",
      "actualInteractions",
      "matchedCount",
      "driftedCount",
      "missingCount",
      "extraCount",
      "totalDiffs",
    ]) {
      if (!isFiniteNumber(input.summary[key])) {
        errors.push(`summary.${key} must be a finite number`);
      }
    }
  }
  if (!Array.isArray(input.entries)) {
    errors.push("entries must be an array");
  } else {
    input.entries.forEach((entry, idx) => {
      const prefix = `entries[${idx}]`;
      if (!isRecord(entry)) {
        errors.push(`${prefix} must be an object`);
        return;
      }
      if (!isFiniteNumber(entry.seq)) {
        errors.push(`${prefix}.seq must be a finite number`);
      }
      if (typeof entry.status !== "string" || !VALID_DIFF_STATUSES.has(entry.status)) {
        errors.push(`${prefix}.status is invalid`);
      }
      if (!Array.isArray(entry.diffs)) {
        errors.push(`${prefix}.diffs must be an array`);
      } else {
        entry.diffs.forEach((diff, dIdx) => {
          if (!isRecord(diff) || typeof diff.path !== "string") {
            errors.push(`${prefix}.diffs[${dIdx}].path must be a string`);
          }
        });
      }
    });
  }
  if (errors.length > 0) {
    return { valid: false, errors };
  }
  collectNonFinite(input, errors);
  if (errors.length > 0) {
    return { valid: false, errors };
  }
  return { valid: true, data: input as unknown as EvalVcrDiffV1, errors: [] };
}

export function validateDoctorV1(input: unknown): ValidationResult<DoctorSummaryV1> {
  const errors: string[] = [];
  if (!isRecord(input)) {
    return { valid: false, errors: ["Doctor report must be a JSON object"] };
  }
  if (input.schemaVersion !== "evalvcr.doctor.v1") {
    errors.push('schemaVersion must equal "evalvcr.doctor.v1"');
  }
  if (typeof input.ok !== "boolean") errors.push("ok must be a boolean");
  if (!isFiniteNumber(input.checked)) errors.push("checked must be a finite number");
  if (!isRecord(input.counts)) {
    errors.push("counts must be an object");
  } else {
    for (const key of ["error", "warning", "info"] as const) {
      if (!isFiniteNumber(input.counts[key])) {
        errors.push(`counts.${key} must be a finite number`);
      }
    }
  }
  if (!Array.isArray(input.findings)) {
    errors.push("findings must be an array");
  } else {
    input.findings.forEach((f, idx) => {
      if (!isRecord(f)) {
        errors.push(`findings[${idx}] must be an object`);
        return;
      }
      if (
        typeof f.ruleId !== "string" ||
        typeof f.file !== "string" ||
        typeof f.message !== "string" ||
        typeof f.remediation !== "string"
      ) {
        errors.push(`findings[${idx}] ruleId/file/message/remediation must be strings`);
      }
      if (typeof f.severity !== "string" || !VALID_SEVERITIES.has(f.severity)) {
        errors.push(`findings[${idx}].severity must be info|warning|error`);
      }
      if (
        f.interactionSeq !== undefined &&
        (!isFiniteNumber(f.interactionSeq) ||
          !Number.isSafeInteger(f.interactionSeq) ||
          f.interactionSeq < 0)
      ) {
        errors.push(`findings[${idx}].interactionSeq must be a non-negative safe integer`);
      }
      if (f.path !== undefined && typeof f.path !== "string") {
        errors.push(`findings[${idx}].path must be a string`);
      }
      if (f.suggestedNormalizer !== undefined && typeof f.suggestedNormalizer !== "string") {
        errors.push(`findings[${idx}].suggestedNormalizer must be a string`);
      }
    });
  }
  if (errors.length > 0) return { valid: false, errors };
  collectNonFinite(input, errors);
  if (errors.length > 0) return { valid: false, errors };
  return { valid: true, data: input as unknown as DoctorSummaryV1, errors: [] };
}

export function validateVerifyV1(input: unknown): ValidationResult<VerifySummaryV1> {
  const errors: string[] = [];
  if (!isRecord(input)) {
    return { valid: false, errors: ["Verify report must be a JSON object"] };
  }
  if (input.schemaVersion !== "evalvcr.verify.v1") {
    errors.push('schemaVersion must equal "evalvcr.verify.v1"');
  }
  if (typeof input.ok !== "boolean") errors.push("ok must be a boolean");
  for (const key of ["checked", "passed", "failed"] as const) {
    if (!isFiniteNumber(input[key])) errors.push(`${key} must be a finite number`);
  }
  if (!Array.isArray(input.files)) {
    errors.push("files must be an array");
  } else {
    input.files.forEach((f, idx) => {
      if (!isRecord(f)) {
        errors.push(`files[${idx}] must be an object`);
        return;
      }
      if (typeof f.file !== "string" || typeof f.ok !== "boolean") {
        errors.push(`files[${idx}].file/ok invalid`);
      }
      if (f.kind !== "cassette" && f.kind !== "report" && f.kind !== "unknown") {
        errors.push(`files[${idx}].kind must be cassette|report|unknown`);
      }
      if (!Array.isArray(f.issues) || f.issues.some((i) => typeof i !== "string")) {
        errors.push(`files[${idx}].issues must be an array of strings`);
      }
    });
  }
  if (errors.length > 0) return { valid: false, errors };
  collectNonFinite(input, errors);
  if (errors.length > 0) return { valid: false, errors };
  return { valid: true, data: input as unknown as VerifySummaryV1, errors: [] };
}

function validateBudgetObject(
  budget: unknown,
  prefix: string,
  errors: string[]
): void {
  if (!isRecord(budget)) {
    errors.push(`${prefix} must be an object`);
    return;
  }
  for (const [k, max] of [
    ["maxScoreDrop", 1],
    ["maxLatencyIncreasePct", undefined],
    ["maxTokenIncreasePct", undefined],
    ["maxCostIncreaseUsd", undefined],
  ] as const) {
    const val = budget[k];
    if (val !== undefined) {
      if (!isFiniteNumber(val) || val < 0 || (max !== undefined && val > max)) {
        errors.push(
          `${prefix}.${k} must be a finite number ${max !== undefined ? `in 0..${max}` : ">= 0"}`
        );
      }
    }
  }
  if (budget.failOnNewFinding !== undefined) {
    const g =
      typeof budget.failOnNewFinding === "string"
        ? budget.failOnNewFinding.toLowerCase()
        : "";
    if (g !== "error" && g !== "warning" && g !== "info" && g !== "off") {
      errors.push(`${prefix}.failOnNewFinding must be error|warning|info|off`);
    }
  }
}

export function validateReportDiffV1(input: unknown): ValidationResult<ReportDiffV1> {
  const errors: string[] = [];
  if (!isRecord(input)) {
    return { valid: false, errors: ["Report diff must be a JSON object"] };
  }
  if (input.schemaVersion !== "evalvcr.report-diff.v1") {
    errors.push('schemaVersion must equal "evalvcr.report-diff.v1"');
  }
  if (typeof input.hasRegression !== "boolean") {
    errors.push("hasRegression must be a boolean");
  }
  for (const side of ["baseline", "current"] as const) {
    const meta = input[side];
    if (!isRecord(meta)) {
      errors.push(`${side} must be an object`);
      continue;
    }
    if (typeof meta.runId !== "string" || typeof meta.status !== "string") {
      errors.push(`${side}.runId and status must be strings`);
    }
    if (!isFiniteNumber(meta.averageScore) || !isFiniteNumber(meta.passRate)) {
      errors.push(`${side}.averageScore and passRate must be finite numbers`);
    }
  }
  if (!isRecord(input.deltas)) {
    errors.push("deltas must be an object");
  } else {
    for (const key of [
      "averageScore",
      "passRate",
      "casesPassed",
      "casesFailed",
      "findingsCount",
      "totalDurationMs",
      "totalTokens",
      "totalCostUsd",
    ] as const) {
      if (!isFiniteNumber(input.deltas[key])) {
        errors.push(`deltas.${key} must be a finite number`);
      }
    }
  }
  if (!isRecord(input.counts)) {
    errors.push("counts must be an object");
  } else {
    for (const key of [
      "regressedCases",
      "improvedCases",
      "unchangedCases",
      "addedCases",
      "removedCases",
      "newFindings",
      "resolvedFindings",
    ] as const) {
      const val = input.counts[key];
      if (!isFiniteNumber(val) || !Number.isSafeInteger(val) || val < 0) {
        errors.push(`counts.${key} must be a non-negative safe integer`);
      }
    }
  }
  for (const arrKey of ["regressions", "improvements"] as const) {
    if (!Array.isArray(input[arrKey])) {
      errors.push(`${arrKey} must be an array`);
    } else {
      (input[arrKey] as unknown[]).forEach((item, idx) => {
        if (!isRecord(item)) {
          errors.push(`${arrKey}[${idx}] must be an object`);
          return;
        }
        if (typeof item.suite !== "string" || typeof item.caseName !== "string") {
          errors.push(`${arrKey}[${idx}].suite and caseName must be strings`);
        }
        if (
          typeof item.baselinePassed !== "boolean" ||
          typeof item.currentPassed !== "boolean" ||
          !isFiniteNumber(item.baselineScore) ||
          !isFiniteNumber(item.currentScore) ||
          !isFiniteNumber(item.scoreDelta)
        ) {
          errors.push(`${arrKey}[${idx}] score/status fields invalid`);
        }
      });
    }
  }
  for (const arrKey of ["addedCases", "removedCases"] as const) {
    if (!Array.isArray(input[arrKey])) {
      errors.push(`${arrKey} must be an array`);
    } else {
      (input[arrKey] as unknown[]).forEach((item, idx) => {
        if (!isRecord(item) || typeof item.suite !== "string" || typeof item.caseName !== "string") {
          errors.push(`${arrKey}[${idx}] must be an object with suite and caseName strings`);
        }
      });
    }
  }
  for (const arrKey of ["newFindings", "resolvedFindings"] as const) {
    if (!Array.isArray(input[arrKey])) {
      errors.push(`${arrKey} must be an array`);
    } else {
      (input[arrKey] as unknown[]).forEach((item, idx) => {
        if (!isRecord(item)) {
          errors.push(`${arrKey}[${idx}] must be an object`);
          return;
        }
        if (
          typeof item.ruleId !== "string" ||
          typeof item.message !== "string" ||
          typeof item.remediation !== "string" ||
          typeof item.severity !== "string" ||
          !VALID_SEVERITIES.has(item.severity)
        ) {
          errors.push(`${arrKey}[${idx}] finding fields invalid`);
        }
      });
    }
  }
  if (input.budget !== undefined) {
    validateBudgetObject(input.budget, "budget", errors);
  }
  if (input.budgetChecks !== undefined) {
    if (!Array.isArray(input.budgetChecks)) {
      errors.push("budgetChecks must be an array");
    } else {
      input.budgetChecks.forEach((chk, idx) => {
        if (
          !isRecord(chk) ||
          typeof chk.metric !== "string" ||
          typeof chk.passed !== "boolean" ||
          typeof chk.message !== "string"
        ) {
          errors.push(`budgetChecks[${idx}] must have metric, passed, and message`);
        }
      });
    }
  }
  if (errors.length > 0) return { valid: false, errors };
  collectNonFinite(input, errors);
  if (errors.length > 0) return { valid: false, errors };
  return { valid: true, data: input as unknown as ReportDiffV1, errors: [] };
}

export function validateReportDiffPair(
  input: unknown
): ValidationResult<ReportDiffPairPayload> {
  const errors: string[] = [];
  if (!isRecord(input)) {
    return { valid: false, errors: ["Report diff pair payload must be a JSON object"] };
  }
  if (input.schemaVersion !== "evalvcr.report-diff-pair.v1") {
    errors.push('schemaVersion must equal "evalvcr.report-diff-pair.v1"');
  }
  if (typeof input.name !== "string" || input.name.length === 0) {
    errors.push("name must be a non-empty string");
  }
  const baseRes = validateReportV1(input.baseline);
  if (!baseRes.valid) errors.push(...baseRes.errors.map((e) => `baseline.${e}`));
  const currRes = validateReportV1(input.current);
  if (!currRes.valid) errors.push(...currRes.errors.map((e) => `current.${e}`));
  if (input.budget !== undefined) {
    validateBudgetObject(input.budget, "budget", errors);
  }
  if (errors.length > 0) return { valid: false, errors };
  return { valid: true, data: input as unknown as ReportDiffPairPayload, errors: [] };
}

export type ParseArtifactResult =
  | { ok: true; artifact: LoadedArtifact }
  | { ok: false; errors: string[] };

export function parseEvalVcrJson(
  rawText: string,
  label = "Pasted JSON"
): ParseArtifactResult {
  return parseArtifactJson(rawText, label);
}

export function parseArtifactJson(
  rawText: string,
  label = "Pasted JSON"
): ParseArtifactResult {
  const trimmed = rawText.trim();
  if (!trimmed) {
    return {
      ok: false,
      errors: ["Input is empty. Paste or drop an evalvcr Report v1 or Cassette v1 JSON file."],
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch (err) {
    const message = err instanceof Error ? err.message : "Syntax error";
    return {
      ok: false,
      errors: [`Invalid JSON: ${message}`],
    };
  }

  if (!isRecord(parsed)) {
    return {
      ok: false,
      errors: ["Top-level JSON value must be an object with schemaVersion."],
    };
  }

  if (parsed.schemaVersion === "evalvcr.report.v1") {
    const res = validateReportV1(parsed);
    if (!res.valid) {
      return { ok: false, errors: res.errors };
    }
    return { ok: true, artifact: { kind: "report", report: res.data, label } };
  }

  if (parsed.schemaVersion === "evalvcr.cassette.v1") {
    const res = validateCassetteV1(parsed);
    if (!res.valid) {
      return { ok: false, errors: res.errors };
    }
    return {
      ok: true,
      artifact: { kind: "cassette", cassette: res.data, label },
    };
  }

  if (parsed.schemaVersion === "evalvcr.drift-pair.v1") {
    const res = validateDriftPair(parsed);
    if (!res.valid) {
      return { ok: false, errors: res.errors };
    }
    return {
      ok: true,
      artifact: {
        kind: "drift-pair",
        name: res.data.name,
        expected: res.data.expected,
        actual: res.data.actual,
        label,
      },
    };
  }

  if (parsed.schemaVersion === "evalvcr.diff.v1") {
    const res = validateDiffV1(parsed);
    if (!res.valid) {
      return { ok: false, errors: res.errors };
    }
    return {
      ok: true,
      artifact: { kind: "diff", diff: res.data, label },
    };
  }

  if (parsed.schemaVersion === "evalvcr.doctor.v1") {
    const res = validateDoctorV1(parsed);
    if (!res.valid) {
      return { ok: false, errors: res.errors };
    }
    return {
      ok: true,
      artifact: { kind: "doctor", doctor: res.data, label },
    };
  }

  if (parsed.schemaVersion === "evalvcr.verify.v1") {
    const res = validateVerifyV1(parsed);
    if (!res.valid) {
      return { ok: false, errors: res.errors };
    }
    return {
      ok: true,
      artifact: { kind: "verify", verify: res.data, label },
    };
  }

  if (parsed.schemaVersion === "evalvcr.report-diff.v1") {
    const res = validateReportDiffV1(parsed);
    if (!res.valid) {
      return { ok: false, errors: res.errors };
    }
    return {
      ok: true,
      artifact: { kind: "report-diff", reportDiff: res.data, label },
    };
  }

  if (parsed.schemaVersion === "evalvcr.report-diff-pair.v1") {
    const res = validateReportDiffPair(parsed);
    if (!res.valid) {
      return { ok: false, errors: res.errors };
    }
    const reportDiff = diffReportsInBrowser(
      res.data.baseline,
      res.data.current,
      res.data.budget
    );
    return {
      ok: true,
      artifact: {
        kind: "report-diff",
        reportDiff,
        baseline: res.data.baseline,
        current: res.data.current,
        label,
      },
    };
  }

  return {
    ok: false,
    errors: [
      `Unsupported or missing schemaVersion (${JSON.stringify(parsed.schemaVersion)}). Expected "evalvcr.report.v1", "evalvcr.cassette.v1", "evalvcr.drift-pair.v1", "evalvcr.diff.v1", "evalvcr.doctor.v1", "evalvcr.verify.v1", "evalvcr.report-diff.v1", or "evalvcr.report-diff-pair.v1".`,
    ],
  };
}

function sanitizeDiffValue(
  root: unknown,
  initialAncestors: ReadonlyMap<object, number>,
  resolved: ResolvedTraversalBudget
): unknown {
  return boundedCloneIterative(root, resolved, {
    initialAncestors,
    preserveNonPlain: true,
  });
}

export function diffValues(
  expected: unknown,
  actual: unknown,
  path = "",
  budget?: TraversalBudget
): DriftDiffItem[] {
  return compareDiffValues(expected, actual, path, resolveTraversalBudget(budget));
}

function compareDiffValues(
  rootExpected: unknown,
  rootActual: unknown,
  rootPath: string,
  resolved: ResolvedTraversalBudget
): DriftDiffItem[] {
  type CompareFrame =
    | {
        kind: "compare";
        expected: unknown;
        actual: unknown;
        path: string;
        depth: number;
      }
    | {
        kind: "missing";
        path: string;
        missingSide: "expected" | "actual";
        presentValue: unknown;
      }
    | { kind: "leave"; expObj: object; actObj: object };

  const diffs: DriftDiffItem[] = [];
  const expectedAncestors = new Map<object, number>();
  const actualAncestors = new Map<object, number>();
  const stack: CompareFrame[] = [
    {
      kind: "compare",
      expected: rootExpected,
      actual: rootActual,
      path: rootPath,
      depth: 0,
    },
  ];
  let nodesVisited = 0;

  const pushDiff = (item: DriftDiffItem): boolean => {
    if (diffs.length >= resolved.maxDiffs) {
      diffs.push({
        path: item.path || "<truncated>",
        expected: "[MAX_DIFFS]",
        actual: `Diff output truncated at ${resolved.maxDiffs} items`,
      });
      return false;
    }
    diffs.push(item);
    return true;
  };

  while (stack.length > 0) {
    const frame = stack.pop()!;
    if (frame.kind === "leave") {
      expectedAncestors.delete(frame.expObj);
      actualAncestors.delete(frame.actObj);
      continue;
    }

    nodesVisited += 1;
    if (nodesVisited > resolved.maxNodes) {
      diffs.push({
        path: frame.path || "<truncated>",
        expected: "[MAX_NODES]",
        actual: `Diff traversal truncated at ${resolved.maxNodes} nodes`,
      });
      break;
    }

    if (frame.kind === "missing") {
      const sanitized = sanitizeDiffValue(
        frame.presentValue,
        frame.missingSide === "expected" ? actualAncestors : expectedAncestors,
        resolved
      );
      const item: DriftDiffItem =
        frame.missingSide === "expected"
          ? { path: frame.path, expected: undefined, actual: sanitized }
          : { path: frame.path, expected: sanitized, actual: undefined };
      if (!pushDiff(item)) {
        break;
      }
      continue;
    }

    const { expected, actual, path, depth } = frame;
    const expDepth =
      typeof expected === "object" && expected !== null
        ? expectedAncestors.get(expected)
        : undefined;
    const actDepth =
      typeof actual === "object" && actual !== null
        ? actualAncestors.get(actual)
        : undefined;
    if (expDepth !== undefined || actDepth !== undefined) {
      if (expDepth !== undefined && actDepth !== undefined && expDepth === actDepth) {
        continue;
      }
      const safeExp =
        expDepth !== undefined
          ? "[CIRCULAR]"
          : sanitizeDiffValue(expected, expectedAncestors, resolved);
      const safeAct =
        actDepth !== undefined
          ? "[CIRCULAR]"
          : sanitizeDiffValue(actual, actualAncestors, resolved);
      if (!pushDiff({ path: path || "<root>", expected: safeExp, actual: safeAct })) {
        break;
      }
      continue;
    }

    const bothArrays = Array.isArray(expected) && Array.isArray(actual);
    const bothPlain = !bothArrays && isPlainObject(expected) && isPlainObject(actual);
    if ((bothArrays || bothPlain) && depth >= resolved.maxDepth) {
      if (
        !pushDiff({
          path: path || "<root>",
          expected: "[MAX_DEPTH]",
          actual: `Diff traversal truncated at depth ${resolved.maxDepth}`,
        })
      ) {
        break;
      }
      continue;
    }

    const remaining = Math.max(0, resolved.maxNodes - nodesVisited);

    if (bothArrays) {
      expectedAncestors.set(expected, depth);
      actualAncestors.set(actual, depth);
      stack.push({ kind: "leave", expObj: expected, actObj: actual });
      if (expected.length !== actual.length) {
        if (
          !pushDiff({
            path: `${path}.length`,
            expected: expected.length,
            actual: actual.length,
          })
        ) {
          break;
        }
      }
      const maxLen = Math.max(expected.length, actual.length);
      const limit = Math.min(maxLen, remaining + 1);
      for (let i = limit - 1; i >= 0; i -= 1) {
        const itemPath = `${path}[${i}]`;
        if (i >= expected.length) {
          stack.push({
            kind: "missing",
            path: itemPath,
            missingSide: "expected",
            presentValue: actual[i],
          });
        } else if (i >= actual.length) {
          stack.push({
            kind: "missing",
            path: itemPath,
            missingSide: "actual",
            presentValue: expected[i],
          });
        } else {
          stack.push({
            kind: "compare",
            expected: expected[i],
            actual: actual[i],
            path: itemPath,
            depth: depth + 1,
          });
        }
      }
      continue;
    }

    if (bothPlain) {
      expectedAncestors.set(expected, depth);
      actualAncestors.set(actual, depth);
      stack.push({ kind: "leave", expObj: expected, actObj: actual });
      const keySet = new Set<string>(Object.keys(expected));
      for (const k of Object.keys(actual)) {
        keySet.add(k);
      }
      const keys = Array.from(keySet).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      const activeEntries: Array<{
        key: string;
        expHas: boolean;
        actHas: boolean;
      }> = [];
      for (let i = 0; i < keys.length; i += 1) {
        const key = keys[i]!;
        const expHas =
          Object.prototype.hasOwnProperty.call(expected, key) &&
          expected[key] !== undefined &&
          typeof expected[key] !== "function" &&
          typeof expected[key] !== "symbol";
        const actHas =
          Object.prototype.hasOwnProperty.call(actual, key) &&
          actual[key] !== undefined &&
          typeof actual[key] !== "function" &&
          typeof actual[key] !== "symbol";
        if (expHas || actHas) {
          activeEntries.push({ key, expHas, actHas });
        }
      }
      const limit = Math.min(activeEntries.length, remaining + 1);
      for (let i = limit - 1; i >= 0; i -= 1) {
        const { key, expHas, actHas } = activeEntries[i]!;
        const nextPath = path ? `${path}.${key}` : key;
        if (!expHas) {
          stack.push({
            kind: "missing",
            path: nextPath,
            missingSide: "expected",
            presentValue: actual[key],
          });
        } else if (!actHas) {
          stack.push({
            kind: "missing",
            path: nextPath,
            missingSide: "actual",
            presentValue: expected[key],
          });
        } else {
          stack.push({
            kind: "compare",
            expected: expected[key],
            actual: actual[key],
            path: nextPath,
            depth: depth + 1,
          });
        }
      }
      continue;
    }

    if (serializeCanonical(expected, resolved) === serializeCanonical(actual, resolved)) {
      continue;
    }

    if (
      !pushDiff({
        path: path || "<root>",
        expected: sanitizeDiffValue(expected, expectedAncestors, resolved),
        actual: sanitizeDiffValue(actual, actualAncestors, resolved),
      })
    ) {
      break;
    }
  }

  return diffs;
}

function buildComparableEnvelope(interaction: CassetteInteractionV1): Record<string, unknown> {
  return {
    kind: interaction.kind,
    provider: interaction.provider,
    method: interaction.request.method ?? "",
    target: interaction.request.target,
    body: interaction.request.body ?? null,
    mcp: interaction.request.mcp
      ? {
          jsonrpc: "2.0",
          method: interaction.request.mcp.method,
          params: interaction.request.mcp.params ?? null,
          transport: interaction.request.mcp.transport,
        }
      : null,
    sdk: interaction.request.sdk
      ? {
          adapter: interaction.request.sdk.adapter,
          model: interaction.request.sdk.model ?? null,
          operation: interaction.request.sdk.operation ?? null,
        }
      : null,
  };
}

function buildComparableResponse(
  response: CassetteInteractionV1["response"]
): Record<string, unknown> {
  if (!response.mcp) {
    return response as unknown as Record<string, unknown>;
  }
  const { id: _ignoredId, ...mcpRest } = response.mcp;
  return {
    ...response,
    mcp: mcpRest,
  };
}

export function computeCassetteDrift(
  expected: CassetteV1,
  actual: CassetteV1,
  options: { ignoreResponse?: boolean } = {}
): CassetteDriftReport {
  const ignoreResponse = options.ignoreResponse === true;
  const maxLen = Math.max(expected.interactions.length, actual.interactions.length);
  const entries: InteractionDriftEntry[] = [];
  let matchedCount = 0;
  let driftedCount = 0;
  let missingCount = 0;
  let extraCount = 0;

  for (let i = 0; i < maxLen; i += 1) {
    const exp = expected.interactions[i];
    const act = actual.interactions[i];

    if (exp && !act) {
      missingCount += 1;
      entries.push({
        seq: i,
        status: "missing",
        expectedFingerprint: exp.fingerprint,
        expectedKind: exp.kind,
        expectedTarget: exp.request.target,
        diffs: [
          {
            path: `interactions[${i}]`,
            expected: buildComparableEnvelope(exp),
            actual: undefined,
          },
        ],
      });
      continue;
    }

    if (!exp && act) {
      extraCount += 1;
      entries.push({
        seq: i,
        status: "extra",
        actualFingerprint: act.fingerprint,
        actualKind: act.kind,
        actualTarget: act.request.target,
        diffs: [
          {
            path: `interactions[${i}]`,
            expected: undefined,
            actual: buildComparableEnvelope(act),
          },
        ],
      });
      continue;
    }

    if (exp && act) {
      const envDiffs = diffValues(
        buildComparableEnvelope(exp),
        buildComparableEnvelope(act)
      );
      const responseDiffs = ignoreResponse
        ? []
        : diffValues(
            buildComparableResponse(exp.response),
            buildComparableResponse(act.response),
            "response"
          );
      const fingerprintMismatch = exp.fingerprint !== act.fingerprint;
      const combinedDiffs: DriftDiffItem[] = [...envDiffs, ...responseDiffs];

      if (fingerprintMismatch && envDiffs.length === 0) {
        combinedDiffs.unshift({
          path: "fingerprint",
          expected: exp.fingerprint,
          actual: act.fingerprint,
        });
      }

      if (fingerprintMismatch || combinedDiffs.length > 0) {
        driftedCount += 1;
        entries.push({
          seq: i,
          status: "drifted",
          expectedFingerprint: exp.fingerprint,
          actualFingerprint: act.fingerprint,
          expectedKind: exp.kind,
          actualKind: act.kind,
          expectedTarget: exp.request.target,
          actualTarget: act.request.target,
          diffs: combinedDiffs,
        });
      } else {
        matchedCount += 1;
        entries.push({
          seq: i,
          status: "match",
          expectedFingerprint: exp.fingerprint,
          actualFingerprint: act.fingerprint,
          expectedKind: exp.kind,
          actualKind: act.kind,
          expectedTarget: exp.request.target,
          actualTarget: act.request.target,
          diffs: [],
        });
      }
    }
  }

  return {
    hasDrift: driftedCount > 0 || missingCount > 0 || extraCount > 0,
    matchedCount,
    driftedCount,
    missingCount,
    extraCount,
    entries,
  };
}
