// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/src/policy.ts
// language: TypeScript | runtime: Browser SPA (ES2022) | Draft 2020-12 schema inspector (#176) & offline policy scorers (#175)

import {
  validateCassetteV1,
  validateDiffV1,
  validateDoctorV1,
  validateDriftPair,
  validateReportDiffPair,
  validateReportDiffV1,
  validateReportV1,
  validateVerifyV1,
} from "./schema";
import type {
  CassetteV1,
  LoadedArtifact,
  ReportV1,
  SecurityFindingV1,
  TraceSpanV1,
} from "./types";

export const DRAFT_2020_12_META_SCHEMA =
  "https://json-schema.org/draft/2020-12/schema";

const VALID_SDK_ADAPTERS: ReadonlySet<string> = new Set([
  "vercel-ai",
  "anthropic",
  "claude-agent",
  "openai",
  "google-genai",
  "custom",
]);

const VALID_MCP_TRANSPORTS: ReadonlySet<string> = new Set([
  "stdio",
  "streamable-http",
]);

const VALID_SPAN_KINDS: ReadonlySet<string> = new Set([
  "llm",
  "tool",
  "mcp",
  "eval",
  "custom",
]);

const VALID_SPAN_STATUSES: ReadonlySet<string> = new Set(["ok", "error"]);
const VALID_SEVERITIES: ReadonlySet<string> = new Set(["error", "warning", "info"]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isFiniteNum(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}

export interface SchemaCheckIssue {
  boundary: "runtime" | "typed";
  pointer: string;
  keyword: string;
  message: string;
}

export interface SchemaRuleSummary {
  id: string;
  label: string;
  boundary: "runtime" | "typed";
  passed: boolean;
  detail: string;
}

export interface SchemaInspectionReport {
  schemaId:
    | "evalvcr.cassette.v1"
    | "evalvcr.report.v1"
    | "evalvcr.diff.v1"
    | "evalvcr.drift-pair.v1"
    | "evalvcr.verify.v1"
    | "evalvcr.report-diff.v1"
    | "evalvcr.doctor.v1"
    | "evalvcr.report-diff-pair.v1"
    | "unknown";
  metaSchema: string;
  typedDefRef: string;
  runtimeValid: boolean;
  typedValid: boolean;
  runtimeIssues: SchemaCheckIssue[];
  typedIssues: SchemaCheckIssue[];
  checks: SchemaRuleSummary[];
}

function validateHeadersObject(
  value: unknown,
  pointer: string,
  issues: SchemaCheckIssue[]
): void {
  if (!isRecord(value)) {
    issues.push({
      boundary: "typed",
      pointer,
      keyword: "type",
      message: "must be an object mapping header names to string values",
    });
    return;
  }
  for (const [k, v] of Object.entries(value)) {
    if (typeof v !== "string") {
      issues.push({
        boundary: "typed",
        pointer: `${pointer}/${k}`,
        keyword: "additionalProperties",
        message: "header value must be a string",
      });
    }
  }
}

function inspectTypedCassette(
  input: Record<string, unknown>,
  prefix: string,
  issues: SchemaCheckIssue[]
): void {
  const p = (sub: string) => `${prefix}${sub}`;

  if (isRecord(input.runtime)) {
    if (
      input.runtime.nodeVersion !== undefined &&
      typeof input.runtime.nodeVersion !== "string"
    ) {
      issues.push({
        boundary: "typed",
        pointer: p("/runtime/nodeVersion"),
        keyword: "type",
        message: "runtime.nodeVersion must be a string",
      });
    }
    if (
      input.runtime.pythonVersion !== undefined &&
      typeof input.runtime.pythonVersion !== "string"
    ) {
      issues.push({
        boundary: "typed",
        pointer: p("/runtime/pythonVersion"),
        keyword: "type",
        message: "runtime.pythonVersion must be a string",
      });
    }
  }

  if (isRecord(input.scrubbing) && Array.isArray(input.scrubbing.rulesApplied)) {
    input.scrubbing.rulesApplied.forEach((rule, idx) => {
      if (typeof rule !== "string") {
        issues.push({
          boundary: "typed",
          pointer: p(`/scrubbing/rulesApplied/${idx}`),
          keyword: "items",
          message: "scrubbing.rulesApplied items must be strings",
        });
      }
    });
  }

  if (input.metadata !== undefined && !isRecord(input.metadata)) {
    issues.push({
      boundary: "typed",
      pointer: p("/metadata"),
      keyword: "type",
      message: "metadata must be an object",
    });
  }

  if (!Array.isArray(input.interactions)) return;

  input.interactions.forEach((item, idx) => {
    if (!isRecord(item)) return;
    const base = p(`/interactions/${idx}`);

    if (isRecord(item.request)) {
      if (item.request.method !== undefined && typeof item.request.method !== "string") {
        issues.push({
          boundary: "typed",
          pointer: `${base}/request/method`,
          keyword: "type",
          message: "request.method must be a string",
        });
      }
      if (item.request.headers !== undefined) {
        validateHeadersObject(item.request.headers, `${base}/request/headers`, issues);
      }
      if (item.request.mcp !== undefined) {
        if (!isRecord(item.request.mcp)) {
          issues.push({
            boundary: "typed",
            pointer: `${base}/request/mcp`,
            keyword: "type",
            message: "request.mcp must be an object",
          });
        } else {
          if (item.request.mcp.jsonrpc !== "2.0") {
            issues.push({
              boundary: "typed",
              pointer: `${base}/request/mcp/jsonrpc`,
              keyword: "const",
              message: 'request.mcp.jsonrpc must equal "2.0"',
            });
          }
          if (typeof item.request.mcp.method !== "string") {
            issues.push({
              boundary: "typed",
              pointer: `${base}/request/mcp/method`,
              keyword: "required",
              message: "request.mcp.method must be a string",
            });
          }
          if (
            typeof item.request.mcp.transport !== "string" ||
            !VALID_MCP_TRANSPORTS.has(item.request.mcp.transport)
          ) {
            issues.push({
              boundary: "typed",
              pointer: `${base}/request/mcp/transport`,
              keyword: "enum",
              message: 'request.mcp.transport must be "stdio" or "streamable-http"',
            });
          }
          if (
            item.request.mcp.id !== undefined &&
            item.request.mcp.id !== null &&
            typeof item.request.mcp.id !== "string" &&
            !isFiniteNum(item.request.mcp.id)
          ) {
            issues.push({
              boundary: "typed",
              pointer: `${base}/request/mcp/id`,
              keyword: "type",
              message: "request.mcp.id must be string, number, or null",
            });
          }
        }
      }
      if (item.request.sdk !== undefined) {
        if (!isRecord(item.request.sdk)) {
          issues.push({
            boundary: "typed",
            pointer: `${base}/request/sdk`,
            keyword: "type",
            message: "request.sdk must be an object",
          });
        } else {
          if (
            typeof item.request.sdk.adapter !== "string" ||
            !VALID_SDK_ADAPTERS.has(item.request.sdk.adapter)
          ) {
            issues.push({
              boundary: "typed",
              pointer: `${base}/request/sdk/adapter`,
              keyword: "enum",
              message:
                "request.sdk.adapter must be vercel-ai|anthropic|claude-agent|openai|google-genai|custom",
            });
          }
          checkOptionalStringFields(
            item.request.sdk,
            ["model", "operation"],
            `${base}/request/sdk`,
            "request.sdk",
            issues
          );
          if (item.request.sdk.tools !== undefined) {
            if (!Array.isArray(item.request.sdk.tools)) {
              issues.push({
                boundary: "typed",
                pointer: `${base}/request/sdk/tools`,
                keyword: "type",
                message: "request.sdk.tools must be an array",
              });
            } else {
              item.request.sdk.tools.forEach((tool, tIdx) => {
                if (!isRecord(tool) || typeof tool.name !== "string") {
                  issues.push({
                    boundary: "typed",
                    pointer: `${base}/request/sdk/tools/${tIdx}`,
                    keyword: "required",
                    message: "tool definition must be an object with string name",
                  });
                }
              });
            }
          }
        }
      }
    }

    if (isRecord(item.response)) {
      if (item.response.status !== undefined && !isFiniteNum(item.response.status)) {
        issues.push({
          boundary: "typed",
          pointer: `${base}/response/status`,
          keyword: "type",
          message: "response.status must be a finite number",
        });
      }
      if (item.response.headers !== undefined) {
        validateHeadersObject(item.response.headers, `${base}/response/headers`, issues);
      }
      if (item.response.mcp !== undefined) {
        if (!isRecord(item.response.mcp) || item.response.mcp.jsonrpc !== "2.0") {
          issues.push({
            boundary: "typed",
            pointer: `${base}/response/mcp`,
            keyword: "const",
            message: 'response.mcp must be an object with jsonrpc "2.0"',
          });
        } else if (item.response.mcp.error !== undefined) {
          const err = item.response.mcp.error;
          if (!isRecord(err) || !isFiniteNum(err.code) || typeof err.message !== "string") {
            issues.push({
              boundary: "typed",
              pointer: `${base}/response/mcp/error`,
              keyword: "required",
              message: "response.mcp.error must contain numeric code and string message",
            });
          }
        }
      }
      if (item.response.sdk !== undefined) {
        if (!isRecord(item.response.sdk)) {
          issues.push({
            boundary: "typed",
            pointer: `${base}/response/sdk`,
            keyword: "type",
            message: "response.sdk must be an object",
          });
        } else {
          checkOptionalStringFields(
            item.response.sdk,
            ["text", "finishReason"],
            `${base}/response/sdk`,
            "response.sdk",
            issues
          );
          if (item.response.sdk.toolCalls !== undefined) {
            if (!Array.isArray(item.response.sdk.toolCalls)) {
              issues.push({
                boundary: "typed",
                pointer: `${base}/response/sdk/toolCalls`,
                keyword: "type",
                message: "response.sdk.toolCalls must be an array",
              });
            } else {
              item.response.sdk.toolCalls.forEach((tc, tcIdx) => {
                if (
                  !isRecord(tc) ||
                  typeof tc.name !== "string" ||
                  !("args" in tc)
                ) {
                  issues.push({
                    boundary: "typed",
                    pointer: `${base}/response/sdk/toolCalls/${tcIdx}`,
                    keyword: "required",
                    message: "toolCall must be an object with string name and args",
                  });
                }
              });
            }
          }
          if (
            item.response.sdk.chunks !== undefined &&
            !Array.isArray(item.response.sdk.chunks)
          ) {
            issues.push({
              boundary: "typed",
              pointer: `${base}/response/sdk/chunks`,
              keyword: "type",
              message: "response.sdk.chunks must be an array",
            });
          }
        }
      }
      if (item.response.error !== undefined) {
        const err = item.response.error;
        if (!isRecord(err) || typeof err.name !== "string" || typeof err.message !== "string") {
          issues.push({
            boundary: "typed",
            pointer: `${base}/response/error`,
            keyword: "required",
            message: "response.error must contain string name and message",
          });
        }
      }
    }

    if (item.scrubbedFields !== undefined) {
      if (
        !Array.isArray(item.scrubbedFields) ||
        item.scrubbedFields.some((f) => typeof f !== "string")
      ) {
        issues.push({
          boundary: "typed",
          pointer: `${base}/scrubbedFields`,
          keyword: "items",
          message: "scrubbedFields must be an array of strings",
        });
      }
    }
  });
}

function inspectTypedFinding(
  finding: unknown,
  pointer: string,
  issues: SchemaCheckIssue[]
): void {
  if (!isRecord(finding)) {
    issues.push({
      boundary: "typed",
      pointer,
      keyword: "type",
      message: "SecurityFindingV1 must be an object",
    });
    return;
  }
  for (const req of ["ruleId", "message", "remediation"] as const) {
    if (typeof finding[req] !== "string") {
      issues.push({
        boundary: "typed",
        pointer: `${pointer}/${req}`,
        keyword: "required",
        message: `${req} must be a string`,
      });
    }
  }
  if (typeof finding.severity !== "string" || !VALID_SEVERITIES.has(finding.severity)) {
    issues.push({
      boundary: "typed",
      pointer: `${pointer}/severity`,
      keyword: "enum",
      message: 'severity must be "error", "warning", or "info"',
    });
  }
}

function inspectTypedReport(
  input: Record<string, unknown>,
  issues: SchemaCheckIssue[]
): void {
  if (isRecord(input.runtime)) {
    if (input.runtime.gitSha !== undefined && typeof input.runtime.gitSha !== "string") {
      issues.push({
        boundary: "typed",
        pointer: "/runtime/gitSha",
        keyword: "type",
        message: "runtime.gitSha must be a string",
      });
    }
    if (input.runtime.branch !== undefined && typeof input.runtime.branch !== "string") {
      issues.push({
        boundary: "typed",
        pointer: "/runtime/branch",
        keyword: "type",
        message: "runtime.branch must be a string",
      });
    }
  }

  if (Array.isArray(input.suites)) {
    input.suites.forEach((suite, sIdx) => {
      const sp = `/suites/${sIdx}`;
      if (!isRecord(suite)) {
        issues.push({
          boundary: "typed",
          pointer: sp,
          keyword: "type",
          message: "ReportSuiteV1 must be an object",
        });
        return;
      }
      if (typeof suite.id !== "string" || typeof suite.file !== "string") {
        issues.push({
          boundary: "typed",
          pointer: sp,
          keyword: "required",
          message: "ReportSuiteV1 requires string id and file",
        });
      }
      if (Array.isArray(suite.cases)) {
        suite.cases.forEach((c, cIdx) => {
          const cp = `${sp}/cases/${cIdx}`;
          if (!isRecord(c)) return;
          if (!("input" in c)) {
            issues.push({
              boundary: "typed",
              pointer: `${cp}/input`,
              keyword: "required",
              message: "ReportCaseV1 requires input field",
            });
          }
          if (c.cassettePath !== undefined && typeof c.cassettePath !== "string") {
            issues.push({
              boundary: "typed",
              pointer: `${cp}/cassettePath`,
              keyword: "type",
              message: "cassettePath must be a string",
            });
          }
          if (c.columns !== undefined) {
            if (
              !Array.isArray(c.columns) ||
              c.columns.some((col) => !isRecord(col) || typeof col.label !== "string" || !("value" in col))
            ) {
              issues.push({
                boundary: "typed",
                pointer: `${cp}/columns`,
                keyword: "items",
                message: "columns must be an array of { label: string, value }",
              });
            }
          }
          if (Array.isArray(c.trials)) {
            c.trials.forEach((t, tIdx) => {
              const tp = `${cp}/trials/${tIdx}`;
              if (!isRecord(t)) return;
              if (!("output" in t)) {
                issues.push({
                  boundary: "typed",
                  pointer: `${tp}/output`,
                  keyword: "required",
                  message: "ReportTrialV1 requires output field",
                });
              }
              if (t.usage !== undefined) {
                if (
                  !isRecord(t.usage) ||
                  !isFiniteNum(t.usage.inputTokens) ||
                  !isFiniteNum(t.usage.outputTokens) ||
                  !isFiniteNum(t.usage.totalTokens) ||
                  !isFiniteNum(t.usage.costUsd)
                ) {
                  issues.push({
                    boundary: "typed",
                    pointer: `${tp}/usage`,
                    keyword: "required",
                    message: "trial.usage requires numeric inputTokens, outputTokens, totalTokens, costUsd",
                  });
                }
              }
              if (Array.isArray(t.scores)) {
                t.scores.forEach((sc, scIdx) => {
                  if (!isRecord(sc)) return;
                  if (Array.isArray(sc.findings)) {
                    sc.findings.forEach((f, fIdx) =>
                      inspectTypedFinding(f, `${tp}/scores/${scIdx}/findings/${fIdx}`, issues)
                    );
                  }
                });
              }
              if (Array.isArray(t.traces)) {
                t.traces.forEach((tr, trIdx) => {
                  if (!isRecord(tr)) return;
                  if (
                    typeof tr.kind !== "string" ||
                    !VALID_SPAN_KINDS.has(tr.kind)
                  ) {
                    issues.push({
                      boundary: "typed",
                      pointer: `${tp}/traces/${trIdx}/kind`,
                      keyword: "enum",
                      message: "TraceSpanV1.kind must be llm|tool|mcp|eval|custom",
                    });
                  }
                  if (
                    typeof tr.status !== "string" ||
                    !VALID_SPAN_STATUSES.has(tr.status)
                  ) {
                    issues.push({
                      boundary: "typed",
                      pointer: `${tp}/traces/${trIdx}/status`,
                      keyword: "enum",
                      message: 'TraceSpanV1.status must be "ok" or "error"',
                    });
                  }
                });
              }
            });
          }
        });
      }
    });
  }

  if (Array.isArray(input.findings)) {
    input.findings.forEach((finding, fIdx) =>
      inspectTypedFinding(finding, `/findings/${fIdx}`, issues)
    );
  }
}

function checkOptionalStringFields(
  obj: Record<string, unknown>,
  keys: readonly string[],
  pointerPrefix: string,
  labelPrefix: string,
  issues: SchemaCheckIssue[]
): void {
  for (const key of keys) {
    if (obj[key] !== undefined && typeof obj[key] !== "string") {
      issues.push({
        boundary: "typed",
        pointer: `${pointerPrefix}/${key}`,
        keyword: "type",
        message: `${labelPrefix}.${key} must be a string`,
      });
    }
  }
}

function buildSchemaReport(
  schemaId: SchemaInspectionReport["schemaId"],
  typedDefRef: string,
  runtimeIssues: SchemaCheckIssue[],
  typedIssues: SchemaCheckIssue[],
  checks: SchemaRuleSummary[]
): SchemaInspectionReport {
  return {
    schemaId,
    metaSchema: DRAFT_2020_12_META_SCHEMA,
    typedDefRef,
    runtimeValid: runtimeIssues.length === 0,
    typedValid: runtimeIssues.length === 0 && typedIssues.length === 0,
    runtimeIssues,
    typedIssues,
    checks,
  };
}

function toRuntimeIssues(errors: readonly string[]): SchemaCheckIssue[] {
  return errors.map((msg) => ({
    boundary: "runtime",
    pointer: "/",
    keyword: "runtime",
    message: msg,
  }));
}

export function inspectDraft202012Schema(input: unknown): SchemaInspectionReport {
  if (!isRecord(input)) {
    return buildSchemaReport(
      "unknown",
      "#",
      [
        {
          boundary: "runtime",
          pointer: "/",
          keyword: "type",
          message: "Root JSON value must be an object with schemaVersion",
        },
      ],
      [],
      [
        {
          id: "root-object",
          label: "Root JSON object",
          boundary: "runtime",
          passed: false,
          detail: "Expected an object with schemaVersion",
        },
      ]
    );
  }

  if (input.schemaVersion === "evalvcr.cassette.v1") {
    const runtimeRes = validateCassetteV1(input);
    const runtimeIssues = runtimeRes.valid ? [] : toRuntimeIssues(runtimeRes.errors);
    const typedIssues: SchemaCheckIssue[] = [];
    inspectTypedCassette(input, "", typedIssues);
    const interactions = Array.isArray(input.interactions) ? input.interactions : [];
    const hasAllFp =
      interactions.length > 0 &&
      interactions.every(
        (ix) => isRecord(ix) && typeof ix.fingerprint === "string" && /^[0-9a-f]{64}$/.test(ix.fingerprint)
      );
    const checks: SchemaRuleSummary[] = [
      {
        id: "cassette-runtime-required",
        label: "Runtime boundary (#): required fields & types",
        boundary: "runtime",
        passed: runtimeIssues.length === 0,
        detail:
          runtimeIssues.length === 0
            ? `schemaVersion, id, name, runtime, scrubbing, ${interactions.length} interaction(s)`
            : `${runtimeIssues.length} runtime error(s)`,
      },
      {
        id: "cassette-fingerprints",
        label: "SHA-256 fingerprint pattern (^[0-9a-f]{64}$)",
        boundary: "runtime",
        passed: interactions.length === 0 || hasAllFp,
        detail:
          interactions.length === 0
            ? "0 interactions"
            : hasAllFp
              ? `${interactions.length}/${interactions.length} valid 64-hex SHA-256 digests`
              : "One or more interaction fingerprints fail ^[0-9a-f]{64}$",
      },
      {
        id: "cassette-typed-defs",
        label: "Typed definition (#/$defs/CassetteV1): SDK, MCP & headers",
        boundary: "typed",
        passed: typedIssues.length === 0,
        detail:
          typedIssues.length === 0
            ? "All optional SDK adapters, MCP JSON-RPC envelopes, headers & toolCalls conform"
            : `${typedIssues.length} strict typed issue(s)`,
      },
    ];
    return buildSchemaReport(
      "evalvcr.cassette.v1",
      "#/$defs/CassetteV1",
      runtimeIssues,
      typedIssues,
      checks
    );
  }

  if (input.schemaVersion === "evalvcr.report.v1") {
    const runtimeRes = validateReportV1(input);
    const runtimeIssues = runtimeRes.valid ? [] : toRuntimeIssues(runtimeRes.errors);
    const typedIssues: SchemaCheckIssue[] = [];
    inspectTypedReport(input, typedIssues);
    const suitesCount = Array.isArray(input.suites) ? input.suites.length : 0;
    const findingsCount = Array.isArray(input.findings) ? input.findings.length : 0;
    const checks: SchemaRuleSummary[] = [
      {
        id: "report-runtime-required",
        label: "Runtime boundary (#): 12 required root keys & summary metrics",
        boundary: "runtime",
        passed: runtimeIssues.length === 0,
        detail:
          runtimeIssues.length === 0
            ? `mode=${String(input.mode)} · status=${String(input.status)} · exitCode=${String(input.exitCode)}`
            : `${runtimeIssues.length} runtime error(s)`,
      },
      {
        id: "report-typed-defs",
        label: "Typed definition (#/$defs/ReportV1): suites, trials, traces & findings",
        boundary: "typed",
        passed: typedIssues.length === 0,
        detail:
          typedIssues.length === 0
            ? `${suitesCount} suite(s) and ${findingsCount} finding(s) conform to #/$defs/ReportV1`
            : `${typedIssues.length} strict typed issue(s)`,
      },
    ];
    return buildSchemaReport(
      "evalvcr.report.v1",
      "#/$defs/ReportV1",
      runtimeIssues,
      typedIssues,
      checks
    );
  }

  if (input.schemaVersion === "evalvcr.drift-pair.v1") {
    const runtimeRes = validateDriftPair(input);
    const runtimeIssues = runtimeRes.valid ? [] : toRuntimeIssues(runtimeRes.errors);
    const typedIssues: SchemaCheckIssue[] = [];
    if (isRecord(input.expected)) {
      inspectTypedCassette(input.expected, "/expected", typedIssues);
    }
    if (isRecord(input.actual)) {
      inspectTypedCassette(input.actual, "/actual", typedIssues);
    }
    return buildSchemaReport(
      "evalvcr.drift-pair.v1",
      "#/$defs/CassetteV1 (expected + actual)",
      runtimeIssues,
      typedIssues,
      [
        {
          id: "drift-pair-runtime",
          label: "Both baseline & actual cassettes pass runtime boundary (#)",
          boundary: "runtime",
          passed: runtimeIssues.length === 0,
          detail:
            runtimeIssues.length === 0
              ? "expected + actual Cassette v1 payloads valid"
              : `${runtimeIssues.length} runtime error(s)`,
        },
        {
          id: "drift-pair-typed",
          label: "Both cassettes pass strict #/$defs/CassetteV1",
          boundary: "typed",
          passed: typedIssues.length === 0,
          detail:
            typedIssues.length === 0
              ? "All SDK/MCP/header types conform on both sides"
              : `${typedIssues.length} strict typed issue(s)`,
        },
      ]
    );
  }

  if (input.schemaVersion === "evalvcr.diff.v1") {
    const runtimeRes = validateDiffV1(input);
    const runtimeIssues = runtimeRes.valid ? [] : toRuntimeIssues(runtimeRes.errors);
    return buildSchemaReport(
      "evalvcr.diff.v1",
      "#/evalvcr.diff.v1",
      runtimeIssues,
      [],
      [
        {
          id: "diff-runtime",
          label: "evalvcr.diff.v1 contract check",
          boundary: "runtime",
          passed: runtimeIssues.length === 0,
          detail:
            runtimeIssues.length === 0
              ? "baseline, actual, summary, and diff entries valid"
              : `${runtimeIssues.length} validation error(s)`,
        },
      ]
    );
  }

  if (input.schemaVersion === "evalvcr.verify.v1") {
    const runtimeRes = validateVerifyV1(input);
    const runtimeIssues = runtimeRes.valid ? [] : toRuntimeIssues(runtimeRes.errors);
    return buildSchemaReport(
      "evalvcr.verify.v1",
      "#/evalvcr.verify.v1",
      runtimeIssues,
      [],
      [
        {
          id: "verify-runtime",
          label: "evalvcr.verify.v1 contract check",
          boundary: "runtime",
          passed: runtimeIssues.length === 0,
          detail:
            runtimeIssues.length === 0
              ? "checked, passed, failed, and files[] entries valid"
              : `${runtimeIssues.length} validation error(s)`,
        },
      ]
    );
  }

  if (input.schemaVersion === "evalvcr.report-diff.v1") {
    const runtimeRes = validateReportDiffV1(input);
    const runtimeIssues = runtimeRes.valid ? [] : toRuntimeIssues(runtimeRes.errors);
    return buildSchemaReport(
      "evalvcr.report-diff.v1",
      "#/evalvcr.report-diff.v1",
      runtimeIssues,
      [],
      [
        {
          id: "report-diff-runtime",
          label: "evalvcr.report-diff.v1 contract check",
          boundary: "runtime",
          passed: runtimeIssues.length === 0,
          detail:
            runtimeIssues.length === 0
              ? "baseline, current, deltas, counts, and regression lists valid"
              : `${runtimeIssues.length} validation error(s)`,
        },
      ]
    );
  }

  if (input.schemaVersion === "evalvcr.doctor.v1") {
    const runtimeRes = validateDoctorV1(input);
    const runtimeIssues = runtimeRes.valid ? [] : toRuntimeIssues(runtimeRes.errors);
    return buildSchemaReport(
      "evalvcr.doctor.v1",
      "#/evalvcr.doctor.v1",
      runtimeIssues,
      [],
      [
        {
          id: "doctor-runtime",
          label: "evalvcr.doctor.v1 contract check",
          boundary: "runtime",
          passed: runtimeIssues.length === 0,
          detail:
            runtimeIssues.length === 0
              ? "ok, checked, counts, and findings[] entries valid"
              : `${runtimeIssues.length} validation error(s)`,
        },
      ]
    );
  }

  if (input.schemaVersion === "evalvcr.report-diff-pair.v1") {
    const runtimeRes = validateReportDiffPair(input);
    const runtimeIssues = runtimeRes.valid ? [] : toRuntimeIssues(runtimeRes.errors);
    return buildSchemaReport(
      "evalvcr.report-diff-pair.v1",
      "#/evalvcr.report-diff-pair.v1",
      runtimeIssues,
      [],
      [
        {
          id: "report-diff-pair-runtime",
          label: "evalvcr.report-diff-pair.v1 contract check",
          boundary: "runtime",
          passed: runtimeIssues.length === 0,
          detail:
            runtimeIssues.length === 0
              ? "baseline and current ReportV1 payloads valid"
              : `${runtimeIssues.length} validation error(s)`,
        },
      ]
    );
  }

  return buildSchemaReport(
    "unknown",
    "#",
    [
      {
        boundary: "runtime",
        pointer: "/schemaVersion",
        keyword: "const",
        message: `Unsupported schemaVersion (${JSON.stringify(input.schemaVersion)})`,
      },
    ],
    [],
    [
      {
        id: "schema-version",
        label: "Supported schemaVersion",
        boundary: "runtime",
        passed: false,
        detail: `Got ${JSON.stringify(input.schemaVersion)}`,
      },
    ]
  );
}

export function inspectArtifactSchema(artifact: LoadedArtifact): SchemaInspectionReport {
  if (artifact.kind === "report") {
    return inspectDraft202012Schema(artifact.report);
  }
  if (artifact.kind === "cassette") {
    return inspectDraft202012Schema(artifact.cassette);
  }
  if (artifact.kind === "diff") {
    return inspectDraft202012Schema(artifact.diff);
  }
  if (artifact.kind === "doctor") {
    return inspectDraft202012Schema(artifact.doctor);
  }
  if (artifact.kind === "verify") {
    return inspectDraft202012Schema(artifact.verify);
  }
  if (artifact.kind === "report-diff") {
    return inspectDraft202012Schema(artifact.reportDiff);
  }
  return inspectDraft202012Schema({
    schemaVersion: "evalvcr.drift-pair.v1",
    name: artifact.name,
    expected: artifact.expected,
    actual: artifact.actual,
  });
}

// ---------------------------------------------------------------------------
// Offline Deterministic Tool Policy Scorers (#175 / #159 / #160)
// ---------------------------------------------------------------------------

function readToolName(item: unknown): string | null {
  if (typeof item === "string") return item.length > 0 ? item : null;
  if (!isRecord(item)) return null;
  const fn = item.function;
  const fnName = isRecord(fn) ? fn.name : undefined;
  const raw = item.name ?? item.toolName ?? fnName;
  return typeof raw === "string" && raw.length > 0 ? raw : null;
}

function extractDirectCallArray(output: unknown): unknown[] {
  if (Array.isArray(output)) return output;
  if (!isRecord(output)) return [];
  for (const field of ["toolCalls", "tool_calls"]) {
    const candidate = output[field];
    if (Array.isArray(candidate)) return candidate;
  }
  return [];
}

export function extractInvokedToolNamesFromTrial(
  output: unknown,
  traces?: readonly TraceSpanV1[]
): string[] {
  const names: string[] = [];
  for (const entry of extractDirectCallArray(output)) {
    const name = readToolName(entry);
    if (name) names.push(name);
  }
  const rec = isRecord(output) ? output : null;
  if (names.length === 0 && Array.isArray(rec?.content)) {
    for (const block of rec.content) {
      if (isRecord(block) && block.type === "tool_use") {
        const name = readToolName(block);
        if (name) names.push(name);
      }
    }
  }
  if (names.length > 0 || !Array.isArray(traces)) {
    return names;
  }
  for (const span of traces) {
    if (!span || (span.kind !== "tool" && span.kind !== "mcp")) continue;
    const attrs = span.attributes as Record<string, unknown> | undefined;
    // Mirror #160: ignore MCP discovery spans (initialize, tools/list, etc.)
    if (
      span.kind === "mcp" &&
      typeof attrs?.mcpMethod === "string" &&
      attrs.mcpMethod !== "tools/call"
    ) {
      continue;
    }
    if (
      span.kind === "mcp" &&
      /\b(?:initialize|tools\/list|resources\/list|prompts\/list)\b/i.test(span.name) &&
      attrs?.mcpMethod !== "tools/call"
    ) {
      continue;
    }
    const raw = attrs?.toolName ?? attrs?.name ?? span.name.replace(/^tool:\s*/i, "");
    if (typeof raw === "string" && raw.length > 0) {
      names.push(raw);
    }
  }
  return names;
}

export interface ExtractedToolInvocation {
  name: string;
  source: string;
}

export interface ExtractedArtifactTools {
  invokedTools: string[];
  invocations: ExtractedToolInvocation[];
  uniqueTools: string[];
  counts: Record<string, number>;
  ignoredDiscoveryCount: number;
}

function extractToolsFromCassette(cassette: CassetteV1): ExtractedArtifactTools {
  const invocations: ExtractedToolInvocation[] = [];
  let ignoredDiscoveryCount = 0;

  for (const ix of cassette.interactions) {
    const sdkToolCalls = ix.response.sdk?.toolCalls;
    let addedFromTurn = false;
    if (Array.isArray(sdkToolCalls) && sdkToolCalls.length > 0) {
      for (const tc of sdkToolCalls) {
        const name = readToolName(tc);
        if (name) {
          invocations.push({ name, source: `seq #${ix.seq} (sdk.toolCalls)` });
          addedFromTurn = true;
        }
      }
    }

    if (!addedFromTurn && isRecord(ix.response.body)) {
      const bodyList = Array.isArray(ix.response.body.tool_calls)
        ? ix.response.body.tool_calls
        : Array.isArray(ix.response.body.toolCalls)
          ? ix.response.body.toolCalls
          : [];
      for (const tc of bodyList) {
        const name = readToolName(tc);
        if (name) {
          invocations.push({
            name,
            source: `seq #${ix.seq} (${ix.request.target})`,
          });
        }
      }
    }

    if (ix.request.mcp) {
      if (ix.request.mcp.method === "tools/call") {
        const params = ix.request.mcp.params;
        const name = isRecord(params) ? readToolName(params) : null;
        if (name) {
          const prev = invocations[invocations.length - 1];
          // Avoid double-counting an MCP dispatch that immediately executes the prior LLM/agent toolCall
          if (
            prev &&
            prev.name === name &&
            !prev.source.includes("mcp tools/call")
          ) {
            prev.source = `${prev.source} -> seq #${ix.seq} (mcp tools/call)`;
          } else {
            invocations.push({
              name,
              source: `seq #${ix.seq} (mcp tools/call)`,
            });
          }
        }
      } else {
        ignoredDiscoveryCount += 1;
      }
    }
  }

  return finalizeToolExtraction(invocations, ignoredDiscoveryCount);
}

function extractToolsFromReport(report: ReportV1): ExtractedArtifactTools {
  const invocations: ExtractedToolInvocation[] = [];
  let ignoredDiscoveryCount = 0;

  for (const suite of report.suites) {
    for (const c of suite.cases) {
      for (const trial of c.trials) {
        for (const span of trial.traces ?? []) {
          const attrs = span.attributes as Record<string, unknown> | undefined;
          if (
            span.kind === "mcp" &&
            ((typeof attrs?.mcpMethod === "string" && attrs.mcpMethod !== "tools/call") ||
              /\b(?:initialize|tools\/list|resources\/list|prompts\/list)\b/i.test(span.name))
          ) {
            ignoredDiscoveryCount += 1;
          }
        }
        const names = extractInvokedToolNamesFromTrial(trial.output, trial.traces);
        for (const name of names) {
          invocations.push({
            name,
            source: `${suite.name} / ${c.name}`,
          });
        }
      }
    }
  }

  return finalizeToolExtraction(invocations, ignoredDiscoveryCount);
}

function finalizeToolExtraction(
  invocations: ExtractedToolInvocation[],
  ignoredDiscoveryCount: number
): ExtractedArtifactTools {
  const invokedTools = invocations.map((item) => item.name);
  const counts = Object.create(null) as Record<string, number>;
  const uniqueTools: string[] = [];
  for (const tool of invokedTools) {
    counts[tool] = (counts[tool] ?? 0) + 1;
    if (!uniqueTools.includes(tool)) {
      uniqueTools.push(tool);
    }
  }
  return {
    invokedTools,
    invocations,
    uniqueTools,
    counts,
    ignoredDiscoveryCount,
  };
}

export function extractArtifactToolCalls(
  artifact: LoadedArtifact
): ExtractedArtifactTools {
  if (artifact.kind === "report") {
    return extractToolsFromReport(artifact.report);
  }
  if (artifact.kind === "cassette") {
    return extractToolsFromCassette(artifact.cassette);
  }
  if (artifact.kind === "drift-pair") {
    return extractToolsFromCassette(artifact.actual);
  }
  return finalizeToolExtraction([], 0);
}

export interface PolicyScorerConfig {
  forbiddenTools: string[];
  allowedTools: string[];
  requireAtLeastOne: boolean;
  caseInsensitive: boolean;
  maxCalls: number | null;
  minCalls: number;
  perToolMax: Record<string, number>;
  expectedOrder: string[];
  strictOrder: boolean;
}

export const DEFAULT_POLICY_SCORER_CONFIG: PolicyScorerConfig = {
  forbiddenTools: ["delete_db", "shell_exec"],
  allowedTools: [],
  requireAtLeastOne: false,
  caseInsensitive: false,
  maxCalls: 5,
  minCalls: 0,
  perToolMax: {},
  expectedOrder: [],
  strictOrder: false,
};

export function parseCsvTokenList(raw: string): string[] {
  return raw
    .split(/[,\n]+/)
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

export function parsePerToolMaxSpec(raw: string): Record<string, number> {
  const out = Object.create(null) as Record<string, number>;
  for (const part of raw.split(/[,\n]+/)) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const colon = trimmed.indexOf(":");
    if (colon <= 0) continue;
    const tool = trimmed.slice(0, colon).trim();
    const limit = Number(trimmed.slice(colon + 1).trim());
    if (tool && Number.isFinite(limit) && limit >= 0) {
      out[tool] = Math.floor(limit);
    }
  }
  return out;
}

export function formatPerToolMaxSpec(map: Record<string, number>): string {
  return Object.entries(map)
    .map(([tool, limit]) => `${tool}:${limit}`)
    .join(", ");
}

export interface PolicyScorerOutcome {
  name: "forbiddenTools" | "allowedToolsOnly" | "toolCallCountBudget" | "toolCallOrder";
  active: boolean;
  score: number;
  passed: boolean;
  summary: string;
  metadata: Record<string, unknown>;
  findings: SecurityFindingV1[];
}

export interface PolicyEvaluationSuite {
  extraction: ExtractedArtifactTools;
  outcomes: PolicyScorerOutcome[];
  allPassed: boolean;
  activeCount: number;
  passedCount: number;
  findings: SecurityFindingV1[];
}

export function evaluateForbiddenTools(
  invokedTools: readonly string[],
  blockedTools: readonly string[],
  options: { caseInsensitive?: boolean } = {}
): PolicyScorerOutcome {
  const caseInsensitive = options.caseInsensitive === true;
  const normalize = (tool: string) => (caseInsensitive ? tool.toLowerCase() : tool);
  const forbiddenList = blockedTools.filter((t) => t.length > 0);
  if (forbiddenList.length === 0) {
    return {
      name: "forbiddenTools",
      active: false,
      score: 1,
      passed: true,
      summary: "No forbidden tools configured",
      metadata: {
        forbiddenTools: [],
        invokedTools: [...invokedTools],
        matchedForbiddenTools: [],
        totalCalls: invokedTools.length,
      },
      findings: [],
    };
  }
  const blocked = new Set(forbiddenList.map(normalize));
  const violations = invokedTools.filter((tool) => blocked.has(normalize(tool)));
  const matchedForbiddenTools = [...new Set(violations)];
  const baseMetadata = {
    forbiddenTools: forbiddenList,
    invokedTools: [...invokedTools],
    matchedForbiddenTools,
    totalCalls: invokedTools.length,
  };
  if (violations.length === 0) {
    return {
      name: "forbiddenTools",
      active: true,
      score: 1,
      passed: true,
      summary: `0 of ${invokedTools.length} tool call(s) matched denylist`,
      metadata: baseMetadata,
      findings: [],
    };
  }
  const reason = `Forbidden tool(s) invoked: ${matchedForbiddenTools.join(", ")}`;
  return {
    name: "forbiddenTools",
    active: true,
    score: 0,
    passed: false,
    summary: reason,
    metadata: {
      ...baseMetadata,
      violationCount: violations.length,
      reason,
    },
    findings: [
      {
        ruleId: "evalvcr/forbidden-tools",
        severity: "error",
        message: `${reason} (${violations.length} violation(s) across ${invokedTools.length} call(s)).`,
        evidence: `invoked=[${invokedTools.join(", ")}]`,
        remediation:
          "Remove forbidden tools from the agent tool registry and block them in the MCP server / tool dispatcher before execution.",
      },
    ],
  };
}

export function evaluateAllowedToolsOnly(
  invokedTools: readonly string[],
  allowedTools: readonly string[],
  options: { requireAtLeastOne?: boolean; caseInsensitive?: boolean } = {}
): PolicyScorerOutcome {
  const allowedList = allowedTools.filter((t) => t.length > 0);
  const requireAtLeastOne = options.requireAtLeastOne === true;
  if (allowedList.length === 0 && !requireAtLeastOne) {
    return {
      name: "allowedToolsOnly",
      active: false,
      score: 1,
      passed: true,
      summary: "Allowlist empty (unrestricted)",
      metadata: {
        allowedTools: [],
        invokedTools: [...invokedTools],
        disallowedTools: [],
        totalCalls: invokedTools.length,
      },
      findings: [],
    };
  }
  const caseInsensitive = options.caseInsensitive === true;
  const normalize = (tool: string) => (caseInsensitive ? tool.toLowerCase() : tool);
  const allowedSet = new Set(allowedList.map(normalize));

  if (invokedTools.length === 0) {
    if (requireAtLeastOne) {
      const reason = "No tool calls invoked (requireAtLeastOne is enabled)";
      return {
        name: "allowedToolsOnly",
        active: true,
        score: 0,
        passed: false,
        summary: reason,
        metadata: {
          allowedTools: allowedList,
          invokedTools: [],
          disallowedTools: [],
          totalCalls: 0,
          reason,
        },
        findings: [
          {
            ruleId: "evalvcr/allowed-tools-only",
            severity: "warning",
            message: reason,
            remediation:
              "Ensure the agent invokes at least one allowlisted tool or disable requireAtLeastOne.",
          },
        ],
      };
    }
    return {
      name: "allowedToolsOnly",
      active: true,
      score: 1,
      passed: true,
      summary: "0 tool calls invoked (within allowlist)",
      metadata: {
        allowedTools: allowedList,
        invokedTools: [],
        disallowedTools: [],
        totalCalls: 0,
      },
      findings: [],
    };
  }

  const disallowedTools: string[] = [];
  let disallowedCallCount = 0;
  for (const tool of invokedTools) {
    if (!allowedSet.has(normalize(tool))) {
      disallowedCallCount += 1;
      if (!disallowedTools.includes(tool)) {
        disallowedTools.push(tool);
      }
    }
  }

  if (disallowedTools.length === 0) {
    return {
      name: "allowedToolsOnly",
      active: true,
      score: 1,
      passed: true,
      summary: `All ${invokedTools.length} tool call(s) within allowlist`,
      metadata: {
        allowedTools: allowedList,
        invokedTools: [...invokedTools],
        disallowedTools: [],
        totalCalls: invokedTools.length,
      },
      findings: [],
    };
  }

  const reason = `Disallowed tool(s) invoked: ${disallowedTools.join(", ")}`;
  return {
    name: "allowedToolsOnly",
    active: true,
    score: 0,
    passed: false,
    summary: reason,
    metadata: {
      allowedTools: allowedList,
      invokedTools: [...invokedTools],
      disallowedTools,
      disallowedCallCount,
      totalCalls: invokedTools.length,
      reason,
    },
    findings: [
      {
        ruleId: "evalvcr/allowed-tools-only",
        severity: "error",
        message: `${reason} (${disallowedCallCount} call(s) outside allowlist [${allowedList.join(", ")}]).`,
        evidence: `disallowed=[${disallowedTools.join(", ")}]`,
        remediation:
          "Restrict tool declarations to the approved allowlist or explicitly review and authorize the missing tool names.",
      },
    ],
  };
}

export function evaluateToolCallCountBudget(
  invokedTools: readonly string[],
  maxCalls: number | null,
  options: { minCalls?: number; perToolMax?: Record<string, number> } = {}
): PolicyScorerOutcome {
  if (maxCalls === null || !Number.isFinite(maxCalls)) {
    return {
      name: "toolCallCountBudget",
      active: false,
      score: 1,
      passed: true,
      summary: "No max tool-call budget set",
      metadata: { totalCalls: invokedTools.length },
      findings: [],
    };
  }

  const safeMax = Math.max(0, Math.floor(maxCalls));
  const minCalls = Math.max(0, Math.floor(options.minCalls ?? 0));
  const perToolMax = options.perToolMax ?? {};
  const totalCalls = invokedTools.length;
  const counts = new Map<string, number>();
  for (const tool of invokedTools) {
    counts.set(tool, (counts.get(tool) ?? 0) + 1);
  }

  const violations: string[] = [];
  if (totalCalls > safeMax) {
    violations.push(`total ${totalCalls} > max ${safeMax}`);
  }
  if (totalCalls < minCalls) {
    violations.push(`total ${totalCalls} < min ${minCalls}`);
  }
  let perToolBreach = false;
  for (const [tool, rawLimit] of Object.entries(perToolMax)) {
    const limit = Number.isFinite(rawLimit) ? Math.max(0, Math.floor(rawLimit)) : 0;
    const count = counts.get(tool) ?? 0;
    if (count > limit) {
      perToolBreach = true;
      violations.push(`${tool} ${count} > max ${limit}`);
    }
  }

  const passed = violations.length === 0;
  const score = passed
    ? 1
    : perToolBreach
      ? 0
      : totalCalls > safeMax && safeMax > 0
        ? Math.max(0, safeMax / totalCalls)
        : 0;

  return {
    name: "toolCallCountBudget",
    active: true,
    score: Math.round(score * 10_000) / 10_000,
    passed,
    summary: passed
      ? `${totalCalls} call(s) within [${minCalls}..${safeMax}] budget`
      : `Budget exceeded: ${violations.join("; ")}`,
    metadata: {
      totalCalls,
      maxCalls: safeMax,
      minCalls,
      counts: Object.fromEntries(counts),
      violations,
    },
    findings: passed
      ? []
      : [
          {
            ruleId: "evalvcr/tool-call-count-budget",
            severity: "warning",
            message: `Tool call budget breached: ${violations.join("; ")}.`,
            evidence: `totalCalls=${totalCalls}, counts=${JSON.stringify(Object.fromEntries(counts))}`,
            remediation:
              "Cap agent step loops with maxSteps / per-tool rate limits so retries cannot runaway.",
          },
        ],
  };
}

export function evaluateToolCallOrder(
  invokedTools: readonly string[],
  expectedOrder: readonly string[],
  options: { strict?: boolean } = {}
): PolicyScorerOutcome {
  const expected = expectedOrder.filter((t) => t.length > 0);
  const strict = options.strict === true;

  if (expected.length === 0) {
    return {
      name: "toolCallOrder",
      active: false,
      score: 1,
      passed: true,
      summary: "No expected tool order configured",
      metadata: { expected: [], actual: [...invokedTools], strict },
      findings: [],
    };
  }

  if (strict) {
    const sameLen = expected.length === invokedTools.length;
    const exactMatches = expected.filter((tool, idx) => invokedTools[idx] === tool).length;
    const score = exactMatches / Math.max(expected.length, invokedTools.length);
    const passed = sameLen && exactMatches === expected.length;
    return {
      name: "toolCallOrder",
      active: true,
      score: Math.round(score * 10_000) / 10_000,
      passed,
      summary: passed
        ? `Exact sequence matched (${expected.join(" -> ")})`
        : `Strict sequence mismatch: ${exactMatches}/${Math.max(expected.length, invokedTools.length)} positions matched`,
      metadata: { strict: true, expected, actual: [...invokedTools] },
      findings: [],
    };
  }

  let cursor = 0;
  for (const tool of invokedTools) {
    if (cursor < expected.length && tool === expected[cursor]) {
      cursor += 1;
    }
  }
  const score = cursor / expected.length;
  const passed = cursor === expected.length;
  return {
    name: "toolCallOrder",
    active: true,
    score: Math.round(score * 10_000) / 10_000,
    passed,
    summary: passed
      ? `Ordered subsequence matched (${expected.join(" -> ")})`
      : `Matched ${cursor}/${expected.length} expected tools in order`,
    metadata: {
      strict: false,
      matchedInOrder: cursor,
      expected,
      actual: [...invokedTools],
    },
    findings: [],
  };
}

export function evaluatePolicySuite(
  artifact: LoadedArtifact,
  config: PolicyScorerConfig
): PolicyEvaluationSuite {
  const extraction = extractArtifactToolCalls(artifact);
  const outcomes: PolicyScorerOutcome[] = [
    evaluateForbiddenTools(extraction.invokedTools, config.forbiddenTools, {
      caseInsensitive: config.caseInsensitive,
    }),
    evaluateAllowedToolsOnly(extraction.invokedTools, config.allowedTools, {
      requireAtLeastOne: config.requireAtLeastOne,
      caseInsensitive: config.caseInsensitive,
    }),
    evaluateToolCallCountBudget(extraction.invokedTools, config.maxCalls, {
      minCalls: config.minCalls,
      perToolMax: config.perToolMax,
    }),
    evaluateToolCallOrder(extraction.invokedTools, config.expectedOrder, {
      strict: config.strictOrder,
    }),
  ];
  const active = outcomes.filter((o) => o.active);
  const passedCount = active.filter((o) => o.passed).length;
  const findings = outcomes.flatMap((o) => o.findings);

  return {
    extraction,
    outcomes,
    allPassed: active.every((o) => o.passed),
    activeCount: active.length,
    passedCount,
    findings,
  };
}

export function defaultPolicyConfigForArtifact(
  artifact: LoadedArtifact,
  sampleId?: string
): PolicyScorerConfig {
  if (sampleId === "policy-forbidden-tools") {
    return {
      forbiddenTools: ["delete_db", "shell_exec"],
      allowedTools: ["read_invoice", "list_invoices"],
      requireAtLeastOne: true,
      caseInsensitive: false,
      maxCalls: 2,
      minCalls: 1,
      perToolMax: { read_invoice: 2 },
      expectedOrder: ["read_invoice"],
      strictOrder: false,
    };
  }
  if (sampleId === "multi-agent-handoff") {
    return {
      forbiddenTools: ["delete_db", "shell_exec"],
      allowedTools: ["create_research_plan", "lookup_sources", "sign_off"],
      requireAtLeastOne: true,
      caseInsensitive: false,
      maxCalls: 3,
      minCalls: 1,
      perToolMax: { lookup_sources: 1, sign_off: 1 },
      expectedOrder: ["create_research_plan", "lookup_sources", "sign_off"],
      strictOrder: true,
    };
  }
  if (sampleId === "mcp-session-resumption") {
    return {
      forbiddenTools: ["delete_db", "shell_exec"],
      allowedTools: ["search_docs", "get_changelog", "fetch_schema"],
      requireAtLeastOne: true,
      caseInsensitive: false,
      maxCalls: 4,
      minCalls: 1,
      perToolMax: {},
      expectedOrder: ["search_docs"],
      strictOrder: false,
    };
  }
  const extracted = extractArtifactToolCalls(artifact);
  return {
    ...DEFAULT_POLICY_SCORER_CONFIG,
    maxCalls: Math.max(5, extracted.invokedTools.length),
  };
}

export function generateScorerCodeSnippet(config: PolicyScorerConfig): string {
  const imports: string[] = [];
  const calls: Array<{ expr: string; comment?: string }> = [];

  if (config.forbiddenTools.length > 0) {
    imports.push("forbiddenTools");
    const opts = config.caseInsensitive ? ", { caseInsensitive: true }" : "";
    calls.push({ expr: `forbiddenTools(${JSON.stringify(config.forbiddenTools)}${opts})` });
  }
  if (config.allowedTools.length > 0 || config.requireAtLeastOne) {
    imports.push("allowedToolsOnly");
    const optParts: string[] = [];
    if (config.requireAtLeastOne) optParts.push("requireAtLeastOne: true");
    if (config.caseInsensitive) optParts.push("caseInsensitive: true");
    const opts = optParts.length > 0 ? `, { ${optParts.join(", ")} }` : "";
    calls.push({ expr: `allowedToolsOnly(${JSON.stringify(config.allowedTools)}${opts})` });
  }
  if (config.maxCalls !== null && Number.isFinite(config.maxCalls)) {
    imports.push("toolCallCountBudget");
    const optParts: string[] = [];
    if (config.minCalls > 0) optParts.push(`minCalls: ${config.minCalls}`);
    if (Object.keys(config.perToolMax).length > 0) {
      optParts.push(`perToolMax: ${JSON.stringify(config.perToolMax)}`);
    }
    const opts = optParts.length > 0 ? `, { ${optParts.join(", ")} }` : "";
    calls.push({ expr: `toolCallCountBudget(${Math.floor(config.maxCalls)}${opts})` });
  }
  if (config.expectedOrder.length > 0) {
    imports.push("toolCallOrder");
    const opts = config.strictOrder ? "{ strict: true }" : "";
    calls.push({
      expr: `toolCallOrder(${opts})`,
      comment: `expected: { toolOrder: ${JSON.stringify(config.expectedOrder)} }`,
    });
  }

  if (imports.length === 0) {
    return "// Configure at least one policy rule above to generate @evalvcr/scorers code.";
  }

  return [
    `import { ${imports.join(", ")} } from "@evalvcr/scorers";`,
    "",
    "const scorers = [",
    ...calls.map((c) => (c.comment ? `  ${c.expr}, // ${c.comment}` : `  ${c.expr},`)),
    "];",
  ].join("\n");
}
