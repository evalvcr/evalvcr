// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/reporters-schemas-comprehensive.test.ts
// language: TypeScript | runtime: Vitest | comprehensive tests for pretty reporter and schemas validation

import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { formatPretty } from "../src/reporters/pretty.js";
import {
  buildFingerprintEnvelopeFromScrubbed,
  canonicalJson,
  validateCassetteV1,
  validateReportV1,
} from "../src/schemas.js";
import type { CassetteV1, ReportV1 } from "../src/types.js";

function makeBaseReport(overrides: Partial<ReportV1> = {}): ReportV1 {
  return {
    schemaVersion: "evalvcr.report.v1",
    runId: "run-pretty-1",
    createdAt: "2026-12-10T00:00:00.000Z",
    durationMs: 4.567,
    mode: "replay",
    runtime: { language: "typescript", version: "v24.0.0" },
    threshold: 0.7,
    status: "passed",
    exitCode: 0,
    summary: {
      suitesTotal: 1,
      suitesPassed: 1,
      casesTotal: 1,
      casesPassed: 1,
      casesFailed: 0,
      trialsTotal: 1,
      averageScore: 1,
      passRate: 1,
      totalDurationMs: 4.567,
      totalTokens: 10,
      totalCostUsd: 0.0001,
      findingsCount: 0,
      findingsBySeverity: { error: 0, warning: 0, info: 0 },
    },
    suites: [
      {
        id: "suite-1",
        name: "Inline Suite",
        file: "inline",
        threshold: 0.7,
        averageScore: 1,
        passed: true,
        durationMs: 4.567,
        cases: [
          {
            id: "case-1",
            name: "fast-case",
            input: "hi",
            output: "hello",
            averageScore: 1,
            passed: true,
            durationMs: 4.567,
            columns: [
              { label: "model", value: "gpt-4o-mini" },
              { label: "tokens", value: 10 },
            ],
            trials: [
              {
                trialIndex: 0,
                score: 1,
                passed: true,
                durationMs: 4.567,
                output: "hello",
                scores: [{ name: "exact", score: 1, passed: true }],
                traces: [],
              },
            ],
          },
        ],
      },
    ],
    findings: [],
    ...overrides,
  };
}

function makeValidCassette(): CassetteV1 {
  return {
    schemaVersion: "evalvcr.cassette.v1",
    id: "cass-1",
    name: "valid-cassette",
    createdAt: "2026-12-10T00:00:00.000Z",
    updatedAt: "2026-12-10T00:00:00.000Z",
    runtime: {
      language: "typescript",
      sdkVersion: "0.4.1",
    },
    scrubbing: {
      enabled: true,
      redactedCount: 0,
      rulesApplied: [],
    },
    interactions: [
      {
        seq: 0,
        kind: "http.fetch",
        provider: "fetch",
        fingerprint: "a".repeat(64),
        timestamp: "2026-12-10T00:00:00.000Z",
        durationMs: 5,
        request: { method: "GET", target: "https://example.test/ok" },
        response: { status: 200, body: { ok: true } },
      },
    ],
  };
}

describe("formatPretty comprehensive coverage", () => {
  it("renders colorized passed report with inline/empty/external/cwd paths, columns, and zero findings", () => {
    const outsidePath = resolve(process.cwd(), "..", "external.eval.ts");
    const base = makeBaseReport();
    const multiSuiteReport = makeBaseReport({
      suites: [
        base.suites[0]!,
        {
          ...base.suites[0]!,
          id: "suite-2",
          name: "External Path Suite",
          file: outsidePath,
          threshold: 0.9,
          durationMs: 125.67,
        },
        {
          ...base.suites[0]!,
          id: "suite-3",
          name: "Cwd Suite",
          file: process.cwd(),
        },
        {
          ...base.suites[0]!,
          id: "suite-4",
          name: "Empty File Suite",
          file: "",
        },
      ],
    });

    const colored = formatPretty(multiSuiteReport, { color: true });
    expect(colored).toContain("\x1b[32mPASSED\x1b[0m");
    expect(colored).toContain("(inline,");
    expect(colored).toContain("threshold=0.9");
    expect(colored).toContain("125.7ms");
    expect(colored).toContain("4.57ms");
    expect(colored).toContain('model="gpt-4o-mini", tokens=10');
    expect(colored).toContain("\x1b[32m✓\x1b[0m fast-case");
    expect(colored).not.toContain("Security & Integrity Findings");
    expect(colored).toContain(outsidePath.replace(/\\/g, "/"));
  });

  it("renders error status, truncated long trial errors, and all finding severities with and without default NO_COLOR", () => {
    const longErr = "E".repeat(240);
    const errReport = makeBaseReport({
      status: "error",
      exitCode: 1,
      suites: [
        {
          id: "s-err",
          name: "Error Suite",
          file: "evals/err.eval.ts",
          threshold: 0.7,
          averageScore: 0,
          passed: false,
          durationMs: 15,
          cases: [
            {
              id: "c-err",
              name: "boom-case",
              input: "x",
              averageScore: 0,
              passed: false,
              durationMs: 15,
              trials: [
                {
                  trialIndex: 0,
                  score: 0,
                  passed: false,
                  durationMs: 15,
                  output: undefined,
                  error: longErr,
                  scores: [{ name: "exact", score: 0, passed: false }],
                  traces: [],
                },
                {
                  trialIndex: 1,
                  score: 0,
                  passed: false,
                  durationMs: 10,
                  output: undefined,
                  error: "short error",
                  scores: [],
                  traces: [],
                },
              ],
            },
          ],
        },
      ],
      findings: [
        {
          ruleId: "evalvcr/err-rule",
          severity: "error",
          message: "Critical issue",
          evidence: "snippet",
          remediation: "Fix critical",
        },
        {
          ruleId: "evalvcr/warn-rule",
          severity: "warning",
          message: "Warn issue",
          remediation: "Fix warn",
        },
        {
          ruleId: "evalvcr/info-rule",
          severity: "info",
          message: "Info notice",
          remediation: "Take note",
        },
      ],
    });

    const colored = formatPretty(errReport, { color: true });
    expect(colored).toContain("\x1b[33mERROR\x1b[0m");
    expect(colored).toContain("trial #0 error:");
    expect(colored).toContain(`${"E".repeat(200)}…`);
    expect(colored).toContain("trial #1 error:");
    expect(colored).toContain("short error");
    expect(colored).toContain("\x1b[31m[ERROR]\x1b[0m");
    expect(colored).toContain("\x1b[33m[WARNING]\x1b[0m");
    expect(colored).toContain("\x1b[36m[INFO]\x1b[0m");
    expect(colored).toContain("evidence: snippet");

    // Default options path with NO_COLOR unset vs set
    const prevNoColor = process.env.NO_COLOR;
    try {
      delete process.env.NO_COLOR;
      const defaultOut = formatPretty(errReport);
      expect(defaultOut).toContain("ERROR");

      process.env.NO_COLOR = "1";
      const noColorOut = formatPretty(errReport);
      expect(noColorOut).not.toContain("\x1b[");
    } finally {
      if (prevNoColor === undefined) {
        delete process.env.NO_COLOR;
      } else {
        process.env.NO_COLOR = prevNoColor;
      }
    }
  });
});

describe("schemas.ts comprehensive validation & canonicalJson", () => {
  it("serializes bigint, non-finite numbers, valid/invalid Date, functions, symbols, and circular references deterministically", () => {
    expect(canonicalJson(42n)).toBe('"42"');
    expect(canonicalJson(Number.NaN)).toBe("null");
    expect(canonicalJson(Number.POSITIVE_INFINITY)).toBe("null");
    expect(canonicalJson(new Date("2026-12-10T00:00:00.000Z"))).toBe(
      '"2026-12-10T00:00:00.000Z"'
    );
    expect(canonicalJson(new Date(Number.NaN))).toBe("null");
    expect(canonicalJson(undefined)).toBe("null");
    expect(canonicalJson(() => 1)).toBe("null");
    expect(canonicalJson(Symbol("s"))).toBe("null");

    const circularObj: Record<string, unknown> = { b: 1, a: 2 };
    circularObj.self = circularObj;
    expect(canonicalJson(circularObj)).toBe('{"a":2,"b":1,"self":"[CIRCULAR]"}');

    const circularArr: unknown[] = [1];
    circularArr.push(circularArr);
    expect(canonicalJson(circularArr)).toBe('[1,"[CIRCULAR]"]');

    const env = buildFingerprintEnvelopeFromScrubbed("llm.chat", "custom", {
      target: "/chat",
      sdk: { adapter: "custom" },
    });
    expect(env.sdk).toEqual({
      adapter: "custom",
      model: null,
      operation: null,
    });
  });

  it("reports detailed validation errors for every invalid CassetteV1 field and nested non-finite values", () => {
    expect(validateCassetteV1(null)).toEqual({
      valid: false,
      errors: ["Cassette must be a JSON object"],
    });
    expect(validateCassetteV1([])).toEqual({
      valid: false,
      errors: ["Cassette must be a JSON object"],
    });

    const badRuntimeAndScrub = {
      ...makeValidCassette(),
      runtime: { language: "rust", sdkVersion: 123 },
      scrubbing: { enabled: "yes", redactedCount: -1, rulesApplied: "none" },
    };
    const res1 = validateCassetteV1(badRuntimeAndScrub);
    expect(res1.valid).toBe(false);
    if (!res1.valid) {
      expect(res1.errors).toContain('runtime.language must be "typescript" or "python"');
      expect(res1.errors).toContain("runtime.sdkVersion must be a string");
      expect(res1.errors).toContain("scrubbing.enabled must be a boolean");
      expect(res1.errors).toContain(
        "scrubbing.redactedCount must be a non-negative safe integer"
      );
      expect(res1.errors).toContain("scrubbing.rulesApplied must be an array");
    }

    const badInteractions = {
      ...makeValidCassette(),
      interactions: [
        "not-an-object",
        {
          seq: -1,
          kind: "invalid.kind",
          provider: "",
          fingerprint: "NOT-A-VALID-HEX",
          timestamp: 999,
          durationMs: -5,
          request: { target: 123 },
          response: null,
        },
      ],
    };
    const res2 = validateCassetteV1(badInteractions);
    expect(res2.valid).toBe(false);
    if (!res2.valid) {
      expect(res2.errors).toContain("interactions[0] must be an object");
      expect(res2.errors).toContain("interactions[1].seq must be a non-negative integer");
      expect(res2.errors).toContain("interactions[1].kind is invalid");
      expect(res2.errors).toContain("interactions[1].provider must be a non-empty string");
      expect(res2.errors).toContain(
        "interactions[1].fingerprint must be a 64-char lowercase hex SHA-256"
      );
      expect(res2.errors).toContain("interactions[1].timestamp must be a string");
      expect(res2.errors).toContain(
        "interactions[1].durationMs must be a non-negative number"
      );
      expect(res2.errors).toContain("interactions[1].request.target must be a string");
      expect(res2.errors).toContain("interactions[1].response must be an object");
    }

    // Valid structure but contains nested NaN / Infinity
    const nonFiniteCassette = makeValidCassette();
    nonFiniteCassette.interactions[0]!.response.body = {
      nested: [1, Number.POSITIVE_INFINITY],
    };
    const res3 = validateCassetteV1(nonFiniteCassette);
    expect(res3.valid).toBe(false);
    if (!res3.valid) {
      expect(res3.errors[0]).toContain("must be a finite number");
    }
  });

  it("reports detailed validation errors for every invalid ReportV1 field and nested non-finite values", () => {
    expect(validateReportV1(null)).toEqual({
      valid: false,
      errors: ["Report must be a JSON object"],
    });
    expect(validateReportV1("str")).toEqual({
      valid: false,
      errors: ["Report must be a JSON object"],
    });

    const badReport = {
      ...makeBaseReport(),
      runtime: { language: "go", version: 42 },
      summary: {
        suitesTotal: "bad",
        suitesPassed: 0,
        casesTotal: 0,
        casesPassed: 0,
        casesFailed: 0,
        trialsTotal: 0,
        averageScore: Number.NaN,
        passRate: 0,
        totalDurationMs: 0,
        totalTokens: 0,
        totalCostUsd: 0,
        findingsCount: 0,
        findingsBySeverity: null,
      },
    };
    const res1 = validateReportV1(badReport);
    expect(res1.valid).toBe(false);
    if (!res1.valid) {
      expect(res1.errors).toContain('runtime.language must be "typescript" or "python"');
      expect(res1.errors).toContain("runtime.version must be a string");
      expect(res1.errors).toContain("summary.suitesTotal must be a number");
      expect(res1.errors).toContain("summary.averageScore must be a number");
      expect(res1.errors).toContain("summary.findingsBySeverity must be an object");
    }

    // Structurally valid report with nested NaN inside suites
    const nonFiniteReport = makeBaseReport();
    nonFiniteReport.suites[0]!.cases[0]!.trials[0]!.output = {
      score: Number.NEGATIVE_INFINITY,
    };
    const res2 = validateReportV1(nonFiniteReport);
    expect(res2.valid).toBe(false);
    if (!res2.valid) {
      expect(res2.errors[0]).toContain("must be a finite number");
    }
  });
});
