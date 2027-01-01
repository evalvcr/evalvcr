// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/test/schema-validation.test.ts
// language: TypeScript | runtime: Vitest | thorough schema validation, canonicalization & drift diff tests

import { describe, expect, it } from "vitest";
import {
  SAMPLE_CASSETTE_MCP_LLM,
  SAMPLE_DRIFT_PAIR,
  SAMPLE_REPORT_PASSING,
} from "../src/samples";
import {
  canonicalJson,
  computeCassetteDrift,
  diffValues,
  parseArtifactJson,
  parseEvalVcrJson,
  validateCassetteV1,
  validateDiffV1,
  validateDriftPair,
  validateReportV1,
} from "../src/schema";
import type { CassetteV1, EvalVcrDiffV1 } from "../src/types";

function makeValidDiff(): EvalVcrDiffV1 {
  return {
    schemaVersion: "evalvcr.diff.v1",
    hasDrift: false,
    ignoreResponse: false,
    baseline: {
      name: "base-cassette",
      language: "typescript",
      sdkVersion: "0.4.1",
      interactions: 1,
    },
    actual: {
      name: "actual-cassette",
      language: "typescript",
      sdkVersion: "0.4.1",
      interactions: 1,
    },
    summary: {
      baselineInteractions: 1,
      actualInteractions: 1,
      matchedCount: 1,
      driftedCount: 0,
      missingCount: 0,
      extraCount: 0,
      totalDiffs: 0,
    },
    entries: [
      {
        seq: 0,
        status: "match",
        expectedKind: "llm.chat",
        actualKind: "llm.chat",
        expectedTarget: "https://api.openai.com/v1/chat/completions",
        actualTarget: "https://api.openai.com/v1/chat/completions",
        expectedFingerprint: "a".repeat(64),
        actualFingerprint: "a".repeat(64),
        diffs: [],
      },
    ],
  };
}

describe("canonicalJson edge cases", () => {
  it("serializes valid Dates as ISO strings, null-prototype objects, and drops functions/symbols", () => {
    const nullProto = Object.create(null) as Record<string, unknown>;
    nullProto.z = 1;
    nullProto.a = 2;
    nullProto.fn = () => "skip";
    nullProto.sym = Symbol("skip");

    expect(canonicalJson(new Date("2026-04-05T12:34:56.000Z"))).toBe(
      '"2026-04-05T12:34:56.000Z"'
    );
    expect(canonicalJson(nullProto)).toBe('{"a":2,"z":1}');
    expect(canonicalJson(() => 1)).toBe("null");
    expect(canonicalJson(Symbol("s"))).toBe("null");
    expect(canonicalJson({ a: 1, b: 2, c: 3 })).toBe('{"a":1,"b":2,"c":3}');
  });
});

describe("validateCassetteV1 error paths", () => {
  it("rejects non-object roots and wrong schemaVersion", () => {
    for (const bad of [null, undefined, [], "cassette", 123]) {
      const res = validateCassetteV1(bad);
      expect(res.valid).toBe(false);
      if (!res.valid) {
        expect(res.errors).toEqual(["Cassette must be a JSON object"]);
      }
    }

    const wrongVersion = structuredClone(SAMPLE_CASSETTE_MCP_LLM) as unknown as Record<string, unknown>;
    wrongVersion.schemaVersion = "evalvcr.cassette.v999";
    const res = validateCassetteV1(wrongVersion);
    expect(res.valid).toBe(false);
    if (!res.valid) {
      expect(res.errors).toContain('schemaVersion must equal "evalvcr.cassette.v1"');
    }
  });

  it("reports invalid runtime, scrubbing, non-object interactions, and non-object usage", () => {
    const mutated = structuredClone(SAMPLE_CASSETTE_MCP_LLM) as unknown as Record<string, unknown>;
    mutated.runtime = { language: "rust", sdkVersion: 42 };
    mutated.scrubbing = { enabled: "yes", redactedCount: -1, rulesApplied: "all" };
    mutated.interactions = [
      "not-an-object",
      {
        ...structuredClone(SAMPLE_CASSETTE_MCP_LLM.interactions[0]!),
        usage: "invalid-usage",
      },
      {
        ...structuredClone(SAMPLE_CASSETTE_MCP_LLM.interactions[0]!),
        usage: {
          inputTokens: 10,
          outputTokens: Number.POSITIVE_INFINITY,
          totalTokens: Number.NaN,
          costUsd: Number.NEGATIVE_INFINITY,
        },
      },
    ];

    const res = validateCassetteV1(mutated);
    expect(res.valid).toBe(false);
    if (!res.valid) {
      const joined = res.errors.join("\n");
      expect(joined).toContain('runtime.language must be "typescript" or "python"');
      expect(joined).toContain("runtime.sdkVersion must be a string");
      expect(joined).toContain("scrubbing.enabled must be a boolean");
      expect(joined).toContain("scrubbing.redactedCount must be a non-negative safe integer");
      expect(joined).toContain("scrubbing.rulesApplied must be an array");
      expect(joined).toContain("interactions[0] must be an object");
      expect(joined).toContain("interactions[1].usage must be an object");
      expect(joined).toContain("interactions[2].usage.outputTokens must be a finite number");
      expect(joined).toContain("interactions[2].usage.totalTokens must be a finite number");
      expect(joined).toContain("interactions[2].usage.costUsd must be a finite number");
    }
  });

  it("validates optional matching.semanticHeaderAllowlist cleanly", () => {
    const emptyMatching = structuredClone(SAMPLE_CASSETTE_MCP_LLM) as unknown as Record<string, unknown>;
    emptyMatching.matching = {};
    expect(validateCassetteV1(emptyMatching).valid).toBe(true);

    const emptyAllowlist = structuredClone(SAMPLE_CASSETTE_MCP_LLM) as unknown as Record<string, unknown>;
    emptyAllowlist.matching = { semanticHeaderAllowlist: [] };
    expect(validateCassetteV1(emptyAllowlist).valid).toBe(true);

    const validMatching = structuredClone(SAMPLE_CASSETTE_MCP_LLM) as unknown as Record<string, unknown>;
    validMatching.matching = { semanticHeaderAllowlist: ["accept-language", "x-tenant-mode"] };
    const validRes = validateCassetteV1(validMatching);
    expect(validRes.valid).toBe(true);
    if (validRes.valid) {
      expect(validRes.data.matching?.semanticHeaderAllowlist).toEqual([
        "accept-language",
        "x-tenant-mode",
      ]);
    }
    const parsed = parseArtifactJson(JSON.stringify(validMatching), "semantic.evalvcr.json");
    expect(parsed.ok).toBe(true);

    for (const badMatching of [null, "accept-language", ["accept-language"], 123]) {
      const broken = structuredClone(SAMPLE_CASSETTE_MCP_LLM) as unknown as Record<string, unknown>;
      broken.matching = badMatching;
      const res = validateCassetteV1(broken);
      expect(res.valid).toBe(false);
      if (!res.valid) {
        expect(res.errors).toContain("matching must be an object");
      }
    }

    for (const badAllowlist of [
      "accept-language",
      { header: "accept-language" },
      [123],
      ["accept-language", ""],
      ["   "],
    ]) {
      const broken = structuredClone(SAMPLE_CASSETTE_MCP_LLM) as unknown as Record<string, unknown>;
      broken.matching = { semanticHeaderAllowlist: badAllowlist };
      const res = validateCassetteV1(broken);
      expect(res.valid).toBe(false);
      if (!res.valid) {
        expect(res.errors).toContain(
          "matching.semanticHeaderAllowlist must be an array of non-empty strings"
        );
      }
    }
  });
});

describe("validateReportV1 error paths", () => {
  it("rejects non-object roots and wrong schemaVersion", () => {
    for (const bad of [null, [], "report", 0]) {
      const res = validateReportV1(bad);
      expect(res.valid).toBe(false);
      if (!res.valid) {
        expect(res.errors).toEqual(["Report must be a JSON object"]);
      }
    }

    const wrongVersion = structuredClone(SAMPLE_REPORT_PASSING) as unknown as Record<string, unknown>;
    wrongVersion.schemaVersion = "evalvcr.report.v0";
    const res = validateReportV1(wrongVersion);
    expect(res.valid).toBe(false);
    if (!res.valid) {
      expect(res.errors).toContain('schemaVersion must equal "evalvcr.report.v1"');
    }
  });

  it("reports invalid runtime, summary metrics, suites, cases, trials, scores, traces, and findings", () => {
    const broken = structuredClone(SAMPLE_REPORT_PASSING) as unknown as Record<string, unknown>;
    broken.runtime = { language: "ruby", version: 99 };
    broken.summary = {
      suitesTotal: "one",
      suitesPassed: 1,
      casesTotal: 1,
      casesPassed: 1,
      casesFailed: 0,
      trialsTotal: 1,
      averageScore: Number.NaN,
      passRate: 1,
      totalDurationMs: 10,
      totalTokens: 100,
      totalCostUsd: 0.01,
      findingsCount: 0,
      findingsBySeverity: null,
    };
    broken.suites = [
      null,
      {
        name: "",
        threshold: Number.NaN,
        averageScore: 1,
        passed: "true",
        durationMs: 10,
        cases: "not-array",
      },
      {
        name: "Suite With Broken Cases",
        threshold: 0.8,
        averageScore: 0.9,
        passed: true,
        durationMs: 10,
        cases: [
          {
            id: 123,
            name: null,
            passed: "yes",
            averageScore: Number.POSITIVE_INFINITY,
            durationMs: 5,
            trials: "not-array",
          },
          {
            id: "case-ok",
            name: "Broken Trials",
            passed: true,
            averageScore: 1,
            durationMs: 5,
            trials: [
              null,
              {
                trialIndex: "zero",
                score: 1,
                durationMs: 5,
                passed: "yes",
                scores: "not-array",
                traces: "not-array",
              },
              {
                trialIndex: 0,
                score: 1,
                durationMs: 5,
                passed: true,
                scores: [null],
                traces: [
                  null,
                  {
                    spanId: 42,
                    name: null,
                    kind: "unknown-kind",
                    status: "pending",
                    startMs: Number.NaN,
                    durationMs: Number.POSITIVE_INFINITY,
                  },
                ],
              },
            ],
          },
        ],
      },
    ];
    broken.findings = [
      "not-an-object",
      {
        ruleId: 1,
        message: null,
        remediation: undefined,
        severity: "info",
      },
    ];

    const res = validateReportV1(broken);
    expect(res.valid).toBe(false);
    if (!res.valid) {
      const joined = res.errors.join("\n");
      expect(joined).toContain('runtime.language must be "typescript" or "python"');
      expect(joined).toContain("runtime.version must be a string");
      expect(joined).toContain("summary.suitesTotal must be a finite number");
      expect(joined).toContain("summary.averageScore must be a finite number");
      expect(joined).toContain("summary.findingsBySeverity must be an object");
      expect(joined).toContain("suites[0] must be an object");
      expect(joined).toContain("suites[1].name must be a non-empty string");
      expect(joined).toContain("suites[1] numeric metrics must be finite numbers");
      expect(joined).toContain("suites[1].passed must be a boolean");
      expect(joined).toContain("suites[1].cases must be an array");
      expect(joined).toContain("suites[2].cases[0].id and suites[2].cases[0].name must be strings");
      expect(joined).toContain("suites[2].cases[0] passed/averageScore/durationMs are invalid");
      expect(joined).toContain("suites[2].cases[0].trials must be an array");
      expect(joined).toContain("suites[2].cases[1].trials[0] must be an object");
      expect(joined).toContain("suites[2].cases[1].trials[1] trial metrics are invalid");
      expect(joined).toContain("suites[2].cases[1].trials[1].scores must be an array");
      expect(joined).toContain("suites[2].cases[1].trials[1].traces must be an array");
      expect(joined).toContain("suites[2].cases[1].trials[2].scores[0] must be an object");
      expect(joined).toContain("suites[2].cases[1].trials[2].traces[0] must be an object");
      expect(joined).toContain("traces[1].spanId and suites[2].cases[1].trials[2].traces[1].name must be strings");
      expect(joined).toContain("traces[1].kind is invalid");
      expect(joined).toContain('traces[1].status must be "ok" or "error"');
      expect(joined).toContain("traces[1].startMs and suites[2].cases[1].trials[2].traces[1].durationMs must be finite numbers");
      expect(joined).toContain("findings[0] must be an object");
      expect(joined).toContain("findings[1] ruleId/message/remediation must be strings");
    }
  });
});

describe("validateDriftPair error paths", () => {
  it("rejects non-object roots, invalid header fields, and prefixes nested cassette errors", () => {
    const nonObj = validateDriftPair("not-an-object");
    expect(nonObj.valid).toBe(false);
    if (!nonObj.valid) {
      expect(nonObj.errors).toEqual(["Drift pair payload must be a JSON object"]);
    }

    const badPair = validateDriftPair({
      schemaVersion: "evalvcr.drift-pair.v99",
      name: "",
      expected: { schemaVersion: "wrong" },
      actual: null,
    });
    expect(badPair.valid).toBe(false);
    if (!badPair.valid) {
      const joined = badPair.errors.join("\n");
      expect(joined).toContain('schemaVersion must equal "evalvcr.drift-pair.v1"');
      expect(joined).toContain("name must be a non-empty string");
      expect(joined).toContain("expected.schemaVersion");
      expect(joined).toContain("actual.Cassette must be a JSON object");
    }
  });
});

describe("validateDiffV1 error paths", () => {
  it("accepts a valid diff v1 document and rejects every malformed section", () => {
    expect(validateDiffV1(makeValidDiff()).valid).toBe(true);

    const nonObj = validateDiffV1(null);
    expect(nonObj.valid).toBe(false);
    if (!nonObj.valid) {
      expect(nonObj.errors).toEqual(["Diff report must be a JSON object"]);
    }

    const brokenRoot = validateDiffV1({
      schemaVersion: "evalvcr.diff.v0",
      hasDrift: "yes",
      ignoreResponse: 0,
      baseline: null,
      actual: {
        name: "",
        language: 123,
        sdkVersion: null,
        interactions: Number.NaN,
      },
      summary: null,
      entries: "not-array",
    });
    expect(brokenRoot.valid).toBe(false);
    if (!brokenRoot.valid) {
      const joined = brokenRoot.errors.join("\n");
      expect(joined).toContain('schemaVersion must equal "evalvcr.diff.v1"');
      expect(joined).toContain("hasDrift must be a boolean");
      expect(joined).toContain("ignoreResponse must be a boolean");
      expect(joined).toContain("baseline must be an object");
      expect(joined).toContain("actual.name must be a non-empty string");
      expect(joined).toContain("actual.language must be a string");
      expect(joined).toContain("actual.sdkVersion must be a string");
      expect(joined).toContain("actual.interactions must be a finite number");
      expect(joined).toContain("summary must be an object");
      expect(joined).toContain("entries must be an array");
    }

    const brokenEntries = validateDiffV1({
      ...makeValidDiff(),
      summary: {
        baselineInteractions: Number.NaN,
        actualInteractions: 1,
        matchedCount: 0,
        driftedCount: 1,
        missingCount: 0,
        extraCount: 0,
        totalDiffs: 1,
      },
      entries: [
        null,
        {
          seq: "zero",
          status: "invalid-status",
          diffs: "not-array",
        },
        {
          seq: 1,
          status: "drifted",
          diffs: [null, { path: 123 }],
        },
      ],
    });
    expect(brokenEntries.valid).toBe(false);
    if (!brokenEntries.valid) {
      const joined = brokenEntries.errors.join("\n");
      expect(joined).toContain("summary.baselineInteractions must be a finite number");
      expect(joined).toContain("entries[0] must be an object");
      expect(joined).toContain("entries[1].seq must be a finite number");
      expect(joined).toContain("entries[1].status is invalid");
      expect(joined).toContain("entries[1].diffs must be an array");
      expect(joined).toContain("entries[2].diffs[0].path must be a string");
      expect(joined).toContain("entries[2].diffs[1].path must be a string");
    }
  });
});

describe("parseArtifactJson dispatch error handling", () => {
  it("rejects top-level non-object JSON and propagates validation failures for each schema type", () => {
    for (const raw of ["[1, 2, 3]", "null", '"hello"', "42"]) {
      const res = parseArtifactJson(raw);
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.errors[0]).toContain("Top-level JSON value must be an object");
      }
    }

    const badReport = parseEvalVcrJson(JSON.stringify({ schemaVersion: "evalvcr.report.v1" }));
    expect(badReport.ok).toBe(false);

    const badCassette = parseArtifactJson(JSON.stringify({ schemaVersion: "evalvcr.cassette.v1" }));
    expect(badCassette.ok).toBe(false);

    const badDrift = parseArtifactJson(JSON.stringify({ schemaVersion: "evalvcr.drift-pair.v1" }));
    expect(badDrift.ok).toBe(false);

    const badDiff = parseArtifactJson(JSON.stringify({ schemaVersion: "evalvcr.diff.v1" }));
    expect(badDiff.ok).toBe(false);
  });
});

describe("diffValues & computeCassetteDrift edge cases", () => {
  it("diffs array length additions/removals, Dates, non-plain objects, and one-sided cycles", () => {
    const added = diffValues([1], [1, 2, 3], "items");
    expect(added).toEqual([
      { path: "items.length", expected: 1, actual: 3 },
      { path: "items[1]", expected: undefined, actual: 2 },
      { path: "items[2]", expected: undefined, actual: 3 },
    ]);

    const removed = diffValues([1, 2], [1], "items");
    expect(removed).toEqual([
      { path: "items.length", expected: 2, actual: 1 },
      { path: "items[1]", expected: 2, actual: undefined },
    ]);

    const d1 = new Date("2026-01-01T00:00:00.000Z");
    const d2 = new Date("2026-01-02T00:00:00.000Z");
    const dateDiff = diffValues({ at: d1 }, { at: d2 });
    expect(dateDiff).toEqual([{ path: "at", expected: d1, actual: d2 }]);

    const mapA = new Map([["k", 1]]);
    const mapB = new Set(["k"]);
    const nonPlain = diffValues({ obj: mapA }, { obj: mapB });
    expect(nonPlain).toHaveLength(0); // Both serialize to {} under canonicalJson

    class Box {
      constructor(public v: number) {}
    }
    const boxDiff = diffValues({ box: new Box(1) }, { box: new Box(2) });
    expect(boxDiff).toHaveLength(1);
    expect(boxDiff[0]?.expected).toBeInstanceOf(Box);
    expect(boxDiff[0]?.actual).toBeInstanceOf(Box);

    // Non-cyclic expected vs cyclic actual (exercises actDepth !== undefined with expDepth === undefined)
    const cyclicActual: Record<string, unknown> = { k: 1 };
    cyclicActual.self = cyclicActual;
    const expectedPlain = { k: 1, self: { k: 1, self: "stop" } };
    const oneSided = diffValues(expectedPlain, cyclicActual);
    expect(oneSided.some((item) => item.actual === "[CIRCULAR]")).toBe(true);

    // Null-prototype objects and ignored undefined/function/symbol keys
    const nullExp = Object.create(null) as Record<string, unknown>;
    nullExp.b = 1;
    nullExp.a = 2;
    nullExp.onlyUndef = undefined;
    const nullAct = Object.create(null) as Record<string, unknown>;
    nullAct.a = 2;
    nullAct.onlyUndef = undefined;
    expect(diffValues(nullExp, nullAct)).toEqual([{ path: "b", expected: 1, actual: undefined }]);
  });

  it("handles missing interactions, minimal optional fields, MCP id normalization, and fingerprint-only drift", () => {
    const base: CassetteV1 = structuredClone(SAMPLE_DRIFT_PAIR.expected);
    // Add an interaction with omitted optional envelope properties (method, mcp.params, sdk.model, sdk.operation)
    const minimalHttp: CassetteV1["interactions"][number] = {
      seq: 2,
      kind: "http.fetch",
      provider: "custom",
      fingerprint: "b".repeat(64),
      timestamp: "2026-04-05T00:00:00.000Z",
      durationMs: 12,
      request: {
        target: "https://example.invalid/ping",
        mcp: {
          jsonrpc: "2.0",
          method: "tools/list",
          transport: "stdio",
        },
        sdk: {
          adapter: "custom",
        },
      },
      response: {
        status: 200,
        mcp: {
          jsonrpc: "2.0",
          id: 1,
          result: { ok: true },
        },
      },
    };
    base.interactions.push(minimalHttp);

    // 1. Missing interaction when actual has fewer entries than expected
    const shorterActual: CassetteV1 = structuredClone(base);
    shorterActual.interactions = shorterActual.interactions.slice(0, 1);
    const missingReport = computeCassetteDrift(base, shorterActual);
    expect(missingReport.hasDrift).toBe(true);
    expect(missingReport.missingCount).toBe(2);
    expect(missingReport.entries[1]?.status).toBe("missing");
    expect(missingReport.entries[2]?.status).toBe("missing");

    // 2. MCP response id difference is ignored when computing drift
    const differentMcpId: CassetteV1 = structuredClone(base);
    differentMcpId.interactions[2]!.response.mcp!.id = 999;
    const mcpIdDrift = computeCassetteDrift(base, differentMcpId);
    expect(mcpIdDrift.hasDrift).toBe(false);
    expect(mcpIdDrift.matchedCount).toBe(3);

    // 3. Fingerprint mismatch with identical envelope & response prepends a fingerprint diff
    const hashMismatch: CassetteV1 = structuredClone(base);
    hashMismatch.interactions[2]!.fingerprint = "c".repeat(64);
    const fpDrift = computeCassetteDrift(base, hashMismatch, { ignoreResponse: true });
    expect(fpDrift.hasDrift).toBe(true);
    expect(fpDrift.driftedCount).toBe(1);
    expect(fpDrift.entries[2]?.diffs[0]?.path).toBe("fingerprint");
  });
});
