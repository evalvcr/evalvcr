// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/test/artifacts-output.test.ts
// language: TypeScript | runtime: Vitest | coverage for badge, markdown, timeline, highlight, and url-state

import { describe, expect, it } from "vitest";
import {
  buildBadgeSpecFromArtifact,
  escapeXml,
  generateSvgBadge,
} from "../src/badge";
import { escapeHtml, highlightJson } from "../src/highlight";
import {
  collectReportFindings,
  formatDiffCell,
  generateCassetteMarkdown,
  generateDriftMarkdown,
  generateMarkdownSummary,
  generateReportMarkdown,
  serializeDriftExportJson,
  serializeDriftExportMarkdown,
  serializeTimelineJson,
  serializeTimelineMarkdown,
} from "../src/markdown";
import {
  SAMPLE_CASSETTE_MCP_LLM,
  SAMPLE_DRIFT_PAIR,
  SAMPLE_REPORT_PASSING,
  SAMPLE_REPORT_WITH_FINDINGS,
} from "../src/samples";
import {
  buildTimelineFromCassette,
  buildTimelineFromReport,
} from "../src/timeline";
import type {
  CassetteV1,
  EvalVcrDiffV1,
  ReportV1,
  TimelineEntry,
} from "../src/types";
import {
  parseHashFilterState,
  resolvePlaygroundShortcut,
  serializeHashFilterState,
} from "../src/url-state";

function makeDiffArtifact(hasDrift: boolean): EvalVcrDiffV1 {
  return {
    schemaVersion: "evalvcr.diff.v1",
    hasDrift,
    ignoreResponse: false,
    baseline: {
      name: "baseline-agent",
      language: "typescript",
      sdkVersion: "0.4.1",
      interactions: 2,
    },
    actual: {
      name: "actual-agent",
      language: "typescript",
      sdkVersion: "0.4.1",
      interactions: 2,
    },
    summary: {
      baselineInteractions: 2,
      actualInteractions: 2,
      matchedCount: hasDrift ? 1 : 2,
      driftedCount: hasDrift ? 1 : 0,
      missingCount: 0,
      extraCount: 0,
      totalDiffs: hasDrift ? 2 : 0,
    },
    entries: hasDrift
      ? [
          {
            seq: 0,
            status: "match",
            expectedTarget: "tools/list",
            actualTarget: "tools/list",
            diffs: [],
          },
          {
            seq: 1,
            status: "drifted",
            expectedTarget: "https://api.openai.com/v1/chat/completions",
            diffs: [
              { path: "sdk.model", expected: "gpt-4o", actual: "gpt-4.1-mini" },
              { path: "body.temperature", expected: 0, actual: 0.7 },
            ],
          },
          {
            seq: 2,
            status: "missing",
            diffs: [{ path: "interactions[2]", expected: { kind: "http.fetch" }, actual: undefined }],
          },
        ]
      : [
          {
            seq: 0,
            status: "match",
            expectedTarget: "tools/list",
            actualTarget: "tools/list",
            diffs: [],
          },
        ],
  };
}

describe("SVG badge generation & XML sanitization", () => {
  it("preserves valid astral surrogate pairs and strips trailing or malformed surrogates", () => {
    expect(escapeXml("ok 🚀 done")).toBe("ok 🚀 done");
    expect(escapeXml("trailing\uD800")).toBe("trailing");
    expect(escapeXml("unpaired\uD800x\uDC00y")).toBe("unpairedxy");
    expect(escapeXml("ctrl\x0c\x7f")).toBe("ctrl");
  });

  it("builds badge specs for warning reports, error reports, clean cassettes, diffs, and clean drift pairs", () => {
    const warnReport = structuredClone(SAMPLE_REPORT_PASSING);
    warnReport.summary.findingsCount = 2;
    warnReport.summary.findingsBySeverity = { error: 0, warning: 2, info: 0 };
    const warnSpec = buildBadgeSpecFromArtifact(
      { kind: "report", report: warnReport, label: "Warn" },
      "   "
    );
    expect(warnSpec.label).toBe("evalvcr");
    expect(warnSpec.color).toBe("#b45309");
    expect(warnSpec.message).toContain("2 warn");

    const errorReport = structuredClone(SAMPLE_REPORT_WITH_FINDINGS);
    errorReport.status = "error";
    const errSpec = buildBadgeSpecFromArtifact({
      kind: "report",
      report: errorReport,
      label: "Err",
    });
    expect(errSpec.color).toBe("#b91c1c");
    expect(errSpec.message).toBe(`error (${errorReport.summary.casesFailed} failed)`);

    const unredactedCassette = structuredClone(SAMPLE_CASSETTE_MCP_LLM);
    unredactedCassette.scrubbing.redactedCount = 0;
    const unverifiedCassetteSpec = buildBadgeSpecFromArtifact({
      kind: "cassette",
      cassette: unredactedCassette,
      label: "Clean",
    });
    expect(unverifiedCassetteSpec.message).toBe("4 interactions · 0 scrubbed");

    const verifiedCassetteSpec = buildBadgeSpecFromArtifact(
      {
        kind: "cassette",
        cassette: unredactedCassette,
        label: "Clean",
      },
      "evalvcr",
      { verified: true }
    );
    expect(verifiedCassetteSpec.message).toBe("4 interactions · verified");

    const strictMatchCassetteSpec = buildBadgeSpecFromArtifact(
      { kind: "cassette", cassette: SAMPLE_CASSETTE_MCP_LLM, label: "Base" },
      "evalvcr",
      { customActualCassette: structuredClone(SAMPLE_CASSETTE_MCP_LLM) }
    );
    expect(strictMatchCassetteSpec.color).toBe("#047857");
    expect(strictMatchCassetteSpec.message).toBe("strict match (4)");

    const diffDriftedSpec = buildBadgeSpecFromArtifact({
      kind: "diff",
      diff: makeDiffArtifact(true),
      label: "Diff",
    });
    expect(diffDriftedSpec.color).toBe("#be123c");
    expect(diffDriftedSpec.message).toBe("drift (2 diffs)");

    const diffCleanSpec = buildBadgeSpecFromArtifact({
      kind: "diff",
      diff: makeDiffArtifact(false),
      label: "Diff",
    });
    expect(diffCleanSpec.color).toBe("#047857");
    expect(diffCleanSpec.message).toBe("strict match (2)");

    const cleanPairSpec = buildBadgeSpecFromArtifact({
      kind: "drift-pair",
      name: "identical",
      expected: SAMPLE_CASSETTE_MCP_LLM,
      actual: structuredClone(SAMPLE_CASSETTE_MCP_LLM),
      label: "Identical",
    });
    expect(cleanPairSpec.color).toBe("#047857");
    expect(cleanPairSpec.message).toBe("strict match (4)");
  });

  it("falls back to safe defaults on blank label, blank message, and invalid color", () => {
    const svg = generateSvgBadge({
      label: "   ",
      message: "   ",
      color: "javascript:alert(1)",
      ariaLabel: "Custom aria",
    });
    expect(svg).toContain('aria-label="Custom aria"');
    expect(svg).toContain('fill="#047857"');
    expect(svg).toContain(">evalvcr<");
    expect(svg).toContain(">ready<");
  });
});

describe("highlight.ts fallback and escaping behavior", () => {
  it("handles nullish escapeHtml values and circular JSON objects without throwing", () => {
    expect(escapeHtml(null)).toBe("");
    expect(escapeHtml(undefined)).toBe("");

    const cyclic: Record<string, unknown> = { ok: false, exp: 1.5e-3 };
    cyclic.self = cyclic;
    const html = highlightJson(cyclic);
    expect(html).toContain("[object Object]");

    const undefHtml = highlightJson(undefined);
    expect(undefHtml).toContain("undefined");
  });
});

describe("markdown summary and export edge cases", () => {
  it("formats circular, undefined, and long diff cells safely", () => {
    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;
    expect(formatDiffCell(cyclic)).toBe("[object Object]");
    expect(formatDiffCell(undefined)).toBe("undefined");
    expect(formatDiffCell("a".repeat(200), 20)).toMatch(/\.\.\.$/);
    expect(formatDiffCell("a".repeat(200), 20).length).toBeLessThanOrEqual(20);
  });

  it("renders report markdown for error status, missing location metadata, and empty nested arrays", () => {
    const errReport = structuredClone(SAMPLE_REPORT_PASSING);
    errReport.status = "error";
    errReport.findings = [
      {
        ruleId: "evalvcr/file-only",
        severity: "warning",
        message: "Warning on file only",
        file: "evals/agent.eval.ts",
        remediation: "Fix file",
      },
      {
        ruleId: "evalvcr/no-location",
        severity: "info",
        message: "Informational notice",
        remediation: "Review config",
      },
    ];
    const md = generateReportMarkdown(errReport);
    expect(md).toContain("## ⚠️ evalvcr Evaluation Summary (`ERROR`)");
    expect(md).toContain("| `warning` | `evalvcr/file-only` | evals/agent.eval.ts |");
    expect(md).toContain("| `info` | `evalvcr/no-location` | - |");

    // Defensive nullish nested collections in collectReportFindings
    const sparse = {
      ...structuredClone(SAMPLE_REPORT_PASSING),
      findings: [],
      suites: undefined,
    } as unknown as ReportV1;
    expect(collectReportFindings(sparse)).toEqual([]);

    const sparseNested = {
      ...structuredClone(SAMPLE_REPORT_PASSING),
      findings: [],
      suites: [
        {
          ...structuredClone(SAMPLE_REPORT_PASSING.suites[0]!),
          cases: undefined,
        },
        {
          ...structuredClone(SAMPLE_REPORT_PASSING.suites[0]!),
          cases: [
            {
              ...structuredClone(SAMPLE_REPORT_PASSING.suites[0]!.cases[0]!),
              trials: undefined,
            },
            {
              ...structuredClone(SAMPLE_REPORT_PASSING.suites[0]!.cases[0]!),
              trials: [
                {
                  ...structuredClone(SAMPLE_REPORT_PASSING.suites[0]!.cases[0]!.trials[0]!),
                  scores: undefined,
                },
              ],
            },
          ],
        },
      ],
    } as unknown as ReportV1;
    expect(collectReportFindings(sparseNested)).toEqual([]);
  });

  it("renders cassette markdown when rulesApplied is empty and request has only target", () => {
    const cassette: CassetteV1 = structuredClone(SAMPLE_CASSETTE_MCP_LLM);
    cassette.scrubbing.rulesApplied = [];
    cassette.scrubbing.redactedCount = 0;
    cassette.interactions = [
      {
        seq: 0,
        kind: "http.fetch",
        provider: "webhook",
        fingerprint: "a".repeat(64),
        timestamp: "2026-04-05T00:00:00.000Z",
        durationMs: 35,
        request: { target: "https://hooks.example.invalid/notify" },
        response: { status: 204 },
        usage: { inputTokens: 10, outputTokens: 20 },
      },
    ];
    const md = generateCassetteMarkdown(cassette);
    expect(md).toContain("(none)");
    expect(md).toContain("`https://hooks.example.invalid/notify`");
    expect(md).toContain("30 tokens");
  });

  it("serializes timeline markdown and JSON with default options and minimal entry fields", () => {
    const entries: TimelineEntry[] = [
      {
        id: "e-1",
        kind: "http",
        label: "GET /health",
        sublabel: "",
        depth: 0,
        startMs: 0,
        durationMs: 5,
        status: "ok",
        detail: { status: 200 },
      },
      {
        id: "e-2",
        kind: "tool",
        label: "deep_call",
        sublabel: "nested",
        depth: 6,
        startMs: 5,
        durationMs: 12,
        status: "error",
        tokens: 42,
        costUsd: 0.001,
        scrubbedCount: 2,
        detail: { ok: false },
      },
    ];

    const md = serializeTimelineMarkdown(entries);
    expect(md).toContain("## evalvcr Trace Timeline\n");
    expect(md).toContain("Showing 2/2 spans");
    expect(md).toContain("| 1 | `http` | GET /health | **OK** | 0 | 5 | - | - |");
    expect(md).toContain("↳ ↳ ↳ ↳ deep_call (nested)");

    const json = JSON.parse(serializeTimelineJson(entries)) as {
      label: string;
      filter: { kind: string; query: string };
      totalSpans: number;
      entries: Array<{ tokens?: number; costUsd?: number; scrubbedCount?: number }>;
    };
    expect(json.label).toBe("");
    expect(json.filter).toEqual({ kind: "all", query: "" });
    expect(json.totalSpans).toBe(2);
    expect(json.entries[0]?.tokens).toBeUndefined();
    expect(json.entries[1]?.scrubbedCount).toBe(2);
  });

  it("exports drift markdown & JSON for reports with/without expected, diffs, and cassettes with custom actual", () => {
    // Report with one case having expected mismatch, one missing expected
    const reportWithMismatch = structuredClone(SAMPLE_REPORT_WITH_FINDINGS);
    reportWithMismatch.suites[0]!.cases[0]!.expected = { status: "shipped" };
    reportWithMismatch.suites[0]!.cases[0]!.output = { status: "cancelled" };
    reportWithMismatch.suites[0]!.cases[1]!.expected = undefined;

    const reportMd = serializeDriftExportMarkdown({
      kind: "report",
      report: reportWithMismatch,
      label: "Mismatch Report",
    });
    expect(reportMd).toContain("| Path | Expected | Actual |");
    expect(reportMd).toContain("`output.status`");

    const reportJson = JSON.parse(
      serializeDriftExportJson({
        kind: "report",
        report: reportWithMismatch,
        label: "Mismatch Report",
      })
    ) as { cases: Array<{ hasExpected: boolean; diffs: unknown[] }> };
    expect(reportJson.cases.some((c) => c.hasExpected && c.diffs.length > 0)).toBe(true);
    expect(reportJson.cases.some((c) => !c.hasExpected && c.diffs.length === 0)).toBe(true);

    // Report with zero expected baselines
    const noBaselines = structuredClone(SAMPLE_REPORT_PASSING);
    for (const suite of noBaselines.suites) {
      for (const c of suite.cases) {
        c.expected = undefined;
      }
    }
    expect(
      serializeDriftExportMarkdown({
        kind: "report",
        report: noBaselines,
        label: "No Baselines",
      })
    ).toContain("_No expected baselines found._");

    // Diff artifact (drifted + clean + defensive fields)
    const driftedDiff = makeDiffArtifact(true);
    const diffMd = serializeDriftExportMarkdown({
      kind: "diff",
      diff: driftedDiff,
      label: "Drifted Diff",
    });
    expect(diffMd).toContain("### seq #1 (`https://api.openai.com/v1/chat/completions`)");
    expect(diffMd).toContain("### seq #2 (`-`)");
    expect(
      JSON.parse(
        serializeDriftExportJson({
          kind: "diff",
          diff: driftedDiff,
          label: "Drifted Diff",
        })
      )
    ).toEqual(driftedDiff);

    const cleanDiffMd = generateMarkdownSummary({
      kind: "diff",
      diff: makeDiffArtifact(false),
      label: "Clean Diff",
    });
    expect(cleanDiffMd).toContain("## evalvcr Cassette Diff: CLEAN");
    expect(cleanDiffMd).toContain("exact fingerprint match");

    // Defensive malformed entries in diff summary
    const malformedDiff = {
      ...makeDiffArtifact(false),
      entries: [
        { seq: 0, status: undefined, diffs: null },
      ],
    } as unknown as EvalVcrDiffV1;
    const defensiveMd = generateMarkdownSummary({
      kind: "diff",
      diff: malformedDiff,
      label: "Defensive",
    });
    expect(defensiveMd).toContain("| 0 | **** | `-` | exact fingerprint match |");

    const noEntriesDiff = {
      ...makeDiffArtifact(false),
      entries: undefined,
    } as unknown as EvalVcrDiffV1;
    expect(
      serializeDriftExportMarkdown({ kind: "diff", diff: noEntriesDiff, label: "Empty" })
    ).toContain("CLEAN");

    // Cassette with and without customActualCassette
    const cassetteSelfMd = serializeDriftExportMarkdown({
      kind: "cassette",
      cassette: SAMPLE_CASSETTE_MCP_LLM,
      label: "Self",
    });
    expect(cassetteSelfMd).toContain("evalvcr Cassette Summary");

    const cassetteCustomSummary = generateMarkdownSummary(
      {
        kind: "cassette",
        cassette: SAMPLE_DRIFT_PAIR.expected,
        label: "Expected",
      },
      { customActualCassette: SAMPLE_DRIFT_PAIR.actual }
    );
    expect(cassetteCustomSummary).toContain("Strict Replay Drift Report");
    expect(cassetteCustomSummary).toContain("❌");

    const cassetteCustomJson = JSON.parse(
      serializeDriftExportJson(
        {
          kind: "cassette",
          cassette: SAMPLE_DRIFT_PAIR.expected,
          label: "Expected",
        },
        { customActualCassette: SAMPLE_DRIFT_PAIR.actual, ignoreResponse: true }
      )
    ) as { hasDrift: boolean; ignoreResponse: boolean };
    expect(cassetteCustomJson.hasDrift).toBe(true);
    expect(cassetteCustomJson.ignoreResponse).toBe(true);

    const cassetteSelfJson = JSON.parse(
      serializeDriftExportJson({
        kind: "cassette",
        cassette: SAMPLE_CASSETTE_MCP_LLM,
        label: "Self",
      })
    ) as { hasDrift: boolean; summary: { matchedCount: number } };
    expect(cassetteSelfJson.hasDrift).toBe(false);
    expect(cassetteSelfJson.summary.matchedCount).toBe(4);

    // Clean drift markdown icon and missing expectedTarget fallback
    const cleanDriftMd = generateDriftMarkdown(
      "Clean Run",
      SAMPLE_CASSETTE_MCP_LLM,
      structuredClone(SAMPLE_CASSETTE_MCP_LLM)
    );
    expect(cleanDriftMd).toContain("## ✅ evalvcr Strict Replay Drift Report");
    const shorter = structuredClone(SAMPLE_CASSETTE_MCP_LLM);
    shorter.interactions = shorter.interactions.slice(0, 1);
    const missingDriftMd = generateDriftMarkdown("Missing", SAMPLE_CASSETTE_MCP_LLM, shorter);
    expect(missingDriftMd).toContain("**MISSING**");
  });
});

describe("timeline builder edge cases", () => {
  it("handles report trials without trace spans, cyclic/duplicate spans, and token fallback attributes", () => {
    const report = structuredClone(SAMPLE_REPORT_PASSING);
    report.suites = [
      {
        ...structuredClone(SAMPLE_REPORT_PASSING.suites[0]!),
        cases: [
          {
            id: "no-traces-ok",
            name: "passes without traces",
            input: "hello",
            expected: "world",
            output: "world",
            averageScore: 1,
            passed: true,
            durationMs: 0,
            trials: [
              {
                trialIndex: 0,
                score: 1,
                passed: true,
                durationMs: 0,
                output: "world",
                scores: [],
                traces: [],
                usage: { inputTokens: 10, outputTokens: 20, totalTokens: 30, costUsd: 0.001 },
              },
              {
                trialIndex: 1,
                score: 0,
                passed: false,
                durationMs: 15,
                output: null,
                error: "timeout",
                scores: [],
                traces: undefined as unknown as [],
              },
            ],
          },
          {
            id: "cyclic-spans",
            name: "cyclic and duplicate trace spans",
            input: "test",
            averageScore: 1,
            passed: true,
            durationMs: 50,
            trials: [
              {
                trialIndex: 0,
                score: 1,
                passed: true,
                durationMs: 50,
                output: "ok",
                scores: [],
                traces: [
                  {
                    spanId: "cyc-a",
                    parentSpanId: "cyc-b",
                    name: "Cycle A",
                    kind: "llm",
                    startMs: 10,
                    durationMs: 20,
                    status: "ok",
                    attributes: { tokens: 77 },
                  },
                  {
                    spanId: "cyc-b",
                    parentSpanId: "cyc-a",
                    name: "Cycle B",
                    kind: "tool",
                    startMs: 15,
                    durationMs: 10,
                    status: "ok",
                  },
                  {
                    spanId: "root-dup",
                    name: "Root 1",
                    kind: "eval",
                    startMs: 0,
                    durationMs: 30,
                    status: "ok",
                  },
                  {
                    spanId: "root-dup",
                    name: "Root Duplicate",
                    kind: "eval",
                    startMs: 5,
                    durationMs: 10,
                    status: "ok",
                  },
                ],
              },
            ],
          },
        ],
      },
    ];

    const tl = buildTimelineFromReport(report);
    const noTraceOk = tl.entries.find((e) => e.id === "no-traces-ok-t0");
    expect(noTraceOk?.status).toBe("ok");
    expect(noTraceOk?.tokens).toBe(30);
    const noTraceErr = tl.entries.find((e) => e.id === "no-traces-ok-t1");
    expect(noTraceErr?.status).toBe("error");

    const cycleA = tl.entries.find((e) => e.id === "cyclic-spans-t0-cyc-a");
    const cycleB = tl.entries.find((e) => e.id === "cyclic-spans-t0-cyc-b");
    expect(cycleA?.tokens).toBe(77);
    expect(cycleA?.depth).toBe(0);
    expect(cycleB?.depth).toBe(1);
    // Duplicate spanId should be visited once without infinite recursion
    expect(tl.entries.filter((e) => e.id === "cyclic-spans-t0-root-dup")).toHaveLength(1);

    // Defensive sparse report
    const emptyReport = {
      ...structuredClone(SAMPLE_REPORT_PASSING),
      suites: undefined,
    } as unknown as ReportV1;
    expect(buildTimelineFromReport(emptyReport).entries).toEqual([]);
  });

  it("maps agent.turn to tool, computes input+output token fallbacks, and handles MCP errors and empty cassettes", () => {
    const cassette: CassetteV1 = {
      ...structuredClone(SAMPLE_CASSETTE_MCP_LLM),
      interactions: [
        {
          seq: 0,
          kind: "agent.turn",
          provider: "claude-agent",
          fingerprint: undefined as unknown as string,
          timestamp: "2026-04-05T00:00:00.000Z",
          durationMs: 0,
          request: { target: "agent://turn-0" },
          response: {
            mcp: {
              jsonrpc: "2.0",
              error: { code: -32000, message: "tool failed" },
            },
          },
          usage: { inputTokens: 120, outputTokens: 80 },
        },
        {
          seq: 1,
          kind: "http.fetch",
          provider: "fetch",
          fingerprint: "f".repeat(64),
          timestamp: "2026-04-05T00:00:01.000Z",
          durationMs: 10,
          request: { target: "https://example.invalid/empty-usage" },
          response: { status: 200 },
          usage: { inputTokens: 0, outputTokens: 0 },
        },
      ],
    };

    const tl = buildTimelineFromCassette(cassette);
    expect(tl.entries[0]?.kind).toBe("tool");
    expect(tl.entries[0]?.status).toBe("error");
    expect(tl.entries[0]?.tokens).toBe(200);
    expect(tl.entries[0]?.id).toBe("seq-0-");
    expect(tl.entries[1]?.kind).toBe("http");
    expect(tl.entries[1]?.tokens).toBeUndefined();
    expect(tl.totalTokens).toBe(200);

    const emptyCassette = {
      ...structuredClone(SAMPLE_CASSETTE_MCP_LLM),
      interactions: undefined,
    } as unknown as CassetteV1;
    const emptyTl = buildTimelineFromCassette(emptyCassette);
    expect(emptyTl.entries).toEqual([]);
    expect(emptyTl.totalDurationMs).toBe(1);
  });
});

describe("url-state edge cases", () => {
  it("handles trailing high surrogates, empty segments, missing equals, and bracket tab cycling", () => {
    expect(serializeHashFilterState({ filter: "all", q: "tail\uD800", span: null })).toBe("#q=tail");
    expect(parseHashFilterState("#filter=llm&&noequals&=emptykey&q=hello+world")).toEqual({
      filter: "llm",
      q: "hello world",
      span: null,
    });

    const base = {
      isTyping: false,
      loaderOpen: false,
      shortcutsOpen: false,
      activeTab: "timeline" as const,
      hasSpanQuery: true,
    };
    expect(resolvePlaygroundShortcut({ ...base, key: "Escape" })).toEqual({ type: "clear-search" });
    expect(resolvePlaygroundShortcut({ ...base, key: "Escape", hasSpanQuery: false })).toEqual({
      type: "noop",
    });
    expect(resolvePlaygroundShortcut({ ...base, key: "[", inTablist: true })).toEqual({
      type: "cycle-tab",
      step: -1,
    });
    expect(resolvePlaygroundShortcut({ ...base, key: "]", inTablist: true })).toEqual({
      type: "cycle-tab",
      step: 1,
    });
    expect(resolvePlaygroundShortcut({ ...base, key: "x" })).toEqual({ type: "noop" });
  });
});
