// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/diff-comprehensive.test.ts
// language: TypeScript | runtime: Vitest | comprehensive behavioral tests for diff.ts

import { describe, expect, it } from "vitest";
import {
  diffCassettes,
  formatCassetteDiff,
  formatCassetteDiffMarkdown,
  formatCassetteDiffPretty,
  formatReportDiff,
  formatReportDiffMarkdown,
  formatReportDiffPretty,
  type CassetteDiffReport,
} from "../src/diff.js";
import { diffReports, type ReportDiffV1 } from "../src/mcp-server.js";
import { computeFingerprint } from "../src/schemas.js";
import type {
  CassetteInteractionV1,
  CassetteV1,
  ReportV1,
  SecurityFindingV1,
} from "../src/types.js";

function makeInteraction(
  seq: number,
  overrides: Partial<CassetteInteractionV1> = {}
): CassetteInteractionV1 {
  const kind = overrides.kind ?? "llm.chat";
  const provider = overrides.provider ?? "openai";
  const request = overrides.request ?? {
    method: "POST",
    target: "/v1/chat/completions",
    body: {
      model: "gpt-4o-mini",
      temperature: 0,
      messages: [{ role: "user", content: "Hello" }],
    },
    sdk: {
      adapter: "openai",
      model: "gpt-4o-mini",
      operation: "chat.completions.create",
    },
  };
  const response = overrides.response ?? {
    status: 200,
    headers: { "content-type": "application/json" },
    sdk: {
      text: "Hi there!",
      finishReason: "stop",
    },
  };
  return {
    seq,
    kind,
    provider,
    fingerprint:
      overrides.fingerprint ?? computeFingerprint(kind, provider, request),
    timestamp: overrides.timestamp ?? "2026-12-10T00:00:00.000Z",
    durationMs: overrides.durationMs ?? 15,
    request,
    response,
    ...(overrides.usage ? { usage: overrides.usage } : {}),
  };
}

function makeCassette(
  name: string,
  interactions: CassetteInteractionV1[],
  language: "typescript" | "python" = "typescript"
): CassetteV1 {
  return {
    schemaVersion: "evalvcr.cassette.v1",
    id: `cass-${name}`,
    name,
    createdAt: "2026-12-10T00:00:00.000Z",
    updatedAt: "2026-12-10T00:00:00.000Z",
    runtime: {
      language,
      sdkVersion: "0.4.1",
    },
    scrubbing: {
      enabled: true,
      redactedCount: 0,
      rulesApplied: [],
    },
    interactions,
  };
}

function makeReport(
  runId: string,
  cases: Array<{ name: string; score: number; passed: boolean; suite?: string }>,
  findings: SecurityFindingV1[] = [],
  statusOverride?: ReportV1["status"]
): ReportV1 {
  const casesPassed = cases.filter((c) => c.passed).length;
  const casesFailed = cases.length - casesPassed;
  const avgScore =
    cases.length === 0
      ? 1
      : cases.reduce((acc, c) => acc + c.score, 0) / cases.length;
  const passRate = cases.length === 0 ? 1 : casesPassed / cases.length;
  const status = statusOverride ?? (casesFailed > 0 ? "failed" : "passed");

  const suiteGroups = new Map<string, typeof cases>();
  for (const tc of cases) {
    const sName = tc.suite ?? "core-suite";
    const list = suiteGroups.get(sName) ?? [];
    list.push(tc);
    suiteGroups.set(sName, list);
  }

  const suites = Array.from(suiteGroups.entries()).map(([suiteName, list]) => {
    const sPassed = list.every((c) => c.passed);
    const sAvg = list.reduce((a, c) => a + c.score, 0) / list.length;
    return {
      id: suiteName,
      name: suiteName,
      file: `evals/${suiteName}.eval.ts`,
      threshold: 0.7,
      averageScore: sAvg,
      passed: sPassed,
      durationMs: 20,
      cases: list.map((c, idx) => ({
        id: `${suiteName}-${c.name}-${idx}`,
        name: c.name,
        input: c.name,
        averageScore: c.score,
        passed: c.passed,
        durationMs: 10,
        trials: [
          {
            trialIndex: 0,
            score: c.score,
            passed: c.passed,
            durationMs: 10,
            output: "out",
            scores: [{ name: "exact", score: c.score, passed: c.passed }],
            traces: [],
          },
        ],
      })),
    };
  });

  return {
    schemaVersion: "evalvcr.report.v1",
    runId,
    createdAt: "2026-12-10T00:00:00.000Z",
    durationMs: 25,
    mode: "replay",
    runtime: { language: "typescript", version: "v24.0.0" },
    threshold: 0.7,
    status,
    exitCode: status === "passed" ? 0 : 1,
    summary: {
      suitesTotal: suites.length,
      suitesPassed: suites.filter((s) => s.passed).length,
      casesTotal: cases.length,
      casesPassed,
      casesFailed,
      trialsTotal: cases.length,
      averageScore: avgScore,
      passRate,
      totalDurationMs: 25,
      totalTokens: 120,
      totalCostUsd: 0.002,
      findingsCount: findings.length,
      findingsBySeverity: {
        error: findings.filter((f) => f.severity === "error").length,
        warning: findings.filter((f) => f.severity === "warning").length,
        info: findings.filter((f) => f.severity === "info").length,
      },
    },
    suites,
    findings,
  };
}

describe("diffCassettes edge cases", () => {
  it("handles empty cassettes cleanly across all formats and compact modes", () => {
    const report = diffCassettes(makeCassette("empty-a", []), makeCassette("empty-b", []));
    expect(report.hasDrift).toBe(false);
    expect(report.entries).toEqual([]);
    expect(report.summary).toEqual({
      baselineInteractions: 0,
      actualInteractions: 0,
      matchedCount: 0,
      driftedCount: 0,
      missingCount: 0,
      extraCount: 0,
      totalDiffs: 0,
    });

    expect(formatCassetteDiff(report, "pretty")).toContain("evalvcr diff: CLEAN");
    expect(formatCassetteDiff(report, "pretty", { compact: true })).toContain(
      "No drifted, missing, or extra interactions."
    );
    expect(formatCassetteDiff(report, "markdown")).toContain("zero drift");
    expect(formatCassetteDiff(report, "markdown", { compact: true })).toContain(
      "zero drift"
    );
    expect(JSON.parse(formatCassetteDiff(report, "json", { compact: true }))).toEqual(report);
  });

  it("synthesizes a fingerprint diff when envelopes match but recorded fingerprints differ", () => {
    const baseIx = makeInteraction(0);
    const tamperedIx = makeInteraction(0, {
      request: baseIx.request,
      response: baseIx.response,
      fingerprint: "f".repeat(64),
    });

    const report = diffCassettes(
      makeCassette("base", [baseIx]),
      makeCassette("tampered", [tamperedIx]),
      { ignoreResponse: true }
    );
    expect(report.hasDrift).toBe(true);
    expect(report.summary.driftedCount).toBe(1);
    expect(report.entries[0]?.diffs).toEqual([
      {
        path: "fingerprint",
        expected: baseIx.fingerprint,
        actual: "f".repeat(64),
      },
    ]);

    const pretty = formatCassetteDiffPretty(report);
    expect(pretty).toContain("fp:");
    expect(pretty).toContain("path: fingerprint");
    expect(pretty).toContain("--ignore-response");

    const md = formatCassetteDiffMarkdown(report);
    expect(md).toContain("`--ignore-response`");
    expect(md).toContain("`fingerprint`");
  });

  it("detects reordered interactions, streaming chunk diffs, header/status diffs, and MCP error diffs", () => {
    const llm1 = makeInteraction(0, {
      response: {
        status: 200,
        headers: { "x-region": "us-east" },
        sdk: { text: "alpha", chunks: [{ delta: "al" }, { delta: "pha" }] },
      },
    });
    const mcpErr1 = makeInteraction(1, {
      kind: "mcp.http",
      provider: "mcp-tools",
      request: {
        target: "tools/call:charge",
        mcp: {
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "charge", arguments: { amount: 10 } },
          transport: "streamable-http",
        },
      },
      response: {
        status: 200,
        mcp: {
          jsonrpc: "2.0",
          id: 1,
          result: { charged: true },
        },
      },
    });

    // Reordered + mutated streaming chunk, status, header, and MCP error
    const llm1Mutated = makeInteraction(1, {
      response: {
        status: 206,
        headers: { "x-region": "eu-west" },
        sdk: { text: "alpha", chunks: [{ delta: "al" }, { delta: "pha!" }] },
      },
    });
    const mcpErr2 = makeInteraction(0, {
      kind: "mcp.http",
      provider: "mcp-tools",
      request: mcpErr1.request,
      response: {
        status: 500,
        mcp: {
          jsonrpc: "2.0",
          id: 9,
          error: { code: -32000, message: "gateway timeout" },
        },
      },
    });

    // Reordered comparison
    const reordered = diffCassettes(
      makeCassette("base", [llm1, mcpErr1]),
      makeCassette("reordered", [mcpErr2, llm1Mutated])
    );
    expect(reordered.hasDrift).toBe(true);
    expect(reordered.summary.driftedCount).toBe(2);

    // Same-position streaming & MCP error diff
    const sameOrder = diffCassettes(
      makeCassette("base", [llm1, mcpErr1]),
      makeCassette("mutated", [
        { ...llm1Mutated, seq: 0 },
        { ...mcpErr2, seq: 1 },
      ])
    );
    const paths0 = sameOrder.entries[0]?.diffs.map((d) => d.path) ?? [];
    expect(paths0).toContain("response.status");
    expect(paths0).toContain("response.headers.x-region");
    expect(paths0).toContain("response.sdk.chunks[1].delta");

    const paths1 = sameOrder.entries[1]?.diffs.map((d) => d.path) ?? [];
    expect(paths1.some((p) => p.includes("response.mcp.error"))).toBe(true);
    expect(sameOrder.entries[1]?.toolSummary).toBeUndefined();
  });

  it("handles malformed or non-schema-changing MCP tools/list responses gracefully", () => {
    const makeToolsList = (result: unknown) =>
      makeCassette("mcp-list", [
        makeInteraction(0, {
          kind: "mcp.stdio",
          provider: "mcp-srv",
          request: {
            target: "tools/list",
            mcp: { jsonrpc: "2.0", method: "tools/list", transport: "stdio" },
          },
          response: { mcp: { jsonrpc: "2.0", result } },
        }),
      ]);

    // Non-object / missing tools array -> no toolSummary
    const badResult = diffCassettes(
      makeToolsList("not-an-object"),
      makeToolsList({ tools: [{ name: "a" }] })
    );
    expect(badResult.hasDrift).toBe(true);
    expect(badResult.entries[0]?.toolSummary).toBeUndefined();

    // Duplicate tool name -> rejected by toolSchemas, no toolSummary
    const dupTools = diffCassettes(
      makeToolsList({ tools: [{ name: "dup" }, { name: "dup" }] }),
      makeToolsList({ tools: [{ name: "dup" }] })
    );
    expect(dupTools.hasDrift).toBe(true);
    expect(dupTools.entries[0]?.toolSummary).toBeUndefined();

    // Non-string tool name -> rejected by toolSchemas, no toolSummary
    const badToolEntry = diffCassettes(
      makeToolsList({ tools: [{ name: 42 }] }),
      makeToolsList({ tools: [{ name: "ok" }] })
    );
    expect(badToolEntry.hasDrift).toBe(true);
    expect(badToolEntry.entries[0]?.toolSummary).toBeUndefined();

    // Description / pagination cursor changed while tool names & inputSchema stayed identical -> changes.length === 0
    const descOnly = diffCassettes(
      makeToolsList({
        tools: [{ name: "search", description: "v1", inputSchema: { type: "object" } }],
        nextCursor: "c1",
      }),
      makeToolsList({
        tools: [{ name: "search", description: "v2", inputSchema: { type: "object" } }],
        nextCursor: "c2",
      })
    );
    expect(descOnly.hasDrift).toBe(true);
    expect(descOnly.entries[0]?.toolSummary).toBeUndefined();
    expect(descOnly.entries[0]?.diffs.length).toBeGreaterThan(0);
  });

  it("formats compact pretty & compact markdown diffs with >5 diffs, toolSummary, missing/extra, long values, and fallback metadata", () => {
    const longTextA = "A".repeat(180);
    const longTextB = "B".repeat(180);
    const manyBase = makeInteraction(0, {
      request: {
        method: "POST",
        target: "/v1/chat",
        body: { f1: 1, f2: 2, f3: 3, f4: 4, f5: 5, f6: 6, f7: longTextA },
      },
    });
    const manyAct = makeInteraction(0, {
      request: {
        method: "POST",
        target: "/v1/chat",
        body: { f1: 10, f2: 20, f3: 30, f4: 40, f5: 50, f6: 60, f7: longTextB },
      },
    });
    const toolsBase = makeInteraction(1, {
      kind: "mcp.http",
      provider: "mcp",
      request: {
        target: "tools/list",
        mcp: { jsonrpc: "2.0", method: "tools/list", transport: "streamable-http" },
      },
      response: { mcp: { jsonrpc: "2.0", result: { tools: [{ name: "a" }] } } },
    });
    const toolsAct = makeInteraction(1, {
      kind: "mcp.http",
      provider: "mcp",
      request: toolsBase.request,
      response: { mcp: { jsonrpc: "2.0", result: { tools: [{ name: "a" }, { name: "b" }] } } },
    });
    const missingIx = makeInteraction(2);
    const extraIx = makeInteraction(2, {
      kind: "http.fetch",
      provider: "web",
      request: { method: "GET", target: "https://example.test/extra" },
    });

    const reportWithMissing = diffCassettes(
      makeCassette("base", [manyBase, toolsBase, missingIx]),
      makeCassette("act", [manyAct, toolsAct])
    );

    // Compact pretty: >5 diffs truncation (+N more) and toolSummary line
    const compactPretty = formatCassetteDiffPretty(reportWithMissing, { compact: true });
    expect(compactPretty).toContain("+2 more");
    expect(compactPretty).toContain("Tools added: b");
    expect(compactPretty).toContain("#2 [MISSING]");

    // Full pretty: value truncation > 140 chars
    const fullPretty = formatCassetteDiffPretty(reportWithMissing);
    expect(fullPretty).toContain("...");

    // Compact markdown: table with drifted (diffs summary + toolSummary) and missing
    const compactMd = formatCassetteDiffMarkdown(reportWithMissing, { compact: true });
    expect(compactMd).toContain("| Seq | Status | Kind | Target | Diffs |");
    expect(compactMd).toContain("7 diff(s):");
    expect(compactMd).toContain("Tools added: b");
    expect(compactMd).toContain("| 2 | MISSING |");

    // Extra interaction in compact markdown
    const reportWithExtra = diffCassettes(
      makeCassette("base", [manyBase]),
      makeCassette("act", [manyBase, extraIx])
    );
    const extraMd = formatCassetteDiff(reportWithExtra, "markdown", { compact: true });
    expect(extraMd).toContain("| 1 | EXTRA |");
    expect(extraMd).toContain("https://example.test/extra");

    // Crafted report exercising defensive formatter fallbacks (missing kind/target, empty diffs, undefined diff value)
    const crafted: CassetteDiffReport = {
      schemaVersion: "evalvcr.diff.v1",
      hasDrift: true,
      ignoreResponse: false,
      baseline: { name: "b", language: "typescript", sdkVersion: "0.4.1", interactions: 1 },
      actual: { name: "a", language: "typescript", sdkVersion: "0.4.1", interactions: 1 },
      summary: {
        baselineInteractions: 1,
        actualInteractions: 1,
        matchedCount: 0,
        driftedCount: 1,
        missingCount: 0,
        extraCount: 0,
        totalDiffs: 0,
      },
      entries: [
        {
          seq: 0,
          status: "drifted",
          diffs: [],
        },
        {
          seq: 1,
          status: "drifted",
          diffs: [{ path: "x", expected: undefined, actual: undefined }],
        },
      ],
    };
    const craftedPrettyCompact = formatCassetteDiffPretty(crafted, { compact: true });
    expect(craftedPrettyCompact).toContain("#0 [DRIFTED] unknown ->");
    const craftedPrettyFull = formatCassetteDiffPretty(crafted);
    expect(craftedPrettyFull).toContain("- expected: null");
    const craftedMdCompact = formatCassetteDiffMarkdown(crafted, { compact: true });
    expect(craftedMdCompact).toContain("`unknown`");
    const craftedMdFull = formatCassetteDiffMarkdown(crafted);
    expect(craftedMdFull).toContain("`unknown`");
  });
});

describe("formatReportDiff comprehensive (pretty, markdown, json; full & compact)", () => {
  it("formats clean zero-change ReportDiffV1 in all formats and modes", () => {
    const base = makeReport("run-clean-1", [
      { name: "alpha", score: 0.9, passed: true },
    ]);
    const curr = makeReport("run-clean-2", [
      { name: "alpha", score: 0.9, passed: true },
    ]);
    const diff = diffReports(base, curr);
    expect(diff.hasRegression).toBe(false);

    const prettyFull = formatReportDiffPretty(diff);
    expect(prettyFull).toContain("evalvcr diff: CLEAN");
    expect(prettyFull).toContain("All cases and findings match with zero changes.");

    const prettyCompact = formatReportDiffPretty(diff, { compact: true });
    expect(prettyCompact).toContain("evalvcr diff: CLEAN");
    expect(prettyCompact).toContain("No regressions or newly failing cases.");

    const mdFull = formatReportDiffMarkdown(diff);
    expect(mdFull).toContain("## evalvcr Report Diff: CLEAN");
    expect(mdFull).toContain("All cases and findings match with zero changes.");

    const mdCompact = formatReportDiffMarkdown(diff, { compact: true });
    expect(mdCompact).toContain("## evalvcr Report Diff: CLEAN");
    expect(mdCompact).toContain("No regressions or newly failing cases.");

    const jsonFull = JSON.parse(formatReportDiff(diff, "json")) as ReportDiffV1;
    expect(jsonFull.hasRegression).toBe(false);
    expect(jsonFull.improvements).toEqual([]);

    const jsonCompact = JSON.parse(
      formatReportDiff(diff, "json", { compact: true })
    ) as Record<string, unknown>;
    expect(jsonCompact.hasRegression).toBe(false);
    expect(jsonCompact.newlyFailingCases).toEqual([]);
    expect(jsonCompact.improvements).toBeUndefined();
  });

  it("formats regressions, improvements, added/removed pass & fail cases, and new/resolved findings across all formats", () => {
    const resolvedFinding: SecurityFindingV1 = {
      ruleId: "evalvcr/old-rule",
      severity: "warning",
      message: "Old warning resolved",
      remediation: "Already fixed",
    };
    const newErrFinding: SecurityFindingV1 = {
      ruleId: "evalvcr/pii-leak",
      severity: "error",
      message: "Leaked user@example.com",
      remediation: "Scrub PII",
    };

    const base = makeReport(
      "run-base",
      [
        { name: "reg-pass-to-fail", score: 0.95, passed: true },
        { name: "reg-pass-to-pass", score: 0.95, passed: true },
        { name: "reg-fail-to-fail", score: 0.5, passed: false },
        { name: "imp-fail-to-pass", score: 0.4, passed: false },
        { name: "imp-pass-to-pass", score: 0.75, passed: true },
        { name: "imp-fail-to-fail", score: 0.2, passed: false },
        { name: "removed-pass", score: 0.9, passed: true },
        { name: "removed-fail", score: 0.3, passed: false },
      ],
      [resolvedFinding]
    );

    const curr = makeReport(
      "run-curr",
      [
        { name: "reg-pass-to-fail", score: 0.2, passed: false },
        { name: "reg-pass-to-pass", score: 0.8, passed: true },
        { name: "reg-fail-to-fail", score: 0.1, passed: false },
        { name: "imp-fail-to-pass", score: 0.95, passed: true },
        { name: "imp-pass-to-pass", score: 0.95, passed: true },
        { name: "imp-fail-to-fail", score: 0.4, passed: false },
        { name: "added-pass", score: 1.0, passed: true },
        { name: "added-fail", score: 0.1, passed: false },
      ],
      [newErrFinding]
    );

    const diff = diffReports(base, curr);
    expect(diff.hasRegression).toBe(true);
    expect(diff.counts.regressedCases).toBe(3);
    expect(diff.counts.improvedCases).toBe(3);
    expect(diff.counts.addedCases).toBe(2);
    expect(diff.counts.removedCases).toBe(2);
    expect(diff.counts.newFindings).toBe(1);
    expect(diff.counts.resolvedFindings).toBe(1);

    // Pretty full
    const prettyFull = formatReportDiff(diff, "pretty");
    expect(prettyFull).toContain("evalvcr diff: REGRESSION DETECTED");
    expect(prettyFull).toContain("[REGRESSED] core-suite / reg-pass-to-fail");
    expect(prettyFull).toContain("[PASS -> FAIL]");
    expect(prettyFull).toContain("[PASS -> PASS]");
    expect(prettyFull).toContain("[FAIL -> FAIL]");
    expect(prettyFull).toContain("[IMPROVED]  core-suite / imp-fail-to-pass");
    expect(prettyFull).toContain("[FAIL -> PASS]");
    expect(prettyFull).toContain("(+0.5500)");
    expect(prettyFull).toContain("[ADDED]     core-suite / added-pass: score=1.0000 [PASS]");
    expect(prettyFull).toContain("[ADDED]     core-suite / added-fail: score=0.1000 [FAIL]");
    expect(prettyFull).toContain("[REMOVED]   core-suite / removed-pass: score=0.9000 [PASS]");
    expect(prettyFull).toContain("[REMOVED]   core-suite / removed-fail: score=0.3000 [FAIL]");
    expect(prettyFull).toContain("[NEW FINDING] [ERROR] evalvcr/pii-leak: Leaked [REDACTED:PII]");
    expect(prettyFull).toContain("[RESOLVED]  [WARNING] evalvcr/old-rule: Old warning resolved");
    expect(prettyFull).not.toContain("user@example.com");

    // Pretty compact
    const prettyCompact = formatReportDiff(diff, "pretty", { compact: true });
    expect(prettyCompact).toContain("[REGRESSED] core-suite / reg-pass-to-fail");
    expect(prettyCompact).toContain("(PASS -> FAIL)");
    expect(prettyCompact).toContain("[REGRESSED] core-suite / reg-pass-to-pass");
    expect(prettyCompact).toContain("[NEW FAIL]  core-suite / added-fail: score=0.1000");
    expect(prettyCompact).toContain("[FINDING]   [ERROR] evalvcr/pii-leak");
    expect(prettyCompact).not.toContain("[IMPROVED]");
    expect(prettyCompact).not.toContain("added-pass");

    // Markdown full
    const mdFull = formatReportDiff(diff, "markdown");
    expect(mdFull).toContain("## evalvcr Report Diff: REGRESSION DETECTED");
    expect(mdFull).toContain("| REGRESSED | `core-suite` | `reg-pass-to-fail` |");
    expect(mdFull).toContain("| IMPROVED | `core-suite` | `imp-fail-to-pass` |");
    expect(mdFull).toContain("| ADDED | `core-suite` | `added-pass` | 1.0000 (PASS) |");
    expect(mdFull).toContain("| ADDED | `core-suite` | `added-fail` | 0.1000 (FAIL) |");
    expect(mdFull).toContain("| REMOVED | `core-suite` | `removed-pass` | 0.9000 (PASS) |");
    expect(mdFull).toContain("| REMOVED | `core-suite` | `removed-fail` | 0.3000 (FAIL) |");
    expect(mdFull).toContain("### New Findings");
    expect(mdFull).toContain("**[ERROR]** `evalvcr/pii-leak`");

    // Markdown compact
    const mdCompact = formatReportDiff(diff, "markdown", { compact: true });
    expect(mdCompact).toContain("| NEW FAIL | `core-suite` | `added-fail` | 0.1000 |");
    expect(mdCompact).toContain("### New Findings");
    expect(mdCompact).not.toContain("| IMPROVED |");
    expect(mdCompact).not.toContain("added-pass");

    // JSON compact
    const jsonCompact = JSON.parse(
      formatReportDiff(diff, "json", { compact: true })
    ) as {
      newlyFailingCases: Array<{ caseName: string }>;
      newFindings: Array<{ ruleId: string }>;
    };
    expect(jsonCompact.newlyFailingCases.map((c) => c.caseName)).toEqual(["added-fail"]);
    expect(jsonCompact.newFindings.map((f) => f.ruleId)).toEqual(["evalvcr/pii-leak"]);
  });

  it("handles positive overall deltas, statusChanged FAIL->PASS in regressions, and findings-only diffs", () => {
    // Positive overall delta (improvement-only diff)
    const weak = makeReport("run-weak", [{ name: "c1", score: 0.4, passed: false }]);
    const strong = makeReport("run-strong", [{ name: "c1", score: 0.9, passed: true }]);
    const improvedDiff = diffReports(weak, strong);
    expect(improvedDiff.hasRegression).toBe(false);
    const impPretty = formatReportDiffPretty(improvedDiff);
    expect(impPretty).toContain("[+0.5000]");
    expect(impPretty).toContain("[+100%]");

    // Findings-only diff (no case rows, only a new warning finding)
    const baseClean = makeReport("run-f1", [{ name: "c1", score: 1.0, passed: true }]);
    const currWarn = makeReport(
      "run-f2",
      [{ name: "c1", score: 1.0, passed: true }],
      [
        {
          ruleId: "evalvcr/warn-only",
          severity: "warning",
          message: "Suspicious tool call",
          remediation: "Review tool permissions",
        },
      ]
    );
    const findingsOnly = diffReports(baseClean, currWarn);
    expect(findingsOnly.hasRegression).toBe(true);

    const mdFindingsOnly = formatReportDiffMarkdown(findingsOnly);
    expect(mdFindingsOnly).not.toContain("| Status | Suite | Case | Score |");
    expect(mdFindingsOnly).toContain("### New Findings");
    expect(mdFindingsOnly).toContain("evalvcr/warn-only");

    const prettyCompactFindingsOnly = formatReportDiffPretty(findingsOnly, {
      compact: true,
    });
    expect(prettyCompactFindingsOnly).toContain("[FINDING]   [WARNING] evalvcr/warn-only");
    expect(prettyCompactFindingsOnly).not.toContain("No regressions or newly failing cases.");

    // Synthetic regression item with statusChanged=true & baselinePassed=false -> currentPassed=true to cover all compact statusNote branches
    const synthetic: ReportDiffV1 = {
      ...findingsOnly,
      regressions: [
        {
          suite: "s",
          caseName: "c",
          baselinePassed: false,
          currentPassed: true,
          baselineScore: 0.8,
          currentScore: 0.7,
          scoreDelta: -0.1,
          statusChanged: true,
        },
      ],
    };
    const synthCompact = formatReportDiffPretty(synthetic, { compact: true });
    expect(synthCompact).toContain("(FAIL -> PASS)");
  });
});

describe("report regression budgets", () => {
  it("includes only configured checks and treats the percentage limits as inclusive", () => {
    const base = makeReport("before", []);
    const current = makeReport("after", []);
    current.summary.totalDurationMs = 27.5;
    current.summary.totalTokens = 121;
    const limits = { maxLatencyIncreasePct: 10, maxTokenIncreasePct: 0.833333 };
    const result = diffReports(base, current, limits);
    expect(result.budgetPassed).toBe(true);
    expect(result.budgetChecks).toMatchObject([
      { metric: "latencyIncreasePct", pctChange: 10, delta: 2.5, passed: true },
      { metric: "tokenIncreasePct", pctChange: 0.833333, delta: 1, passed: true },
    ]);
    expect(diffReports(base, current)).not.toHaveProperty("budgetChecks");
    const failed = diffReports(base, current, { maxLatencyIncreasePct: 9, maxTokenIncreasePct: 0 });
    expect(failed.budget?.breaches).toHaveLength(2);
    expect(failed.hasRegression).toBe(true);
    expect(failed.budgetPassed).toBe(false);
    expect(JSON.parse(formatReportDiff(failed, "json", { compact: true })).budgetChecks)
      .toEqual(failed.budgetChecks);
  });

  it("distinguishes zero-to-zero from an unbounded increase and rejects invalid limits", () => {
    const base = makeReport("base", []);
    base.summary.totalDurationMs = base.summary.totalTokens = 0;
    const limits = { maxLatencyIncreasePct: 1000, maxTokenIncreasePct: 1000 };
    const unchanged = diffReports(base, base, limits);
    expect(unchanged.budgetChecks?.map((check) => check.pctChange)).toEqual([0, 0]);
    const result = diffReports(base, makeReport("after", []), limits);
    expect(result.budgetChecks?.map((check) => check.pctChange)).toEqual([null, null]);
    expect(result.budget?.breaches).toHaveLength(2);
    expect(formatReportDiff(result, "pretty")).toContain("zero baseline");
    for (const value of [-1, NaN, Infinity]) {
      expect(() => diffReports(base, base, { maxLatencyIncreasePct: value })).toThrow(RangeError);
      expect(() => diffReports(base, base, { maxTokenIncreasePct: value })).toThrow(RangeError);
    }
  });

  it("does not let a score allowance hide newly failing cases", () => {
    const base = makeReport("base", [{ name: "x", passed: true, score: 0.71 }]);
    const current = makeReport("current", [{ name: "x", passed: false, score: 0.69 }]);
    expect(diffReports(base, current, { maxScoreDrop: 0.1 }).budgetPassed).toBe(false);
  });
});
