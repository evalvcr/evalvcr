// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/test/viewer-helpers.test.ts
// language: TypeScript | runtime: Vitest | pure behavioral tests for viewer helper exports

import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  SAMPLE_CASSETTE_MCP_LLM,
  SAMPLE_REPORT_PASSING,
  SAMPLE_REPORT_WITH_FINDINGS,
  SAMPLE_STREAMING_CASSETTE,
  SAMPLE_STREAMING_GEMINI_GUARD,
} from "../src/samples";
import { buildTimelineFromCassette } from "../src/timeline";
import type { CassetteInteractionV1, ReportV1, TimelineEntry } from "../src/types";
import {
  filterEntries,
  fingerprintEnvelope,
  reportToSarif,
  resolveFindingJumpTarget,
  resolveSeqJumpTarget,
  revealTimelineEntryFilters,
  sha256Hex,
} from "../src/viewer";

describe("reportToSarif deduplication, severity escalation, and fallbacks", () => {
  it("escalates duplicate rule severities (info -> warning -> error) and falls back on blank metadata", () => {
    const report: ReportV1 = structuredClone(SAMPLE_REPORT_PASSING);
    report.findings = [
      {
        ruleId: "evalvcr/dup-rule",
        severity: "info",
        message: "Initial info finding",
        remediation: "   ",
      },
      {
        ruleId: "evalvcr/dup-rule",
        severity: "warning",
        message: "Escalated warning finding",
        suite: "Suite Only",
        remediation: "Upgrade policy",
      },
      {
        ruleId: "evalvcr/dup-rule",
        severity: "error",
        message: "Escalated error finding",
        caseName: "Case Only",
        remediation: "Block immediately",
      },
      {
        ruleId: "evalvcr/dup-rule",
        severity: "info",
        message: "Lower severity duplicate should not downgrade rule",
        remediation: "Ignored downgrade",
      },
      {
        ruleId: "",
        severity: "warning",
        message: "",
        remediation: "",
      },
    ];

    const sarif = reportToSarif(report);
    const rules = sarif.runs[0]!.tool.driver.rules;
    const dupRule = rules.find((r) => r.id === "evalvcr/dup-rule");
    expect(dupRule?.defaultConfiguration.level).toBe("error");
    expect(dupRule?.properties["security-severity"]).toBe("8.0");
    expect(dupRule?.help.text).toBe("Block immediately");

    const fallbackRule = rules.find((r) => r.id === "evalvcr/finding");
    expect(fallbackRule?.defaultConfiguration.level).toBe("warning");
    expect(fallbackRule?.help.text).toBe("evalvcr: finding");

    const results = sarif.runs[0]!.results;
    expect(results[0]?.properties).toBeUndefined();
    expect(results[1]?.properties).toEqual({ suite: "Suite Only" });
    expect(results[2]?.properties).toEqual({ caseName: "Case Only" });
    expect(results[4]?.ruleId).toBe("evalvcr/finding");
    expect(results[4]?.message.text).toBe("Finding detected");
  });
});

describe("sha256Hex and fingerprintEnvelope", () => {
  it("computes SHA-256 hex digest and returns null when WebCrypto subtle is unavailable", async () => {
    const digest = await sha256Hex("evalvcr-determinism");
    expect(digest).toBe(createHash("sha256").update("evalvcr-determinism", "utf8").digest("hex"));

    const originalCrypto = globalThis.crypto;
    Object.defineProperty(globalThis, "crypto", {
      value: {},
      configurable: true,
    });
    try {
      expect(await sha256Hex("fallback")).toBeNull();
    } finally {
      Object.defineProperty(globalThis, "crypto", {
        value: originalCrypto,
        configurable: true,
      });
    }
  });

  it("canonicalizes minimal mcp/sdk interaction envelopes with omitted optional fields", () => {
    const interaction: CassetteInteractionV1 = {
      seq: 0,
      kind: "mcp.http",
      provider: "mcp-server",
      fingerprint: "a".repeat(64),
      timestamp: "2026-04-05T00:00:00.000Z",
      durationMs: 10,
      request: {
        target: "mcp://server",
        mcp: {
          jsonrpc: "2.0",
          method: "tools/list",
          transport: "streamable-http",
        },
        sdk: {
          adapter: "custom",
        },
      },
      response: { status: 200 },
    };

    const envelope = JSON.parse(fingerprintEnvelope(interaction)) as {
      method: string;
      body: unknown;
      mcp: { params: unknown };
      sdk: { model: unknown; operation: unknown };
    };
    expect(envelope.method).toBe("");
    expect(envelope.body).toBeNull();
    expect(envelope.mcp.params).toBeNull();
    expect(envelope.sdk.model).toBeNull();
    expect(envelope.sdk.operation).toBeNull();
  });
});

describe("filterEntries detail search caching edge cases", () => {
  it("searches primitive, null, and circular detail payloads without throwing", () => {
    const cyclic: Record<string, unknown> = { label: "cycle" };
    cyclic.self = cyclic;

    const entries: TimelineEntry[] = [
      {
        id: "prim-1",
        kind: "eval",
        label: "alpha",
        sublabel: "sub",
        depth: 0,
        startMs: 0,
        durationMs: 10,
        status: "ok",
        detail: "needle-in-primitive",
      },
      {
        id: "null-1",
        kind: "eval",
        label: "beta",
        sublabel: "sub",
        depth: 0,
        startMs: 10,
        durationMs: 10,
        status: "ok",
        detail: null,
      },
      {
        id: "cyc-1",
        kind: "eval",
        label: "gamma",
        sublabel: "sub",
        depth: 0,
        startMs: 20,
        durationMs: 10,
        status: "ok",
        detail: cyclic,
      },
    ];

    expect(filterEntries(entries, "all", "needle-in-primitive").map((e) => e.id)).toEqual(["prim-1"]);
    expect(filterEntries(entries, "all", "nonexistent")).toEqual([]);
    // Second pass hits the WeakMap cache for cyclic object
    expect(filterEntries(entries, "all", "gamma").map((e) => e.id)).toEqual(["cyc-1"]);
  });
});

describe("resolveFindingJumpTarget, resolveSeqJumpTarget & revealTimelineEntryFilters", () => {
  it("resolves direct entries by caseName only, evidence disambiguation, and fallback substring matching", () => {
    expect(resolveFindingJumpTarget([], { suite: "Any", caseName: "Any" })).toBeNull();

    const entries: TimelineEntry[] = [
      {
        id: "ok-span",
        kind: "eval",
        label: "checkout flow",
        sublabel: "checkout suite",
        depth: 0,
        startMs: 0,
        durationMs: 20,
        status: "ok",
        detail: null,
      },
      {
        id: "err-span-with-evidence",
        kind: "eval",
        label: "checkout flow",
        sublabel: "checkout suite",
        depth: 0,
        startMs: 20,
        durationMs: 20,
        status: "error",
        detail: { trace: "token=leak-marker-42" },
      },
      {
        id: "ok-span-evidence-only",
        kind: "eval",
        label: "payment flow",
        sublabel: "payment suite",
        depth: 0,
        startMs: 40,
        durationMs: 20,
        status: "ok",
        detail: { note: "unique-evidence-99" },
      },
    ];

    // Match by caseName only (no suite) + evidence prefers error entry
    const byCase = resolveFindingJumpTarget(entries, {
      caseName: "checkout flow",
      evidence: "leak-marker-42",
    });
    expect(byCase?.id).toBe("err-span-with-evidence");

    // Match by caseName only where evidence matches an ok entry
    const byCaseOk = resolveFindingJumpTarget(entries, {
      caseName: "payment flow",
      evidence: "unique-evidence-99",
    });
    expect(byCaseOk?.id).toBe("ok-span-evidence-only");
  });

  it("links companion cassettes via suiteFileSlug/metadata.suite, drift-pair context, evidence, and span scoring", () => {
    const cassette = structuredClone(SAMPLE_CASSETTE_MCP_LLM);
    cassette.name = "support-triage";
    cassette.metadata = { suite: "support-triage" };
    const entries = buildTimelineFromCassette(cassette).entries;

    // 1. Companion finding linked via suite file slug (no cassettePath), matched via unique evidence
    const reportByFile: ReportV1 = structuredClone(SAMPLE_REPORT_WITH_FINDINGS);
    reportByFile.suites = [
      {
        id: "suite-different-id",
        name: "Unrelated Display Name",
        file: "evals/support-triage.eval.ts",
        threshold: 0.8,
        averageScore: 0.5,
        passed: false,
        durationMs: 100,
        cases: [
          {
            id: "c1",
            name: "triage issue",
            input: "q",
            averageScore: 0.5,
            passed: false,
            durationMs: 100,
            trials: [
              {
                trialIndex: 0,
                score: 0.5,
                passed: false,
                durationMs: 100,
                output: "out",
                scores: [],
                traces: [],
              },
            ],
          },
        ],
      },
    ];
    const evidenceMatch = resolveFindingJumpTarget(
      entries,
      {
        suite: "Unrelated Display Name",
        evidence: "Rotate staging token in webhook fixture",
      },
      {
        artifact: {
          kind: "drift-pair",
          name: "pair",
          expected: cassette,
          actual: cassette,
          label: "pair",
        },
        companionReport: reportByFile,
      }
    );
    expect(evidenceMatch?.id).toMatch(/^seq-2-/);

    // 2. Fallback when linked cassette has empty traces: picks first error entry, or entries[0] if all ok
    const noErrorCassette = structuredClone(cassette);
    noErrorCassette.interactions.forEach((ix) => {
      delete ix.response.error;
      if (ix.response.mcp) delete ix.response.mcp.error;
    });
    const noErrorEntries = buildTimelineFromCassette(noErrorCassette).entries;
    const fallbackFirst = resolveFindingJumpTarget(
      noErrorEntries,
      { suite: "Unrelated Display Name", caseName: "triage issue" },
      { cassette: noErrorCassette, companionReport: reportByFile }
    );
    expect(fallbackFirst?.id).toBe(noErrorEntries[0]?.id);

    // When one entry has status error and no traces exist, prefers the error entry
    const withErrorEntries = noErrorEntries.map((e, idx) =>
      idx === 2 ? { ...e, status: "error" as const } : e
    );
    const fallbackError = resolveFindingJumpTarget(
      withErrorEntries,
      { suite: "Unrelated Display Name", caseName: "triage issue" },
      { cassette: noErrorCassette, companionReport: reportByFile }
    );
    expect(fallbackError?.id).toBe(withErrorEntries[2]?.id);

    // 3. Companion trace span scoring across provider, target, chunks, mcpMethod, toolName, spanName, and vcrSeq
    const streamingCassette = structuredClone(SAMPLE_STREAMING_CASSETTE);
    const streamingEntries = buildTimelineFromCassette(streamingCassette).entries;
    const mcpEntries = buildTimelineFromCassette(cassette).entries;

    // Non-error span matching via mcpMethod + toolName attributes and spanName
    const mcpReport = structuredClone(reportByFile);
    mcpReport.suites[0]!.cases[0]!.trials[0]!.traces = [
      {
        spanId: "sp-vcr-miss",
        name: "missing seq",
        kind: "mcp",
        startMs: 0,
        durationMs: 10,
        status: "ok",
        attributes: { vcrSeq: 999 },
      },
      {
        spanId: "sp-mcp-match",
        name: "mcp call tools/call search_issues",
        kind: "mcp",
        startMs: 10,
        durationMs: 20,
        status: "ok",
        attributes: {
          provider: cassette.interactions[2]!.provider,
          target: cassette.interactions[2]!.request.target,
          mcpMethod: "tools/call",
          toolName: "search_issues",
        },
      },
    ];
    const scoredMcp = resolveFindingJumpTarget(
      mcpEntries,
      { suite: "Unrelated Display Name", caseName: "triage issue" },
      { cassette, companionReport: mcpReport }
    );
    expect(scoredMcp?.id).toMatch(/^seq-2-/);

    // Span name heuristic matching (no explicit attrs, matches model/mcpMethod/toolName in span name)
    const heuristicReport = structuredClone(reportByFile);
    heuristicReport.suites[0]!.cases[0]!.trials[0]!.traces = [
      {
        spanId: "sp-name-only",
        name: `call ${cassette.interactions[2]!.request.mcp?.method} search_issues`,
        kind: "mcp",
        startMs: 0,
        durationMs: 10,
        status: "ok",
      },
    ];
    const heuristicMatch = resolveFindingJumpTarget(
      [
        {
          id: "non-cassette",
          kind: "eval",
          label: "other",
          sublabel: "other",
          depth: 0,
          startMs: 0,
          durationMs: 1,
          status: "ok",
          detail: {},
        },
        ...mcpEntries,
      ],
      { suite: "Unrelated Display Name", caseName: "triage issue" },
      { cassette, companionReport: heuristicReport }
    );
    expect(heuristicMatch?.id).toMatch(/^seq-2-/);

    // Streaming span matching using `chunks` attribute + spanName containing model
    const chunkReport = structuredClone(SAMPLE_STREAMING_GEMINI_GUARD);
    const streamIx = streamingCassette.interactions[1]!;
    chunkReport.suites[0]!.cases[0]!.trials[0]!.traces = [
      {
        spanId: "sp-chunks",
        name: `stream ${streamIx.request.sdk?.model ?? ""}`,
        kind: "llm",
        startMs: 0,
        durationMs: 20,
        status: "ok",
        attributes: {
          chunks: streamIx.response.sdk?.chunks?.length,
          provider: streamIx.provider,
        },
      },
    ];
    const chunkMatch = resolveFindingJumpTarget(
      streamingEntries,
      {
        suite: chunkReport.suites[0]!.name,
        caseName: chunkReport.suites[0]!.cases[0]!.name,
      },
      { cassette: streamingCassette, companionReport: chunkReport }
    );
    expect(chunkMatch?.id).toMatch(/^seq-1-/);

    // Contradicting non-error span constraints (wrong target / wrong chunks / wrong mcpMethod / wrong toolName) return null
    const contradictReport = structuredClone(SAMPLE_STREAMING_GEMINI_GUARD);
    contradictReport.suites[0]!.cases[0]!.trials[0]!.traces = [
      {
        spanId: "sp-bad-target",
        name: "bad target",
        kind: "llm",
        startMs: 0,
        durationMs: 10,
        status: "ok",
        attributes: {
          provider: "wrong-provider",
          target: "https://wrong.invalid",
          chunks: 999,
        },
      },
      {
        spanId: "sp-bad-mcp",
        name: "bad mcp",
        kind: "mcp",
        startMs: 0,
        durationMs: 10,
        status: "ok",
        attributes: {
          mcpMethod: "wrong/method",
          toolName: "wrong_tool",
        },
      },
    ];
    expect(
      resolveFindingJumpTarget(
        streamingEntries,
        {
          suite: contradictReport.suites[0]!.name,
          caseName: contradictReport.suites[0]!.cases[0]!.name,
        },
        { cassette: streamingCassette, companionReport: contradictReport }
      )
    ).toBeNull();

    // Unlinked context (no cassette provided) with no matching traces returns null
    expect(
      resolveFindingJumpTarget(
        streamingEntries,
        {
          suite: reportByFile.suites[0]!.name,
          caseName: reportByFile.suites[0]!.cases[0]!.name,
        },
        { companionReport: reportByFile }
      )
    ).toBeNull();
  });

  it("matches seq jump targets by cassette detail.seq and label prefix, and handles missing filter reveal targets", () => {
    const customEntries: TimelineEntry[] = [
      {
        id: "custom-id-a",
        kind: "llm",
        label: "chat turn",
        sublabel: "openai",
        depth: 0,
        startMs: 0,
        durationMs: 10,
        status: "ok",
        detail: {
          ...structuredClone(SAMPLE_CASSETTE_MCP_LLM.interactions[0]!),
          seq: 7,
        },
      },
      {
        id: "custom-id-b",
        kind: "http",
        label: "#8 GET /status",
        sublabel: "fetch",
        depth: 0,
        startMs: 10,
        durationMs: 10,
        status: "ok",
        detail: {},
      },
    ];

    expect(resolveSeqJumpTarget(customEntries, 7)?.id).toBe("custom-id-a");
    expect(resolveSeqJumpTarget(customEntries, "8")?.id).toBe("custom-id-b");

    // Unknown entry id preserves filters unchanged
    expect(
      revealTimelineEntryFilters(customEntries, "does-not-exist", {
        spanFilter: "mcp",
        spanQuery: "tools",
      })
    ).toEqual({ spanFilter: "mcp", spanQuery: "tools" });

    // Entry hidden only by spanFilter (query already matches) resets spanFilter and preserves spanQuery
    expect(
      revealTimelineEntryFilters(customEntries, "custom-id-b", {
        spanFilter: "llm",
        spanQuery: "status",
      })
    ).toEqual({ spanFilter: "all", spanQuery: "status" });
  });
});
