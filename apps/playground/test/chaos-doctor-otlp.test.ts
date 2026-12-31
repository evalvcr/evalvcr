// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/test/chaos-doctor-otlp.test.ts

import { describe, expect, it } from "vitest";
import { diffReports as coreDiffReports } from "../../../packages/core/src/diff.js";
import { doctorCassette as coreDoctorCassette } from "../../../packages/core/src/doctor.js";
import { createSeededRng as coreCreateSeededRng } from "../../../packages/core/src/faults.js";
import {
  cassetteToOtlp as coreCassetteToOtlp,
  reportToOtlp as coreReportToOtlp,
} from "../../../packages/core/src/reporters/otlp.js";
import { toSarif as coreToSarif } from "../../../packages/core/src/reporters/sarif.js";
import {
  buildChaosRulesFromControls,
  createSeededRng,
  DEFAULT_FAULT_SEED,
  renderChaosPySnippet,
  renderChaosTsSnippet,
  simulateChaosReplay,
} from "../src/chaos";
import { doctorCassetteInBrowser } from "../src/doctor";
import { cassetteToOtlp, reportToOtlp } from "../src/otlp";
import {
  diffReportsInBrowser,
  formatReportDiffMarkdown,
  renderBudgetGateActionYaml,
  renderBudgetGateCliFlags,
} from "../src/report-diff";
import {
  SAMPLE_CASSETTE_MCP_LLM,
  SAMPLE_CHAOS_CASSETTE,
  SAMPLE_DOCTOR_HYGIENE,
  SAMPLE_PRESETS,
  SAMPLE_REPORT_DIFF_PAIR,
  SAMPLE_REPORT_PASSING,
  SAMPLE_REPORT_WITH_FINDINGS,
} from "../src/samples";
import { doctorToSarif, driftToSarif, reportToSarif, verifyToSarif } from "../src/sarif";
import { parseArtifactJson } from "../src/schema";

describe("Playground v3 engines & packages/core parity", () => {
  it("contains zero leftover 0.6.0 version strings across SAMPLE_PRESETS", () => {
    const raw = JSON.stringify(SAMPLE_PRESETS);
    expect(raw).not.toContain("0.6.0");
  });

  it("matches core Mulberry32 PRNG sequence 1:1 and simulates chaos replay", () => {
    const pgRng = createSeededRng(DEFAULT_FAULT_SEED);
    const coreRng = coreCreateSeededRng(DEFAULT_FAULT_SEED);
    for (let i = 0; i < 12; i += 1) {
      expect(pgRng()).toBe(coreRng());
    }

    const rules = buildChaosRulesFromControls({
      enableRateLimit429: true,
      enableServiceUnavailable503: true,
      enableTimeout: true,
      enableTruncatedStream: true,
      enableMcpError: true,
      enableMalformedJson: true,
      seed: DEFAULT_FAULT_SEED,
    });
    expect(rules.length).toBe(6);

    const sim = simulateChaosReplay(SAMPLE_CHAOS_CASSETTE, rules, DEFAULT_FAULT_SEED);
    expect(sim.totalInteractions).toBe(3);
    expect(sim.injectedCount).toBeGreaterThanOrEqual(2);
    expect(renderChaosTsSnippet(rules)).toContain("new FaultEngine");
    expect(renderChaosPySnippet(rules)).toContain("FaultEngine.from_rules");
  });

  it("matches core doctorCassette rules on SAMPLE_DOCTOR_HYGIENE and clean cassettes", () => {
    const pgDoc = doctorCassetteInBrowser(SAMPLE_DOCTOR_HYGIENE, "doctor-hygiene-audit.evalvcr.json");
    const coreDoc = coreDoctorCassette(SAMPLE_DOCTOR_HYGIENE as never, "doctor-hygiene-audit.evalvcr.json");
    expect(pgDoc.ok).toBe(coreDoc.ok);
    expect(pgDoc.findings.map((f) => f.ruleId).sort()).toEqual(
      coreDoc.findings.map((f) => f.ruleId).sort()
    );

    const cleanDoc = doctorCassetteInBrowser(SAMPLE_CHAOS_CASSETTE, "chaos.evalvcr.json");
    expect(cleanDoc.ok).toBe(true);
    expect(cleanDoc.counts.error).toBe(0);
  });

  it("matches core diffReports and budget gates byte-for-byte on SAMPLE_REPORT_DIFF_PAIR", () => {
    const pgDiff = diffReportsInBrowser(
      SAMPLE_REPORT_DIFF_PAIR.baseline,
      SAMPLE_REPORT_DIFF_PAIR.current,
      SAMPLE_REPORT_DIFF_PAIR.budget
    );
    const coreDiff = coreDiffReports(
      SAMPLE_REPORT_DIFF_PAIR.baseline as never,
      SAMPLE_REPORT_DIFF_PAIR.current as never,
      SAMPLE_REPORT_DIFF_PAIR.budget
    );
    expect(pgDiff).toEqual(coreDiff);
    expect(pgDiff.hasRegression).toBe(true);
    expect(pgDiff.budgetPassed).toBe(false);
    expect(formatReportDiffMarkdown(pgDiff)).toContain("Regression Budget Gates");
    expect(renderBudgetGateCliFlags(SAMPLE_REPORT_DIFF_PAIR.budget ?? {})).toContain("--max-score-drop");
    expect(renderBudgetGateActionYaml(SAMPLE_REPORT_DIFF_PAIR.budget ?? {})).toContain("evalvcr-action@v0.7.0");
  });

  it("matches core cassetteToOtlp and reportToOtlp trace/span IDs and attributes", () => {
    const pgCasOtlp = cassetteToOtlp(SAMPLE_CASSETTE_MCP_LLM, { includeContent: false });
    const coreCasOtlp = coreCassetteToOtlp(SAMPLE_CASSETTE_MCP_LLM as never, { includeContent: false });
    expect(pgCasOtlp).toEqual(coreCasOtlp);

    const pgCasContent = cassetteToOtlp(SAMPLE_CASSETTE_MCP_LLM, { includeContent: true });
    const coreCasContent = coreCassetteToOtlp(SAMPLE_CASSETTE_MCP_LLM as never, { includeContent: true });
    expect(pgCasContent).toEqual(coreCasContent);

    const pgRepOtlp = reportToOtlp(SAMPLE_REPORT_PASSING, { includeContent: false });
    const coreRepOtlp = coreReportToOtlp(SAMPLE_REPORT_PASSING as never, { includeContent: false });
    expect(pgRepOtlp).toEqual(coreRepOtlp);
  });

  it("matches core toSarif on reports and exports SARIF 2.1.0 for doctor, verify, and drift", () => {
    const pgSarif = reportToSarif(SAMPLE_REPORT_WITH_FINDINGS, "0.7.0");
    const coreSarif = coreToSarif(SAMPLE_REPORT_WITH_FINDINGS as never, "0.7.0");
    expect(pgSarif).toEqual(coreSarif);

    const docSarif = doctorToSarif(
      doctorCassetteInBrowser(SAMPLE_DOCTOR_HYGIENE, "doc.evalvcr.json")
    );
    expect(docSarif.version).toBe("2.1.0");
    expect(docSarif.runs[0]!.results.length).toBeGreaterThan(0);

    const verSarif = verifyToSarif({
      schemaVersion: "evalvcr.verify.v1",
      ok: false,
      checked: 1,
      passed: 0,
      failed: 1,
      files: [
        {
          file: "broken.evalvcr.json",
          kind: "cassette",
          ok: false,
          issues: ["Unscrubbed secret or PII detected"],
        },
      ],
    });
    expect(verSarif.runs[0]!.results[0]!.ruleId).toBe("evalvcr/verify-unscrubbed-secret");

    const drSarif = driftToSarif({
      schemaVersion: "evalvcr.diff.v1",
      hasDrift: true,
      ignoreResponse: false,
      baseline: { name: "a", language: "typescript", sdkVersion: "0.7.0", interactions: 1 },
      actual: { name: "b", language: "typescript", sdkVersion: "0.7.0", interactions: 1 },
      summary: {
        baselineInteractions: 1,
        actualInteractions: 1,
        matchedCount: 0,
        driftedCount: 1,
        missingCount: 0,
        extraCount: 0,
        totalDiffs: 1,
      },
      entries: [
        {
          seq: 0,
          status: "drifted",
          diffs: [{ path: "request.body.model", expected: "a", actual: "b" }],
        },
      ],
    });
    expect(drSarif.runs[0]!.results[0]!.ruleId).toBe("evalvcr/cassette-drift");
  });

  it("parses doctor.v1, verify.v1, report-diff.v1, and report-diff-pair.v1 payloads", () => {
    const doc = doctorCassetteInBrowser(SAMPLE_DOCTOR_HYGIENE, "doc.evalvcr.json");
    const parsedDoc = parseArtifactJson(JSON.stringify(doc), "Doctor");
    expect(parsedDoc.ok).toBe(true);
    if (parsedDoc.ok) expect(parsedDoc.artifact.kind).toBe("doctor");

    const parsedVerify = parseArtifactJson(
      JSON.stringify({
        schemaVersion: "evalvcr.verify.v1",
        ok: true,
        checked: 1,
        passed: 1,
        failed: 0,
        files: [{ file: "ok.json", kind: "cassette", ok: true, issues: [] }],
      }),
      "Verify"
    );
    expect(parsedVerify.ok).toBe(true);
    if (parsedVerify.ok) expect(parsedVerify.artifact.kind).toBe("verify");

    const parsedPair = parseArtifactJson(JSON.stringify(SAMPLE_REPORT_DIFF_PAIR), "Pair");
    expect(parsedPair.ok).toBe(true);
    if (parsedPair.ok) expect(parsedPair.artifact.kind).toBe("report-diff");
  });
});
