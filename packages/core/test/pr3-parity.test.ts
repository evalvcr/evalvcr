// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
import { describe, expect, it } from "vitest";
import { toSarif } from "../src/reporters/sarif.js";
import { reportToSarif as playgroundReportToSarif } from "../../../apps/playground/src/viewer.js";
import { sha256Hex } from "../../../apps/playground/src/sha256.js";
import type { ReportV1 } from "../src/types.js";

describe("PR 3 SARIF & SHA-256 parity", () => {
  it("matches SARIF 2.1.0 message.text, help.text, and SHA-256 partialFingerprints across Core and Playground", () => {
    const report: ReportV1 = {
      schemaVersion: "evalvcr.report.v1",
      runId: "run-sarif-parity",
      createdAt: "2026-01-01T00:00:00.000Z",
      durationMs: 10,
      mode: "replay",
      runtime: { language: "typescript", version: "0.3.0" },
      threshold: 0.7,
      status: "failed",
      exitCode: 1,
      summary: {
        suitesTotal: 1,
        suitesPassed: 0,
        casesTotal: 1,
        casesPassed: 0,
        casesFailed: 1,
        trialsTotal: 1,
        averageScore: 0,
        passRate: 0,
        totalDurationMs: 10,
        totalTokens: 0,
        totalCostUsd: 0,
        findingsCount: 1,
        findingsBySeverity: { error: 1 },
      },
      suites: [],
      findings: [
        {
          ruleId: "evalvcr/secret-leak",
          severity: "error",
          message: "Leaked key",
          file: "evals/basic.eval.ts",
          suite: "s1",
          caseName: "c1",
          evidence: "[REDACTED:SECRET]",
          remediation: "",
        },
      ],
    };

    const coreSarif = toSarif(report);
    const pgSarif = playgroundReportToSarif(report as never);

    expect(coreSarif.runs[0].tool.driver.rules[0].help.text).toBe("evalvcr: secret-leak");
    expect(pgSarif.runs[0].tool.driver.rules[0].help.text).toBe("evalvcr: secret-leak");
    expect(pgSarif.runs[0].results[0].message.text).toBe(coreSarif.runs[0].results[0].message.text);
    expect(pgSarif.runs[0].results[0].partialFingerprints.primaryLocationLineHash).toBe(
      coreSarif.runs[0].results[0].partialFingerprints.primaryLocationLineHash
    );
    expect(sha256Hex("abc")).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  });
});
