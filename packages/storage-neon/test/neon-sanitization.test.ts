// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/storage-neon/test/neon-sanitization.test.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | pre-persistence sanitization tests for @evalvcr/storage-neon

import { describe, expect, it } from "vitest";
import type { ReportV1 } from "evalvcr/types";
import { NeonStorageAdapter, type SqlExecutor } from "../src/index.js";

const FAKE_API_KEY = ["sk", "ant", "test", "1234567890abcdef123456"].join("-");
const FAKE_EMAIL = "ops@example.test";
const FAKE_SSN = "123-45-6789";
const FAKE_PASSWORD = "syntheticDbPassword12";
const FAKE_KEY_VAL = "syntheticApiKey99";

function createCaptureExecutor(): {
  executor: SqlExecutor;
  calls: Array<{ sql: string; params: unknown[] }>;
} {
  const calls: Array<{ sql: string; params: unknown[] }> = [];
  const executor: SqlExecutor = {
    async query(sql: string, params: unknown[] = []) {
      calls.push({ sql, params });
      return { rows: [], rowCount: 1 };
    },
  };
  return { executor, calls };
}

function makeUnsanitizedReport(): ReportV1 {
  return {
    schemaVersion: "evalvcr.report.v1",
    runId: "run_sanitize_001",
    createdAt: "2026-12-31T00:00:00.000Z",
    durationMs: 250.4,
    mode: "replay",
    profile: "strict",
    evaluationState: "EVALUATED",
    notEvaluatedReason: `missing scorer for ${FAKE_EMAIL} token=${FAKE_API_KEY}`,
    runtime: {
      language: "typescript",
      version: "0.7.0",
      branch: `refs/heads/feat/${FAKE_EMAIL}`,
      gitSha: `sha-${FAKE_API_KEY}`,
    },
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
      averageScore: 0.5,
      passRate: 0,
      totalDurationMs: 250.4,
      totalTokens: 100,
      totalCostUsd: 0.002,
      findingsCount: 1,
      findingsBySeverity: { error: 1, warning: 0, info: 0 },
    },
    suites: [
      {
        id: "suite-1",
        name: `suite ${FAKE_EMAIL}`,
        file: `evals/${FAKE_EMAIL}.eval.ts`,
        mode: "replay",
        threshold: 0.7,
        durationMs: 250.4,
        averageScore: 0.5,
        passRate: 0,
        passed: false,
        cases: [
          {
            id: "case-1",
            name: `case ${FAKE_SSN}`,
            input: { prompt: `email ${FAKE_EMAIL}`, password: FAKE_PASSWORD },
            expected: { apiKey: FAKE_KEY_VAL, ssn: FAKE_SSN },
            cassettePath: `.evalvcr/${FAKE_EMAIL}.evalvcr.json`,
            durationMs: 250.4,
            averageScore: 0.5,
            passed: false,
            columns: [{ label: "Contact", value: `${FAKE_EMAIL} ${FAKE_API_KEY}` }],
            trials: [
              {
                index: 0,
                durationMs: 250.4,
                output: { text: `token=${FAKE_API_KEY}`, password: FAKE_PASSWORD, apiKey: FAKE_KEY_VAL },
                score: 0.5,
                passed: false,
                failedGates: [`gate-${FAKE_EMAIL}`],
                error: `boom ${FAKE_SSN} ${FAKE_API_KEY}`,
                scores: [
                  {
                    name: "secretLeakGuard",
                    score: 0,
                    passed: false,
                    required: true,
                    metadata: { apiKey: FAKE_KEY_VAL, email: FAKE_EMAIL },
                    findings: [
                      {
                        ruleId: "evalvcr/secret-leak",
                        severity: "error",
                        message: `leaked ${FAKE_EMAIL} ${FAKE_API_KEY}`,
                        evidence: `${FAKE_SSN} ${FAKE_API_KEY}`,
                        remediation: `rotate ${FAKE_EMAIL}`,
                      },
                    ],
                  },
                ],
                traces: [
                  {
                    spanId: "span-1",
                    name: `tool ${FAKE_EMAIL}`,
                    kind: "tool",
                    startMs: 0,
                    durationMs: 10,
                    status: "ok",
                    attributes: { password: FAKE_PASSWORD, apiKey: FAKE_KEY_VAL, note: FAKE_SSN },
                  },
                ],
              },
            ],
          },
        ],
      },
    ],
    findings: [
      {
        ruleId: "evalvcr/secret-leak",
        severity: "error",
        message: `top finding ${FAKE_EMAIL} ${FAKE_API_KEY}`,
        evidence: `${FAKE_SSN} ${FAKE_API_KEY}`,
        remediation: `remove ${FAKE_EMAIL}`,
      },
    ],
  };
}

describe("NeonStorageAdapter pre-persistence sanitization", () => {
  it("strips raw secrets, PII, and sensitive-key values before SQL insert without mutating caller report", async () => {
    const { executor, calls } = createCaptureExecutor();
    const adapter = new NeonStorageAdapter({ executor, branch: "main" });
    const report = makeUnsanitizedReport();
    const snapshot = structuredClone(report);

    await adapter.saveRun(report);

    expect(report).toEqual(snapshot);
    expect(calls).toHaveLength(1);
    const params = calls[0]!.params;
    const branchParam = String(params[1]);
    const gitShaParam = String(params[2]);
    const jsonParam = String(params[12]);

    for (const secret of [FAKE_API_KEY, FAKE_EMAIL, FAKE_SSN, FAKE_PASSWORD, FAKE_KEY_VAL]) {
      expect(branchParam).not.toContain(secret);
      expect(gitShaParam).not.toContain(secret);
      expect(jsonParam).not.toContain(secret);
    }

    expect(branchParam).toBe("feat/[REDACTED:PII]");
    expect(gitShaParam).toContain("[REDACTED:SECRET]");
    expect(jsonParam).toContain("[REDACTED:SECRET]");
    expect(jsonParam).toContain("[REDACTED:PII]");

    const persisted = JSON.parse(jsonParam) as ReportV1;
    expect(persisted.schemaVersion).toBe("evalvcr.report.v1");
    expect(persisted.runId).toBe("run_sanitize_001");
    expect(persisted.status).toBe("failed");
    expect(persisted.exitCode).toBe(1);
    expect(persisted.profile).toBe("strict");
    expect(persisted.evaluationState).toBe("EVALUATED");
    expect(persisted.threshold).toBe(0.7);
    expect(persisted.durationMs).toBe(250.4);
    expect(persisted.summary).toEqual(snapshot.summary);
    expect(params[0]).toBe("run_sanitize_001");
    expect(params[7]).toBe(250);
  });

  it("scrubs fallback branchContext branch and gitSha when omitted on report.runtime", async () => {
    const { executor, calls } = createCaptureExecutor();
    const adapter = new NeonStorageAdapter({
      executor,
      branch: `refs/heads/pr/${FAKE_EMAIL}`,
      gitSha: `commit-${FAKE_API_KEY}`,
    });
    const report = makeUnsanitizedReport();
    delete report.runtime.branch;
    delete report.runtime.gitSha;

    await adapter.saveRun(report);

    expect(calls).toHaveLength(1);
    const branchParam = String(calls[0]!.params[1]);
    const gitShaParam = String(calls[0]!.params[2]);
    expect(branchParam).not.toContain(FAKE_EMAIL);
    expect(branchParam).toBe("pr/[REDACTED:PII]");
    expect(gitShaParam).not.toContain(FAKE_API_KEY);
    expect(gitShaParam).toContain("[REDACTED:SECRET]");
  });
});
