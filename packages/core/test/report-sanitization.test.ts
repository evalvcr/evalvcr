// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/report-sanitization.test.ts
// ReportV1 sanitization before every persistence and export sink (EV-02, EV-18).

import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { piiLeakGuard } from "../../scorers/src/scorers/pii-leak-guard.js";
import { secretLeakGuard } from "../../scorers/src/scorers/secret-leak-guard.js";
import { toJson } from "../src/reporters/json.js";
import { toMarkdown } from "../src/reporters/markdown.js";
import { cassetteToOtlp, reportToOtlp } from "../src/reporters/otlp.js";
import { toSarif } from "../src/reporters/sarif.js";
import {
  clearRegisteredSuites,
  defineEval,
  runEvals,
} from "../src/runner.js";
import { validateReportV1 } from "../src/schemas.js";
import { createScorer } from "../src/scorer-utils.js";
import { sanitizeReportForPersistence } from "../src/scrub.js";
import { JsonFileStorage } from "../src/storage/json-file.js";
import { SqliteStorage } from "../src/storage/sqlite.js";
import type { CassetteV1, ReportV1 } from "../src/types.js";

// Synthetic test fixtures constructed dynamically so they never resemble live credentials.
const FAKE_API_KEY = "sk-proj-" + "AbCdEf1234567890".repeat(2);
const FAKE_GH_TOKEN = "ghp_" + "9876543210abcdef".repeat(2) + "abcd";
const FAKE_EMAIL = ["alice", "example.test"].join("@");
const FAKE_SSN = ["123", "45", "6789"].join("-");
const FAKE_PASSWORD = "pw-" + "plain-text-secret-value";
const FAKE_KEY_FIELD = "key-" + "plain-sensitive-key-value";
const FAKE_AUTH = "Bearer " + "opaqueHeaderTokenValue123456";

const SENSITIVE_SUBSTRINGS = [
  FAKE_API_KEY,
  FAKE_GH_TOKEN,
  FAKE_EMAIL,
  FAKE_SSN,
  FAKE_PASSWORD,
  FAKE_KEY_FIELD,
  "opaqueHeaderTokenValue123456",
];

const majorMinor = process.versions.node.split(".").map(Number);
const hasNodeSqlite =
  majorMinor[0]! > 22 || (majorMinor[0] === 22 && majorMinor[1]! >= 5);

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-sanitize-"));
  tempDirs.push(dir);
  return dir;
}

function assertNoSensitiveValues(serialized: string, label: string): void {
  for (const needle of SENSITIVE_SUBSTRINGS) {
    expect(serialized, `${label} leaked synthetic value`).not.toContain(needle);
  }
}

function makeUnsanitizedReport(): ReportV1 {
  return {
    schemaVersion: "evalvcr.report.v1",
    runId: "run-sanitize-1",
    createdAt: "2026-12-31T12:00:00.000Z",
    durationMs: 12.5,
    mode: "replay",
    runtime: {
      language: "typescript",
      version: "v24.11.0",
      branch: `feat/${FAKE_GH_TOKEN}`,
      gitSha: `sha-${FAKE_API_KEY}`,
    },
    threshold: 0.7,
    profile: "strict",
    evaluationState: "EVALUATED",
    notEvaluatedReason: `note for ${FAKE_EMAIL} using ${FAKE_API_KEY}`,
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
      totalDurationMs: 12.5,
      totalTokens: 100,
      totalCostUsd: 0.01,
      findingsCount: 1,
      findingsBySeverity: { error: 1, warning: 0, info: 0 },
    },
    suites: [
      {
        id: `suite-${FAKE_GH_TOKEN}`,
        name: `Suite ${FAKE_EMAIL} ${FAKE_API_KEY}`,
        file: `evals/${FAKE_EMAIL}.eval.ts`,
        threshold: 0.7,
        averageScore: 0.5,
        passed: false,
        evaluationState: "EVALUATED",
        durationMs: 12.5,
        cases: [
          {
            id: `case-${FAKE_GH_TOKEN}`,
            name: `Case ${FAKE_EMAIL}`,
            input: {
              prompt: `Contact ${FAKE_EMAIL}, SSN ${FAKE_SSN}`,
              password: FAKE_PASSWORD,
              apiKey: FAKE_KEY_FIELD,
              authorization: FAKE_AUTH,
            },
            expected: {
              summary: `Expect ${FAKE_API_KEY}`,
              password: FAKE_PASSWORD,
            },
            output: {
              text: `Reply ${FAKE_API_KEY} ${FAKE_EMAIL} ${FAKE_SSN}`,
              password: FAKE_PASSWORD,
              apiKey: FAKE_KEY_FIELD,
            },
            cassettePath: `cassettes/${FAKE_EMAIL}.evalvcr.json`,
            columns: [
              {
                label: `col-${FAKE_EMAIL}`,
                value: { password: FAKE_PASSWORD, text: FAKE_API_KEY },
              },
            ],
            averageScore: 0.5,
            passed: false,
            evaluationState: "EVALUATED",
            durationMs: 12.5,
            trials: [
              {
                trialIndex: 0,
                score: 0.5,
                passed: false,
                durationMs: 12.5,
                output: {
                  text: `Trial ${FAKE_API_KEY} ${FAKE_EMAIL} ${FAKE_SSN}`,
                  password: FAKE_PASSWORD,
                  apiKey: FAKE_KEY_FIELD,
                  authorization: FAKE_AUTH,
                },
                error: `Failed with ${FAKE_API_KEY} and ${FAKE_EMAIL}`,
                drift: {
                  cassette: `cas-${FAKE_GH_TOKEN}`,
                  seq: 0,
                  firstDiffPath: `request.headers.${FAKE_EMAIL}`,
                },
                failedGates: [`gate-${FAKE_EMAIL}-${FAKE_GH_TOKEN}`],
                evaluationState: "EVALUATED",
                scores: [
                  {
                    name: `gate-${FAKE_EMAIL}-${FAKE_GH_TOKEN}`,
                    score: 0,
                    passed: false,
                    required: true,
                    metadata: {
                      password: FAKE_PASSWORD,
                      raw: FAKE_API_KEY,
                    },
                    findings: [
                      {
                        ruleId: `evalvcr/custom-${FAKE_EMAIL}`,
                        severity: "error",
                        message: `Leak ${FAKE_API_KEY} for ${FAKE_EMAIL}`,
                        file: `evals/${FAKE_EMAIL}.eval.ts`,
                        suite: `Suite ${FAKE_EMAIL}`,
                        caseName: `Case ${FAKE_EMAIL}`,
                        evidence: `${FAKE_SSN} ${FAKE_GH_TOKEN}`,
                        remediation: `Remove ${FAKE_EMAIL} and ${FAKE_API_KEY}`,
                      },
                    ],
                  },
                ],
                traces: [
                  {
                    spanId: "span-1",
                    name: `trace ${FAKE_EMAIL} ${FAKE_API_KEY}`,
                    kind: "llm",
                    startMs: 0,
                    durationMs: 5,
                    status: "ok",
                    attributes: {
                      password: FAKE_PASSWORD,
                      apiKey: FAKE_KEY_FIELD,
                      authorization: FAKE_AUTH,
                      note: `contact ${FAKE_EMAIL}`,
                    },
                  },
                ],
                usage: {
                  inputTokens: 40,
                  outputTokens: 60,
                  totalTokens: 100,
                  costUsd: 0.01,
                },
              },
            ],
          },
        ],
      },
    ],
    findings: [
      {
        ruleId: `evalvcr/custom-${FAKE_EMAIL}`,
        severity: "error",
        message: `Top finding ${FAKE_API_KEY} ${FAKE_EMAIL}`,
        file: `evals/${FAKE_EMAIL}.eval.ts`,
        suite: `Suite ${FAKE_EMAIL}`,
        caseName: `Case ${FAKE_EMAIL}`,
        evidence: `${FAKE_SSN} ${FAKE_GH_TOKEN}`,
        remediation: `Scrub ${FAKE_API_KEY} ${FAKE_EMAIL}`,
      },
    ],
  };
}

beforeEach(() => {
  clearRegisteredSuites();
});

afterEach(() => {
  clearRegisteredSuites();
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("ReportV1 sanitization before persistence and export sinks", () => {
  it("preserves caller immutability, is strictly idempotent, and keeps schema fields intact", () => {
    const raw = makeUnsanitizedReport();
    const snapshot = structuredClone(raw);

    const once = sanitizeReportForPersistence(raw);
    expect(raw).toEqual(snapshot);
    assertNoSensitiveValues(JSON.stringify(once), "sanitizeReportForPersistence");

    const twice = sanitizeReportForPersistence(once);
    expect(twice).toEqual(once);

    expect(once.schemaVersion).toBe("evalvcr.report.v1");
    expect(once.runId).toBe("run-sanitize-1");
    expect(once.createdAt).toBe("2026-12-31T12:00:00.000Z");
    expect(once.mode).toBe("replay");
    expect(once.status).toBe("failed");
    expect(once.exitCode).toBe(1);
    expect(once.threshold).toBe(0.7);
    expect(once.durationMs).toBe(12.5);
    expect(once.profile).toBe("strict");
    expect(once.evaluationState).toBe("EVALUATED");
    expect(once.summary).toEqual(raw.summary);
    expect(once.suites[0]!.cases[0]!.trials[0]!.failedGates?.[0]).not.toContain(FAKE_EMAIL);
    expect(once.suites[0]!.cases[0]!.trials[0]!.failedGates?.[0]).not.toContain(FAKE_GH_TOKEN);

    const validation = validateReportV1(once);
    expect(validation.valid, JSON.stringify(validation.errors)).toBe(true);
  });

  it("keeps in-RAM scoring exact while sanitizing runEvals return value and persisted storage", async () => {
    const dir = makeTempDir();
    const cassetteDir = join(dir, "cassettes");
    const storageDir = join(dir, "storage");

    const suite = defineEval("leak-check", {
      data: [
        {
          input: {
            prompt: `Hello ${FAKE_EMAIL} ${FAKE_SSN}`,
            password: FAKE_PASSWORD,
            apiKey: FAKE_KEY_FIELD,
          },
          expected: `Safe ${FAKE_API_KEY}`,
          name: `case-${FAKE_EMAIL}`,
        },
      ],
      task: (input, ctx) => {
        ctx.reportTrace({
          name: `span-${FAKE_EMAIL}`,
          kind: "tool",
          startMs: 0,
          durationMs: 2,
          status: "ok",
          attributes: {
            password: FAKE_PASSWORD,
            apiKey: FAKE_KEY_FIELD,
            authorization: FAKE_AUTH,
          },
        });
        return {
          text: `Leaked ${FAKE_API_KEY} ${FAKE_EMAIL} ${FAKE_SSN}`,
          password: FAKE_PASSWORD,
          apiKey: FAKE_KEY_FIELD,
          inputEcho: input,
        };
      },
      scorers: [
        secretLeakGuard(),
        piiLeakGuard(),
        createScorer({
          name: "rawCheck",
          scorer: ({ output }) => ({
            score:
              JSON.stringify(output).includes(FAKE_API_KEY) &&
              JSON.stringify(output).includes(FAKE_EMAIL)
                ? 1
                : 0,
            passed: true,
          }),
        }),
      ],
    });

    // Default sanitizeReport=true
    const sanitized = await runEvals({
      suites: [suite],
      cassetteDir,
      storageDir,
      persist: true,
      threshold: 0,
    });
    const scores = sanitized.suites[0]!.cases[0]!.trials[0]!.scores;
    expect(scores.find((s) => s.name === "secretLeakGuard")?.passed).toBe(false);
    expect(scores.find((s) => s.name === "piiLeakGuard")?.passed).toBe(false);
    expect(scores.find((s) => s.name === "rawCheck")?.score).toBe(1);
    assertNoSensitiveValues(JSON.stringify(sanitized), "runEvals default");

    // sanitizeReport=false returns raw in-RAM report, while storage still persists sanitized copy
    const storageDirRaw = join(dir, "storage-raw");
    const rawReturned = await runEvals({
      suites: [suite],
      cassetteDir,
      storageDir: storageDirRaw,
      persist: true,
      sanitizeReport: false,
      threshold: 0,
    });
    expect(JSON.stringify(rawReturned)).toContain(FAKE_API_KEY);
    expect(JSON.stringify(rawReturned)).toContain(FAKE_PASSWORD);

    const dbPath = join(storageDirRaw, "evalvcr.db");
    const jsonPath = join(storageDirRaw, "history.json");
    if (hasNodeSqlite) {
      const sqlite = new SqliteStorage(dbPath);
      await sqlite.init();
      const loaded = await sqlite.getRun(rawReturned.runId);
      await sqlite.close();
      expect(loaded).not.toBeNull();
      assertNoSensitiveValues(JSON.stringify(loaded), "runEvals SQLite sink");
    } else {
      const disk = readFileSync(jsonPath, "utf8");
      assertNoSensitiveValues(disk, "runEvals JsonFile sink");
    }
  });

  it("sanitizes JsonFileStorage, SqliteStorage, SARIF, OTLP, Markdown, and JSON sinks", async () => {
    const dir = makeTempDir();
    const raw = makeUnsanitizedReport();
    const snapshot = structuredClone(raw);

    const jsonStore = new JsonFileStorage(join(dir, "history.json"));
    await jsonStore.saveRun(raw);
    expect(raw).toEqual(snapshot);
    assertNoSensitiveValues(readFileSync(jsonStore.filePath, "utf8"), "JsonFileStorage");

    if (hasNodeSqlite) {
      const sqliteStore = new SqliteStorage(join(dir, "evalvcr.db"));
      await sqliteStore.init();
      await sqliteStore.saveRun(raw);
      expect(raw).toEqual(snapshot);
      const sqliteLoaded = await sqliteStore.getRun(raw.runId);
      await sqliteStore.close();
      expect(sqliteLoaded).not.toBeNull();
      assertNoSensitiveValues(JSON.stringify(sqliteLoaded), "SqliteStorage");
    }

    const sarif = toSarif(raw);
    expect(raw).toEqual(snapshot);
    assertNoSensitiveValues(JSON.stringify(sarif), "toSarif");

    const otlpReport = reportToOtlp(raw, { includeContent: true });
    expect(raw).toEqual(snapshot);
    assertNoSensitiveValues(JSON.stringify(otlpReport), "reportToOtlp");

    const rawCassette: CassetteV1 = {
      schemaVersion: "evalvcr.cassette.v1",
      id: "cas-1",
      name: `cas ${FAKE_EMAIL}`,
      createdAt: "2026-12-31T12:00:00.000Z",
      updatedAt: "2026-12-31T12:00:01.000Z",
      runtime: { language: "typescript", sdkVersion: "0.7.0" },
      scrubbing: { enabled: true, redactedCount: 0, rulesApplied: [] },
      interactions: [
        {
          seq: 0,
          kind: "http.fetch",
          provider: "demo",
          fingerprint: "a".repeat(64),
          timestamp: "2026-12-31T12:00:00.000Z",
          durationMs: 10,
          request: {
            method: "POST",
            target: `https://example.test?api_key=${FAKE_API_KEY}`,
            body: { password: FAKE_PASSWORD, apiKey: FAKE_KEY_FIELD, note: FAKE_EMAIL },
          },
          response: {
            status: 200,
            body: { password: FAKE_PASSWORD, token: FAKE_GH_TOKEN, ssn: FAKE_SSN },
          },
        },
      ],
    };
    const otlpCassette = cassetteToOtlp(rawCassette, { includeContent: true });
    assertNoSensitiveValues(JSON.stringify(otlpCassette), "cassetteToOtlp");

    const md = toMarkdown(raw);
    expect(raw).toEqual(snapshot);
    assertNoSensitiveValues(md, "toMarkdown");

    const jsonDefault = toJson(raw);
    expect(raw).toEqual(snapshot);
    assertNoSensitiveValues(jsonDefault, "toJson default");

    const jsonRaw = toJson(raw, false, { sanitize: false });
    expect(jsonRaw).toContain(FAKE_API_KEY);
    expect(jsonRaw).toContain(FAKE_PASSWORD);
  });
});
