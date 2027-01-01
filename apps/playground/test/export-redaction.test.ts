// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/test/export-redaction.test.ts
// language: TypeScript | runtime: Vitest | EV-03 & EV-24 export redaction tests across Markdown, JSON, SARIF, and OTLP

import { describe, expect, it } from "vitest";
import {
  cassetteToOtlp as coreCassetteToOtlp,
  reportToOtlp as coreReportToOtlp,
} from "../../../packages/core/src/reporters/otlp.js";
import { toSarif as coreToSarif } from "../../../packages/core/src/reporters/sarif.js";
import {
  DEFAULT_EXPORT_REDACTION_OPTIONS,
  redactExportJson,
  redactExportText,
  redactExportValue,
  shouldRedactExport,
} from "../src/export-redact";
import {
  generateCassetteMarkdown,
  generateDriftMarkdown,
  generateMarkdownSummary,
  generateReportMarkdown,
  serializeDriftExportJson,
  serializeDriftExportMarkdown,
  serializeTimelineJson,
  serializeTimelineMarkdown,
} from "../src/markdown";
import { cassetteToOtlp, reportToOtlp } from "../src/otlp";
import { formatReportDiffMarkdown } from "../src/report-diff";
import {
  SAMPLE_CASSETTE_MCP_LLM,
  SAMPLE_DRIFT_PAIR,
  SAMPLE_REPORT_DIFF_PAIR,
  SAMPLE_REPORT_PASSING,
} from "../src/samples";
import {
  doctorToSarif,
  driftToSarif,
  reportToSarif,
  verifyToSarif,
} from "../src/sarif";
import { REDACTED_PII, REDACTED_SECRET } from "../src/scrub";
import type {
  CassetteV1,
  DoctorSummaryV1,
  EvalVcrDiffV1,
  ReportDiffV1,
  ReportV1,
  TimelineEntry,
  VerifySummaryV1,
} from "../src/types";

const OPENAI_KEY = ["sk", "proj", "syntheticTestKey1234567890abcdefXYZ"].join("-");
const GITHUB_PAT = ["ghp", "SyntheticPatToken1234567890abcdef1234"].join("_");
const BEARER_SECRET = "syntheticBearerTokenValue9876543210abcd";
const BEARER_HEADER = `Bearer ${BEARER_SECRET}`;
const USER_EMAIL = "alice.secret@example.test";
const RAW_PASSWORD = "hunter2secretValue99";
const RAW_API_KEY = "rawApiKeyCredential88";
const RAW_AUTH_VAL = "CustomRawAuthSecret77";
const RAW_COOKIE_VAL = "session=rawCookieSecret66";
const RAW_MAT_KHAU = "matKhauBiMat55";
const INLINE_COOKIE = "Cookie: session=inlineSessToken445566; theme=dark";
const DOTTED_CARD = "4111.1111.1111.1111";

const ALL_RAW_SECRETS = [
  OPENAI_KEY,
  GITHUB_PAT,
  BEARER_SECRET,
  USER_EMAIL,
  RAW_PASSWORD,
  RAW_API_KEY,
  RAW_AUTH_VAL,
  "rawCookieSecret66",
  RAW_MAT_KHAU,
  "inlineSessToken445566",
  DOTTED_CARD,
];

function expectNoRawSecrets(serialized: string): void {
  for (const secret of ALL_RAW_SECRETS) {
    expect(serialized).not.toContain(secret);
  }
}

function makeSensitivePayload() {
  return {
    openai: OPENAI_KEY,
    github: GITHUB_PAT,
    bearer: BEARER_HEADER,
    email: USER_EMAIL,
    password: RAW_PASSWORD,
    apiKey: RAW_API_KEY,
    authorization: RAW_AUTH_VAL,
    cookie: RAW_COOKIE_VAL,
    mat_khau: RAW_MAT_KHAU,
    inlineCookie: INLINE_COOKIE,
    card: DOTTED_CARD,
  };
}

function makeSensitiveReport(): ReportV1 {
  const report = structuredClone(SAMPLE_REPORT_PASSING);
  report.runId = `run-${OPENAI_KEY}`;
  report.status = "failed";
  report.exitCode = 1;
  report.suites[0]!.name = `Suite for ${USER_EMAIL}`;
  report.suites[0]!.file = `evals/${GITHUB_PAT}.eval.ts`;
  report.suites[0]!.cases[0]!.name = `Case with ${BEARER_HEADER}`;
  report.suites[0]!.cases[0]!.cassettePath = `cassettes/${OPENAI_KEY}.evalvcr.json`;
  report.suites[0]!.cases[0]!.input = makeSensitivePayload();
  report.suites[0]!.cases[0]!.expected = {
    password: RAW_PASSWORD,
    apiKey: RAW_API_KEY,
    note: `Card ${DOTTED_CARD}`,
    nested: { mat_khau: RAW_MAT_KHAU },
  };
  report.suites[0]!.cases[0]!.output = {
    password: `${RAW_PASSWORD}-changed`,
    apiKey: `${RAW_API_KEY}-changed`,
    note: `${INLINE_COOKIE} ${USER_EMAIL}`,
    nested: { mat_khau: `${RAW_MAT_KHAU}-changed` },
  };
  report.suites[0]!.cases[0]!.trials[0]!.output = makeSensitivePayload();
  report.suites[0]!.cases[0]!.trials[0]!.error = `Cassette strict drift: ${BEARER_HEADER} ${INLINE_COOKIE}`;
  report.suites[0]!.cases[0]!.trials[0]!.drift = {
    cassette: `cassettes/${GITHUB_PAT}.evalvcr.json`,
    seq: 1,
    firstDiffPath: `body.headers.${OPENAI_KEY}`,
  };
  report.suites[0]!.cases[0]!.trials[0]!.traces = [
    {
      spanId: "sp-sensitive-1",
      name: `llm call ${USER_EMAIL}`,
      kind: "llm",
      startMs: 10,
      durationMs: 45,
      status: "ok",
      attributes: {
        password: RAW_PASSWORD,
        apiKey: RAW_API_KEY,
        authorization: RAW_AUTH_VAL,
        cookie: RAW_COOKIE_VAL,
        mat_khau: RAW_MAT_KHAU,
        inline: `${OPENAI_KEY} ${GITHUB_PAT} ${BEARER_HEADER} ${DOTTED_CARD} ${INLINE_COOKIE}`,
        tags: [USER_EMAIL, "safe-tag"],
        safeCount: 3,
      },
    },
  ];
  report.findings = [
    {
      ruleId: "evalvcr/secret-leak",
      severity: "error",
      message: `Leaked ${OPENAI_KEY} and ${DOTTED_CARD} for ${USER_EMAIL}`,
      file: `evals/${GITHUB_PAT}.eval.ts`,
      suite: `Suite ${BEARER_HEADER}`,
      caseName: `Case ${INLINE_COOKIE}`,
      evidence: `token=${GITHUB_PAT} ${INLINE_COOKIE}`,
      remediation: `Rotate ${OPENAI_KEY} and notify ${USER_EMAIL}`,
    },
  ];
  return report;
}

function makeSensitiveCassette(): CassetteV1 {
  const cassette = structuredClone(SAMPLE_CASSETTE_MCP_LLM);
  cassette.name = `cassette-${OPENAI_KEY}`;
  cassette.interactions = [
    {
      ...structuredClone(cassette.interactions[0]!),
      seq: 0,
      kind: "http.fetch",
      provider: `provider-${USER_EMAIL}`,
      request: {
        method: "POST",
        target: `https://api.example.test/v1?api_key=${GITHUB_PAT}`,
        headers: {
          authorization: BEARER_HEADER,
          cookie: RAW_COOKIE_VAL,
        },
        body: makeSensitivePayload(),
      },
      response: {
        status: 200,
        body: {
          echo: makeSensitivePayload(),
        },
      },
    },
    {
      ...structuredClone(cassette.interactions[1]!),
      seq: 1,
      kind: "llm.chat",
      provider: "openai",
      request: {
        method: "POST",
        target: `https://api.openai.com/v1/chat?token=${OPENAI_KEY}`,
        body: { prompt: `${INLINE_COOKIE} ${DOTTED_CARD}` },
      },
      response: {
        status: 200,
        sdk: {
          finishReason: "stop",
          text: `Reply with ${GITHUB_PAT} and ${USER_EMAIL}`,
        },
      },
    },
  ];
  return cassette;
}

describe("export-redact.ts helpers", () => {
  it("defaults to redacting and honors explicit redact: false opt-in", () => {
    expect(DEFAULT_EXPORT_REDACTION_OPTIONS).toEqual({ redact: true });
    expect(shouldRedactExport()).toBe(true);
    expect(shouldRedactExport({})).toBe(true);
    expect(shouldRedactExport({ redact: true })).toBe(true);
    expect(shouldRedactExport({ redact: false })).toBe(false);

    const rawLine = `${OPENAI_KEY} ${GITHUB_PAT} ${BEARER_HEADER} ${USER_EMAIL} ${INLINE_COOKIE} ${DOTTED_CARD}`;
    const scrubbedLine = redactExportText(rawLine);
    expectNoRawSecrets(scrubbedLine);
    expect(scrubbedLine).toContain(REDACTED_SECRET);
    expect(scrubbedLine).toContain(REDACTED_PII);
    expect(redactExportText(rawLine, { redact: false })).toBe(rawLine);

    const viPhone = "Call +84 912 345 678 for CUSTOM-TOK-999";
    const scrubbedPreset = redactExportText(viPhone, {
      scrubOptions: {
        presets: ["vi-VN"],
        customRules: [{ id: "custom-tok", pattern: /CUSTOM-TOK-\d+/g, replacement: REDACTED_SECRET }],
      },
    });
    expect(scrubbedPreset).not.toContain("912 345 678");
    expect(scrubbedPreset).not.toContain("CUSTOM-TOK-999");
    expect(scrubbedPreset).toContain(REDACTED_PII);
    expect(scrubbedPreset).toContain(REDACTED_SECRET);
  });

  it("redacts structured values and JSON without mutating caller inputs", () => {
    const payload = makeSensitivePayload();
    const snapshot = structuredClone(payload);

    const scrubbed = redactExportValue(payload);
    expect(payload).toEqual(snapshot);
    expectNoRawSecrets(JSON.stringify(scrubbed));
    expect(scrubbed.password).toBe(REDACTED_SECRET);
    expect(scrubbed.apiKey).toBe(REDACTED_SECRET);
    expect(scrubbed.authorization).toBe(REDACTED_SECRET);
    expect(scrubbed.cookie).toBe(REDACTED_SECRET);
    expect(scrubbed.mat_khau).toBe(REDACTED_SECRET);
    expect(scrubbed.email).toBe(REDACTED_PII);
    expect(scrubbed.card).toBe(REDACTED_PII);

    const rawReturned = redactExportValue(payload, { redact: false });
    expect(rawReturned).toBe(payload);

    const jsonRedacted = redactExportJson(payload);
    expect(payload).toEqual(snapshot);
    expectNoRawSecrets(jsonRedacted);
    expect(jsonRedacted).toContain(REDACTED_SECRET);
    expect(jsonRedacted).toContain(REDACTED_PII);

    const jsonRaw = redactExportJson(payload, { redact: false }, 0);
    expect(jsonRaw).toContain(OPENAI_KEY);
    expect(jsonRaw).toContain(RAW_PASSWORD);
    expect(jsonRaw).not.toContain("\n");
  });
});

describe("Markdown, timeline, and diff export redaction (EV-03 & EV-24)", () => {
  it("redacts Report, Cassette, Drift, Doctor, Verify, Diff, and ReportDiff markdown by default", () => {
    const report = makeSensitiveReport();
    const reportSnapshot = structuredClone(report);
    const reportMd = generateReportMarkdown(report);
    expect(report).toEqual(reportSnapshot);
    expectNoRawSecrets(reportMd);
    expect(reportMd).toContain(REDACTED_SECRET);
    expect(reportMd).toContain("\\[REDACTED:PII\\]");

    const reportMdRaw = generateReportMarkdown(report, { redact: false });
    expect(reportMdRaw).toContain(OPENAI_KEY);
    expect(reportMdRaw).toContain(USER_EMAIL);
    expect(reportMdRaw).toContain(DOTTED_CARD);

    const cassette = makeSensitiveCassette();
    const cassetteMd = generateCassetteMarkdown(cassette);
    expectNoRawSecrets(cassetteMd);
    expect(cassetteMd).toContain(REDACTED_SECRET);
    expect(cassetteMd).toContain("\\[REDACTED:PII\\]");
    expect(generateCassetteMarkdown(cassette, { redact: false })).toContain(OPENAI_KEY);

    const actualCassette = structuredClone(cassette);
    actualCassette.interactions[0]!.request.body = {
      ...makeSensitivePayload(),
      password: `${RAW_PASSWORD}-diff`,
    };
    const driftMd = generateDriftMarkdown(
      `drift-${OPENAI_KEY}`,
      cassette,
      actualCassette
    );
    expectNoRawSecrets(driftMd);
    expect(driftMd).toContain(REDACTED_SECRET);
    expect(
      generateDriftMarkdown(`drift-${OPENAI_KEY}`, cassette, actualCassette, false, undefined, {
        redact: false,
      })
    ).toContain(OPENAI_KEY);

    const doctorSummary: DoctorSummaryV1 = {
      schemaVersion: "evalvcr.doctor.v1",
      ok: false,
      checked: 1,
      counts: { error: 1, warning: 0, info: 0 },
      findings: [
        {
          ruleId: "evalvcr/doctor-secret",
          severity: "error",
          file: `cassettes/${OPENAI_KEY}.evalvcr.json`,
          message: `Found ${GITHUB_PAT} and ${USER_EMAIL} and ${DOTTED_CARD}`,
          remediation: `Scrub ${BEARER_HEADER}`,
          path: `body.${OPENAI_KEY}`,
        },
      ],
    };
    const doctorMd = generateMarkdownSummary({ kind: "doctor", doctor: doctorSummary, label: "Doctor" });
    expectNoRawSecrets(doctorMd);
    expect(doctorMd).toContain("\\[REDACTED:SECRET\\]");
    expect(doctorMd).toContain("\\[REDACTED:PII\\]");
    expect(
      generateMarkdownSummary({ kind: "doctor", doctor: doctorSummary, label: "Doctor" }, { redact: false })
    ).toContain(GITHUB_PAT);

    const verifySummary: VerifySummaryV1 = {
      schemaVersion: "evalvcr.verify.v1",
      ok: false,
      checked: 1,
      passed: 0,
      failed: 1,
      files: [
        {
          file: `cassettes/${OPENAI_KEY}/${USER_EMAIL}.json`,
          kind: "cassette",
          ok: false,
          issues: [`Unscrubbed secret or PII: ${GITHUB_PAT} ${INLINE_COOKIE}`],
        },
      ],
    };
    const verifyMd = generateMarkdownSummary({ kind: "verify", verify: verifySummary, label: "Verify" });
    expectNoRawSecrets(verifyMd);
    expect(verifyMd).toContain(REDACTED_SECRET);
    expect(verifyMd).toContain(REDACTED_PII);
    expect(
      generateMarkdownSummary({ kind: "verify", verify: verifySummary, label: "Verify" }, { redact: false })
    ).toContain(OPENAI_KEY);

    const diffArtifact: EvalVcrDiffV1 = {
      schemaVersion: "evalvcr.diff.v1",
      hasDrift: true,
      ignoreResponse: false,
      baseline: { name: `base-${OPENAI_KEY}`, language: "typescript", sdkVersion: "0.7.0", interactions: 1 },
      actual: { name: `act-${USER_EMAIL}`, language: "typescript", sdkVersion: "0.7.0", interactions: 1 },
      summary: {
        baselineInteractions: 1,
        actualInteractions: 1,
        matchedCount: 0,
        driftedCount: 1,
        missingCount: 0,
        extraCount: 0,
        totalDiffs: 2,
      },
      entries: [
        {
          seq: 0,
          status: "drifted",
          expectedTarget: `https://api.example.test/?token=${GITHUB_PAT}`,
          actualTarget: `https://api.example.test/?token=${OPENAI_KEY}`,
          diffs: [
            { path: `body.password`, expected: RAW_PASSWORD, actual: `${RAW_PASSWORD}-new` },
            { path: `body.${BEARER_HEADER}`, expected: makeSensitivePayload(), actual: { card: DOTTED_CARD } },
          ],
        },
      ],
    };
    const diffSummaryMd = generateMarkdownSummary({ kind: "diff", diff: diffArtifact, label: "Diff" });
    expectNoRawSecrets(diffSummaryMd);
    expect(diffSummaryMd).toContain(REDACTED_SECRET);
    expect(diffSummaryMd).toContain(REDACTED_PII);
    expect(
      generateMarkdownSummary({ kind: "diff", diff: diffArtifact, label: "Diff" }, { redact: false })
    ).toContain(OPENAI_KEY);

    const reportDiff: ReportDiffV1 = {
      schemaVersion: "evalvcr.report-diff.v1",
      hasRegression: true,
      budgetPassed: false,
      budgetChecks: [
        {
          metric: "scoreDrop",
          passed: false,
          baseline: 1,
          current: 0.5,
          delta: -0.5,
          limit: 0.05,
          message: `Breach on ${OPENAI_KEY} (${USER_EMAIL})`,
        },
      ],
      baseline: {
        runId: `base-${OPENAI_KEY}`,
        createdAt: "2026-12-05T00:00:00.000Z",
        mode: "strict",
        status: "passed",
        averageScore: 1,
        passRate: 1,
        casesTotal: 1,
        casesPassed: 1,
        casesFailed: 0,
        findingsCount: 0,
      },
      current: {
        runId: `cur-${GITHUB_PAT}`,
        createdAt: "2026-12-06T00:00:00.000Z",
        mode: "strict",
        status: "failed",
        averageScore: 0.5,
        passRate: 0,
        casesTotal: 1,
        casesPassed: 0,
        casesFailed: 1,
        findingsCount: 1,
      },
      deltas: {
        averageScore: -0.5,
        passRate: -1,
        casesPassed: -1,
        casesFailed: 1,
        findingsCount: 1,
        findingsBySeverity: { error: 1, warning: 0, info: 0 },
        totalDurationMs: 100,
        totalTokens: 50,
        totalCostUsd: 0.001,
      },
      counts: {
        regressedCases: 1,
        improvedCases: 0,
        unchangedCases: 0,
        addedCases: 0,
        removedCases: 0,
        newFindings: 1,
        resolvedFindings: 0,
      },
      regressions: [
        {
          suite: `Suite ${BEARER_HEADER}`,
          caseName: `Case ${INLINE_COOKIE} ${DOTTED_CARD}`,
          baselinePassed: true,
          currentPassed: false,
          baselineScore: 1,
          currentScore: 0.5,
          scoreDelta: -0.5,
          statusChanged: true,
        },
      ],
      improvements: [],
      addedCases: [],
      removedCases: [],
      newFindings: [],
      resolvedFindings: [],
    };
    const reportDiffMd = formatReportDiffMarkdown(reportDiff);
    expectNoRawSecrets(reportDiffMd);
    expect(reportDiffMd).toContain(REDACTED_SECRET);
    expect(reportDiffMd).toContain(REDACTED_PII);
    const reportDiffMdRaw = formatReportDiffMarkdown(reportDiff, { redact: false });
    expect(reportDiffMdRaw).toContain(OPENAI_KEY);
    expect(reportDiffMdRaw).toContain(DOTTED_CARD);
    expect(
      generateMarkdownSummary({ kind: "report-diff", reportDiff, label: "RD" })
    ).toBe(reportDiffMd);
  });

  it("redacts serializeTimelineMarkdown and serializeTimelineJson including detail payloads", () => {
    const entries: TimelineEntry[] = [
      {
        id: "span-1",
        kind: "llm",
        label: `Call ${OPENAI_KEY} by ${USER_EMAIL}`,
        sublabel: `${BEARER_HEADER} | ${INLINE_COOKIE}`,
        depth: 0,
        startMs: 0,
        durationMs: 120,
        status: "ok",
        tokens: 256,
        costUsd: 0.002,
        detail: makeSensitivePayload(),
      },
    ];
    const snapshot = structuredClone(entries);

    const tlMd = serializeTimelineMarkdown(entries, {
      label: `Timeline ${GITHUB_PAT}`,
      spanFilter: "llm",
      spanQuery: `${DOTTED_CARD}`,
      totalCount: 1,
    });
    expectNoRawSecrets(tlMd);
    expect(tlMd).toContain(REDACTED_SECRET);
    expect(tlMd).toContain(REDACTED_PII);

    const tlMdRaw = serializeTimelineMarkdown(entries, {
      label: `Timeline ${GITHUB_PAT}`,
      spanFilter: "llm",
      spanQuery: DOTTED_CARD,
      redact: false,
    });
    expect(tlMdRaw).toContain(GITHUB_PAT);
    expect(tlMdRaw).toContain(OPENAI_KEY);
    expect(tlMdRaw).toContain(DOTTED_CARD);

    const tlJson = serializeTimelineJson(entries, {
      label: `Timeline ${GITHUB_PAT}`,
      spanQuery: USER_EMAIL,
      totalCount: 1,
    });
    expect(entries).toEqual(snapshot);
    expectNoRawSecrets(tlJson);
    expect(tlJson).toContain(REDACTED_SECRET);
    expect(tlJson).toContain(REDACTED_PII);
    const parsedTl = JSON.parse(tlJson) as { entries: Array<{ detail: Record<string, string> }> };
    expect(parsedTl.entries[0]!.detail.password).toBe(REDACTED_SECRET);
    expect(parsedTl.entries[0]!.detail.apiKey).toBe(REDACTED_SECRET);
    expect(parsedTl.entries[0]!.detail.authorization).toBe(REDACTED_SECRET);
    expect(parsedTl.entries[0]!.detail.cookie).toBe(REDACTED_SECRET);
    expect(parsedTl.entries[0]!.detail.mat_khau).toBe(REDACTED_SECRET);
    expect(parsedTl.entries[0]!.detail.card).toBe(REDACTED_PII);

    const tlJsonRaw = serializeTimelineJson(entries, {
      label: `Timeline ${GITHUB_PAT}`,
      spanQuery: USER_EMAIL,
      redact: false,
    });
    expect(tlJsonRaw).toContain(GITHUB_PAT);
    expect(tlJsonRaw).toContain(RAW_PASSWORD);
    expect(tlJsonRaw).toContain(RAW_MAT_KHAU);
  });

  it("redacts serializeDriftExportMarkdown and serializeDriftExportJson across ALL artifact kinds", () => {
    const report = makeSensitiveReport();
    const reportSnap = structuredClone(report);
    const repDriftMd = serializeDriftExportMarkdown({
      kind: "report",
      report,
      label: `Label ${OPENAI_KEY}`,
    });
    expect(report).toEqual(reportSnap);
    expectNoRawSecrets(repDriftMd);
    expect(repDriftMd).toContain(REDACTED_SECRET);
    expect(repDriftMd).toContain(REDACTED_PII);
    expect(
      serializeDriftExportMarkdown(
        { kind: "report", report, label: `Label ${OPENAI_KEY}` },
        { redact: false }
      )
    ).toContain(RAW_PASSWORD);

    const repDriftJson = serializeDriftExportJson({
      kind: "report",
      report,
      label: `Label ${OPENAI_KEY}`,
    });
    expect(report).toEqual(reportSnap);
    expectNoRawSecrets(repDriftJson);
    expect(repDriftJson).toContain(REDACTED_SECRET);
    expect(repDriftJson).toContain(REDACTED_PII);
    expect(
      serializeDriftExportJson(
        { kind: "report", report, label: `Label ${OPENAI_KEY}` },
        { redact: false }
      )
    ).toContain(RAW_PASSWORD);

    const expectedCas = makeSensitiveCassette();
    const actualCas = structuredClone(expectedCas);
    actualCas.name = `actual-${GITHUB_PAT}`;
    actualCas.interactions[0]!.request.body = {
      ...makeSensitivePayload(),
      password: `${RAW_PASSWORD}-mut`,
      apiKey: `${RAW_API_KEY}-mut`,
      authorization: `${RAW_AUTH_VAL}-mut`,
      cookie: `${RAW_COOKIE_VAL}-mut`,
      mat_khau: `${RAW_MAT_KHAU}-mut`,
      email: "bob.secret@example.test",
    };
    const expectedSnap = structuredClone(expectedCas);
    const actualSnap = structuredClone(actualCas);

    const pairMd = serializeDriftExportMarkdown({
      kind: "drift-pair",
      name: `pair-${OPENAI_KEY}`,
      expected: expectedCas,
      actual: actualCas,
      label: "Pair",
    });
    expect(expectedCas).toEqual(expectedSnap);
    expect(actualCas).toEqual(actualSnap);
    expectNoRawSecrets(pairMd);
    expect(pairMd).toContain(REDACTED_SECRET);
    expect(pairMd).toContain(REDACTED_PII);
    expect(
      serializeDriftExportMarkdown(
        { kind: "drift-pair", name: `pair-${OPENAI_KEY}`, expected: expectedCas, actual: actualCas, label: "Pair" },
        { redact: false }
      )
    ).toContain(RAW_PASSWORD);

    const pairJson = serializeDriftExportJson({
      kind: "drift-pair",
      name: `pair-${OPENAI_KEY}`,
      expected: expectedCas,
      actual: actualCas,
      label: "Pair",
    });
    expectNoRawSecrets(pairJson);
    expect(pairJson).toContain(REDACTED_SECRET);
    expect(
      serializeDriftExportJson(
        { kind: "drift-pair", name: `pair-${OPENAI_KEY}`, expected: expectedCas, actual: actualCas, label: "Pair" },
        { redact: false }
      )
    ).toContain(RAW_MAT_KHAU);

    // Cassette artifact with customActualCassette
    const casJson = serializeDriftExportJson(
      { kind: "cassette", cassette: expectedCas, label: "Cas" },
      { customActualCassette: actualCas }
    );
    expectNoRawSecrets(casJson);

    // Diff artifact
    const diffPayload: EvalVcrDiffV1 = {
      schemaVersion: "evalvcr.diff.v1",
      hasDrift: true,
      ignoreResponse: false,
      baseline: { name: `b-${OPENAI_KEY}`, language: "typescript", sdkVersion: "0.7.0", interactions: 1 },
      actual: { name: `a-${USER_EMAIL}`, language: "typescript", sdkVersion: "0.7.0", interactions: 1 },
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
          actualTarget: `https://api.example.test/?k=${GITHUB_PAT}`,
          diffs: [{ path: "request.body.password", expected: RAW_PASSWORD, actual: `${RAW_PASSWORD}-2` }],
        },
      ],
    };
    const diffSnap = structuredClone(diffPayload);
    const diffJson = serializeDriftExportJson({ kind: "diff", diff: diffPayload, label: "Diff" });
    expect(diffPayload).toEqual(diffSnap);
    expectNoRawSecrets(diffJson);
    expect(diffJson).toContain(REDACTED_SECRET);
    expect(
      serializeDriftExportJson({ kind: "diff", diff: diffPayload, label: "Diff" }, { redact: false })
    ).toContain(RAW_PASSWORD);

    // Doctor, Verify, and ReportDiff JSON + Markdown
    const doctorObj: DoctorSummaryV1 = {
      schemaVersion: "evalvcr.doctor.v1",
      ok: false,
      checked: 1,
      counts: { error: 1, warning: 0, info: 0 },
      findings: [
        {
          ruleId: "evalvcr/doctor-leak",
          severity: "error",
          file: `cassettes/${OPENAI_KEY}.json`,
          message: `Raw ${GITHUB_PAT} ${USER_EMAIL}`,
          remediation: `Remove ${BEARER_HEADER}`,
        },
      ],
    };
    const docJson = serializeDriftExportJson({ kind: "doctor", doctor: doctorObj, label: "Doc" });
    expectNoRawSecrets(docJson);
    expect(
      serializeDriftExportJson({ kind: "doctor", doctor: doctorObj, label: "Doc" }, { redact: false })
    ).toContain(GITHUB_PAT);

    const verifyObj: VerifySummaryV1 = {
      schemaVersion: "evalvcr.verify.v1",
      ok: false,
      checked: 1,
      passed: 0,
      failed: 1,
      files: [{ file: `f-${OPENAI_KEY}.json`, kind: "cassette", ok: false, issues: [INLINE_COOKIE] }],
    };
    const verJson = serializeDriftExportJson({ kind: "verify", verify: verifyObj, label: "Ver" });
    expectNoRawSecrets(verJson);
    expect(
      serializeDriftExportJson({ kind: "verify", verify: verifyObj, label: "Ver" }, { redact: false })
    ).toContain("inlineSessToken445566");

    const rdObj: ReportDiffV1 = {
      schemaVersion: "evalvcr.report-diff.v1",
      hasRegression: true,
      baseline: {
        runId: `base-${OPENAI_KEY}`,
        createdAt: "2026-12-05T00:00:00.000Z",
        mode: "strict",
        status: "passed",
        averageScore: 1,
        passRate: 1,
        casesTotal: 1,
        casesPassed: 1,
        casesFailed: 0,
        findingsCount: 0,
      },
      current: {
        runId: `cur-${USER_EMAIL}`,
        createdAt: "2026-12-06T00:00:00.000Z",
        mode: "strict",
        status: "failed",
        averageScore: 0.4,
        passRate: 0,
        casesTotal: 1,
        casesPassed: 0,
        casesFailed: 1,
        findingsCount: 1,
      },
      deltas: {
        averageScore: -0.6,
        passRate: -1,
        casesPassed: -1,
        casesFailed: 1,
        findingsCount: 1,
        findingsBySeverity: { error: 1, warning: 0, info: 0 },
        totalDurationMs: 10,
        totalTokens: 10,
        totalCostUsd: 0.001,
      },
      counts: {
        regressedCases: 1,
        improvedCases: 0,
        unchangedCases: 0,
        addedCases: 0,
        removedCases: 0,
        newFindings: 0,
        resolvedFindings: 0,
      },
      regressions: [],
      improvements: [],
      addedCases: [],
      removedCases: [],
      newFindings: [],
      resolvedFindings: [],
    };
    const rdJson = serializeDriftExportJson({ kind: "report-diff", reportDiff: rdObj, label: "RD" });
    expectNoRawSecrets(rdJson);
    const rdMd = serializeDriftExportMarkdown({ kind: "report-diff", reportDiff: rdObj, label: "RD" });
    expectNoRawSecrets(rdMd);
    expect(
      serializeDriftExportMarkdown({ kind: "report-diff", reportDiff: rdObj, label: "RD" }, { redact: false })
    ).toContain(OPENAI_KEY);
    expect(SAMPLE_REPORT_DIFF_PAIR.schemaVersion).toBe("evalvcr.report-diff-pair.v1");
    expect(SAMPLE_DRIFT_PAIR.schemaVersion).toBe("evalvcr.drift-pair.v1");
  });

  it("redacts nested object and array descendants under sensitive ancestor keys in drift exports", () => {
    const nestedReport = structuredClone(SAMPLE_REPORT_PASSING);
    nestedReport.suites[0]!.cases[0]!.expected = {
      secret: { nested: "opaqueSecretOld" },
      apiKey: { value: "opaqueApiKeyOld" },
      password: [{ raw: "opaquePwdOld" }],
      mat_khau: { inner: "opaqueMkOld" },
    };
    nestedReport.suites[0]!.cases[0]!.output = {
      secret: { nested: "opaqueSecretNew" },
      apiKey: { value: "opaqueApiKeyNew" },
      password: [{ raw: "opaquePwdNew" }],
      mat_khau: { inner: "opaqueMkNew" },
    };
    const opaqueSecrets = [
      "opaqueSecretOld",
      "opaqueSecretNew",
      "opaqueApiKeyOld",
      "opaqueApiKeyNew",
      "opaquePwdOld",
      "opaquePwdNew",
      "opaqueMkOld",
      "opaqueMkNew",
    ];

    const reportMd = serializeDriftExportMarkdown({
      kind: "report",
      report: nestedReport,
      label: "Nested Sensitive Report",
    });
    const reportJson = serializeDriftExportJson({
      kind: "report",
      report: nestedReport,
      label: "Nested Sensitive Report",
    });
    for (const val of opaqueSecrets) {
      expect(reportMd).not.toContain(val);
      expect(reportJson).not.toContain(val);
    }
    expect(reportMd).toContain("`output.secret.nested`");
    expect(reportMd).toContain("`output.password[0].raw`");
    expect(reportMd).toContain(REDACTED_SECRET);
    expect(reportJson).toContain(REDACTED_SECRET);

    const reportMdRaw = serializeDriftExportMarkdown(
      { kind: "report", report: nestedReport, label: "Nested Sensitive Report" },
      { redact: false }
    );
    const reportJsonRaw = serializeDriftExportJson(
      { kind: "report", report: nestedReport, label: "Nested Sensitive Report" },
      { redact: false }
    );
    expect(reportMdRaw).toContain("opaqueSecretOld");
    expect(reportJsonRaw).toContain("opaqueMkNew");

    const baseCas = makeSensitiveCassette();
    baseCas.interactions[0]!.request.body = {
      mat_khau: { inner: "opaqueCasMkOld" },
      password: [{ raw: "opaqueCasPwdOld" }],
    };
    const actCas = structuredClone(baseCas);
    actCas.interactions[0]!.request.body = {
      mat_khau: { inner: "opaqueCasMkNew" },
      password: [{ raw: "opaqueCasPwdNew" }],
    };
    const casPairMd = serializeDriftExportMarkdown({
      kind: "drift-pair",
      name: "nested-sensitive-pair",
      expected: baseCas,
      actual: actCas,
      label: "Nested Pair",
    });
    const casPairJson = serializeDriftExportJson({
      kind: "drift-pair",
      name: "nested-sensitive-pair",
      expected: baseCas,
      actual: actCas,
      label: "Nested Pair",
    });
    for (const val of ["opaqueCasMkOld", "opaqueCasMkNew", "opaqueCasPwdOld", "opaqueCasPwdNew"]) {
      expect(casPairMd).not.toContain(val);
      expect(casPairJson).not.toContain(val);
    }
    expect(casPairMd).toContain(REDACTED_SECRET);
    expect(casPairJson).toContain(REDACTED_SECRET);

    // Bracket-quoted sensitive ancestor key in imported evalvcr.diff.v1
    const bracketDiff: EvalVcrDiffV1 = {
      schemaVersion: "evalvcr.diff.v1",
      hasDrift: true,
      ignoreResponse: false,
      baseline: { name: "b", language: "typescript", sdkVersion: "0.7.0", interactions: 1 },
      actual: { name: "a", language: "typescript", sdkVersion: "0.7.0", interactions: 1 },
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
          diffs: [
            {
              path: 'request.headers["x-api-key"].raw',
              expected: "opaqueHeaderKeyOld",
              actual: "opaqueHeaderKeyNew",
            },
            {
              path: "request.headers['password'][0].value",
              expected: "opaqueSingleQuoteOld",
              actual: "opaqueSingleQuoteNew",
            },
          ],
        },
      ],
    };
    const bracketMd = serializeDriftExportMarkdown({ kind: "diff", diff: bracketDiff, label: "Bracket" });
    const bracketJson = serializeDriftExportJson({ kind: "diff", diff: bracketDiff, label: "Bracket" });
    for (const val of [
      "opaqueHeaderKeyOld",
      "opaqueHeaderKeyNew",
      "opaqueSingleQuoteOld",
      "opaqueSingleQuoteNew",
    ]) {
      expect(bracketMd).not.toContain(val);
      expect(bracketJson).not.toContain(val);
    }
    expect(bracketJson).toContain(REDACTED_SECRET);

    // Pathological unmatched '[' input completes in linear time (<200ms) and still redacts trailing sensitive segments
    const adversarialDiff: EvalVcrDiffV1 = {
      ...bracketDiff,
      summary: { ...bracketDiff.summary, totalDiffs: 3 },
      entries: [
        {
          seq: 0,
          status: "drifted",
          diffs: [
            {
              path: "[".repeat(20_000),
              expected: "safeOld",
              actual: "safeNew",
            },
            {
              path: `${"[".repeat(20_000)}.password`,
              expected: "opaqueAfterBracketsOld",
              actual: "opaqueAfterBracketsNew",
            },
            {
              path: '["unclosed[\'unclosed.secret[0]',
              expected: "opaqueMalformedOld",
              actual: "opaqueMalformedNew",
            },
          ],
        },
      ],
    };
    const startMs = performance.now();
    const advJson = serializeDriftExportJson({ kind: "diff", diff: adversarialDiff, label: "Adv" });
    const advMd = serializeDriftExportMarkdown({ kind: "diff", diff: adversarialDiff, label: "Adv" });
    const elapsedMs = performance.now() - startMs;
    expect(elapsedMs).toBeLessThan(200);
    for (const val of [
      "opaqueAfterBracketsOld",
      "opaqueAfterBracketsNew",
      "opaqueMalformedOld",
      "opaqueMalformedNew",
    ]) {
      expect(advJson).not.toContain(val);
      expect(advMd).not.toContain(val);
    }
    expect(advJson).toContain("safeOld");
  });
});

describe("SARIF 2.1.0 exporter redaction (EV-24)", () => {
  it("redacts reportToSarif findings, rule help.text, and drift/miss results by default and honors redact: false", () => {
    const report = makeSensitiveReport();
    // Add a replay miss trial too
    report.suites[0]!.cases[0]!.trials.push({
      trialIndex: 1,
      score: 0,
      passed: false,
      durationMs: 25,
      output: null,
      error: `Cassette replay miss for ${DOTTED_CARD} and ${USER_EMAIL}`,
      scores: [],
      traces: [],
    });
    const snapshot = structuredClone(report);

    const sarif = reportToSarif(report, "0.7.0");
    expect(report).toEqual(snapshot);
    const serialized = JSON.stringify(sarif);
    expectNoRawSecrets(serialized);
    expect(serialized).toContain(REDACTED_SECRET);
    expect(serialized).toContain(REDACTED_PII);

    const secretRule = sarif.runs[0]!.tool.driver.rules.find((r) => r.id === "evalvcr/secret-leak");
    expect(secretRule?.help.text).toContain(REDACTED_SECRET);
    expect(secretRule?.help.text).toContain(REDACTED_PII);
    expect(secretRule?.help.text).not.toContain(OPENAI_KEY);
    expect(secretRule?.help.text).not.toContain(USER_EMAIL);

    // Core SARIF parity check on same report
    const coreSarif = coreToSarif(report as never, "0.7.0");
    expect(sarif).toEqual(coreSarif);

    // Opt-in raw export preserves raw values in both findings and drift/miss
    const rawSarif = reportToSarif(report, "0.7.0", { redact: false });
    const rawSerialized = JSON.stringify(rawSarif);
    expect(rawSerialized).toContain(OPENAI_KEY);
    expect(rawSerialized).toContain(GITHUB_PAT);
    expect(rawSerialized).toContain(BEARER_SECRET);
    expect(rawSerialized).toContain(USER_EMAIL);
    expect(rawSerialized).toContain("inlineSessToken445566");
    expect(rawSerialized).toContain(DOTTED_CARD);
  });

  it("redacts doctorToSarif, verifyToSarif, and driftToSarif by default and honors redact: false", () => {
    const doctorSummary: DoctorSummaryV1 = {
      schemaVersion: "evalvcr.doctor.v1",
      ok: false,
      checked: 1,
      counts: { error: 1, warning: 0, info: 0 },
      findings: [
        {
          ruleId: "evalvcr/doctor-secret",
          severity: "error",
          file: `cassettes/${OPENAI_KEY}.evalvcr.json`,
          interactionSeq: 0,
          path: `headers.${GITHUB_PAT}`,
          message: `Found ${BEARER_HEADER} and ${USER_EMAIL}`,
          remediation: `Rotate ${OPENAI_KEY} (${DOTTED_CARD})`,
          suggestedNormalizer: `strip ${INLINE_COOKIE}`,
        },
      ],
    };
    const docSnap = structuredClone(doctorSummary);
    const docSarifStr = JSON.stringify(doctorToSarif(doctorSummary));
    expect(doctorSummary).toEqual(docSnap);
    expectNoRawSecrets(docSarifStr);
    expect(docSarifStr).toContain(REDACTED_SECRET);
    expect(docSarifStr).toContain(REDACTED_PII);
    const docSarifRaw = JSON.stringify(doctorToSarif(doctorSummary, "0.7.0", { redact: false }));
    expect(docSarifRaw).toContain(OPENAI_KEY);
    expect(docSarifRaw).toContain(GITHUB_PAT);
    expect(docSarifRaw).toContain(USER_EMAIL);

    const verifySummary: VerifySummaryV1 = {
      schemaVersion: "evalvcr.verify.v1",
      ok: false,
      checked: 1,
      passed: 0,
      failed: 1,
      files: [
        {
          file: `cassettes/${GITHUB_PAT}.evalvcr.json`,
          kind: "cassette",
          ok: false,
          issues: [`Unscrubbed secret or PII detected: ${OPENAI_KEY} ${USER_EMAIL} ${DOTTED_CARD}`],
        },
      ],
    };
    const verSarifStr = JSON.stringify(verifyToSarif(verifySummary));
    expectNoRawSecrets(verSarifStr);
    expect(verSarifStr).toContain(REDACTED_SECRET);
    expect(verSarifStr).toContain(REDACTED_PII);
    const verSarifRaw = JSON.stringify(verifyToSarif(verifySummary, "0.7.0", { redact: false }));
    expect(verSarifRaw).toContain(OPENAI_KEY);
    expect(verSarifRaw).toContain(GITHUB_PAT);

    const diffSummary: EvalVcrDiffV1 = {
      schemaVersion: "evalvcr.diff.v1",
      hasDrift: true,
      ignoreResponse: false,
      baseline: { name: "base", language: "typescript", sdkVersion: "0.7.0", interactions: 2 },
      actual: { name: `cassettes/${OPENAI_KEY}.evalvcr.json`, language: "typescript", sdkVersion: "0.7.0", interactions: 1 },
      summary: {
        baselineInteractions: 2,
        actualInteractions: 1,
        matchedCount: 0,
        driftedCount: 1,
        missingCount: 1,
        extraCount: 0,
        totalDiffs: 1,
      },
      entries: [
        {
          seq: 0,
          status: "drifted",
          diffs: [{ path: `body/${GITHUB_PAT}/${USER_EMAIL}`, expected: "a", actual: "b" }],
        },
        {
          seq: 1,
          status: "missing",
          expectedTarget: `https://api.example.test/?token=${OPENAI_KEY}`,
          diffs: [],
        },
      ],
    };
    const drSarifStr = JSON.stringify(driftToSarif(diffSummary));
    expectNoRawSecrets(drSarifStr);
    expect(drSarifStr).toContain(REDACTED_SECRET);
    expect(drSarifStr).toContain(REDACTED_PII);
    const drSarifRaw = JSON.stringify(driftToSarif(diffSummary, "0.7.0", { redact: false }));
    expect(drSarifRaw).toContain(OPENAI_KEY);
    expect(drSarifRaw).toContain(GITHUB_PAT);
    expect(drSarifRaw).toContain(USER_EMAIL);
  });
});

describe("OTLP exporter redaction and core 1:1 parity (EV-24)", () => {
  it("scrubs structured cassette request/response bodies with includeContent: true and matches core", () => {
    const cassette = makeSensitiveCassette();
    const snapshot = structuredClone(cassette);

    const pgOtlp = cassetteToOtlp(cassette, { includeContent: true });
    const coreOtlp = coreCassetteToOtlp(cassette as never, { includeContent: true });

    expect(cassette).toEqual(snapshot);
    expect(pgOtlp).toEqual(coreOtlp);

    const serialized = JSON.stringify(pgOtlp);
    expectNoRawSecrets(serialized);
    expect(serialized).toContain(REDACTED_SECRET);
    expect(serialized).toContain(REDACTED_PII);
  });

  it("scrubs report case.input, trial.output, and traceSpan.attributes with includeContent: true and matches core", () => {
    const report = makeSensitiveReport();
    const snapshot = structuredClone(report);

    const pgOtlp = reportToOtlp(report, { includeContent: true });
    const coreOtlp = coreReportToOtlp(report as never, { includeContent: true });

    expect(report).toEqual(snapshot);
    expect(pgOtlp).toEqual(coreOtlp);

    const serialized = JSON.stringify(pgOtlp);
    expectNoRawSecrets(serialized);
    expect(serialized).toContain(REDACTED_SECRET);
    expect(serialized).toContain(REDACTED_PII);

    // Verify sensitive traceSpan.attributes keys were scrubbed before OTLP attribute conversion
    const traceSpan = pgOtlp.resourceSpans[0]!.scopeSpans[0]!.spans.find((s) =>
      s.attributes.some((a) => a.key === "evalvcr.trace.kind")
    );
    expect(traceSpan).toBeDefined();
    const attrMap = new Map(traceSpan!.attributes.map((a) => [a.key, a.value]));
    expect(attrMap.get("password")?.stringValue).toBe(REDACTED_SECRET);
    expect(attrMap.get("apiKey")?.stringValue).toBe(REDACTED_SECRET);
    expect(attrMap.get("authorization")?.stringValue).toBe(REDACTED_SECRET);
    expect(attrMap.get("cookie")?.stringValue).toBe(REDACTED_SECRET);
    expect(attrMap.get("mat_khau")?.stringValue).toBe(REDACTED_SECRET);
    expect(attrMap.get("safeCount")?.intValue).toBe("3");
  });
});
