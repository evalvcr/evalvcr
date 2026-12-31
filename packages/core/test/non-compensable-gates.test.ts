// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/non-compensable-gates.test.ts
// Non-compensable required scorer gates (EV-01) and strict NOT_EVALUATED profile (EV-16).

import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { jsonSchema, type JsonSchemaNode } from "../../scorers/src/scorers/json-schema.js";
import { runCli } from "../src/cli.js";
import { evalite, requireScorer as compatRequireScorer } from "../src/evalite-compat.js";
import { formatPretty } from "../src/reporters/pretty.js";
import { toMarkdown } from "../src/reporters/markdown.js";
import {
  clearRegisteredSuites,
  defineEval,
  EvalVCRInputError,
  runEvals,
} from "../src/runner.js";
import { validateReportV1 } from "../src/schemas.js";
import {
  createScorer,
  normalizeScore,
  requireScorer,
} from "../src/scorer-utils.js";
import type { ReportV1 } from "../src/types.js";

interface SchemaFile extends JsonSchemaNode {
  $defs: Record<string, JsonSchemaNode>;
}

const require = createRequire(import.meta.url);
const reportSchema = require("evalvcr/schemas/report.v1.json") as SchemaFile;
const coreDistFromTestUrl = new URL("../dist/index.js", import.meta.url).href;

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-gates-"));
  tempDirs.push(dir);
  return dir;
}

function typedReportSchema(): JsonSchemaNode & Pick<SchemaFile, "$defs"> {
  const typed = reportSchema.$defs.ReportV1;
  return { ...typed, $defs: reportSchema.$defs, allOf: [reportSchema] };
}

async function assertValidReport(report: ReportV1): Promise<void> {
  const runtimeCheck = validateReportV1(report);
  expect(runtimeCheck.valid, JSON.stringify(runtimeCheck.errors)).toBe(true);
  const schemaCheck = await jsonSchema(typedReportSchema(), {
    parseJson: false,
  }).score({ input: null, output: report });
  expect(schemaCheck.passed, JSON.stringify(schemaCheck.metadata)).toBe(true);
}

beforeEach(() => {
  clearRegisteredSuites();
});

afterEach(() => {
  clearRegisteredSuites();
  vi.restoreAllMocks();
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("non-compensable required scorer gates (EV-01)", () => {
  it("SC-B01: fails trial, case, suite, and report when average >= threshold but required scorer fails (even with failOn=off)", async () => {
    const dir = makeTempDir();
    const soft = (name: string) =>
      createScorer({ name, scorer: () => ({ score: 1, passed: true }) });
    const hardFail = createScorer({
      name: "safetyGate",
      required: true,
      scorer: () => ({ score: 0, passed: false }),
    });

    const suite = defineEval("sc-b01", {
      data: [{ input: "hello", name: "single" }],
      task: (input) => input,
      scorers: [soft("s1"), soft("s2"), soft("s3"), hardFail],
    });

    const report = await runEvals({
      suites: [suite],
      cassetteDir: dir,
      noPersist: true,
      threshold: 0.7,
      failOn: "off",
    });

    expect(report.summary.averageScore).toBe(0.75);
    expect(report.status).toBe("failed");
    expect(report.exitCode).toBe(1);
    const reportSuite = report.suites[0]!;
    expect(reportSuite.passed).toBe(false);
    const reportCase = reportSuite.cases[0]!;
    expect(reportCase.passed).toBe(false);
    const trial = reportCase.trials[0]!;
    expect(trial.score).toBe(0.75);
    expect(trial.passed).toBe(false);
    expect(trial.failedGates).toEqual(["safetyGate"]);
    expect(trial.scores.find((s) => s.name === "safetyGate")?.required).toBe(true);
    expect(trial.scores.find((s) => s.name === "s1")?.required).toBeUndefined();

    const pretty = formatPretty(report, { color: false });
    expect(pretty).toContain("safetyGate: 0 [REQUIRED GATE FAILED]");
    expect(pretty).toContain("s1: 1");
    expect(pretty).not.toContain("s1: 1 [REQUIRED GATE FAILED]");

    // requireScorer() preserves class instance prototype methods and receiver without mutating original
    class ThresholdClassScorer {
      name = "classGate";
      description = "class-based scorer";
      private readonly target: number;
      constructor(target: number) {
        this.target = target;
      }
      score(ctx: { output: unknown }) {
        const val = Number(ctx.output);
        return {
          name: this.name,
          score: val >= this.target ? 1 : 0,
          passed: val >= this.target,
        };
      }
    }
    const classInstance = new ThresholdClassScorer(5);
    const wrappedClass = requireScorer(classInstance);
    expect("required" in classInstance).toBe(false);
    expect(wrappedClass.name).toBe("classGate");
    expect(wrappedClass.description).toBe("class-based scorer");
    expect(wrappedClass.required).toBe(true);
    const classSuite = defineEval("class-gate", {
      data: [{ input: "1", name: "below-target" }],
      task: (input) => input,
      scorers: [soft("s1"), soft("s2"), soft("s3"), wrappedClass],
    });
    const classReport = await runEvals({
      suites: [classSuite],
      cassetteDir: dir,
      noPersist: true,
      threshold: 0.7,
    });
    expect(classReport.summary.averageScore).toBe(0.75);
    expect(classReport.status).toBe("failed");
    expect(classReport.suites[0]!.cases[0]!.trials[0]!.failedGates).toEqual([
      "classGate",
    ]);

    await assertValidReport(report);
  });

  it("labels only failing required results in pretty output when scorers share a name", async () => {
    const dir = makeTempDir();
    const softPass = createScorer({
      name: "gate",
      scorer: () => ({ score: 1, passed: true }),
    });
    const reqPass = createScorer({
      name: "gate",
      required: true,
      scorer: () => ({ score: 1, passed: true }),
    });
    const reqFail = createScorer({
      name: "gate",
      required: true,
      scorer: () => ({ score: 0, passed: false }),
    });
    const reqNumericFail = createScorer({
      name: "numGate",
      required: true,
      scorer: () => 0.4,
    });
    const suite = defineEval("repeated-name", {
      data: [{ input: "x", name: "c1" }],
      task: (input) => input,
      scorers: [softPass, reqPass, reqFail, reqNumericFail],
    });
    const report = await runEvals({
      suites: [suite],
      cassetteDir: dir,
      noPersist: true,
      threshold: 0.7,
    });
    expect(report.status).toBe("failed");
    const lines = formatPretty(report, { color: false }).split("\n");
    expect(lines.filter((l) => l.includes("- gate: 1"))).toHaveLength(2);
    expect(
      lines.some((l) => l.includes("- gate: 1") && l.includes("[REQUIRED GATE FAILED]"))
    ).toBe(false);
    expect(lines).toContain("      - gate: 0 [REQUIRED GATE FAILED]");
    expect(lines).toContain("      - numGate: 0.4 [REQUIRED GATE FAILED]");
  });

  it("cannot be averaged out across multiple trials", async () => {
    const dir = makeTempDir();
    let call = 0;
    const flakyGate = createScorer({
      name: "flakyGate",
      required: true,
      scorer: () => {
        call += 1;
        return call === 1 ? { score: 1, passed: true } : { score: 0, passed: false };
      },
    });
    const soft = createScorer({ name: "soft", scorer: () => 1 });

    const suite = defineEval("multi-trial", {
      data: [{ input: "hi", name: "two-trials" }],
      trialCount: 2,
      task: (input) => input,
      scorers: [soft, flakyGate],
    });

    const report = await runEvals({
      suites: [suite],
      cassetteDir: dir,
      noPersist: true,
      threshold: 0.7,
    });

    expect(report.summary.averageScore).toBe(0.75);
    expect(report.status).toBe("failed");
    expect(report.exitCode).toBe(1);
    const trials = report.suites[0]!.cases[0]!.trials;
    expect(trials[0]!.passed).toBe(true);
    expect(trials[0]!.failedGates).toBeUndefined();
    expect(trials[1]!.passed).toBe(false);
    expect(trials[1]!.failedGates).toEqual(["flakyGate"]);
    await assertValidReport(report);
  });

  it("SC-B07: honors passed=false even when score=0.9 for required, requireScorer, and requireAllScorers", async () => {
    const dir = makeTempDir();
    const softHighFail = createScorer({
      name: "softHighFail",
      scorer: () => ({ score: 0.9, passed: false }),
    });
    const reqHighFail = createScorer({
      name: "reqHighFail",
      required: true,
      scorer: () => ({ score: 0.9, passed: false }),
    });

    // Guardrail #4: soft scorer with score=0.9, passed=false still passes by average
    const softSuite = defineEval("soft-only", {
      data: [{ input: "x", name: "c1" }],
      task: (input) => input,
      scorers: [softHighFail],
    });
    const softReport = await runEvals({
      suites: [softSuite],
      cassetteDir: dir,
      noPersist: true,
      threshold: 0.7,
    });
    expect(softReport.status).toBe("passed");
    expect(softReport.exitCode).toBe(0);
    expect(softReport.suites[0]!.cases[0]!.trials[0]!.failedGates).toBeUndefined();

    // Required scorer with score=0.9, passed=false fails
    const reqSuite = defineEval("req-only", {
      data: [{ input: "x", name: "c1" }],
      task: (input) => input,
      scorers: [reqHighFail],
    });
    const reqReport = await runEvals({
      suites: [reqSuite],
      cassetteDir: dir,
      noPersist: true,
      threshold: 0.7,
    });
    expect(reqReport.status).toBe("failed");
    expect(reqReport.exitCode).toBe(1);
    expect(reqReport.suites[0]!.cases[0]!.trials[0]!.failedGates).toEqual(["reqHighFail"]);

    // requireScorer() wraps without mutating the original scorer
    const wrapped = requireScorer(softHighFail);
    expect(softHighFail.required).toBeUndefined();
    expect(wrapped.required).toBe(true);
    const wrappedSuite = defineEval("wrapped-soft", {
      data: [{ input: "x", name: "c1" }],
      task: (input) => input,
      scorers: [wrapped],
    });
    const wrappedReport = await runEvals({
      suites: [wrappedSuite],
      cassetteDir: dir,
      noPersist: true,
      threshold: 0.7,
    });
    expect(wrappedReport.status).toBe("failed");
    expect(wrappedReport.suites[0]!.cases[0]!.trials[0]!.failedGates).toEqual(["softHighFail"]);

    // requireAllScorers: true on runEvals and suite options
    const runAllReport = await runEvals({
      suites: [softSuite],
      cassetteDir: dir,
      noPersist: true,
      threshold: 0.7,
      requireAllScorers: true,
    });
    expect(runAllReport.status).toBe("failed");
    expect(runAllReport.suites[0]!.cases[0]!.trials[0]!.failedGates).toEqual(["softHighFail"]);
    expect(runAllReport.suites[0]!.cases[0]!.trials[0]!.scores[0]!.required).toBe(true);

    const suiteAll = defineEval("suite-require-all", {
      data: [{ input: "x", name: "c1" }],
      task: (input) => input,
      scorers: [softHighFail],
      requireAllScorers: true,
    });
    const suiteAllReport = await runEvals({
      suites: [suiteAll],
      cassetteDir: dir,
      noPersist: true,
      threshold: 0.7,
    });
    expect(suiteAllReport.status).toBe("failed");
    expect(suiteAllReport.suites[0]!.cases[0]!.trials[0]!.failedGates).toEqual(["softHighFail"]);
  });

  it("handles numeric-only required scorers, positional 4th arg, NaN/Infinity, dynamic required, and evalite()", async () => {
    const dir = makeTempDir();
    const numGate = createScorer({
      name: "numGate",
      required: true,
      scorer: () => 0.4,
    });
    const soft1 = createScorer({ name: "s1", scorer: () => 1 });
    const soft2 = createScorer({ name: "s2", scorer: () => 1 });
    const soft3 = createScorer({ name: "s3", scorer: () => 1 });

    // Numeric required scorer 0.4 < 0.7 fails despite 0.85 average
    const numFailSuite = defineEval("num-fail", {
      data: [{ input: "a", name: "c1" }],
      task: (input) => input,
      scorers: [soft1, soft2, soft3, numGate],
    });
    const numFailReport = await runEvals({
      suites: [numFailSuite],
      cassetteDir: dir,
      noPersist: true,
      threshold: 0.7,
    });
    expect(numFailReport.summary.averageScore).toBe(0.85);
    expect(numFailReport.status).toBe("failed");
    expect(numFailReport.suites[0]!.cases[0]!.trials[0]!.failedGates).toEqual(["numGate"]);

    // Passes when score >= threshold
    const numPassReport = await runEvals({
      suites: [numFailSuite],
      cassetteDir: dir,
      noPersist: true,
      threshold: 0.4,
    });
    expect(numPassReport.status).toBe("passed");

    // Positional 4th argument overload does not inject required into direct score() result
    const posGate = createScorer(
      "posGate",
      () => ({ score: 0.2, passed: false }),
      "positional gate",
      { required: true }
    );
    expect(posGate.required).toBe(true);
    expect(posGate.description).toBe("positional gate");
    const directRes = await posGate.score({ input: "a", output: "a" });
    expect("required" in directRes).toBe(false);
    expect(directRes).toEqual({ name: "posGate", score: 0.2, passed: false });

    // normalizeScore preserves required only when explicitly set
    expect("required" in normalizeScore("n1", 0.5)).toBe(false);
    expect("required" in normalizeScore("n2", { score: 0.5 })).toBe(false);
    expect(normalizeScore("n3", { score: 0.5, required: true }).required).toBe(true);
    expect(normalizeScore("n4", { score: 0.5, required: false }).required).toBe(false);

    // NaN / Infinity always fail (both via createScorer and raw Scorer bypassing clampScore), even at threshold=0
    const nanGate = createScorer({
      name: "nanGate",
      required: true,
      scorer: () => Number.NaN,
    });
    const infGate = createScorer({
      name: "infGate",
      required: true,
      scorer: () => ({ score: Number.POSITIVE_INFINITY, passed: true }),
    });
    const rawNanGate = {
      name: "rawNanGate",
      required: true,
      score: () => ({ name: "rawNanGate", score: Number.NaN }),
    };
    const nonFiniteSuite = defineEval("non-finite", {
      data: [{ input: "a", name: "c1" }],
      task: (input) => input,
      scorers: [soft1, soft2, soft3, nanGate, infGate, rawNanGate],
    });
    const nonFiniteReport = await runEvals({
      suites: [nonFiniteSuite],
      cassetteDir: dir,
      noPersist: true,
      threshold: 0,
    });
    expect(nonFiniteReport.status).toBe("failed");
    expect(nonFiniteReport.suites[0]!.cases[0]!.trials[0]!.failedGates).toEqual([
      "nanGate",
      "infGate",
      "rawNanGate",
    ]);
    for (const name of ["nanGate", "infGate", "rawNanGate"]) {
      const entry = nonFiniteReport.suites[0]!.cases[0]!.trials[0]!.scores.find(
        (s) => s.name === name
      )!;
      expect(entry.score).toBe(0);
      expect(entry.passed).toBe(false);
    }

    // Dynamic res.required: true promotes soft scorer; res.required: false opts out required scorer
    const dynPromote = createScorer({
      name: "dynPromote",
      scorer: () => ({ score: 0, passed: false, required: true }),
    });
    const dynOptOut = createScorer({
      name: "dynOptOut",
      required: true,
      scorer: () => ({ score: 0, passed: false, required: false }),
    });

    const dynPromoteSuite = defineEval("dyn-promote", {
      data: [{ input: "a", name: "c1" }],
      task: (input) => input,
      scorers: [soft1, soft2, soft3, dynPromote],
    });
    const dynPromoteReport = await runEvals({
      suites: [dynPromoteSuite],
      cassetteDir: dir,
      noPersist: true,
      threshold: 0.7,
    });
    expect(dynPromoteReport.status).toBe("failed");
    expect(dynPromoteReport.suites[0]!.cases[0]!.trials[0]!.failedGates).toEqual([
      "dynPromote",
    ]);

    const dynOptOutSuite = defineEval("dyn-opt-out", {
      data: [{ input: "a", name: "c1" }],
      task: (input) => input,
      scorers: [soft1, soft2, soft3, dynOptOut],
    });
    const dynOptOutReport = await runEvals({
      suites: [dynOptOutSuite],
      cassetteDir: dir,
      noPersist: true,
      threshold: 0.7,
    });
    expect(dynOptOutReport.status).toBe("passed");
    expect(dynOptOutReport.suites[0]!.cases[0]!.trials[0]!.failedGates).toBeUndefined();

    // requireAllScorers overrides dynamic required: false
    const dynOptOutAllReport = await runEvals({
      suites: [dynOptOutSuite],
      cassetteDir: dir,
      noPersist: true,
      threshold: 0.7,
      requireAllScorers: true,
    });
    expect(dynOptOutAllReport.status).toBe("failed");
    expect(dynOptOutAllReport.suites[0]!.cases[0]!.trials[0]!.failedGates).toEqual([
      "dynOptOut",
    ]);

    // evalite() compatibility wrapper + re-exported requireScorer
    const compatSuite = evalite("compat-gate", {
      data: [{ input: "a", name: "c1" }],
      task: (input) => input,
      scorers: [
        soft1,
        soft2,
        soft3,
        compatRequireScorer(
          createScorer({ name: "compatGate", scorer: () => ({ score: 0, passed: false }) })
        ),
      ],
    });
    const compatReport = await runEvals({
      suites: [compatSuite],
      cassetteDir: dir,
      noPersist: true,
      threshold: 0.7,
    });
    expect(compatReport.status).toBe("failed");
    expect(compatReport.suites[0]!.cases[0]!.trials[0]!.failedGates).toEqual([
      "compatGate",
    ]);
  });
});

describe("strict profile NOT_EVALUATED gates (EV-16 / SC-B08)", () => {
  it("fails closed on 0 scorers under profile=strict even with failOn=off", async () => {
    const dir = makeTempDir();
    const suite = defineEval("no-scorers", {
      data: [{ input: "hello", name: "c1" }],
      task: (input) => input,
    });

    const report = await runEvals({
      suites: [suite],
      cassetteDir: dir,
      noPersist: true,
      profile: "strict",
      failOn: "off",
    });

    expect(report.profile).toBe("strict");
    expect(report.evaluationState).toBe("NOT_EVALUATED");
    expect(report.notEvaluatedReason).toContain("NOT_EVALUATED");
    expect(report.status).toBe("failed");
    expect(report.exitCode).toBe(1);
    expect(report.summary.averageScore).toBe(0);
    expect(report.summary.passRate).toBe(0);
    expect(report.suites[0]!.evaluationState).toBe("NOT_EVALUATED");
    expect(report.suites[0]!.cases[0]!.evaluationState).toBe("NOT_EVALUATED");
    expect(report.suites[0]!.cases[0]!.trials[0]!.evaluationState).toBe("NOT_EVALUATED");
    expect(report.findings.some((f) => f.ruleId === "evalvcr/not-evaluated")).toBe(true);
    expect(report.summary.findingsBySeverity.error).toBe(1);

    const pretty = formatPretty(report, { color: false });
    expect(pretty).toContain("FAILED [NOT_EVALUATED]");
    expect(pretty).toContain("NOT_EVALUATED (0 scorers)");
    const md = toMarkdown(report);
    expect(md).toContain("| **Evaluation:** `NOT_EVALUATED`");

    await assertValidReport(report);
  });

  it("fails closed for empty data[], all-skipped cases, 0 suites, and mixed suites", async () => {
    const dir = makeTempDir();

    const emptySuite = defineEval("empty-data", {
      data: [],
      task: (input) => input,
      scorers: [createScorer({ name: "s", scorer: () => 1 })],
    });
    const emptyReport = await runEvals({
      suites: [emptySuite],
      cassetteDir: dir,
      noPersist: true,
      profile: "strict",
      failOn: "off",
    });
    expect(emptyReport.status).toBe("failed");
    expect(emptyReport.exitCode).toBe(1);
    expect(emptyReport.evaluationState).toBe("NOT_EVALUATED");
    expect(emptyReport.summary.averageScore).toBe(0);
    expect(emptyReport.suites[0]!.evaluationState).toBe("NOT_EVALUATED");
    expect(emptyReport.findings.some((f) => f.ruleId === "evalvcr/not-evaluated")).toBe(true);

    const skippedCasesSuite = defineEval("all-skipped", {
      data: [{ input: "a", name: "s1", skip: true }],
      task: (input) => input,
      scorers: [createScorer({ name: "s", scorer: () => 1 })],
    });
    const skippedReport = await runEvals({
      suites: [skippedCasesSuite],
      cassetteDir: dir,
      noPersist: true,
      profile: "strict",
    });
    expect(skippedReport.status).toBe("failed");
    expect(skippedReport.exitCode).toBe(1);
    expect(skippedReport.evaluationState).toBe("NOT_EVALUATED");

    const zeroSuitesReport = await runEvals({
      suites: [],
      cassetteDir: dir,
      noPersist: true,
      profile: "strict",
      failOn: "off",
    });
    expect(zeroSuitesReport.status).toBe("failed");
    expect(zeroSuitesReport.exitCode).toBe(1);
    expect(zeroSuitesReport.evaluationState).toBe("NOT_EVALUATED");
    expect(zeroSuitesReport.summary.averageScore).toBe(0);
    expect(zeroSuitesReport.findings.some((f) => f.ruleId === "evalvcr/not-evaluated")).toBe(true);
    expect(zeroSuitesReport.summary.findingsCount).toBe(1);

    const okSuite = defineEval("ok-suite", {
      data: [{ input: "ok", name: "c1" }],
      task: (input) => input,
      scorers: [createScorer({ name: "s", scorer: () => 1 })],
    });
    const mixedReport = await runEvals({
      suites: [okSuite, emptySuite],
      cassetteDir: dir,
      noPersist: true,
      profile: "strict",
      failOn: "off",
    });
    expect(mixedReport.status).toBe("failed");
    expect(mixedReport.exitCode).toBe(1);
    expect(mixedReport.evaluationState).toBeUndefined();
    expect(mixedReport.notEvaluatedReason).toContain("NOT_EVALUATED");
    expect(mixedReport.suites[0]!.passed).toBe(true);
    expect(mixedReport.suites[1]!.passed).toBe(false);
    expect(mixedReport.suites[1]!.evaluationState).toBe("NOT_EVALUATED");
  });

  it("supports allowEmpty override, keeps standard default compatibility, and rejects invalid profiles", async () => {
    const dir = makeTempDir();
    const noScorers = defineEval("no-scorers", {
      data: [{ input: "hello", name: "c1" }],
      task: (input) => input,
    });

    // Standard default remains backwards compatible
    const standardReport = await runEvals({
      suites: [noScorers],
      cassetteDir: dir,
      noPersist: true,
    });
    expect(standardReport.status).toBe("passed");
    expect(standardReport.exitCode).toBe(0);
    expect(standardReport.profile).toBeUndefined();
    expect(standardReport.evaluationState).toBe("NOT_EVALUATED");
    expect(standardReport.summary.averageScore).toBe(1);

    // allowEmpty: true overrides strict profile
    const allowEmptyReport = await runEvals({
      suites: [noScorers],
      cassetteDir: dir,
      noPersist: true,
      profile: "strict",
      allowEmpty: true,
    });
    expect(allowEmptyReport.status).toBe("passed");
    expect(allowEmptyReport.exitCode).toBe(0);
    expect(allowEmptyReport.evaluationState).toBe("NOT_EVALUATED");
    expect(allowEmptyReport.notEvaluatedReason).toBeUndefined();

    // allowEmpty: false opts standard profile into empty checks with policy-accurate diagnostics
    const denyEmptyReport = await runEvals({
      suites: [noScorers],
      cassetteDir: dir,
      noPersist: true,
      profile: "standard",
      allowEmpty: false,
    });
    expect(denyEmptyReport.status).toBe("failed");
    expect(denyEmptyReport.exitCode).toBe(1);
    expect(denyEmptyReport.notEvaluatedReason).toContain("allowEmpty=false");
    expect(denyEmptyReport.notEvaluatedReason).not.toContain("strict profile");
    expect(denyEmptyReport.findings[0]?.message).toContain("allowEmpty=false");
    expect(denyEmptyReport.findings[0]?.message).not.toContain("strict profile");
    expect(denyEmptyReport.findings[0]?.remediation).toContain("allowEmpty: true");
    expect(denyEmptyReport.findings[0]?.remediation).not.toContain("--profile standard");

    const denyEmptyDataSuite = defineEval("std-empty-data", {
      data: [],
      task: (input) => input,
      scorers: [createScorer({ name: "s", scorer: () => 1 })],
    });
    const denyEmptyDataReport = await runEvals({
      suites: [denyEmptyDataSuite],
      cassetteDir: dir,
      noPersist: true,
      profile: "standard",
      allowEmpty: false,
    });
    expect(denyEmptyDataReport.notEvaluatedReason).toContain("allowEmpty=false");
    expect(denyEmptyDataReport.notEvaluatedReason).not.toContain("strict profile");
    expect(denyEmptyDataReport.findings[0]?.message).toContain("allowEmpty=false");
    expect(denyEmptyDataReport.findings[0]?.remediation).toContain("allowEmpty: true");

    const denyZeroSuitesReport = await runEvals({
      suites: [],
      cassetteDir: dir,
      noPersist: true,
      profile: "standard",
      allowEmpty: false,
    });
    expect(denyZeroSuitesReport.notEvaluatedReason).toContain("allowEmpty=false");
    expect(denyZeroSuitesReport.notEvaluatedReason).not.toContain("strict profile");
    expect(denyZeroSuitesReport.findings[0]?.message).toContain("allowEmpty=false");
    expect(denyZeroSuitesReport.findings[0]?.remediation).toContain("allowEmpty: true");

    const okSuite = defineEval("std-ok", {
      data: [{ input: "ok", name: "c1" }],
      task: (input) => input,
      scorers: [createScorer({ name: "s", scorer: () => 1 })],
    });
    const denyMixedReport = await runEvals({
      suites: [okSuite, denyEmptyDataSuite],
      cassetteDir: dir,
      noPersist: true,
      profile: "standard",
      allowEmpty: false,
    });
    expect(denyMixedReport.status).toBe("failed");
    expect(denyMixedReport.notEvaluatedReason).toContain("allowEmpty=false");
    expect(denyMixedReport.notEvaluatedReason).not.toContain("strict profile");

    // Invalid profile throws EvalVCRInputError
    await expect(
      runEvals({
        suites: [],
        cassetteDir: dir,
        noPersist: true,
        profile: "bogus" as "standard",
      })
    ).rejects.toThrow(EvalVCRInputError);
  });

  it("supports --profile strict, --require-all-scorers, and rejects invalid --profile via runCli", async () => {
    const dir = makeTempDir();
    const emptyScorerFile = join(dir, "empty.eval.mjs");
    writeFileSync(
      emptyScorerFile,
      [
        `import { defineEval } from ${JSON.stringify(coreDistFromTestUrl)};`,
        `defineEval("cli-no-scorers", {`,
        `  data: [{ input: "hi", name: "c1" }],`,
        `  task: (input) => input,`,
        `});`,
      ].join("\n"),
      "utf8"
    );

    const softFailFile = join(dir, "soft.eval.mjs");
    writeFileSync(
      softFailFile,
      [
        `import { defineEval, createScorer } from ${JSON.stringify(coreDistFromTestUrl)};`,
        `defineEval("cli-soft", {`,
        `  data: [{ input: "hi", name: "c1" }],`,
        `  task: (input) => input,`,
        `  scorers: [createScorer({ name: "softHighFail", scorer: () => ({ score: 0.9, passed: false }) })],`,
        `});`,
      ].join("\n"),
      "utf8"
    );

    let out = "";
    let err = "";
    vi.spyOn(process.stdout, "write").mockImplementation((chunk) => {
      out += String(chunk);
      return true;
    });
    vi.spyOn(process.stderr, "write").mockImplementation((chunk) => {
      err += String(chunk);
      return true;
    });

    // --profile strict --fail-on off --format json
    const strictCode = await runCli([
      "run",
      emptyScorerFile,
      "--profile",
      "strict",
      "--fail-on",
      "off",
      "--format",
      "json",
      "--cassette-dir",
      join(dir, "cassettes"),
      "--no-persist",
    ]);
    expect(strictCode).toBe(1);
    const parsed = JSON.parse(out) as ReportV1;
    expect(parsed.profile).toBe("strict");
    expect(parsed.evaluationState).toBe("NOT_EVALUATED");
    await assertValidReport(parsed);

    // --profile strict --format markdown
    out = "";
    const mdCode = await runCli([
      "run",
      emptyScorerFile,
      "--profile",
      "strict",
      "--format",
      "markdown",
      "--cassette-dir",
      join(dir, "cassettes"),
      "--no-persist",
    ]);
    expect(mdCode).toBe(1);
    expect(out).toContain("| **Evaluation:** `NOT_EVALUATED`");

    // --require-all-scorers on softHighFail
    out = "";
    const reqCode = await runCli([
      "run",
      softFailFile,
      "--require-all-scorers",
      "--format",
      "pretty",
      "--cassette-dir",
      join(dir, "cassettes"),
      "--no-persist",
    ]);
    expect(reqCode).toBe(1);
    expect(out).toContain("[REQUIRED GATE FAILED]");

    // Invalid --profile exits 2
    out = "";
    err = "";
    const badCode = await runCli(["run", emptyScorerFile, "--profile", "bogus"]);
    expect(badCode).toBe(2);
    expect(err).toContain('Invalid --profile "bogus"');

    expect(reportSchema.properties?.status.enum).toEqual([
      "passed",
      "failed",
      "error",
    ]);
  });
});
