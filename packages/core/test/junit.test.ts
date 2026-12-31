// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/junit.test.ts
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { formatReport, toJunit } from "../src/reporters/index.js";
import { defineEval, runEvals } from "../src/runner.js";
import type { ReportV1 } from "../src/types.js";

const here = dirname(fileURLToPath(import.meta.url));
const fixtureDir = resolve(here, "fixtures/junit");
const cliPath = resolve(here, "../dist/cli.js");
const coreDistUrl = new URL("../dist/index.js", import.meta.url).href;

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-junit-"));
  tempDirs.push(dir);
  return dir;
}

function runCliProc(args: string[]) {
  return spawnSync(process.execPath, [cliPath, ...args], { encoding: "utf8" });
}

function loadFixture(): { report: ReportV1; expected: string } {
  const report = JSON.parse(
    readFileSync(join(fixtureDir, "report.json"), "utf8")
  ) as ReportV1;
  // The fixture is shared with python/evalvcr/tests/test_junit.py.
  const expected = readFileSync(join(fixtureDir, "expected.xml"), "utf8").replace(
    /\r\n/g,
    "\n"
  );
  return { report, expected };
}

// Extreme numbers, wrong field types and CRLF text; shared with the Python suite.
function loadEdgeFixture(): { report: ReportV1; expected: string } {
  const report = JSON.parse(
    readFileSync(join(fixtureDir, "edge-report.json"), "utf8")
  ) as ReportV1;
  const expected = readFileSync(join(fixtureDir, "edge-expected.xml"), "utf8").replace(
    /\r\n/g,
    "\n"
  );
  return { report, expected };
}

function loadDriftFixture(): { report: ReportV1; expected: string } {
  const report = JSON.parse(
    readFileSync(join(fixtureDir, "drift-report.json"), "utf8")
  ) as ReportV1;
  const expected = readFileSync(join(fixtureDir, "drift-expected.xml"), "utf8").replace(
    /\r\n/g,
    "\n"
  );
  return { report, expected };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("junit reporter", () => {
  it("matches the shared fixture byte for byte", () => {
    const { report, expected } = loadFixture();
    expect(toJunit(report)).toBe(expected);
    expect(formatReport(report, "junit")).toBe(expected);
  });

  it("counts failed cases and error/warning findings as failures, info findings as passes", () => {
    const xml = loadFixture().expected;
    expect(xml).toContain('<testsuites name="evalvcr" tests="6" failures="4" errors="0"');
    expect(xml).toContain('<testsuite name="evalvcr.findings" tests="3" failures="2"');
    expect(xml).toContain("<system-out>Cost tracking disabled</system-out>");
    expect(xml).toContain('<testcase name="greets" classname="Smoke" time="1.000"/>');
  });

  it("escapes markup and drops characters XML 1.0 forbids", () => {
    const xml = loadFixture().expected;
    expect(xml).toContain('name="Agent &lt;Security&gt; &amp; &quot;Safety&quot;"');
    expect(xml).toContain('name="tool &apos;timeout&apos;"');
    expect(xml).not.toContain("\u0001");
    expect(xml).toContain("at &lt;tool&gt; &amp; done");
  });

  it("rounds ties half-up instead of relying on toFixed", () => {
    const xml = loadFixture().expected;
    // 62.5 ms -> 0.063 s, 0.03125 -> 0.0313
    expect(xml).toContain('time="0.063"');
    expect(xml).toContain("Average score 0.0313 is below threshold 0.7000");
  });

  it("rounds binary-noisy ties up and names failed trials when the average passes", () => {
    const { report } = loadFixture();
    const smoke = structuredClone(report.suites[1]);
    smoke.cases[0] = {
      ...smoke.cases[0],
      averageScore: 0.8,
      passed: false,
      durationMs: 500.5,
      trials: [
        { ...smoke.cases[0].trials[0], trialIndex: 0, score: 0.6, passed: false,
          scores: [{ name: "exactMatch", score: 0.00015 }] },
        { ...smoke.cases[0].trials[0], trialIndex: 1, score: 1, passed: true },
      ],
    };
    const xml = toJunit({ ...report, suites: [smoke], findings: [] });
    // 500.5 / 1000 * 1000 = 500.49999999999994; 0.00015 * 1e4 = 1.4999999999999998
    expect(xml).toContain('<testcase name="greets" classname="Smoke" time="0.501">');
    expect(xml).toContain("exactMatch=0.0002");
    expect(xml).toContain('message="Failed trials below threshold 0.5000: trial 0 score=0.6000"');
    expect(xml).not.toContain("Average score 0.8000");
  });

  it("handles extreme numbers, wrong field types and CRLF like the Python reporter", () => {
    const { report, expected } = loadEdgeFixture();
    const xml = toJunit(report);
    expect(xml).toBe(expected);
    expect(xml).not.toMatch(/Infinity|NaN|e\+|\r/);
  });

  it("emits an empty, valid document for a report without suites or findings", () => {
    const { report } = loadFixture();
    const empty = { ...report, suites: [], findings: [], durationMs: 0 };
    expect(toJunit(empty)).toBe(
      '<?xml version="1.0" encoding="UTF-8"?>\n' +
        '<testsuites name="evalvcr" tests="0" failures="0" errors="0" time="0.000">\n' +
        "</testsuites>\n"
    );
  });

  it("matches the shared drift-properties fixture byte for byte", () => {
    const { report, expected } = loadDriftFixture();
    expect(toJunit(report)).toBe(expected);
  });

  it("captures trial.drift and emits structured JUnit <properties> on strict drift and replay miss", async () => {
    const dir = makeTempDir();
    const cassetteDir = join(dir, "cassettes");
    let step1City = "Tokyo";
    let callExtra = false;

    const suite = defineEval("junit-drift-e2e", {
      data: [{ name: "drift-case", input: "go" }],
      task: async (_inp, ctx) => {
        await ctx.vcr.interact({
          kind: "http.fetch",
          provider: "example.test",
          request: {
            method: "POST",
            target: "https://api.example.test/v1/step0",
            body: { step: 0 },
          },
          execute: () => ({ response: { status: 200, body: { ok: true } } }),
        });
        await ctx.vcr.interact({
          kind: "http.fetch",
          provider: "example.test",
          request: {
            method: "POST",
            target: "https://api.example.test/v1/step1",
            body: { city: step1City },
          },
          execute: () => ({ response: { status: 200, body: { ok: true } } }),
        });
        if (callExtra) {
          await ctx.vcr.interact({
            kind: "http.fetch",
            provider: "example.test",
            request: {
              method: "POST",
              target: "https://api.example.test/v1/extra",
              body: { extra: true },
            },
            execute: () => ({ response: { status: 200, body: { ok: true } } }),
          });
        }
        return "done";
      },
    });

    const recorded = await runEvals({
      suites: [suite],
      mode: "record",
      modeExplicit: true,
      cassetteDir,
      cassetteDirExplicit: true,
      noPersist: true,
    });
    expect(recorded.status).toBe("passed");

    step1City = "Osaka";
    const strictReport = await runEvals({
      suites: [suite],
      mode: "strict",
      modeExplicit: true,
      cassetteDir,
      cassetteDirExplicit: true,
      noPersist: true,
    });
    expect(strictReport.status).toBe("failed");
    const strictDrift = strictReport.suites[0]?.cases[0]?.trials[0]?.drift;
    expect(strictDrift).toEqual({
      cassette: "junit-drift-e2e--drift-case",
      seq: 1,
      firstDiffPath: "body.city",
    });
    const strictXml = toJunit(strictReport);
    expect(strictXml).toContain(
      '      <properties>\n' +
        '        <property name="evalvcr.cassette" value="junit-drift-e2e--drift-case"/>\n' +
        '        <property name="evalvcr.seq" value="1"/>\n' +
        '        <property name="evalvcr.firstDiffPath" value="body.city"/>\n' +
        "      </properties>\n" +
        '      <failure type="evalvcr.case"'
    );

    step1City = "Tokyo";
    callExtra = true;
    const missReport = await runEvals({
      suites: [suite],
      mode: "replay",
      modeExplicit: true,
      cassetteDir,
      cassetteDirExplicit: true,
      noPersist: true,
    });
    expect(missReport.status).toBe("failed");
    const missDrift = missReport.suites[0]?.cases[0]?.trials[0]?.drift;
    expect(missDrift?.cassette).toBe("junit-drift-e2e--drift-case");
    expect(missDrift?.seq).toBeUndefined();
    const missXml = toJunit(missReport);
    expect(missXml).toContain('<property name="evalvcr.cassette" value="junit-drift-e2e--drift-case"/>');
    expect(missXml).not.toContain('name="evalvcr.seq"');
  });
});

// Each case spawns the CLI; give it room on slow runners.
describe("junit cli", { timeout: 60_000 }, () => {
  it("exports a report with --format junit and --output", () => {
    const dir = makeTempDir();
    const out = join(dir, "junit.xml");
    const res = runCliProc([
      "export",
      join(fixtureDir, "report.json"),
      "--format",
      "junit",
      "--output",
      out,
    ]);
    expect(res.status).toBe(0);
    expect(readFileSync(out, "utf8")).toBe(loadFixture().expected);
  });

  it("exports the edge fixture byte for byte without crashing", () => {
    const dir = makeTempDir();
    const out = join(dir, "edge.xml");
    const res = runCliProc([
      "export",
      join(fixtureDir, "edge-report.json"),
      "--format",
      "junit",
      "--output",
      out,
    ]);
    expect(res.status).toBe(0);
    expect(readFileSync(out)).toEqual(Buffer.from(loadEdgeFixture().expected, "utf8"));
  });

  it("runs evals with --format junit and keeps exit codes 0 and 1", () => {
    const dir = makeTempDir();
    const writeEval = (name: string, expected: string) => {
      const file = join(dir, `${name}.eval.mjs`);
      writeFileSync(
        file,
        `import { defineEval, createScorer } from ${JSON.stringify(coreDistUrl)};
defineEval(${JSON.stringify(name)}, {
  data: [{ input: "hello", expected: ${JSON.stringify(expected)} }],
  task: async (inp) => inp.toUpperCase(),
  scorers: [createScorer("exact", ({ output, expected }) => (output === expected ? 1 : 0))]
});
`,
        "utf8"
      );
      return file;
    };
    const common = [
      "--format",
      "junit",
      "--cassette-dir",
      join(dir, "cassettes"),
      "--storage-dir",
      join(dir, "storage"),
      "--",
    ];

    const pass = runCliProc(["run", ...common, writeEval("junit-pass", "HELLO")]);
    expect(pass.status).toBe(0);
    expect(pass.stdout).toContain('<testsuite name="junit-pass" tests="1" failures="0"');

    const fail = runCliProc(["run", ...common, writeEval("junit-fail", "nope")]);
    expect(fail.status).toBe(1);
    expect(fail.stdout).toContain('<testsuite name="junit-fail" tests="1" failures="1"');
    expect(fail.stdout).toContain('<failure type="evalvcr.case"');
  });

  it("still rejects unknown formats with exit code 2", () => {
    const res = runCliProc(["export", join(fixtureDir, "report.json"), "--format", "xml"]);
    expect(res.status).toBe(2);
    expect(res.stderr).toContain("Expected sarif|markdown|json|junit");
  });
});
