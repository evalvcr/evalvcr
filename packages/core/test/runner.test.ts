// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/runner.test.ts
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  evalite,
  createScorer as compatCreateScorer,
  reportTrace as compatReportTrace,
} from "../src/evalite-compat.js";
import {
  clearRegisteredSuites,
  defineEval,
  getRegisteredSuites,
  reportTrace,
  runEvals,
  startEvalWatch,
} from "../src/runner.js";
import { createScorer } from "../src/scorer-utils.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-runner-test-"));
  tempDirs.push(dir);
  return dir;
}

beforeEach(() => {
  clearRegisteredSuites();
});

afterEach(() => {
  clearRegisteredSuites();
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("runner & evalite-compat", () => {
  it("runs defineEval with trialCount, columns, reportTrace, and 0-scorer 1.0 rule", async () => {
    const cassetteDir = makeTempDir();
    let trialsObserved = 0;

    defineEval("basic-math", {
      data: [{ name: "double", input: 5, expected: 10 }],
      trialCount: 2,
      scoreThreshold: 0.8,
      task: async (input) => {
        trialsObserved += 1;
        reportTrace({
          name: "compute",
          kind: "custom",
          startMs: 0,
          durationMs: 1,
          status: "ok",
          attributes: { input },
        });
        return input * 2;
      },
      scorers: [
        createScorer("exact", ({ output, expected }) =>
          output === expected ? 1 : 0
        ),
      ],
      columns: ({ input, output }) => [
        { label: "in", value: input },
        { label: "out", value: output },
      ],
    });

    defineEval("empty-scorers", {
      data: [{ input: "ok" }],
      task: async (input) => input,
    });

    expect(getRegisteredSuites()).toHaveLength(2);
    const report = await runEvals({ cassetteDir, mode: "replay" });
    expect(trialsObserved).toBe(2);
    expect(report.status).toBe("passed");
    expect(report.exitCode).toBe(0);
    expect(report.suites[0].cases[0].trials).toHaveLength(2);
    expect(report.suites[0].cases[0].trials[0].traces).toHaveLength(1);
    expect(report.suites[0].cases[0].columns).toEqual([
      { label: "in", value: 5 },
      { label: "out", value: 10 },
    ]);
    expect(report.suites[1].averageScore).toBe(1.0);
  });

  it("supports .only, .skip, .each, and error/failed statuses", async () => {
    const cassetteDir = makeTempDir();

    defineEval.skip("skipped-suite", {
      data: [{ input: "x" }],
      task: () => "x",
    });

    defineEval.each([
      { name: "row-1", input: "hello", expected: "HELLO" },
      { name: "row-2", input: "world", expected: "WORLD" },
    ])("upper-each", {
      only: true,
      task: (input) => input.toUpperCase(),
      scorers: [
        createScorer("eq", ({ output, expected }) => (output === expected ? 1 : 0)),
      ],
    });

    defineEval("ignored-because-only", {
      data: [{ input: 1 }],
      task: () => {
        throw new Error("should not run");
      },
    });

    const report = await runEvals({ cassetteDir, mode: "replay" });
    expect(report.suites).toHaveLength(1);
    expect(report.suites[0].name).toBe("upper-each");
    expect(report.suites[0].cases).toHaveLength(2);
    expect(report.status).toBe("passed");

    clearRegisteredSuites();
    defineEval("throwing-suite", {
      data: [{ input: "boom" }],
      task: () => {
        throw new Error("unexpected boom");
      },
    });
    const errReport = await runEvals({ cassetteDir, mode: "replay" });
    expect(errReport.status).toBe("error");
    expect(errReport.exitCode).toBe(1);
    expect(errReport.suites[0].cases[0].trials[0].score).toBe(0);
    expect(errReport.suites[0].cases[0].trials[0].error).toContain("unexpected boom");
  });

  it("supports evalite-compat drop-in and dynamic file loading with cache busting", async () => {
    const dir = makeTempDir();
    const cassetteDir = join(dir, "cassettes");

    evalite.each([{ input: "ping", expected: "pong" }])("compat-suite", {
      task: async () => {
        compatReportTrace({
          name: "compat-span",
          kind: "eval",
          startMs: 0,
          durationMs: 2,
          status: "ok",
        });
        return "pong";
      },
      scorers: [
        compatCreateScorer({
          name: "match",
          scorer: ({ output, expected }) => (output === expected ? 1 : 0),
        }),
      ],
    });

    const compatReport = await runEvals({ cassetteDir, mode: "replay" });
    expect(compatReport.status).toBe("passed");
    expect(compatReport.suites[0].cases[0].trials[0].traces[0].name).toBe(
      "compat-span"
    );

    // Dynamic .mjs file loading
    const evalFile = join(dir, "sample.eval.mjs");
    const coreUrl = new URL("../dist/index.js", import.meta.url).href;
    writeFileSync(
      evalFile,
      `import { defineEval, createScorer } from ${JSON.stringify(coreUrl)};
defineEval("dynamic-file-suite", {
  data: [{ input: "abc", expected: "ABC" }],
  task: async (inp) => inp.toUpperCase(),
  scorers: [createScorer("upper", ({ output, expected }) => (output === expected ? 1 : 0))]
});
`,
      "utf8"
    );

    const fileReport = await runEvals({
      paths: [evalFile],
      cassetteDir,
      mode: "replay",
    });
    expect(fileReport.status).toBe("passed");
    expect(fileReport.suites[0].name).toBe("dynamic-file-suite");

    // Dynamic .ts loading + watch mode AbortSignal cleanup
    const tsEvalFile = join(dir, "sample-ts.eval.ts");
    writeFileSync(
      tsEvalFile,
      `import { defineEval } from ${JSON.stringify(coreUrl)};
defineEval("ts-watch-suite", {
  data: [{ input: "ok" }],
  task: async (inp: string) => inp,
});
`,
      "utf8"
    );

    const ac = new AbortController();
    const reports: string[] = [];
    const watchHandle = startEvalWatch({
      paths: [tsEvalFile],
      cassetteDir,
      mode: "replay",
      signal: ac.signal,
      onReport(rep) {
        reports.push(rep.status);
        ac.abort();
      },
    });
    await watchHandle.done;
    expect(reports).toEqual(["passed"]);
  });

  it("reports status 'failed' on strict cassette miss/drift during eval", async () => {
    const cassetteDir = makeTempDir();
    defineEval("strict-miss-suite", {
      data: [{ input: "hello" }],
      mode: "strict",
      task: async (_inp, ctx) => {
        await ctx.vcr.interact({
          kind: "http.fetch",
          provider: "api",
          request: { method: "GET", target: "https://api.test/missing" },
          execute: () => ({ response: { status: 200 } }),
        });
        return "ok";
      },
    });

    const report = await runEvals({ cassetteDir, mode: "strict" });
    expect(report.status).toBe("failed");
    expect(report.exitCode).toBe(1);
    expect(report.suites[0].cases[0].trials[0].score).toBe(0);
  });
});
