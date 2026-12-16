// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/runner-comprehensive.test.ts
// language: TypeScript | runtime: Vitest | comprehensive behavioral tests for runner.ts

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  clearRegisteredSuites,
  defineEval,
  EvalVCRInputError,
  resolveEvalFiles,
  runEvals,
  startEvalWatch,
} from "../src/runner.js";
import { createScorer } from "../src/scorer-utils.js";
import type { InteractionKind, ReportV1 } from "../src/types.js";

const tempDirs: string[] = [];
const coreDistUrl = new URL("../dist/index.js", import.meta.url).href;

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-runner-comp-"));
  tempDirs.push(dir);
  return dir;
}

beforeEach(() => {
  clearRegisteredSuites();
});

afterEach(() => {
  clearRegisteredSuites();
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe("runner discovery, cwd fallback, and TypeScript syntax errors", () => {
  it("discovers *.eval(s).{ts,mts,js,mjs} recursively while skipping ignored directories", async () => {
    const dir = makeTempDir();
    mkdirSync(join(dir, "nested"), { recursive: true });
    mkdirSync(join(dir, "node_modules"), { recursive: true });
    mkdirSync(join(dir, "dist"), { recursive: true });
    mkdirSync(join(dir, ".git"), { recursive: true });
    mkdirSync(join(dir, ".evalvcr"), { recursive: true });

    writeFileSync(join(dir, "b.eval.mjs"), "", "utf8");
    writeFileSync(join(dir, "a.evals.ts"), "", "utf8");
    writeFileSync(join(dir, "nested", "c.eval.js"), "", "utf8");
    writeFileSync(join(dir, "helper.ts"), "", "utf8");
    writeFileSync(join(dir, "README.md"), "", "utf8");
    writeFileSync(join(dir, "node_modules", "ignored.eval.mjs"), "", "utf8");
    writeFileSync(join(dir, "dist", "ignored.eval.mjs"), "", "utf8");
    writeFileSync(join(dir, ".git", "ignored.eval.mjs"), "", "utf8");
    writeFileSync(join(dir, ".evalvcr", "ignored.eval.mjs"), "", "utf8");

    const discovered = resolveEvalFiles([dir, join(dir, "b.eval.mjs")]);
    expect(discovered).toEqual([
      join(dir, "a.evals.ts"),
      join(dir, "b.eval.mjs"),
      join(dir, "nested", "c.eval.js"),
    ]);

    const emptyDir = makeTempDir();
    await expect(runEvals({ paths: [emptyDir], noPersist: true })).rejects.toThrow(
      EvalVCRInputError
    );
  });

  it("auto-discovers eval files from current working directory or throws EvalVCRInputError when empty", async () => {
    const origCwd = process.cwd();
    const emptyDir = makeTempDir();
    const populatedDir = makeTempDir();
    writeFileSync(
      join(populatedDir, "auto.eval.mjs"),
      `import { defineEval } from ${JSON.stringify(coreDistUrl)};
defineEval("cwd-auto-suite", {
  data: [{ name: "c1", input: "ok" }],
  task: (x) => x,
});
`,
      "utf8"
    );

    try {
      process.chdir(emptyDir);
      clearRegisteredSuites();
      await expect(runEvals({ noPersist: true })).rejects.toThrow(
        "No *.eval.{ts,mts,js,mjs} files found in current directory."
      );

      process.chdir(populatedDir);
      clearRegisteredSuites();
      const report = await runEvals({
        cassetteDir: join(populatedDir, "cassettes"),
        noPersist: true,
      });
      expect(report.status).toBe("passed");
      expect(report.suites[0]?.name).toBe("cwd-auto-suite");
    } finally {
      process.chdir(origCwd);
    }
  });

  it("surfaces a clean EvalVCRInputError when a .ts eval file fails with unsupported TS syntax or unknown extension", async () => {
    const dir = makeTempDir();
    const unsupportedTsFile = join(dir, "unsupported-syntax.eval.ts");
    writeFileSync(
      unsupportedTsFile,
      `const err = Object.assign(new Error("Unsupported TypeScript syntax"), {
  code: "ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX",
});
throw err;
`,
      "utf8"
    );

    await expect(
      runEvals({ paths: [unsupportedTsFile], cassetteDir: dir, noPersist: true })
    ).rejects.toThrow(EvalVCRInputError);

    const genericThrowFile = join(dir, "generic-throw.eval.mjs");
    writeFileSync(
      genericThrowFile,
      `throw new Error("eval module init failure");\n`,
      "utf8"
    );
    await expect(
      runEvals({ paths: [genericThrowFile], cassetteDir: dir, noPersist: true })
    ).rejects.toThrow("eval module init failure");
  });
});

describe("runner VCRController, failOn, filtering, abort signals, drift, and env metadata", () => {
  it("exposes VCRController getters/methods, tracks partial usage, and records llm/tool/mcp error spans", async () => {
    const dir = makeTempDir();
    let observedName = "";
    let observedMode = "";
    let observedPath = "";

    const suite = defineEval("vcr-controller-suite", {
      data: [{ name: "multi-kind", input: "go" }],
      task: async (_input, ctx) => {
        observedName = ctx.vcr.name;
        observedMode = ctx.vcr.mode;
        observedPath = ctx.vcr.cassettePath;

        // llm.chat with partial usage (only totalTokens)
        await ctx.vcr.interact({
          kind: "llm.chat",
          provider: "openai",
          request: {
            method: "POST",
            target: "/v1/chat/completions",
            sdk: { adapter: "openai", model: "gpt-4o-mini" },
          },
          execute: async () => ({
            response: { status: 200, sdk: { text: "ok", finishReason: "stop" } },
            usage: { totalTokens: 15 },
          }),
        });

        // tool.* kind to exercise spanKindForInteraction("tool.") and empty usage object
        await ctx.vcr.interact({
          kind: "tool.exec" as unknown as InteractionKind,
          provider: "local-tool",
          request: { target: "tool://calc" },
          execute: () => ({
            response: { error: { name: "ToolErr", message: "failed" } },
            usage: {},
          }),
        });

        // mcp.stdio tools/call with non-string params.name and mcp error response
        await ctx.vcr.interact({
          kind: "mcp.stdio",
          provider: "mcp-err",
          request: {
            target: "tools/call:bad",
            mcp: {
              jsonrpc: "2.0",
              id: 1,
              method: "tools/call",
              transport: "stdio",
              params: { name: 999, arguments: { a: 1 } },
            },
          },
          execute: () => ({
            response: {
              mcp: {
                jsonrpc: "2.0",
                id: 1,
                error: { code: -32000, message: "boom" },
              },
            },
          }),
        });

        await ctx.vcr.save();
        ctx.vcr.verifyComplete();
        await ctx.vcr.close();
        return "done";
      },
    });

    const report = await runEvals({
      suites: [suite],
      mode: "record",
      modeExplicit: true,
      cassetteDir: dir,
      cassetteDirExplicit: true,
      noPersist: true,
    });

    expect(report.status).toBe("passed");
    expect(observedName).toBe("vcr-controller-suite--multi-kind");
    expect(observedMode).toBe("record");
    expect(observedPath).toContain("vcr-controller-suite--multi-kind");
    expect(report.summary.totalTokens).toBe(15);

    const traces = report.suites[0]?.cases[0]?.trials[0]?.traces ?? [];
    expect(traces.map((t) => t.kind)).toEqual(["llm", "tool", "mcp"]);
    expect(traces.map((t) => t.status)).toEqual(["ok", "error", "error"]);
  });

  it("enforces failOn='error' accurately for warning-only vs error findings and preserves finding fields", async () => {
    const dir = makeTempDir();

    const warnOnlySuite = defineEval("warn-only-suite", {
      data: [{ name: "w1", input: "hi" }],
      task: () => "hi",
      scorers: [
        createScorer("warn-check", () => ({
          score: 1,
          passed: true,
          findings: [
            {
              ruleId: "evalvcr/soft-warning",
              severity: "warning",
              message: "Soft warning only",
              file: "custom.eval.ts",
              suite: "Custom Suite",
              caseName: "custom-case",
              remediation: "Review later",
            },
            {
              ruleId: "evalvcr/info-note",
              severity: "info",
              message: "Informational",
              remediation: "No action needed",
            },
          ],
        })),
      ],
    });

    const passWithWarn = await runEvals({
      suites: [warnOnlySuite],
      failOn: "error",
      cassetteDir: dir,
      noPersist: true,
    });
    expect(passWithWarn.status).toBe("passed");
    expect(passWithWarn.exitCode).toBe(0);
    expect(passWithWarn.findings[0]?.file).toBe("custom.eval.ts");
    expect(passWithWarn.findings[0]?.evidence).toBeUndefined();

    const errFindingSuite = defineEval("err-finding-suite", {
      data: [{ name: "e1", input: "hi" }],
      task: () => "hi",
      scorers: [
        createScorer("err-check", () => ({
          score: 1,
          passed: true,
          findings: [
            {
              ruleId: "evalvcr/hard-error",
              severity: "error",
              message: "Secret exposed",
              remediation: "Scrub immediately",
            },
          ],
        })),
      ],
    });

    const failWithErr = await runEvals({
      suites: [errFindingSuite],
      failOn: "error",
      cassetteDir: dir,
      noPersist: true,
    });
    expect(failWithErr.status).toBe("failed");
    expect(failWithErr.exitCode).toBe(1);
    expect(failWithErr.summary.findingsBySeverity.error).toBe(1);
  });

  it("supports case-level .only, case-name filtering with unnamed cases, empty suites, and columns without expected", async () => {
    const dir = makeTempDir();

    const caseOnlySuite = defineEval("case-only-suite", {
      data: [
        { input: "unnamed-skipped" },
        { name: "picked-only", input: "yes", only: true },
        { name: "not-picked", input: "no" },
      ],
      task: (x) => x,
      columns: ({ input, output }) => [{ label: "io", value: `${input}->${output}` }],
    });

    const onlyReport = await runEvals({
      suites: [caseOnlySuite],
      cassetteDir: dir,
      noPersist: true,
    });
    expect(onlyReport.suites[0]?.cases.map((c) => c.name)).toEqual(["picked-only"]);
    expect(onlyReport.suites[0]?.cases[0]?.columns).toEqual([
      { label: "io", value: "yes->yes" },
    ]);

    // Filter matching a case name when suite name does not match (and skipping unnamed case cleanly)
    const filterSuite = defineEval("alpha-suite", {
      data: [
        { input: "unnamed" },
        { name: "needle-case", input: "hit" },
        { name: "other-case", input: "miss" },
      ],
      task: (x) => x,
    });
    const filtered = await runEvals({
      suites: [filterSuite],
      filter: "needle",
      cassetteDir: dir,
      noPersist: true,
    });
    expect(filtered.status).toBe("passed");
    expect(filtered.suites[0]?.cases.map((c) => c.name)).toEqual(["needle-case"]);

    // Suite with empty data array -> suiteAverageScore = 1.0, passed = true
    const emptySuite = defineEval("empty-data-suite", {
      data: [],
      task: (x) => x,
    });
    const emptyReport = await runEvals({
      suites: [emptySuite],
      cassetteDir: dir,
      noPersist: true,
    });
    expect(emptyReport.status).toBe("passed");
    expect(emptyReport.suites[0]?.averageScore).toBe(1);
    expect(emptyReport.suites[0]?.cases).toEqual([]);
  });

  it("propagates mid-run AbortSignal, handles non-Error throws, captures CassetteDriftError, and reads git env vars", async () => {
    const dir = makeTempDir();

    // Mid-run AbortSignal triggers onAbort listener
    const ac = new AbortController();
    let abortedMidRun = false;
    const abortSuite = defineEval("mid-abort-suite", {
      data: [{ name: "wait", input: 1 }],
      task: async (_inp, ctx) => {
        setTimeout(() => ac.abort("stop-now"), 10);
        await new Promise<void>((resolve) => {
          ctx.signal?.addEventListener(
            "abort",
            () => {
              abortedMidRun = true;
              resolve();
            },
            { once: true }
          );
        });
        return "aborted";
      },
    });
    const abortReport = await runEvals({
      suites: [abortSuite],
      signal: ac.signal,
      cassetteDir: dir,
      noPersist: true,
    });
    expect(abortedMidRun).toBe(true);
    expect(abortReport.status).toBe("passed");

    // Non-Error string thrown by task & non-Error string thrown by scorer
    const stringTaskSuite = defineEval("string-throw-task", {
      data: [{ name: "t1", input: "x" }],
      task: () => {
        throw "raw-task-error";
      },
    });
    const stringTaskReport = await runEvals({
      suites: [stringTaskSuite],
      cassetteDir: dir,
      noPersist: true,
    });
    expect(stringTaskReport.status).toBe("error");
    expect(stringTaskReport.suites[0]?.cases[0]?.trials[0]?.error).toBe("raw-task-error");

    const stringScorerSuite = defineEval("string-throw-scorer", {
      data: [{ name: "s1", input: "x" }],
      task: () => "ok",
      scorers: [
        createScorer("str-boom", () => {
          throw "raw-scorer-error";
        }),
      ],
    });
    const stringScorerReport = await runEvals({
      suites: [stringScorerSuite],
      cassetteDir: dir,
      noPersist: true,
    });
    expect(stringScorerReport.status).toBe("error");
    expect(stringScorerReport.suites[0]?.cases[0]?.trials[0]?.error).toBe(
      "raw-scorer-error"
    );

    // Record a cassette then trigger CassetteDriftError in strict mode
    const driftCassetteDir = makeTempDir();
    let payloadVersion = "v1";
    const driftSuite = defineEval("drift-capture-suite", {
      data: [{ name: "req-1", input: "hi" }],
      task: async (_inp, ctx) => {
        await ctx.vcr.interact({
          kind: "http.fetch",
          provider: "api",
          request: {
            method: "POST",
            target: "https://api.example.test/v1/echo",
            body: { version: payloadVersion },
          },
          execute: () => ({ response: { status: 200, body: { ok: true } } }),
        });
        return "ok";
      },
    });
    const recorded = await runEvals({
      suites: [driftSuite],
      mode: "record",
      cassetteDir: driftCassetteDir,
      noPersist: true,
    });
    expect(recorded.status).toBe("passed");

    payloadVersion = "v2";
    const drifted = await runEvals({
      suites: [driftSuite],
      mode: "strict",
      cassetteDir: driftCassetteDir,
      noPersist: true,
    });
    expect(drifted.status).toBe("failed");
    expect(drifted.exitCode).toBe(1);
    const driftInfo = drifted.suites[0]?.cases[0]?.trials[0]?.drift;
    expect(driftInfo?.cassette).toBe("drift-capture-suite--req-1");
    expect(driftInfo?.seq).toBe(0);
    expect(driftInfo?.firstDiffPath).toBe("body.version");

    // Environment variables for runtime.branch & runtime.gitSha
    const prevEvalBranch = process.env.EVALVCR_BRANCH;
    const prevHeadRef = process.env.GITHUB_HEAD_REF;
    const prevRefName = process.env.GITHUB_REF_NAME;
    const prevSha = process.env.GITHUB_SHA;
    try {
      delete process.env.EVALVCR_BRANCH;
      delete process.env.GITHUB_HEAD_REF;
      process.env.GITHUB_REF_NAME = "main-from-ref";
      process.env.GITHUB_SHA = "abcdef123456";

      const envSuite = defineEval("env-meta", {
        data: [{ input: 1 }],
        task: (x) => x,
      });
      const repRef = await runEvals({ suites: [envSuite], noPersist: true });
      expect(repRef.runtime.branch).toBe("main-from-ref");
      expect(repRef.runtime.gitSha).toBe("abcdef123456");

      process.env.GITHUB_HEAD_REF = "pr-head-branch";
      const repHead = await runEvals({ suites: [envSuite], noPersist: true });
      expect(repHead.runtime.branch).toBe("pr-head-branch");

      process.env.EVALVCR_BRANCH = "override-branch";
      const repOverride = await runEvals({ suites: [envSuite], noPersist: true });
      expect(repOverride.runtime.branch).toBe("override-branch");
    } finally {
      if (prevEvalBranch === undefined) delete process.env.EVALVCR_BRANCH;
      else process.env.EVALVCR_BRANCH = prevEvalBranch;
      if (prevHeadRef === undefined) delete process.env.GITHUB_HEAD_REF;
      else process.env.GITHUB_HEAD_REF = prevHeadRef;
      if (prevRefName === undefined) delete process.env.GITHUB_REF_NAME;
      else process.env.GITHUB_REF_NAME = prevRefName;
      if (prevSha === undefined) delete process.env.GITHUB_SHA;
      else process.env.GITHUB_SHA = prevSha;
    }
  });
});

describe("startEvalWatch file watching, debouncing, ignore filters, and pending reruns", () => {
  it("closes immediately when given a pre-aborted AbortSignal", async () => {
    const dir = makeTempDir();
    const ac = new AbortController();
    ac.abort();
    const reports: ReportV1[] = [];

    const handle = startEvalWatch({
      paths: [dir],
      noPersist: true,
      signal: ac.signal,
      onReport: (r) => {
        reports.push(r);
      },
    });
    await handle.done;
    expect(reports).toEqual([]);
  });

  it("watches a directory, ignores .evalvcr/cassettes writes, debounces real edits, and queues concurrent pending runs", async () => {
    const dir = makeTempDir();
    const evalFile = join(dir, "live.eval.mjs");
    const ignoredCassettesDir = join(dir, "cassettes");
    const ignoredEvalvcrDir = join(dir, ".evalvcr");
    mkdirSync(ignoredCassettesDir, { recursive: true });
    mkdirSync(ignoredEvalvcrDir, { recursive: true });

    let resolveTaskStarted!: () => void;
    const taskStarted = new Promise<void>((r) => {
      resolveTaskStarted = r;
    });
    const hookKey = "__evalvcrWatchTestStarted";
    (globalThis as Record<string, unknown>)[hookKey] = () => {
      resolveTaskStarted();
    };

    const writeEval = (label: string, delayMs = 0, notifyStart = false) => {
      writeFileSync(
        evalFile,
        `import { defineEval } from ${JSON.stringify(coreDistUrl)};
defineEval(${JSON.stringify(label)}, {
  data: [{ name: "c1", input: ${JSON.stringify(label)} }],
  task: async (inp) => {
    if (${notifyStart} && typeof globalThis[${JSON.stringify(hookKey)}] === "function") {
      globalThis[${JSON.stringify(hookKey)}]();
    }
    if (${delayMs} > 0) await new Promise((r) => setTimeout(r, ${delayMs}));
    return inp;
  },
});
`,
        "utf8"
      );
    };

    writeEval("run-1", 120, true);

    const seenSuites: string[] = [];
    const errors: unknown[] = [];
    let resolveFirst!: () => void;
    let resolveSecond!: () => void;
    const firstDone = new Promise<void>((r) => {
      resolveFirst = r;
    });
    const secondDone = new Promise<void>((r) => {
      resolveSecond = r;
    });

    const handle = startEvalWatch({
      paths: [dir],
      cassetteDir: ignoredCassettesDir,
      debounceMs: 25,
      noPersist: true,
      onReport: (rep) => {
        seenSuites.push(rep.suites[0]?.name ?? "none");
        if (seenSuites.length === 1) {
          resolveFirst();
        } else if (seenSuites.length >= 2) {
          resolveSecond();
        }
      },
      onError: (err) => {
        errors.push(err);
      },
    });

    try {
      // Wait until run-1 has finished importing live.eval.mjs and is actively running its 120ms task
      await taskStarted;
      writeFileSync(join(ignoredCassettesDir, "ignored.json"), "{}", "utf8");
      writeFileSync(join(ignoredEvalvcrDir, "ignored.txt"), "x", "utf8");

      // Double edit resets debounce timer and lands while initial run is still running -> pending = true
      writeEval("run-2", 0);
      await new Promise((r) => setTimeout(r, 10));
      writeEval("run-2-final", 0);

      await firstDone;
      await Promise.race([
        secondDone,
        new Promise<never>((_, reject) =>
          setTimeout(() => reject(new Error("watch rerun timeout")), 5000)
        ),
      ]);

      expect(errors).toEqual([]);
      expect(seenSuites[0]).toBe("run-1");
      expect(seenSuites.length).toBeGreaterThanOrEqual(2);

      // Trigger one more edit and immediately close while debounce timer is pending to exercise timer cleanup in close()
      writeEval("run-3-cancelled", 0);
      await new Promise((r) => setTimeout(r, 5));
      handle.close();
      await handle.done;
    } finally {
      delete (globalThis as Record<string, unknown>)[hookKey];
      handle.close();
      await handle.done;
    }
  }, 15_000);

  it("invokes onError when a watched directory has no eval files", async () => {
    const emptyDir = makeTempDir();
    const errors: unknown[] = [];
    let resolveErr!: () => void;
    const errPromise = new Promise<void>((r) => {
      resolveErr = r;
    });

    const handle = startEvalWatch({
      paths: [emptyDir],
      debounceMs: 20,
      noPersist: true,
      onReport: () => {},
      onError: (err) => {
        errors.push(err);
        handle.close();
        resolveErr();
      },
    });

    await errPromise;
    await handle.done;
    expect(errors).toHaveLength(1);
    expect(errors[0]).toBeInstanceOf(EvalVCRInputError);
  });
});
