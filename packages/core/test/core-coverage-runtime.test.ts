// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/core-coverage-runtime.test.ts
import { mkdirSync, mkdtempSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { evalite } from "../src/evalite-compat.js";
import {
  CassetteDriftError,
  EvalVCRInputError,
  JsonFileStorage,
  SqliteStorage,
  clearRegisteredSuites,
  createLocalStorage,
  defineEval,
  discoverVerifyTargets,
  formatVerifyPretty,
  getRegisteredSuites,
  migrateEvalite,
  reportTrace,
  resolveEvalFiles,
  runEvals,
  startEvalWatch,
  startServer,
  transformEvaliteSource,
  verifyArtifactFile,
  verifyArtifacts,
} from "../src/index.js";
import { resolve as resolveHook } from "../src/resolve-hook.js";
import { clampScore, createScorer, normalizeScore } from "../src/scorer-utils.js";
import type { ReportV1 } from "../src/types.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-cov-rt-"));
  tempDirs.push(dir);
  return dir;
}

function makeMinimalReport(runId: string, branch = "main"): ReportV1 {
  return {
    schemaVersion: "evalvcr.report.v1",
    runId,
    createdAt: new Date().toISOString(),
    durationMs: 12,
    mode: "strict",
    runtime: { language: "typescript", version: process.version, branch, gitSha: "abc1234" },
    threshold: 0.7,
    status: "passed",
    exitCode: 0,
    summary: {
      suitesTotal: 1,
      suitesPassed: 1,
      casesTotal: 1,
      casesPassed: 1,
      casesFailed: 0,
      trialsTotal: 1,
      averageScore: 1,
      passRate: 1,
      totalDurationMs: 12,
      totalTokens: 0,
      totalCostUsd: 0,
      findingsCount: 0,
      findingsBySeverity: { error: 0, warning: 0, info: 0 },
    },
    suites: [],
    findings: [],
  };
}

afterEach(() => {
  clearRegisteredSuites();
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe("scorer-utils, evalite-compat, resolve-hook, and migrate-evalite coverage", () => {
  it("covers clampScore, normalizeScore, and createScorer overloads", async () => {
    expect(clampScore(Number.NaN)).toBe(0);
    expect(clampScore(Number.POSITIVE_INFINITY)).toBe(0);
    expect(clampScore(-0.4)).toBe(0);
    expect(clampScore(1.8)).toBe(1);
    expect(clampScore(0.123456)).toBe(0.1235);

    expect(normalizeScore("s", 0.5)).toEqual({ name: "s", score: 0.5 });
    expect(
      normalizeScore("s", {
        score: 0.9,
        passed: true,
        metadata: { k: 1 },
        findings: [],
      })
    ).toEqual({ name: "s", score: 0.9, passed: true, metadata: { k: 1 } });

    const withFinding = normalizeScore("guard", {
      score: 0,
      passed: false,
      findings: [
        {
          ruleId: "evalvcr/test",
          severity: "error",
          message: "Leaked email",
          evidence: "contact alice@example.com",
          remediation: "Scrub email",
        },
        {
          ruleId: "evalvcr/test-no-ev",
          severity: "warning",
          message: "No evidence",
          remediation: "Fix",
        },
      ],
    });
    expect(withFinding.findings?.[0]?.evidence).toBe("contact [REDACTED:PII]");
    expect(withFinding.findings?.[1]?.evidence).toBeUndefined();

    const positional = createScorer("pos", ({ output }) => (output === "ok" ? 1 : 0), "desc");
    expect(positional.description).toBe("desc");
    expect(await positional.score({ input: "x", output: "ok" })).toEqual({ name: "pos", score: 1 });
  });

  it("covers evalite-compat (.only, .skip, .each) and transformEvaliteSource / migrateEvalite", () => {
    clearRegisteredSuites();
    evalite("base", { data: [{ input: 1 }], task: (x) => x });
    evalite.only("only-s", { data: [{ input: 2 }], task: (x) => x });
    evalite.skip("skip-s", { data: [{ input: 3 }], task: (x) => x });
    evalite.each(["a", { input: "b", expected: "B", name: "named" }])("each-s", {
      task: (x) => String(x),
    });
    expect(getRegisteredSuites()).toHaveLength(4);

    const cjsSrc = 'const { evalite } = require("evalite");\nevalite.each([1])("s", { task: (x) => x });';
    const compat = transformEvaliteSource(cjsSrc, false);
    expect(compat.updated).toContain('require("evalvcr/evalite-compat")');
    expect(compat.changes.some((c) => c.includes("evalite.each/only/skip"))).toBe(true);

    const nativeSrc = 'import { evalite } from "evalite";\nevalite.only("s", { data: [], task: (x) => x });';
    const nativeRes = transformEvaliteSource(nativeSrc, true);
    expect(nativeRes.updated).toContain("defineEval.only(");
    expect(nativeRes.updated).toContain('from "evalvcr"');

    expect(() => migrateEvalite("./definitely-missing-migrate-dir")).toThrow(EvalVCRInputError);

    const dir = makeTempDir();
    mkdirSync(join(dir, "node_modules"), { recursive: true });
    writeFileSync(join(dir, "node_modules", "skip.ts"), nativeSrc, "utf8");
    writeFileSync(join(dir, "readme.md"), "not code", "utf8");
    const targetFile = join(dir, "sample.ts");
    writeFileSync(targetFile, 'import { evalite } from "evalite";\nevalite("a", { data: [], task: (x) => x });\n', "utf8");

    expect(migrateEvalite(join(dir, "readme.md")).filesScanned).toBe(0);
    const written = migrateEvalite(dir, { write: true, native: false });
    expect(written.filesScanned).toBe(1);
    expect(written.filesChanged).toBe(1);
    expect(written.files[0]?.diff).toContain("evalvcr/evalite-compat");
  });

  it("covers resolve-hook specifier resolution and rejection paths", async () => {
    const okNext = async (specifier: string) => ({ url: `resolved://${specifier}` });
    expect(await resolveHook("evalvcr", {}, okNext)).toEqual({ url: "resolved://evalvcr" });

    const notFound = async () => {
      const err = new Error("missing") as Error & { code: string };
      err.code = "ERR_MODULE_NOT_FOUND";
      throw err;
    };
    const otherErr = async () => {
      const err = new Error("syntax") as Error & { code: string };
      err.code = "ERR_OTHER";
      throw err;
    };

    await expect(resolveHook("evalvcr", {}, otherErr)).rejects.toThrow("syntax");
    await expect(resolveHook("evalvcr/../evil", {}, notFound)).rejects.toThrow("missing");
    await expect(resolveHook("evalvcr/a\\b", {}, notFound)).rejects.toThrow("missing");
    await expect(resolveHook("@evalvcr/scorers/../evil", {}, notFound)).rejects.toThrow("missing");
    await expect(resolveHook("unknown-pkg", {}, notFound)).rejects.toThrow("missing");

    // In vitest, resolve-hook runs from src/ (no .js files beside it), but @evalvcr/scorers/dist/index.js exists after pnpm build!
    const scorersResolved = await resolveHook("@evalvcr/scorers", {}, notFound);
    expect(scorersResolved.shortCircuit).toBe(true);
    expect(scorersResolved.url).toContain("scorers");

    const scorersSub = await resolveHook("@evalvcr/scorers/index", {}, notFound);
    expect(scorersSub.shortCircuit).toBe(true);
  });
});

describe("storage (JsonFileStorage, SqliteStorage, createLocalStorage) coverage", () => {
  it("covers JsonFileStorage reload, external deletion, upsert, branch filtering, and 500 cap", async () => {
    const dir = makeTempDir();
    const filePath = join(dir, "custom-history.json");
    writeFileSync(filePath, "", "utf8");

    const store = new JsonFileStorage(filePath);
    await store.init();
    await store.init(); // idempotent

    const r1 = makeMinimalReport("run-1", "main");
    await store.saveRun(r1);
    expect((await store.getRun("run-1"))?.runId).toBe("run-1");
    expect(await store.getRun("missing")).toBeNull();

    // Update existing runId in place
    await store.saveRun({ ...r1, durationMs: 99 });
    expect((await store.getRun("run-1"))?.durationMs).toBe(99);

    // Save second run on feature branch and filter
    await store.saveRun(makeMinimalReport("run-2", "feat"));
    expect((await store.listRuns({ branch: "feat", limit: 5 })).map((r) => r.runId)).toEqual(["run-2"]);

    // Simulate external file overwrite and reload
    writeFileSync(filePath, JSON.stringify({ version: 1, runs: [makeMinimalReport("run-ext", "ext")] }), "utf8");
    expect((await store.getRun("run-ext"))?.runId).toBe("run-ext");

    // Simulate external file deletion
    unlinkSync(filePath);
    expect(await store.listRuns()).toEqual([]);

    await store.close();
  });

  it("covers SqliteStorage error-before-init, upsert, branch query, and createLocalStorage", async () => {
    const dir = makeTempDir();
    const uninit = new SqliteStorage(join(dir, "direct.db"));
    await expect(uninit.getRun("x")).rejects.toThrow("not initialized");

    const nodeMajor = Number(process.versions.node.split(".")[0]);
    if (nodeMajor >= 22) {
      await uninit.init();
      await uninit.init(); // idempotent
      const r1 = makeMinimalReport("sq-1", "main");
      await uninit.saveRun(r1);
      await uninit.saveRun({ ...r1, durationMs: 42 });
      await uninit.saveRun(makeMinimalReport("sq-2", "pr-1"));

      expect((await uninit.getRun("sq-1"))?.durationMs).toBe(42);
      expect(await uninit.getRun("none")).toBeNull();
      expect((await uninit.listRuns({ branch: "pr-1", limit: 10 })).map((r) => r.runId)).toEqual(["sq-2"]);
      expect((await uninit.listRuns({ limit: 10 })).length).toBe(2);
      await uninit.close();
    }

    const local = await createLocalStorage(join(dir, "auto"));
    await local.saveRun(makeMinimalReport("auto-1"));
    expect((await local.getRun("auto-1"))?.runId).toBe("auto-1");
    await local.close();
  });
});

describe("verify.ts and server.ts error paths and routes", () => {
  it("covers verifyArtifactFile, discoverVerifyTargets, and formatVerifyPretty edge cases", () => {
    const dir = makeTempDir();
    expect(() => discoverVerifyTargets([""])).toThrow(EvalVCRInputError);
    expect(() => discoverVerifyTargets(["bad\0path"])).toThrow(EvalVCRInputError);

    const arrPath = join(dir, "array.json");
    writeFileSync(arrPath, "[1,2,3]", "utf8");
    expect(verifyArtifactFile(arrPath, dir)).toMatchObject({ kind: "unknown", ok: false });

    const unknownSchema = join(dir, "unknown.json");
    writeFileSync(unknownSchema, JSON.stringify({ schemaVersion: "other.v1" }), "utf8");
    expect(verifyArtifactFile(unknownSchema, dir)).toMatchObject({ kind: "unknown", ok: false });

    const badCassette = join(dir, "bad.evalvcr.json");
    writeFileSync(badCassette, JSON.stringify({ schemaVersion: "evalvcr.cassette.v1", id: "" }), "utf8");
    expect(verifyArtifactFile(badCassette, dir)).toMatchObject({ kind: "cassette", ok: false });

    const cleanReport = join(dir, "clean-report.json");
    writeFileSync(cleanReport, JSON.stringify(makeMinimalReport("rep-clean")), "utf8");
    expect(verifyArtifactFile(cleanReport, dir)).toMatchObject({ kind: "report", ok: true });

    const badReport = join(dir, "bad-report.json");
    writeFileSync(badReport, JSON.stringify({ schemaVersion: "evalvcr.report.v1", runId: "" }), "utf8");
    expect(verifyArtifactFile(badReport, dir)).toMatchObject({ kind: "report", ok: false });

    expect(verifyArtifactFile(join(dir, "missing.json"), dir)).toMatchObject({ kind: "unknown", ok: false });

    const summary = verifyArtifacts([cleanReport, cleanReport, arrPath, badCassette], dir);
    expect(summary.checked).toBe(3); // deduplicated
    expect(summary.passed).toBe(1);
    expect(summary.failed).toBe(2);
    const pretty = formatVerifyPretty(summary);
    expect(pretty).toContain("PASS ");
    expect(pretty).toContain("FAIL ");
    expect(pretty).toContain("evalvcr verify: 1/3 passed, 2 failed");
  });

  it("covers server.ts routes, Host-header guard, URL encoding errors, diff API, and cassette traversal", async () => {
    const dir = makeTempDir();
    const storageDir = join(dir, "store");
    const cassetteDir = join(dir, "cassettes");
    mkdirSync(cassetteDir, { recursive: true });

    const store = await createLocalStorage(storageDir);
    await store.saveRun(makeMinimalReport("srv-run-1", "main"));
    await store.close();

    const validCassette = {
      schemaVersion: "evalvcr.cassette.v1",
      id: "c-1",
      name: "alpha",
      createdAt: "2026-12-16T00:00:00.000Z",
      updatedAt: "2026-12-16T00:00:00.000Z",
      runtime: { language: "typescript", sdkVersion: "0.4.1" },
      scrubbing: { enabled: true, redactedCount: 0, rulesApplied: [] },
      interactions: [],
    };
    writeFileSync(join(cassetteDir, "alpha.evalvcr.json"), JSON.stringify(validCassette), "utf8");
    writeFileSync(join(cassetteDir, "broken.json"), "{not-json", "utf8");
    mkdirSync(join(cassetteDir, "nested"), { recursive: true });
    writeFileSync(
      join(cassetteDir, "nested", "beta.evalvcr.json"),
      JSON.stringify({ ...validCassette, id: "c-2", name: "beta" }),
      "utf8"
    );

    const handle = await startServer({ host: "127.0.0.1", port: 0, storageDir, cassetteDir });
    try {
      const htmlRes = await fetch(`${handle.url}/`);
      expect(htmlRes.status).toBe(200);
      expect(htmlRes.headers.get("x-frame-options")).toBe("DENY");

      const jsRes = await fetch(`${handle.url}/app.js`);
      expect(jsRes.status).toBe(200);

      const healthRes = await fetch(`${handle.url}/api/health`);
      expect((await healthRes.json()).ok).toBe(true);

      const runsRes = await fetch(`${handle.url}/api/runs?limit=999&branch=main`);
      expect((await runsRes.json()).runs).toHaveLength(1);

      expect((await fetch(`${handle.url}/api/runs/srv-run-1`)).status).toBe(200);
      expect((await fetch(`${handle.url}/api/runs/does-not-exist`)).status).toBe(404);
      expect((await fetch(`${handle.url}/api/runs/%E0%A4%A`)).status).toBe(400);

      const casList = await (await fetch(`${handle.url}/api/cassettes`)).json();
      expect(casList.cassettes).toHaveLength(2);
      expect((await fetch(`${handle.url}/api/cassettes/alpha`)).status).toBe(200);
      expect((await fetch(`${handle.url}/api/cassettes/missing`)).status).toBe(404);
      expect((await fetch(`${handle.url}/api/cassettes/..%2Falpha`)).status).toBe(404);
      expect((await fetch(`${handle.url}/api/cassettes/%E0%A4%A`)).status).toBe(400);

      expect((await fetch(`${handle.url}/api/diff`)).status).toBe(400);
      expect((await fetch(`${handle.url}/api/diff?left=alpha&right=missing`)).status).toBe(404);
      const diffRes = await fetch(`${handle.url}/api/diff?left=alpha&right=nested/beta&ignore-response=true`);
      expect(diffRes.status).toBe(200);

      expect((await fetch(`${handle.url}/api/unknown-route`)).status).toBe(404);

      // Starting another server on the same occupied port must fail cleanly and close storage
      await expect(
        startServer({ host: "127.0.0.1", port: handle.port, storageDir, cassetteDir })
      ).rejects.toThrow();
    } finally {
      await handle.close();
    }
  });
});

describe("runner.ts timeouts, abort signals, findings failOn, columns, traces, and watch mode", () => {
  it("covers timeouts, scorer errors, NaN scores, findings failOn levels, columns, traces, and persistence", async () => {
    const dir = makeTempDir();
    reportTrace({ name: "outside-context", kind: "custom", startMs: 0, durationMs: 1, status: "ok" });

    expect(() => resolveEvalFiles(["./definitely-not-existing-eval-dir"])).toThrow(EvalVCRInputError);

    const badExt = join(dir, "bad.txt");
    writeFileSync(badExt, "hello", "utf8");
    await expect(runEvals({ paths: [badExt] })).rejects.toThrow(EvalVCRInputError);

    clearRegisteredSuites();
    const timeoutSuite = defineEval("timeout-suite", {
      timeoutMs: 25,
      data: async () => [{ name: "slow-case", input: "x" }],
      task: async (_input, ctx) => {
        ctx.reportTrace({ name: "before-timeout", kind: "custom", startMs: 0, durationMs: 1, status: "ok" });
        await new Promise((r) => setTimeout(r, 150));
        return "late";
      },
    });
    const timeoutReport = await runEvals({ suites: [timeoutSuite], cassetteDir: dir, noPersist: true });
    expect(timeoutReport.status).toBe("error");
    expect(timeoutReport.suites[0]?.cases[0]?.trials[0]?.error).toContain("timed out");

    clearRegisteredSuites();
    const richSuite = defineEval("rich-suite", {
      trialCount: 2,
      cassette: "shared-cas",
      columns: () => {
        throw new Error("column failure ignored");
      },
      data: [
        { name: "skip-me", input: "s", skip: true },
        { name: "c1", input: "v1", expected: "v1", metadata: { tag: "t" } },
        { name: "c2", input: "v2", expected: "v2" },
      ],
      task: async (input, ctx) => {
        reportTrace({ name: "inner-span", kind: "tool", startMs: 0, durationMs: 1, status: "ok" });
        await ctx.vcr.interact({
          kind: "mcp.stdio",
          provider: "orders",
          request: {
            target: "mcp://orders",
            mcp: { jsonrpc: "2.0", id: 1, method: "tools/call", transport: "stdio", params: { name: "go", arguments: { input } } },
          },
          execute: async () => ({
            response: { status: 500, mcp: { jsonrpc: "2.0", id: 1, result: { ok: true } }, sdk: { chunks: ["a"] } },
            usage: { inputTokens: 3, outputTokens: 2, costUsd: 0.001 },
          }),
        });
        return input;
      },
      scorers: [
        createScorer("warn-scorer", () => ({
          score: Number.NaN,
          passed: true,
          findings: [
            {
              ruleId: "evalvcr/warn-rule",
              severity: "warning",
              message: "Warn",
              evidence: "alice@example.com",
              remediation: "Fix",
            },
          ],
        })),
      ],
    });

    const warnReport = await runEvals({
      suites: [richSuite],
      mode: "record",
      modeExplicit: true,
      failOn: "warning",
      cassetteDir: join(dir, "cassettes"),
      storageDir: join(dir, "store"),
      persist: true,
    });
    expect(warnReport.status).toBe("failed");
    expect(warnReport.summary.findingsBySeverity.warning).toBeGreaterThan(0);
    expect(warnReport.findings[0]?.evidence).toBe("[REDACTED:PII]");
    expect(warnReport.summary.totalTokens).toBeGreaterThan(0);

    // Scorer exception -> status "error", plus unmatched filter -> status "failed"
    const errSuite = defineEval("scorer-throws", {
      data: [{ name: "one", input: "x" }],
      task: () => "x",
      scorers: [
        createScorer("boom", () => {
          throw new Error("scorer exploded");
        }),
      ],
    });
    const errReport = await runEvals({ suites: [errSuite], failOn: "off", noPersist: true });
    expect(errReport.status).toBe("error");

    const noMatch = await runEvals({ suites: [errSuite], filter: "no-such-case", noPersist: true });
    expect(noMatch.status).toBe("failed");
    expect(noMatch.summary.casesTotal).toBe(0);

    // Pre-aborted signal passes aborted AbortSignal into task
    const ac = new AbortController();
    ac.abort(new Error("cancelled"));
    let sawAborted = false;
    const sigSuite = defineEval("sig-suite", {
      data: [{ input: "ok" }],
      task: (_i, ctx) => {
        sawAborted = Boolean(ctx.signal?.aborted);
        return "ok";
      },
    });
    const sigReport = await runEvals({ suites: [sigSuite], signal: ac.signal, noPersist: true });
    expect(sawAborted).toBe(true);
    expect(sigReport.status).toBe("passed");
  });

  it("covers startEvalWatch lifecycle, missing path error, and AbortSignal shutdown", async () => {
    expect(() =>
      startEvalWatch({ paths: ["./missing-watch-path"], onReport: () => {} })
    ).toThrow(EvalVCRInputError);

    const dir = makeTempDir();
    const evalFile = join(dir, "watch.eval.mjs");
    writeFileSync(
      evalFile,
      'import { defineEval } from "evalvcr";\ndefineEval("w", { data: [{ input: 1 }], task: (x) => x });\n',
      "utf8"
    );

    const ac = new AbortController();
    const reports: ReportV1[] = [];
    const errors: unknown[] = [];

    const handle = startEvalWatch({
      paths: [evalFile],
      debounceMs: 20,
      noPersist: true,
      signal: ac.signal,
      onReport: (r) => {
        reports.push(r);
        ac.abort();
      },
      onError: (e) => {
        errors.push(e);
        ac.abort();
      },
    });

    await handle.done;
    handle.close(); // idempotent
    expect(reports.length + errors.length).toBeGreaterThanOrEqual(1);
    expect(CassetteDriftError).toBeDefined();
  });
});
