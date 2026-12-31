// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/benchmark-ci-replay.test.ts
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "../../..");
const cliPath = resolve(repoRoot, "packages/core/dist/cli.js");
const benchScript = resolve(repoRoot, "examples/benchmark-ci-replay/run-benchmark.mjs");
const cassetteDir = "examples/benchmark-ci-replay/cassettes";
const cassetteFile = join(
  repoRoot,
  cassetteDir,
  "ci-replay-benchmark--25-turn-agent-mcp-workflow.evalvcr.json"
);

describe("examples/benchmark-ci-replay", () => {
  it("runs the 25-turn offline benchmark across 3 deterministic runs with 0 network calls", () => {
    const jsonRun = spawnSync(process.execPath, [benchScript, "--json"], {
      cwd: repoRoot,
      encoding: "utf8",
      env: { ...process.env, BENCHMARK_API_KEY: "" },
    });
    expect(jsonRun.status, jsonRun.stderr).toBe(0);

    const parsed = JSON.parse(jsonRun.stdout) as {
      schemaVersion: string;
      config: {
        turns: number;
        interactionsPerRun: number;
        runs: number;
        mode: string;
      };
      replay: {
        measured: boolean;
        turnSamples: number;
        turnLatencyMs: { p50: number; p95: number; mean: number };
        suiteTotalMs: { mean: number; cumulative: number };
        runTotalsMs: number[];
        liveNetworkCalls: number;
        apiSpendUsd: number;
        averageScore: number;
      };
      determinism: {
        passedRuns: number;
        totalRuns: number;
        passRate: number;
        identicalAcrossAllRuns: boolean;
        deterministic: boolean;
        digest: string;
      };
      simulatedLiveBaseline: {
        simulated: boolean;
        disclosure: string;
        networkCallsPerRun: number;
        totalNetworkCalls: number;
        tokensPerRun: { input: number; output: number; total: number };
        apiSpendPerRunUsd: number;
      };
    };

    expect(parsed.schemaVersion).toBe("evalvcr.ci-benchmark.v1");
    expect(parsed.config).toMatchObject({
      turns: 25,
      interactionsPerRun: 50,
      runs: 3,
      mode: "strict",
    });
    expect(parsed.replay).toMatchObject({
      measured: true,
      turnSamples: 75,
      liveNetworkCalls: 0,
      apiSpendUsd: 0,
      averageScore: 1,
    });
    expect(parsed.replay.runTotalsMs).toHaveLength(3);
    expect(parsed.replay.turnLatencyMs.p50).toBeGreaterThan(0);
    expect(parsed.replay.turnLatencyMs.p95).toBeGreaterThanOrEqual(
      parsed.replay.turnLatencyMs.p50
    );
    expect(parsed.replay.suiteTotalMs.cumulative).toBeGreaterThan(0);

    expect(parsed.determinism).toMatchObject({
      passedRuns: 3,
      totalRuns: 3,
      passRate: 1,
      identicalAcrossAllRuns: true,
      deterministic: true,
    });
    expect(parsed.determinism.digest).toMatch(/^[a-f0-9]{64}$/);

    expect(parsed.simulatedLiveBaseline.simulated).toBe(true);
    expect(parsed.simulatedLiveBaseline.disclosure).toMatch(/simulated/i);
    expect(parsed.simulatedLiveBaseline.networkCallsPerRun).toBe(50);
    expect(parsed.simulatedLiveBaseline.totalNetworkCalls).toBe(150);
    expect(parsed.simulatedLiveBaseline.tokensPerRun).toEqual({
      input: 19200,
      output: 2900,
      total: 22100,
    });
    expect(parsed.simulatedLiveBaseline.apiSpendPerRunUsd).toBeGreaterThan(0);

    const mdRun = spawnSync(process.execPath, [benchScript], {
      cwd: repoRoot,
      encoding: "utf8",
      env: { ...process.env, BENCHMARK_API_KEY: "" },
    });
    expect(mdRun.status, mdRun.stderr).toBe(0);
    expect(mdRun.stdout).toContain("| Metric | `evalvcr` Strict Replay (Measured) | Live API Reference (Simulated)* | Impact |");
    expect(mdRun.stdout).toContain("3/3 (100.0%)");
    expect(mdRun.stdout).toContain("100% identical");
    expect(mdRun.stdout).toMatch(/zero live API calls/i);

    const badFlag = spawnSync(process.execPath, [benchScript, "--bogus-flag"], {
      cwd: repoRoot,
      encoding: "utf8",
    });
    expect(badFlag.status).toBe(2);
    expect(badFlag.stderr).toContain("evalvcr benchmark-ci-replay:");
    expect(badFlag.stderr).not.toContain("at ");
  });

  it("replays cleanly via evalvcr CLI and passes scrub --check and verify", () => {
    const raw = JSON.parse(readFileSync(cassetteFile, "utf8")) as {
      scrubbing: { enabled: boolean; redactedCount: number; rulesApplied: string[] };
      interactions: Array<{
        kind: string;
        request: { headers?: Record<string, string> };
      }>;
    };
    expect(raw.interactions).toHaveLength(50);
    expect(raw.scrubbing).toMatchObject({
      enabled: true,
      redactedCount: 25,
      rulesApplied: ["sensitive-header"],
    });
    const httpInteractions = raw.interactions.filter((item) => item.kind === "http.fetch");
    expect(httpInteractions).toHaveLength(25);
    for (const interaction of httpInteractions) {
      expect(interaction.request.headers?.["x-api-key"]).toBe("[REDACTED:SECRET]");
    }

    const evalRun = spawnSync(
      process.execPath,
      [
        cliPath,
        "run",
        "examples/benchmark-ci-replay",
        "--mode",
        "strict",
        "--cassette-dir",
        cassetteDir,
        "--no-persist",
        "--json",
      ],
      { cwd: repoRoot, encoding: "utf8" }
    );
    expect(evalRun.status, evalRun.stderr).toBe(0);
    expect(JSON.parse(evalRun.stdout)).toMatchObject({
      status: "passed",
      summary: { averageScore: 1, passRate: 1 },
    });

    const scrubRes = spawnSync(
      process.execPath,
      [cliPath, "scrub", cassetteDir, "--check"],
      { cwd: repoRoot, encoding: "utf8" }
    );
    expect(scrubRes.status, scrubRes.stderr).toBe(0);

    const verifyRes = spawnSync(
      process.execPath,
      [cliPath, "verify", cassetteDir, "--json"],
      { cwd: repoRoot, encoding: "utf8" }
    );
    expect(verifyRes.status, verifyRes.stderr).toBe(0);
    expect(JSON.parse(verifyRes.stdout)).toMatchObject({
      schemaVersion: "evalvcr.verify.v1",
      ok: true,
      checked: 1,
      passed: 1,
      failed: 0,
      files: [{ ok: true, kind: "cassette", interactions: 50 }],
    });
  });
});
