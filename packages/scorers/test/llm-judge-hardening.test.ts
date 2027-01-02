// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/scorers/test/llm-judge-hardening.test.ts
// language: TypeScript | runtime: Vitest | EV-21 / SC-B05 llmJudge score-range & persistent disk cache hardening

import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { llmJudge, type LlmJudgeCache } from "../src/index.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-llm-judge-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("EV-21 / SC-B05: llmJudge score-range validation and persistent cachePath", () => {
  it.each([
    ["integer 87", 87, 87],
    ["slightly above 1", 1.0001, 1.0001],
    ["negative -0.01", -0.01, -0.01],
    ["NaN", Number.NaN, "NaN"],
    ["Infinity", Number.POSITIVE_INFINITY, "Infinity"],
    ["-Infinity", Number.NEGATIVE_INFINITY, "-Infinity"],
  ])(
    "fails closed and never caches invalid score (%s) in memory or on disk",
    async (_label, badScore, expectedRaw) => {
      const dir = makeTempDir();
      const cachePath = join(dir, "judge-cache.json");
      const memCache: LlmJudgeCache = new Map();
      const judgeFn = vi.fn(async () => ({ score: badScore, reason: "out of range" }));
      const scorer = llmJudge({
        model: "test-judge",
        cache: memCache,
        cachePath,
        judgeFn,
      });

      const ctx = { input: "q", output: "a", expected: "a" };
      const first = await scorer.score(ctx);
      expect(first.score).toBe(0);
      expect(first.passed).toBe(false);
      expect(first.metadata).toMatchObject({
        score: 0,
        reason: "out of range",
        error: "invalid-score-range",
        rawScore: expectedRaw,
        cached: false,
      });
      expect(typeof first.metadata?.cacheKey).toBe("string");
      expect(memCache.size).toBe(0);

      // Re-invoking must call judgeFn again (never cached)
      const second = await scorer.score(ctx);
      expect(judgeFn).toHaveBeenCalledTimes(2);
      expect(second.passed).toBe(false);
      expect(second.metadata?.error).toBe("invalid-score-range");
      expect(memCache.size).toBe(0);
    }
  );

  it("accepts exact valid boundary scores 0, 1, and threshold 0.7", async () => {
    for (const [score, expectedPassed] of [
      [0, false],
      [0.7, true],
      [1, true],
    ] as const) {
      const judgeFn = vi.fn(() => score);
      const scorer = llmJudge({ threshold: 0.7, judgeFn });
      const res = await scorer.score({ input: "q", output: `s=${score}` });
      expect(res.score).toBe(score);
      expect(res.passed).toBe(expectedPassed);
      expect(res.metadata?.error).toBeUndefined();
      expect(res.metadata?.cached).toBe(false);

      const cached = await scorer.score({ input: "q", output: `s=${score}` });
      expect(cached.score).toBe(score);
      expect(cached.metadata?.cached).toBe(true);
      expect(judgeFn).toHaveBeenCalledTimes(1);
    }
  });

  it("persists scrubbed decisions to cachePath, serves cross-instance cache hits, and ignores corrupted or out-of-range disk entries", async () => {
    const dir = makeTempDir();
    const cachePath = join(dir, "cache", "judge.json");
    const rawSecret = ["sk", "ant", "test", "1234567890abcdef123456"].join("-");
    const rawEmail = "alice@example.com";
    const ctx = { input: "Summarize policy", output: "Refunds within 30 days", expected: "30 days" };

    const judgeA = vi.fn(async () => ({
      score: 0.85,
      reason: `Verified for ${rawEmail} with token ${rawSecret}`,
    }));
    const scorerA = llmJudge({
      model: "judge-v1",
      rubric: "Check refund policy accuracy.",
      cachePath,
      judgeFn: judgeA,
    });

    const resA = await scorerA.score(ctx);
    expect(resA.score).toBe(0.85);
    expect(resA.passed).toBe(true);
    expect(resA.metadata?.cached).toBe(false);
    expect(judgeA).toHaveBeenCalledTimes(1);
    const cacheKey = String(resA.metadata?.cacheKey);

    // Persisted file must scrub secrets & PII from reason
    const rawDisk = readFileSync(cachePath, "utf8");
    expect(rawDisk).not.toContain(rawSecret);
    expect(rawDisk).not.toContain(rawEmail);
    expect(rawDisk).toContain("[REDACTED:SECRET]");
    expect(rawDisk).toContain("[REDACTED:PII]");
    const parsedDisk = JSON.parse(rawDisk) as {
      schemaVersion: string;
      entries: Record<string, { score: number; reason?: string }>;
    };
    expect(parsedDisk.schemaVersion).toBe("evalvcr.llm-judge-cache.v1");
    expect(parsedDisk.entries[cacheKey]?.score).toBe(0.85);

    // Fresh instance with empty in-memory cache hits disk cache without calling judgeFn
    const judgeB = vi.fn(async () => ({ score: 0.1, reason: "should not be called" }));
    const scorerB = llmJudge({
      model: "judge-v1",
      rubric: "Check refund policy accuracy.",
      cachePath,
      judgeFn: judgeB,
    });
    const resB = await scorerB.score(ctx);
    expect(judgeB).not.toHaveBeenCalled();
    expect(resB.score).toBe(0.85);
    expect(resB.passed).toBe(true);
    expect(resB.metadata?.cached).toBe(true);
    expect(String(resB.metadata?.reason)).not.toContain(rawSecret);
    expect(String(resB.metadata?.reason)).not.toContain(rawEmail);

    // Out-of-range disk entry is ignored and re-evaluated
    writeFileSync(
      cachePath,
      JSON.stringify({
        schemaVersion: "evalvcr.llm-judge-cache.v1",
        entries: { [cacheKey]: { score: 87, reason: "tampered" } },
      }),
      "utf8"
    );
    const judgeC = vi.fn(async () => ({ score: 0.92, reason: "fresh valid" }));
    const scorerC = llmJudge({
      model: "judge-v1",
      rubric: "Check refund policy accuracy.",
      cachePath,
      judgeFn: judgeC,
    });
    const resC = await scorerC.score(ctx);
    expect(judgeC).toHaveBeenCalledTimes(1);
    expect(resC.score).toBe(0.92);
    expect(resC.metadata?.cached).toBe(false);

    // Corrupted JSON on disk is ignored cleanly and overwritten on next valid score
    writeFileSync(cachePath, "{not-valid-json", "utf8");
    const judgeD = vi.fn(async () => 0.78);
    const scorerD = llmJudge({
      model: "judge-v1",
      rubric: "Check refund policy accuracy.",
      cachePath,
      judgeFn: judgeD,
    });
    const resD = await scorerD.score(ctx);
    expect(judgeD).toHaveBeenCalledTimes(1);
    expect(resD.score).toBe(0.78);
    expect(resD.passed).toBe(true);
    expect(resD.metadata?.cached).toBe(false);
    const repaired = JSON.parse(readFileSync(cachePath, "utf8")) as {
      schemaVersion: string;
      entries: Record<string, { score: number }>;
    };
    expect(repaired.entries[cacheKey]?.score).toBe(0.78);
  });
});
