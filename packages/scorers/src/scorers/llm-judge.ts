// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/scorers/src/scorers/llm-judge.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | SHA-256 cached LLM-as-judge scorer

import { createHash } from "node:crypto";
import { canonicalJson } from "evalvcr/schemas";
import { createScorer } from "evalvcr/scorer";
import { scrubText, scrubValue } from "evalvcr/scrub";
import type { Scorer, ScorerInput } from "evalvcr/types";

export interface LlmJudgeDecision {
  score: number;
  reason?: string;
}

export type LlmJudgeCache = Map<string, LlmJudgeDecision>;

export interface LlmJudgeOptions {
  name?: string;
  model?: string;
  rubric?: string;
  threshold?: number;
  cache?: LlmJudgeCache;
  buildPrompt?: (ctx: ScorerInput) => string;
  judgeFn: (prompt: string, ctx: ScorerInput) => Promise<number | LlmJudgeDecision> | number | LlmJudgeDecision;
}

function defaultPrompt(rubric: string, ctx: ScorerInput): string {
  return [
    `Rubric: ${scrubText(rubric)}`,
    `Input: ${canonicalJson(scrubValue(ctx.input))}`,
    `Expected: ${canonicalJson(scrubValue(ctx.expected ?? null))}`,
    `Output: ${canonicalJson(scrubValue(ctx.output))}`,
  ].join("\n");
}

function computeCacheKey(model: string, rubric: string, prompt: string, ctx: ScorerInput): string {
  const payload = canonicalJson({
    model,
    rubric,
    prompt,
    input: scrubValue(ctx.input ?? null),
    output: scrubValue(ctx.output ?? null),
    expected: scrubValue(ctx.expected ?? null),
    traces: scrubValue(ctx.traces ?? null),
  });
  return createHash("sha256").update(payload, "utf8").digest("hex");
}

export function llmJudge(options: LlmJudgeOptions): Scorer {
  const name = options.name ?? "llmJudge";
  const model = options.model ?? "custom";
  const rubric = options.rubric ?? "Score accuracy, completeness, and helpfulness from 0 to 1.";
  const threshold = options.threshold ?? 0.7;
  const cache: LlmJudgeCache = options.cache ?? new Map();

  return createScorer({
    name,
    description: "Deterministic SHA-256 cached wrapper around a caller-supplied LLM judge",
    async scorer(ctx) {
      const prompt = options.buildPrompt ? options.buildPrompt(ctx) : defaultPrompt(rubric, ctx);
      const cacheKey = computeCacheKey(model, rubric, prompt, ctx);
      const hit = cache.get(cacheKey);
      if (hit) {
        return { score: hit.score, passed: hit.score >= threshold, metadata: { ...hit, cached: true, cacheKey } };
      }
      const raw = await options.judgeFn(prompt, ctx);
      const rawScore = typeof raw === "number" ? raw : raw.score;
      const validScore = typeof rawScore === "number" && Number.isFinite(rawScore);
      const score = validScore ? Math.min(1, Math.max(0, rawScore)) : 0;
      const decision: LlmJudgeDecision = typeof raw === "number" ? { score } : { score, reason: raw.reason };
      if (validScore) cache.set(cacheKey, decision);
      return { score, passed: validScore && score >= threshold, metadata: { ...decision, cached: false, cacheKey } };
    },
  });
}
