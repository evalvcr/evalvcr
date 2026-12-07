// packages/scorers/src/scorers/llm-judge.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | SHA-256 cached LLM-as-judge scorer

import { createHash } from "node:crypto";
import { canonicalJson } from "evalvcr/schemas";
import { createScorer } from "evalvcr/scorer";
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
    `Rubric: ${rubric}`,
    `Input: ${JSON.stringify(ctx.input)}`,
    `Expected: ${JSON.stringify(ctx.expected ?? null)}`,
    `Output: ${JSON.stringify(ctx.output)}`,
  ].join("\n");
}

function computeCacheKey(model: string, rubric: string, prompt: string, ctx: ScorerInput): string {
  const payload = canonicalJson({
    model,
    rubric,
    prompt,
    input: ctx.input ?? null,
    output: ctx.output ?? null,
    expected: ctx.expected ?? null,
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
      const decision: LlmJudgeDecision = typeof raw === "number" ? { score: raw } : { score: raw.score, reason: raw.reason };
      cache.set(cacheKey, decision);
      return {
        score: decision.score,
        passed: decision.score >= threshold,
        metadata: { ...decision, cached: false, cacheKey },
      };
    },
  });
}
