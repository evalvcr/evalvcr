// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/scorers/src/scorers/llm-judge.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | SHA-256 cached LLM-as-judge scorer

import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { canonicalJson } from "evalvcr/schemas";
import { createScorer } from "evalvcr/scorer";
import { scrubText, scrubValue } from "evalvcr/scrub";
import { atomicWriteFile, withFileLock } from "evalvcr/storage";
import type { Scorer, ScorerInput } from "evalvcr/types";

export interface LlmJudgeDecision { score: number; reason?: string }
export type LlmJudgeCache = Map<string, LlmJudgeDecision>;
export interface LlmJudgeOptions {
  name?: string; model?: string; rubric?: string; threshold?: number; cache?: LlmJudgeCache; cachePath?: string;
  buildPrompt?: (ctx: ScorerInput) => string;
  judgeFn: (prompt: string, ctx: ScorerInput) => Promise<number | LlmJudgeDecision> | number | LlmJudgeDecision;
}

const CACHE_SCHEMA = "evalvcr.llm-judge-cache.v1";
const isValidScore = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v) && v >= 0 && v <= 1;

function defaultPrompt(rubric: string, ctx: ScorerInput): string {
  return [`Rubric: ${scrubText(rubric)}`, `Input: ${canonicalJson(scrubValue(ctx.input))}`, `Expected: ${canonicalJson(scrubValue(ctx.expected ?? null))}`, `Output: ${canonicalJson(scrubValue(ctx.output))}`].join("\n");
}

function computeCacheKey(model: string, rubric: string, prompt: string, ctx: ScorerInput): { cacheKey: string; altered: boolean } {
  const rawBase = { model, rubric, prompt, input: ctx.input ?? null, output: ctx.output ?? null, expected: ctx.expected ?? null, traces: ctx.traces ?? null };
  const scrubbedBase = { model, rubric, prompt, input: scrubValue(ctx.input ?? null), output: scrubValue(ctx.output ?? null), expected: scrubValue(ctx.expected ?? null), traces: scrubValue(ctx.traces ?? null) };
  const rawJson = canonicalJson(rawBase), scrubbedJson = canonicalJson(scrubbedBase);
  const altered = rawJson !== scrubbedJson;
  return { cacheKey: createHash("sha256").update(altered ? rawJson : scrubbedJson, "utf8").digest("hex"), altered };
}
function readDiskEntries(cachePath: string): Record<string, LlmJudgeDecision> {
  if (!existsSync(cachePath)) return {};
  try {
    const parsed = JSON.parse(readFileSync(cachePath, "utf8")) as { schemaVersion?: unknown; entries?: unknown };
    if (parsed?.schemaVersion !== CACHE_SCHEMA || !parsed.entries || typeof parsed.entries !== "object" || Array.isArray(parsed.entries)) return {};
    const valid: Record<string, LlmJudgeDecision> = {};
    for (const [k, v] of Object.entries(parsed.entries as Record<string, unknown>)) {
      if (v && typeof v === "object" && !Array.isArray(v) && isValidScore((v as LlmJudgeDecision).score)) {
        const entry = v as LlmJudgeDecision;
        valid[k] = typeof entry.reason === "string" ? { score: entry.score, reason: entry.reason } : { score: entry.score };
      }
    }
    return valid;
  } catch { return {}; }
}
export function llmJudge(options: LlmJudgeOptions): Scorer {
  const { name = "llmJudge", model = "custom", threshold = 0.7, cachePath } = options;
  const rubric = options.rubric ?? "Score accuracy, completeness, and helpfulness from 0 to 1.";
  const cache: LlmJudgeCache = options.cache ?? new Map();
  return createScorer({
    name, description: "Deterministic SHA-256 cached wrapper around a caller-supplied LLM judge",
    async scorer(ctx) {
      const prompt = options.buildPrompt ? options.buildPrompt(ctx) : defaultPrompt(rubric, ctx);
      const { cacheKey, altered } = computeCacheKey(model, rubric, prompt, ctx);
      let hit = cache.get(cacheKey);
      if (hit && !isValidScore(hit.score)) { cache.delete(cacheKey); hit = undefined; }
      if (!hit && cachePath && !altered) { hit = await withFileLock(cachePath, () => readDiskEntries(cachePath)[cacheKey]); if (hit) cache.set(cacheKey, hit); }
      if (hit) return { score: hit.score, passed: hit.score >= threshold, metadata: { ...hit, cached: true, cacheKey } };
      const raw = await options.judgeFn(prompt, ctx);
      const rawScore = typeof raw === "number" ? raw : raw?.score, reason = typeof raw === "object" && raw !== null ? raw.reason : undefined;
      if (!isValidScore(rawScore)) {
        const recordedRaw = typeof rawScore === "number" && Number.isFinite(rawScore) ? rawScore : scrubText(String(rawScore));
        return { score: 0, passed: false, metadata: { score: 0, ...(reason !== undefined ? { reason } : {}), error: "invalid-score-range", rawScore: recordedRaw, cached: false, cacheKey } };
      }
      const decision: LlmJudgeDecision = reason !== undefined ? { score: rawScore, reason } : { score: rawScore };
      cache.set(cacheKey, decision);
      if (cachePath && !altered) {
        const scrubbed = scrubValue(decision);
        await withFileLock(cachePath, () => { const entries = readDiskEntries(cachePath); entries[cacheKey] = scrubbed; return atomicWriteFile(cachePath, `${JSON.stringify({ schemaVersion: CACHE_SCHEMA, entries }, null, 2)}\n`); });
      }
      return { score: rawScore, passed: rawScore >= threshold, metadata: { ...decision, cached: false, cacheKey } };
    },
  });
}
