// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/scorers/src/scorers/levenshtein-similarity.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | normalized edit-distance scorer

import { createScorer } from "evalvcr/scorer";
import type { Scorer } from "evalvcr/types";

export interface LevenshteinSimilarityOptions {
  name?: string;
  caseSensitive?: boolean;
  /** Minimum similarity required for a passing score. */
  threshold?: number;
}

function editDistance(a: readonly string[], b: readonly string[]): number {
  if (a.length === 0) return b.length;
  if (b.length === 0) return a.length;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  let curr = new Array<number>(b.length + 1);
  for (let i = 1; i <= a.length; i += 1) {
    curr[0] = i;
    for (let j = 1; j <= b.length; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      curr[j] = Math.min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost);
    }
    [prev, curr] = [curr, prev];
  }
  return prev[b.length]!;
}

export function levenshteinSimilarity(options: LevenshteinSimilarityOptions = {}): Scorer {
  const name = options.name ?? "levenshteinSimilarity";
  const caseSensitive = options.caseSensitive ?? true;
  const threshold = options.threshold ?? 0.7;

  return createScorer({
    name,
    description: "Computes normalized Levenshtein string similarity in [0, 1]",
    scorer(ctx) {
      if (ctx.expected === undefined) {
        return { score: 0, passed: false, metadata: { reason: "expected is undefined" } };
      }
      const rawA = typeof ctx.output === "string" ? ctx.output : JSON.stringify(ctx.output ?? "");
      const rawB = typeof ctx.expected === "string" ? ctx.expected : JSON.stringify(ctx.expected);
      const a = Array.from(caseSensitive ? rawA : rawA.toLowerCase());
      const b = Array.from(caseSensitive ? rawB : rawB.toLowerCase());
      const maxLen = Math.max(a.length, b.length);
      const distance = editDistance(a, b);
      const score = maxLen === 0 ? 1 : 1 - distance / maxLen;
      return {
        score,
        passed: score >= threshold,
        metadata: { distance, maxLen, threshold, caseSensitive },
      };
    },
  });
}
