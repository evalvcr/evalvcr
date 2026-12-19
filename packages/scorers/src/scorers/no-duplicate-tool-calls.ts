// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/scorers/src/scorers/no-duplicate-tool-calls.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | detects repeated agent tool-call loops

import { canonicalJson } from "evalvcr/schemas";
import { createScorer } from "evalvcr/scorer";
import type { Scorer } from "evalvcr/types";
import { extractToolCalls, normalizeToolArgs } from "../guard-helpers.js";

export interface NoDuplicateToolCallsOptions {
  name?: string;
  maxRepeats?: number;
  ignoreArgs?: boolean;
}

export function noDuplicateToolCalls(options: NoDuplicateToolCallsOptions = {}): Scorer {
  const name = options.name ?? "noDuplicateToolCalls";
  const rawMax = options.maxRepeats ?? 1;
  const maxRepeats = Number.isFinite(rawMax) ? Math.max(1, Math.floor(rawMax)) : 1;
  const ignoreArgs = options.ignoreArgs === true;

  return createScorer({
    name,
    description: "Flags duplicate tool calls that indicate agent retry loops",
    scorer(ctx) {
      const calls = extractToolCalls(ctx.output, ctx);
      if (calls.length === 0) {
        return { score: 1, passed: true, metadata: { totalCalls: 0, duplicates: 0 } };
      }
      const counts = new Map<string, number>();
      let duplicateCalls = 0;
      const repeatedTools: string[] = [];
      for (const call of calls) {
        const key = ignoreArgs ? call.name : `${call.name}:${canonicalJson(normalizeToolArgs(call.args))}`;
        const next = (counts.get(key) ?? 0) + 1;
        counts.set(key, next);
        if (next > maxRepeats) {
          duplicateCalls += 1;
          if (!repeatedTools.includes(call.name)) repeatedTools.push(call.name);
        }
      }
      const passed = duplicateCalls === 0;
      const score = passed ? 1 : Math.max(0, (calls.length - duplicateCalls) / calls.length);
      return {
        score,
        passed,
        metadata: { totalCalls: calls.length, maxRepeats, duplicateCalls, repeatedTools },
      };
    },
  });
}
