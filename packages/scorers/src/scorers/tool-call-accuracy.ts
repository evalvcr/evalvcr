// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/scorers/src/scorers/tool-call-accuracy.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | tool-call accuracy scorer

import { canonicalJson } from "evalvcr/schemas";
import { createScorer } from "evalvcr/scorer";
import type { Scorer } from "evalvcr/types";
import { extractToolCalls, normalizeToolArgs } from "../guard-helpers.js";

export interface ToolCallSpec {
  name: string;
  args?: unknown;
}

export interface ToolCallAccuracyOptions {
  name?: string;
  matchArgs?: boolean;
}

export function toolCallAccuracy(options: ToolCallAccuracyOptions = {}): Scorer {
  const name = options.name ?? "toolCallAccuracy";
  const matchArgs = options.matchArgs ?? true;

  return createScorer({
    name,
    description: "Scores F1 accuracy of actual tool calls against expected tool calls",
    scorer(ctx) {
      const expected = extractToolCalls(ctx.expected);
      const actual = extractToolCalls(ctx.output, ctx);
      if (expected.length === 0 && actual.length === 0) return { score: 1, passed: true, metadata: { matched: 0 } };
      if (expected.length === 0 || actual.length === 0) return { score: 0, passed: false, metadata: { matched: 0 } };

      const used = new Set<number>();
      let matched = 0;
      const ordered = [...expected].sort((a, b) => Number(b.args !== undefined) - Number(a.args !== undefined));
      for (const exp of ordered) {
        const idx = actual.findIndex((act, i) => {
          if (used.has(i) || act.name !== exp.name) return false;
          if (!matchArgs || exp.args === undefined) return true;
          return canonicalJson(normalizeToolArgs(act.args)) === canonicalJson(normalizeToolArgs(exp.args));
        });
        if (idx !== -1) {
          used.add(idx);
          matched += 1;
        }
      }
      const precision = matched / actual.length;
      const recall = matched / expected.length;
      const f1 = precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall);
      return { score: f1, passed: f1 === 1, metadata: { matched, expectedCount: expected.length, actualCount: actual.length } };
    },
  });
}
