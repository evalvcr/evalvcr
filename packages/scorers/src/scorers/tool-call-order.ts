// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/scorers/src/scorers/tool-call-order.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | tool-call ordering scorer

import { createScorer } from "evalvcr/scorer";
import type { Scorer } from "evalvcr/types";
import { extractToolCalls } from "../guard-helpers.js";

export interface ToolCallOrderOptions {
  name?: string;
  /** Require the full sequence, not an ordered subsequence. */
  strict?: boolean;
}

function namesOf(source: unknown, ctx?: Parameters<typeof extractToolCalls>[1]): string[] {
  const extracted = extractToolCalls(source, ctx).map((call) => call.name).filter(Boolean);
  if (extracted.length > 0) return extracted;
  if (source && typeof source === "object" && !Array.isArray(source) && Array.isArray((source as { toolOrder?: unknown }).toolOrder)) {
    return ((source as { toolOrder: unknown[] }).toolOrder).map((item) => String(item)).filter(Boolean);
  }
  return extracted;
}

export function toolCallOrder(options?: ToolCallOrderOptions): Scorer;
export function toolCallOrder(
  expectedNames: readonly string[],
  options?: ToolCallOrderOptions
): Scorer;
export function toolCallOrder(
  expectedOrOptions?: readonly string[] | ToolCallOrderOptions,
  maybeOptions: ToolCallOrderOptions = {}
): Scorer {
  const isArrayArg = Array.isArray(expectedOrOptions);
  const expectedOverride = isArrayArg
    ? (expectedOrOptions as readonly string[]).map((item) => String(item)).filter(Boolean)
    : undefined;
  const options: ToolCallOrderOptions = isArrayArg
    ? maybeOptions
    : ((expectedOrOptions as ToolCallOrderOptions | undefined) ?? {});
  const name = options.name ?? "toolCallOrder";
  const strict = options.strict ?? false;

  return createScorer({
    name,
    description: "Evaluates whether tool calls occurred in the expected order",
    scorer(ctx) {
      const expected = expectedOverride ?? namesOf(ctx.expected);
      const actual = namesOf(ctx.output, ctx);
      if (expected.length === 0 && actual.length === 0) return { score: 1, passed: true, metadata: { expected, actual } };
      if (expected.length === 0) return { score: 0, passed: false, metadata: { expected, actual } };

      if (strict) {
        const sameLen = expected.length === actual.length;
        const exactMatches = expected.filter((tool, idx) => actual[idx] === tool).length;
        const score = exactMatches / Math.max(expected.length, actual.length);
        const passed = sameLen && exactMatches === expected.length;
        return { score, passed, metadata: { strict: true, expected, actual } };
      }

      let cursor = 0;
      for (const tool of actual) {
        if (cursor < expected.length && tool === expected[cursor]) cursor += 1;
      }
      const score = cursor / expected.length;
      return {
        score,
        passed: cursor === expected.length,
        metadata: { strict: false, matchedInOrder: cursor, expected, actual },
      };
    },
  });
}
