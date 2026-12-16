// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/scorers/src/scorers/exact-match.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | deterministic exact-match scorer

import { canonicalJson } from "evalvcr/schemas";
import { createScorer } from "evalvcr/scorer";
import type { Scorer } from "evalvcr/types";

export interface ExactMatchOptions {
  name?: string;
  /** Trim surrounding whitespace before comparing canonical JSON. */
  trim?: boolean;
  /** When false, compare a lowercased canonical form. */
  caseSensitive?: boolean;
}

function foldCase(value: unknown): unknown {
  if (typeof value === "string") return value.toLowerCase();
  if (Array.isArray(value)) return value.map(foldCase);
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value as Record<string, unknown>)) out[key] = foldCase(item);
    return out;
  }
  return value;
}

export function exactMatch(options: ExactMatchOptions = {}): Scorer {
  const name = options.name ?? "exactMatch";
  const trim = options.trim ?? false;
  const caseSensitive = options.caseSensitive ?? true;

  return createScorer({
    name,
    description: "Checks deterministic exact equality between output and expected",
    scorer(ctx) {
      if (ctx.expected === undefined) {
        return { score: 0, passed: false, metadata: { reason: "expected is undefined" } };
      }
      let actual =
        typeof ctx.output === "string" && typeof ctx.expected === "string" ? ctx.output : canonicalJson(ctx.output);
      let expected =
        typeof ctx.output === "string" && typeof ctx.expected === "string" ? ctx.expected : canonicalJson(ctx.expected);
      if (trim) {
        actual = actual.trim();
        expected = expected.trim();
      }
      if (!caseSensitive) {
        actual = typeof ctx.output === "string" && typeof ctx.expected === "string" ? actual.toLowerCase() : canonicalJson(foldCase(ctx.output));
        expected = typeof ctx.output === "string" && typeof ctx.expected === "string" ? expected.toLowerCase() : canonicalJson(foldCase(ctx.expected));
      }
      const matched = actual === expected;
      return {
        score: matched ? 1 : 0,
        passed: matched,
        metadata: { matched, caseSensitive, trim },
      };
    },
  });
}
