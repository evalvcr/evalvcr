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
        typeof ctx.output === "string" ? ctx.output : canonicalJson(ctx.output);
      let expected =
        typeof ctx.expected === "string" ? ctx.expected : canonicalJson(ctx.expected);
      if (trim) {
        actual = actual.trim();
        expected = expected.trim();
      }
      if (!caseSensitive) {
        actual = actual.toLowerCase();
        expected = expected.toLowerCase();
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
