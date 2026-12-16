// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/scorers/src/scorers/contains.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | deterministic substring scorer

import { createScorer } from "evalvcr/scorer";
import type { Scorer } from "evalvcr/types";

export interface ContainsOptions {
  name?: string;
  caseSensitive?: boolean;
  all?: boolean;
  substrings?: string[];
}

function stringifyOutput(value: unknown): string {
  if (typeof value === "string") {
    return value;
  }
  if (value === null || value === undefined) {
    return "";
  }
  return typeof value === "object" ? JSON.stringify(value) : String(value);
}

export function contains(options: ContainsOptions = {}): Scorer {
  const name = options.name ?? "contains";
  const caseSensitive = options.caseSensitive ?? true;
  const requireAll = options.all ?? true;

  return createScorer({
    name,
    description: "Checks whether output contains expected substring(s)",
    scorer(ctx) {
      const rawNeedles = options.substrings ?? (
        Array.isArray(ctx.expected)
          ? ctx.expected.map((item) => String(item))
          : ctx.expected !== undefined
            ? [String(ctx.expected)]
            : []
      );
      if (rawNeedles.length === 0) {
        return { score: 0, passed: false, metadata: { reason: "no expected substrings" } };
      }
      const rawHaystack = stringifyOutput(ctx.output);
      const haystack = caseSensitive ? rawHaystack : rawHaystack.toLowerCase();
      const matched: string[] = [];
      const missing: string[] = [];
      for (const needle of rawNeedles) {
        const normalized = caseSensitive ? needle : needle.toLowerCase();
        if (haystack.includes(normalized)) {
          matched.push(needle);
        } else {
          missing.push(needle);
        }
      }
      const score = matched.length / rawNeedles.length;
      const passed = requireAll ? missing.length === 0 : matched.length > 0;
      return { score, passed, metadata: { matched, missing } };
    },
  });
}
