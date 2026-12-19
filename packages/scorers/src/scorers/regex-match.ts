// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/scorers/src/scorers/regex-match.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | deterministic regular expression scorer

import { createScorer } from "evalvcr/scorer";
import type { Scorer } from "evalvcr/types";

export interface RegexMatchOptions {
  name?: string;
  flags?: string;
  invert?: boolean;
}

function toText(value: unknown): string {
  if (typeof value === "string") {
    return value;
  }
  if (value && typeof value === "object") {
    const rec = value as Record<string, unknown>;
    if (typeof rec.text === "string") {
      return rec.text;
    }
    if (typeof rec.content === "string") {
      return rec.content;
    }
  }
  return value === undefined || value === null ? "" : JSON.stringify(value);
}

export function regexMatch(
  pattern: RegExp | string,
  options: RegexMatchOptions = {}
): Scorer {
  const name = options.name ?? "regexMatch";
  const invert = options.invert === true;
  const rawFlags =
    options.flags ?? (pattern instanceof RegExp ? pattern.flags : "");
  const cleanFlags = rawFlags.replace(/[gy]/g, "");
  const compiled =
    pattern instanceof RegExp
      ? new RegExp(pattern.source, cleanFlags)
      : new RegExp(pattern, cleanFlags);

  return createScorer({
    name,
    description: "Validates output text against a regular expression",
    scorer(ctx) {
      const text = toText(ctx.output);
      const match = compiled.exec(text);
      const matched = match !== null;
      const passed = invert ? !matched : matched;
      return {
        score: passed ? 1 : 0,
        passed,
        metadata: {
          pattern: compiled.source,
          flags: compiled.flags,
          invert,
          matched,
          ...(match ? { match: match[0].slice(0, 120) } : {}),
        },
      };
    },
  });
}
