// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/scorers/src/scorers/json-path-equals.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | deterministic JSON path equality scorer

import { canonicalJson } from "evalvcr/schemas";
import { createScorer } from "evalvcr/scorer";
import type { Scorer } from "evalvcr/types";

export interface JsonPathEqualsOptions {
  name?: string;
}

type PathToken = string | number;

function parseJsonPath(rawPath: string): PathToken[] | null {
  const trimmed = rawPath.trim().replace(/^\$\.?/, "");
  if (!trimmed) return [];
  const tokens: PathToken[] = [];
  let i = 0;
  while (i < trimmed.length) {
    if (trimmed[i] === ".") { i += 1; continue; }
    if (trimmed[i] === "[") {
      const close = trimmed.indexOf("]", i + 1);
      if (close === -1) return null;
      const inside = trimmed.slice(i + 1, close).trim();
      if (!inside) return null;
      tokens.push(/^\d+$/.test(inside) ? Number(inside) : inside.replace(/^['"]|['"]$/g, ""));
      i = close + 1;
      continue;
    }
    let end = i;
    while (end < trimmed.length && trimmed[end] !== "." && trimmed[end] !== "[") end += 1;
    if (end === i) return null;
    tokens.push(trimmed.slice(i, end));
    i = end;
  }
  return tokens;
}

function resolvePath(root: unknown, tokens: PathToken[]): { found: boolean; value: unknown } {
  let cur: unknown = root;
  for (const token of tokens) {
    if (typeof token === "number") {
      if (!Array.isArray(cur) || token < 0 || token >= cur.length) return { found: false, value: undefined };
      cur = cur[token];
    } else {
      if (!cur || typeof cur !== "object" || Array.isArray(cur)) return { found: false, value: undefined };
      if (!Object.prototype.hasOwnProperty.call(cur, token)) return { found: false, value: undefined };
      cur = (cur as Record<string, unknown>)[token];
    }
  }
  return { found: true, value: cur };
}

export function jsonPathEquals(
  path: string,
  expected: unknown,
  options: JsonPathEqualsOptions = {}
): Scorer {
  const name = options.name ?? "jsonPathEquals";
  const tokens = parseJsonPath(path);
  return createScorer({
    name,
    description: "Checks canonical JSON equality at a structured path inside output",
    scorer(ctx) {
      if (tokens === null) return { score: 0, passed: false, metadata: { path, found: false, reason: "malformed JSON path" } };
      let source: unknown = ctx.output;
      if (typeof source === "string") {
        try { source = JSON.parse(source) as unknown; } catch { return { score: 0, passed: false, metadata: { path, found: false, reason: "Output is not valid JSON" } }; }
      }
      const { found, value } = resolvePath(source, tokens);
      const passed = found && canonicalJson(value) === canonicalJson(expected);
      return { score: passed ? 1 : 0, passed, metadata: { path, found, ...(found ? { actual: value } : {}) } };
    },
  });
}
