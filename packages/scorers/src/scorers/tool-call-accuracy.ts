// packages/scorers/src/scorers/tool-call-accuracy.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | tool-call accuracy scorer

import { canonicalJson } from "evalvcr/schemas";
import { createScorer } from "evalvcr/scorer";
import type { Scorer, ScorerInput } from "evalvcr/types";

export interface ToolCallSpec {
  name: string;
  args?: unknown;
}

export interface ToolCallAccuracyOptions {
  name?: string;
  matchArgs?: boolean;
}

function extractCalls(source: unknown, ctx?: ScorerInput): ToolCallSpec[] {
  const list = Array.isArray(source)
    ? source
    : source && typeof source === "object" && Array.isArray((source as { toolCalls?: unknown[] }).toolCalls)
      ? (source as { toolCalls: unknown[] }).toolCalls
      : [];
  const parsed = list.map((item) => {
    if (typeof item === "string") return { name: item };
    const rec = item as Record<string, unknown>;
    const toolName = typeof rec.name === "string" ? rec.name : typeof rec.toolName === "string" ? rec.toolName : "";
    return { name: toolName, args: rec.args ?? rec.arguments ?? rec.input };
  }).filter((item) => item.name.length > 0);
  if (parsed.length > 0 || !ctx?.traces) return parsed;
  return ctx.traces
    .filter((t) => t.kind === "tool" || t.kind === "mcp")
    .map((t) => ({ name: t.name, args: t.attributes?.args }));
}

export function toolCallAccuracy(options: ToolCallAccuracyOptions = {}): Scorer {
  const name = options.name ?? "toolCallAccuracy";
  const matchArgs = options.matchArgs ?? true;

  return createScorer({
    name,
    description: "Scores F1 accuracy of actual tool calls against expected tool calls",
    scorer(ctx) {
      const expected = extractCalls(ctx.expected);
      const actual = extractCalls(ctx.output, ctx);
      if (expected.length === 0 && actual.length === 0) return { score: 1, passed: true, metadata: { matched: 0 } };
      if (expected.length === 0 || actual.length === 0) return { score: 0, passed: false, metadata: { matched: 0 } };

      const used = new Set<number>();
      let matched = 0;
      for (const exp of expected) {
        const idx = actual.findIndex((act, i) => {
          if (used.has(i) || act.name !== exp.name) return false;
          if (!matchArgs || exp.args === undefined) return true;
          return canonicalJson(act.args) === canonicalJson(exp.args);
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
