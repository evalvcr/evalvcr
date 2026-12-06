// packages/scorers/src/scorers/no-duplicate-tool-calls.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | detects repeated agent tool-call loops

import { canonicalJson } from "evalvcr/schemas";
import { createScorer } from "evalvcr/scorer";
import type { Scorer, ScorerInput } from "evalvcr/types";

export interface NoDuplicateToolCallsOptions {
  name?: string;
  maxRepeats?: number;
  ignoreArgs?: boolean;
}

interface ExtractedCall {
  name: string;
  args: unknown;
}

function extractCalls(ctx: ScorerInput): ExtractedCall[] {
  const out = ctx.output;
  const rawList = Array.isArray(out)
    ? out
    : out && typeof out === "object" && Array.isArray((out as { toolCalls?: unknown[] }).toolCalls)
      ? (out as { toolCalls: unknown[] }).toolCalls
      : [];
  const parsed = rawList
    .map((item) => {
      if (typeof item === "string") return { name: item, args: null };
      if (!item || typeof item !== "object") return { name: "", args: null };
      const rec = item as Record<string, unknown>;
      const toolName = typeof rec.name === "string" ? rec.name : typeof rec.toolName === "string" ? rec.toolName : "";
      return { name: toolName, args: rec.args ?? rec.arguments ?? rec.input ?? null };
    })
    .filter((item) => item.name.length > 0);
  if (parsed.length > 0 || !ctx.traces) return parsed;
  return ctx.traces
    .filter((t) => t.kind === "tool" || t.kind === "mcp")
    .map((t) => ({ name: t.name, args: t.attributes?.args ?? null }));
}

export function noDuplicateToolCalls(options: NoDuplicateToolCallsOptions = {}): Scorer {
  const name = options.name ?? "noDuplicateToolCalls";
  const maxRepeats = Math.max(1, Math.floor(options.maxRepeats ?? 1));
  const ignoreArgs = options.ignoreArgs === true;

  return createScorer({
    name,
    description: "Flags duplicate tool calls that indicate agent retry loops",
    scorer(ctx) {
      const calls = extractCalls(ctx);
      if (calls.length === 0) {
        return { score: 1, passed: true, metadata: { totalCalls: 0, duplicates: 0 } };
      }
      const counts = new Map<string, number>();
      let duplicateCalls = 0;
      const repeatedTools: string[] = [];
      for (const call of calls) {
        const key = ignoreArgs ? call.name : `${call.name}:${canonicalJson(call.args)}`;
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
