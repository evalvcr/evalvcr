// packages/scorers/src/scorers/tool-call-count-budget.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | enforces upper and lower bounds on tool call counts

import { createScorer } from "evalvcr/scorer";
import type { Scorer, ScorerInput } from "evalvcr/types";

export interface ToolCallCountBudgetOptions {
  name?: string;
  minCalls?: number;
  perToolMax?: Record<string, number>;
}

function extractCallNames(ctx: ScorerInput): string[] {
  const out = ctx.output;
  const rawList = Array.isArray(out)
    ? out
    : out && typeof out === "object" && Array.isArray((out as { toolCalls?: unknown[] }).toolCalls)
      ? (out as { toolCalls: unknown[] }).toolCalls
      : [];
  const names = rawList
    .map((item) => {
      if (typeof item === "string") return item;
      if (!item || typeof item !== "object") return "";
      const rec = item as Record<string, unknown>;
      return typeof rec.name === "string"
        ? rec.name
        : typeof rec.toolName === "string"
          ? rec.toolName
          : "";
    })
    .filter((n) => n.length > 0);
  if (names.length > 0 || !ctx.traces) return names;
  return ctx.traces
    .filter((t) => t.kind === "tool" || t.kind === "mcp")
    .map((t) => t.name);
}

export function toolCallCountBudget(
  maxCalls: number,
  options: ToolCallCountBudgetOptions = {}
): Scorer {
  const name = options.name ?? "toolCallCountBudget";
  const safeMax = Math.max(0, Math.floor(maxCalls));
  const minCalls = Math.max(0, Math.floor(options.minCalls ?? 0));
  const perToolMax = options.perToolMax ?? {};

  return createScorer({
    name,
    description: "Enforces total and per-tool invocation budgets to prevent runaway agent loops",
    scorer(ctx) {
      const names = extractCallNames(ctx);
      const totalCalls = names.length;
      const counts: Record<string, number> = {};
      for (const tool of names) counts[tool] = (counts[tool] ?? 0) + 1;

      const violations: string[] = [];
      if (totalCalls > safeMax) violations.push(`total ${totalCalls} > max ${safeMax}`);
      if (totalCalls < minCalls) violations.push(`total ${totalCalls} < min ${minCalls}`);
      for (const [tool, limit] of Object.entries(perToolMax)) {
        const count = counts[tool] ?? 0;
        if (count > limit) violations.push(`${tool} ${count} > max ${limit}`);
      }

      const passed = violations.length === 0;
      const score = passed
        ? 1
        : totalCalls > safeMax && safeMax > 0
          ? Math.max(0, safeMax / totalCalls)
          : 0;
      return {
        score,
        passed,
        metadata: { totalCalls, maxCalls: safeMax, minCalls, counts, violations },
      };
    },
  });
}
