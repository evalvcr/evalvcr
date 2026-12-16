// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/scorers/src/scorers/tool-call-count-budget.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | enforces upper and lower bounds on tool call counts

import { createScorer } from "evalvcr/scorer";
import type { Scorer } from "evalvcr/types";
import { extractToolCalls } from "../guard-helpers.js";

export interface ToolCallCountBudgetOptions {
  name?: string;
  minCalls?: number;
  perToolMax?: Record<string, number>;
}

function finiteLimit(value: number): number {
  return Number.isFinite(value) ? Math.max(0, Math.floor(value)) : 0;
}

export function toolCallCountBudget(
  maxCalls: number,
  options: ToolCallCountBudgetOptions = {}
): Scorer {
  const name = options.name ?? "toolCallCountBudget";
  const safeMax = finiteLimit(maxCalls);
  const minCalls = finiteLimit(options.minCalls ?? 0);
  const perToolMax = options.perToolMax ?? {};

  return createScorer({
    name,
    description: "Enforces total and per-tool invocation budgets to prevent runaway agent loops",
    scorer(ctx) {
      const names = extractToolCalls(ctx.output, ctx).map((call) => call.name);
      const totalCalls = names.length;
      const counts = new Map<string, number>();
      for (const tool of names) counts.set(tool, (counts.get(tool) ?? 0) + 1);

      const violations: string[] = [];
      if (totalCalls > safeMax) violations.push(`total ${totalCalls} > max ${safeMax}`);
      if (totalCalls < minCalls) violations.push(`total ${totalCalls} < min ${minCalls}`);
      let perToolBreach = false;
      for (const [tool, rawLimit] of Object.entries(perToolMax)) {
        const limit = finiteLimit(rawLimit);
        const count = counts.get(tool) ?? 0;
        if (count > limit) {
          perToolBreach = true;
          violations.push(`${tool} ${count} > max ${limit}`);
        }
      }

      const passed = violations.length === 0;
      const score = passed
        ? 1
        : perToolBreach
          ? 0
          : totalCalls > safeMax && safeMax > 0
            ? Math.max(0, safeMax / totalCalls)
            : 0;
      return {
        score,
        passed,
        metadata: { totalCalls, maxCalls: safeMax, minCalls, counts: Object.fromEntries(counts), violations },
      };
    },
  });
}
