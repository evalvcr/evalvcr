// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/scorers/src/scorers/token-cost-budget.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | token & cost budget scorer

import { createScorer } from "evalvcr/scorer";
import type { Scorer } from "evalvcr/types";

export interface TokenCostBudgetOptions {
  name?: string;
  maxTokens?: number;
  maxCostUsd?: number;
}

function budgetRatio(actual: number | undefined, limit: number | undefined): number {
  if (limit === undefined) return 1;
  if (!Number.isFinite(limit) || limit < 0) return 0;
  if (actual === undefined || !Number.isFinite(actual) || actual < 0) return 0;
  if (limit === 0) return actual === 0 ? 1 : 0;
  if (actual <= limit) return 1;
  return Math.max(0, 1 - (actual - limit) / limit);
}

export function tokenCostBudget(options: TokenCostBudgetOptions): Scorer {
  const name = options.name ?? "tokenCostBudget";
  const { maxTokens, maxCostUsd } = options;

  return createScorer({
    name,
    description: "Enforces token count and USD cost budgets",
    scorer(ctx) {
      if (maxTokens === undefined && maxCostUsd === undefined) {
        return { score: 0, passed: false, metadata: { reason: "no budget configured" } };
      }
      const totalTokens = ctx.usage?.totalTokens ??
        (ctx.usage?.inputTokens !== undefined || ctx.usage?.outputTokens !== undefined
          ? (ctx.usage?.inputTokens ?? 0) + (ctx.usage?.outputTokens ?? 0)
          : undefined);
      const costUsd = ctx.usage?.costUsd;

      const tokenScore = budgetRatio(totalTokens, maxTokens);
      const costScore = budgetRatio(costUsd, maxCostUsd);
      const score = Math.min(tokenScore, costScore);
      const withinTokens = maxTokens === undefined || (Number.isFinite(maxTokens) && totalTokens !== undefined && Number.isFinite(totalTokens) && totalTokens >= 0 && (maxTokens > 0 ? totalTokens <= maxTokens : maxTokens === 0 && totalTokens === 0));
      const withinCost = maxCostUsd === undefined || (Number.isFinite(maxCostUsd) && costUsd !== undefined && Number.isFinite(costUsd) && costUsd >= 0 && (maxCostUsd > 0 ? costUsd <= maxCostUsd : maxCostUsd === 0 && costUsd === 0));

      return {
        score,
        passed: withinTokens && withinCost,
        metadata: { totalTokens, maxTokens, costUsd, maxCostUsd, tokenScore, costScore },
      };
    },
  });
}
