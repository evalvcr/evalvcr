// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/scorers/src/scorers/latency-budget.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | latency budget scorer

import { createScorer } from "evalvcr/scorer";
import type { Scorer } from "evalvcr/types";

export interface LatencyBudgetOptions {
  name?: string;
  maxMs?: number;
  softFail?: boolean;
}

export function latencyBudget(
  maxMsOrOptions: number | (LatencyBudgetOptions & { maxMs: number }),
  extraOptions: LatencyBudgetOptions = {}
): Scorer {
  const opts = typeof maxMsOrOptions === "number"
    ? { ...extraOptions, maxMs: maxMsOrOptions }
    : maxMsOrOptions;
  const maxMs = Number.isFinite(opts.maxMs) ? Math.max(1, opts.maxMs) : 1;
  const name = opts.name ?? "latencyBudget";
  const softFail = opts.softFail ?? true;
  const unavailable = "durationMs unavailable";

  return createScorer({
    name,
    description: `Enforces latency budget <= ${maxMs}ms`,
    scorer(ctx) {
      const traces = ctx.traces ?? [];
      const traceTotal = traces.length > 0 && traces.every((s) => Number.isFinite(s.durationMs) && s.durationMs >= 0)
        ? traces.reduce((sum, span) => sum + span.durationMs, 0)
        : undefined;
      const actualMs = ctx.durationMs ?? traceTotal;
      if (ctx.durationMs === undefined && traces.length === 0) {
        return { score: 0, passed: false, metadata: { maxMs, reason: unavailable } };
      }
      if (actualMs === undefined || !Number.isFinite(actualMs) || actualMs < 0) {
        return { score: 0, passed: false, metadata: { maxMs, reason: unavailable } };
      }
      if (actualMs <= maxMs) {
        return { score: 1, passed: true, metadata: { actualMs, maxMs } };
      }
      const score = softFail ? Math.max(0, 1 - (actualMs - maxMs) / maxMs) : 0;
      return { score, passed: false, metadata: { actualMs, maxMs, overByMs: actualMs - maxMs } };
    },
  });
}
