// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/src/report-diff.ts
// language: TypeScript | runtime: Browser SPA (ES2022) | re-exports core diffReports + UI budget helpers

import {
  diffReports as coreDiffReports,
  evaluateReportRegressionBudgets as coreEvaluateReportRegressionBudgets,
} from "../../../packages/core/src/diff.js";
import { redactExportText, type ExportRedactionOptions } from "./export-redact";
import type {
  ReportDiffBudgetOptions,
  ReportDiffV1,
  ReportV1,
} from "./types";

export function evaluateReportRegressionBudgets(
  baseline: ReportV1,
  current: ReportV1,
  diff: ReportDiffV1,
  options: ReportDiffBudgetOptions = {}
) {
  return coreEvaluateReportRegressionBudgets(
    baseline as never,
    current as never,
    options,
    diff as never
  );
}

export function diffReportsInBrowser(
  baseline: ReportV1,
  current: ReportV1,
  budgetOptions: ReportDiffBudgetOptions = {}
): ReportDiffV1 {
  const safeBudget =
    budgetOptions && typeof budgetOptions === "object" ? budgetOptions : {};
  return coreDiffReports(baseline as never, current as never, safeBudget) as unknown as ReportDiffV1;
}

export function renderBudgetGateCliFlags(budget: ReportDiffBudgetOptions): string {
  const parts = ["evalvcr diff-reports baseline.json current.json"];
  if (budget.maxScoreDrop !== undefined) parts.push(`--max-score-drop ${budget.maxScoreDrop}`);
  if (budget.maxLatencyIncreasePct !== undefined) {
    parts.push(`--max-latency-increase-pct ${budget.maxLatencyIncreasePct}`);
  }
  if (budget.maxTokenIncreasePct !== undefined) {
    parts.push(`--max-token-increase-pct ${budget.maxTokenIncreasePct}`);
  }
  if (budget.maxCostIncreaseUsd !== undefined) {
    parts.push(`--max-cost-increase-usd ${budget.maxCostIncreaseUsd}`);
  }
  if (budget.failOnNewFinding !== undefined) {
    parts.push(`--fail-on-new-finding ${budget.failOnNewFinding}`);
  }
  return parts.join(" ");
}

export function renderBudgetGateActionYaml(budget: ReportDiffBudgetOptions): string {
  const lines = [
    `- uses: evalvcr/evalvcr-action@v0.7.0`,
    `  with:`,
    `    baseline-report: .evalvcr/baseline-report.json`,
  ];
  if (budget.maxScoreDrop !== undefined) lines.push(`    max-score-drop: "${budget.maxScoreDrop}"`);
  if (budget.maxLatencyIncreasePct !== undefined) {
    lines.push(`    max-latency-increase-pct: "${budget.maxLatencyIncreasePct}"`);
  }
  if (budget.maxTokenIncreasePct !== undefined) {
    lines.push(`    max-token-increase-pct: "${budget.maxTokenIncreasePct}"`);
  }
  if (budget.maxCostIncreaseUsd !== undefined) {
    lines.push(`    max-cost-increase-usd: "${budget.maxCostIncreaseUsd}"`);
  }
  if (budget.failOnNewFinding !== undefined) {
    lines.push(`    fail-on-new-finding: "${budget.failOnNewFinding}"`);
  }
  return lines.join("\n");
}

export function formatReportDiffMarkdown(
  diff: ReportDiffV1,
  options?: ExportRedactionOptions
): string {
  const lines = [
    `## evalvcr Baseline Report Diff`,
    ``,
    `- **Baseline:** \`${redactExportText(diff.baseline.runId, options)}\` (${diff.baseline.status}, avg ${(diff.baseline.averageScore * 100).toFixed(1)}%)`,
    `- **Current:** \`${redactExportText(diff.current.runId, options)}\` (${diff.current.status}, avg ${(diff.current.averageScore * 100).toFixed(1)}%)`,
    `- **Has Regression:** \`${diff.hasRegression}\``,
    `- **Deltas:** score ${diff.deltas.averageScore >= 0 ? "+" : ""}${diff.deltas.averageScore.toFixed(4)}, latency ${diff.deltas.totalDurationMs >= 0 ? "+" : ""}${diff.deltas.totalDurationMs}ms, tokens ${diff.deltas.totalTokens >= 0 ? "+" : ""}${diff.deltas.totalTokens}, cost ${diff.deltas.totalCostUsd >= 0 ? "+" : ""}$${diff.deltas.totalCostUsd.toFixed(4)}`,
  ];
  if (diff.budgetChecks && diff.budgetChecks.length > 0) {
    lines.push("", "### Regression Budget Gates", "");
    for (const chk of diff.budgetChecks) {
      lines.push(
        `- **${chk.passed ? "PASS" : "BREACH"}** \`${redactExportText(chk.metric, options)}\`: ${redactExportText(chk.message, options)}`
      );
    }
  }
  if (diff.regressions.length > 0) {
    lines.push("", "### Regressed Cases", "");
    for (const item of diff.regressions) {
      lines.push(
        `- \`${redactExportText(item.suite, options)} / ${redactExportText(item.caseName, options)}\`: ${(item.baselineScore * 100).toFixed(1)}% -> ${(item.currentScore * 100).toFixed(1)}%`
      );
    }
  }
  return lines.join("\n");
}
