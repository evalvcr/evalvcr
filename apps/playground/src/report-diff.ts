// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/src/report-diff.ts
// language: TypeScript | runtime: Browser SPA (ES2022) | baseline vs current ReportV1 regression diff & budget gates

import { scrubText } from "./scrub";
import type {
  FindingSeverity,
  ReportBudgetCheck,
  ReportCaseDiffItem,
  ReportCasePresenceItem,
  ReportDiffBudgetOptions,
  ReportDiffBudgetResult,
  ReportDiffFindingGate,
  ReportDiffSideSummary,
  ReportDiffV1,
  ReportFindingDiffItem,
  ReportStatus,
  ReportV1,
} from "./types";

function compareOrdinal(a: string, b: string): number {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

function roundDelta(value: number): number {
  if (Math.abs(value) >= Number.MAX_SAFE_INTEGER / 1_000_000) return value;
  const rounded = Math.round(value * 1_000_000) / 1_000_000;
  return Object.is(rounded, -0) ? 0 : rounded;
}

function statusSeverityRank(status: ReportStatus): number {
  if (status === "passed") return 0;
  if (status === "failed") return 1;
  return 2;
}

function severityCount(report: ReportV1, sev: FindingSeverity): number {
  const bySev = report.summary?.findingsBySeverity;
  if (bySev && typeof bySev[sev] === "number" && Number.isFinite(bySev[sev])) {
    return bySev[sev];
  }
  return (report.findings ?? []).filter((f) => f.severity === sev).length;
}

interface NormalizedCaseRecord {
  key: string;
  suite: string;
  caseName: string;
  passed: boolean;
  score: number;
}

function indexReportCases(report: ReportV1): Map<string, NormalizedCaseRecord> {
  const out = new Map<string, NormalizedCaseRecord>();
  const seen = new Map<string, number>();
  for (let sIdx = 0; sIdx < (report.suites ?? []).length; sIdx += 1) {
    const suite = report.suites[sIdx]!;
    const suiteId =
      typeof suite.id === "string" && suite.id.length > 0
        ? suite.id
        : typeof suite.name === "string" && suite.name.length > 0
          ? suite.name
          : `suite-${sIdx}`;
    const suiteDisplay = scrubText(
      typeof suite.name === "string" && suite.name.length > 0 ? suite.name : suiteId
    );
    for (let cIdx = 0; cIdx < (suite.cases ?? []).length; cIdx += 1) {
      const tc = suite.cases[cIdx]!;
      const caseId =
        typeof tc.id === "string" && tc.id.length > 0
          ? tc.id
          : typeof tc.name === "string" && tc.name.length > 0
            ? tc.name
            : `case-${cIdx}`;
      const caseDisplay = scrubText(
        typeof tc.name === "string" && tc.name.length > 0 ? tc.name : caseId
      );
      const baseKey = `${suiteId}\0${caseId}`;
      const dupIdx = (seen.get(baseKey) ?? 0) + 1;
      seen.set(baseKey, dupIdx);
      const key = dupIdx === 1 ? baseKey : `${baseKey}\0#${dupIdx}`;
      out.set(key, {
        key,
        suite: suiteDisplay,
        caseName: dupIdx === 1 ? caseDisplay : `${caseDisplay} (#${dupIdx})`,
        passed: tc.passed === true,
        score: Number.isFinite(tc.averageScore) ? tc.averageScore : 0,
      });
    }
  }
  return out;
}

function indexReportFindings(report: ReportV1): Map<string, ReportFindingDiffItem> {
  const out = new Map<string, ReportFindingDiffItem>();
  const seen = new Map<string, number>();
  for (const f of report.findings ?? []) {
    const item: ReportFindingDiffItem = {
      ruleId: scrubText(f.ruleId),
      severity: f.severity,
      message: scrubText(f.message),
      ...(f.file ? { file: scrubText(f.file) } : {}),
      ...(f.suite ? { suite: scrubText(f.suite) } : {}),
      ...(f.caseName ? { caseName: scrubText(f.caseName) } : {}),
      ...(f.evidence ? { evidence: scrubText(f.evidence) } : {}),
      remediation: scrubText(f.remediation),
    };
    const baseKey = `${item.ruleId}\0${item.severity}\0${item.suite ?? ""}\0${item.caseName ?? ""}\0${item.file ?? ""}\0${item.message}`;
    const dupIdx = (seen.get(baseKey) ?? 0) + 1;
    seen.set(baseKey, dupIdx);
    const key = dupIdx === 1 ? baseKey : `${baseKey}\0#${dupIdx}`;
    out.set(key, item);
  }
  return out;
}

function sideSummary(report: ReportV1): ReportDiffSideSummary {
  return {
    runId: scrubText(report.runId),
    createdAt: scrubText(report.createdAt),
    mode: report.mode,
    status: report.status,
    averageScore: report.summary.averageScore,
    passRate: report.summary.passRate,
    casesTotal: report.summary.casesTotal,
    casesPassed: report.summary.casesPassed,
    casesFailed: report.summary.casesFailed,
    findingsCount: report.summary.findingsCount,
  };
}

function findingRank(sev: FindingSeverity): number {
  if (sev === "error") return 3;
  if (sev === "warning") return 2;
  return 1;
}

function gateRank(gate: ReportDiffFindingGate): number {
  if (gate === "error") return 3;
  if (gate === "warning") return 2;
  if (gate === "info") return 1;
  return 4;
}

export function evaluateReportRegressionBudgets(
  baseline: ReportV1,
  current: ReportV1,
  diff: ReportDiffV1,
  options: ReportDiffBudgetOptions = {}
): { budget: ReportDiffBudgetResult; budgetPassed: boolean; budgetChecks: ReportBudgetCheck[] } {
  const { maxScoreDrop, maxLatencyIncreasePct, maxTokenIncreasePct, maxCostIncreaseUsd } = options;
  const rawGate =
    options.failOnNewFinding === undefined
      ? "warning"
      : typeof options.failOnNewFinding === "string"
        ? options.failOnNewFinding.toLowerCase()
        : "";
  const gate: ReportDiffFindingGate =
    rawGate === "error" || rawGate === "warning" || rawGate === "info" || rawGate === "off"
      ? rawGate
      : "warning";
  const breaches: string[] = [];
  const budgetChecks: ReportBudgetCheck[] = [];

  function check(item: ReportBudgetCheck): void {
    budgetChecks.push(item);
    if (!item.passed) breaches.push(item.message);
  }

  const base = baseline.summary;
  const curr = current.summary;
  const { deltas, counts } = diff;

  if (maxScoreDrop !== undefined && Number.isFinite(maxScoreDrop)) {
    const drop = roundDelta(base.averageScore - curr.averageScore);
    check({
      metric: "scoreDrop",
      passed: drop <= maxScoreDrop,
      baseline: base.averageScore,
      current: curr.averageScore,
      delta: deltas.averageScore,
      limit: maxScoreDrop,
      message: `Average score dropped by ${drop.toFixed(4)} (max allowed: ${maxScoreDrop.toFixed(4)})`,
    });
    if (current.status === "error" && baseline.status !== "error") {
      breaches.push(`Run status degraded from ${baseline.status} to error`);
    }
    const newlyFailed = diff.regressions.filter((item) => item.baselinePassed && !item.currentPassed);
    if (newlyFailed.length) {
      breaches.push(`${newlyFailed.length} newly failing case(s) detected`);
    }
  } else {
    if (statusSeverityRank(current.status) > statusSeverityRank(baseline.status)) {
      breaches.push(`Run status degraded from ${baseline.status} to ${current.status}`);
    }
    if (deltas.averageScore < 0) {
      breaches.push(`Average score regressed by ${Math.abs(deltas.averageScore).toFixed(4)}`);
    }
    if (deltas.passRate < 0) {
      breaches.push(`Pass rate regressed by ${(Math.abs(deltas.passRate) * 100).toFixed(1)}%`);
    }
    if (counts.regressedCases) {
      breaches.push(`${counts.regressedCases} regressed case(s) detected`);
    }
  }

  const addedFailures = diff.addedCases.filter((item) => !item.passed);
  if (addedFailures.length) {
    breaches.push(`${addedFailures.length} added failing case(s) detected`);
  }

  for (const [metric, label, key, limit] of [
    ["latencyIncreasePct", "Latency", "totalDurationMs", maxLatencyIncreasePct],
    ["tokenIncreasePct", "Tokens", "totalTokens", maxTokenIncreasePct],
  ] as const) {
    if (limit === undefined || !Number.isFinite(limit)) continue;
    const before = base[key];
    const after = curr[key];
    const pct = before === 0 ? (after === 0 ? 0 : null) : ((after - before) / before) * 100;
    const pctChange = pct !== null && Number.isFinite(pct) ? roundDelta(pct) : null;
    check({
      metric,
      passed: pctChange !== null && pctChange <= limit,
      baseline: before,
      current: after,
      delta: deltas[key],
      pctChange,
      limit,
      message:
        pctChange === null
          ? `${label} increase is unbounded (${before === 0 ? "zero baseline" : "percentage overflow"})`
          : `${label} change: ${pctChange}% (max increase: ${limit}%)`,
    });
  }

  if (maxCostIncreaseUsd !== undefined && Number.isFinite(maxCostIncreaseUsd)) {
    check({
      metric: "costIncreaseUsd",
      passed: deltas.totalCostUsd <= maxCostIncreaseUsd,
      baseline: base.totalCostUsd,
      current: curr.totalCostUsd,
      delta: deltas.totalCostUsd,
      limit: maxCostIncreaseUsd,
      message: `Total cost increased by $${deltas.totalCostUsd.toFixed(4)} (max allowed: $${maxCostIncreaseUsd.toFixed(4)})`,
    });
  }

  const matching = diff.newFindings.filter(({ severity }) =>
    gate === "info" ||
    (gate === "warning" && severity !== "info") ||
    (gate === "error" && severity === "error")
  ).length;
  const errors = deltas.findingsBySeverity.error;
  const passed = gate === "off" || (!matching && errors <= 0);
  if (options.failOnNewFinding !== undefined || !passed) {
    check({
      metric: "newFindings",
      passed,
      baseline: 0,
      current: matching,
      delta: matching,
      limit: gate,
      message:
        !matching && !passed
          ? `Error finding count increased by ${errors}`
          : `${matching} new finding(s) at severity >= ${gate}`,
    });
  }

  const budgetPassed = breaches.length === 0;
  const budget: ReportDiffBudgetResult = {
    passed: budgetPassed,
    breaches,
    ...(maxScoreDrop !== undefined && Number.isFinite(maxScoreDrop) ? { maxScoreDrop } : {}),
    ...(maxLatencyIncreasePct !== undefined && Number.isFinite(maxLatencyIncreasePct)
      ? { maxLatencyIncreasePct }
      : {}),
    ...(maxTokenIncreasePct !== undefined && Number.isFinite(maxTokenIncreasePct)
      ? { maxTokenIncreasePct }
      : {}),
    ...(maxCostIncreaseUsd !== undefined && Number.isFinite(maxCostIncreaseUsd)
      ? { maxCostIncreaseUsd }
      : {}),
    ...(options.failOnNewFinding !== undefined ? { failOnNewFinding: gate } : {}),
  };
  return { budget, budgetPassed, budgetChecks };
}

export function diffReportsInBrowser(
  baseline: ReportV1,
  current: ReportV1,
  budgetOptions: ReportDiffBudgetOptions = {}
): ReportDiffV1 {
  const baseCases = indexReportCases(baseline);
  const currCases = indexReportCases(current);
  const regressions: ReportCaseDiffItem[] = [];
  const improvements: ReportCaseDiffItem[] = [];
  const addedCases: ReportCasePresenceItem[] = [];
  const removedCases: ReportCasePresenceItem[] = [];
  let unchangedCases = 0;

  for (const [key, b] of baseCases.entries()) {
    const c = currCases.get(key);
    if (!c) {
      removedCases.push({ suite: b.suite, caseName: b.caseName, passed: b.passed, score: b.score });
      continue;
    }
    const delta = roundDelta(c.score - b.score);
    const statusChanged = b.passed !== c.passed;
    const isRegression = (b.passed && !c.passed) || delta < 0;
    const isImprovement = (!b.passed && c.passed) || (!isRegression && delta > 0);
    if (isRegression) {
      regressions.push({
        suite: c.suite,
        caseName: c.caseName,
        baselinePassed: b.passed,
        currentPassed: c.passed,
        baselineScore: b.score,
        currentScore: c.score,
        scoreDelta: delta,
        statusChanged,
      });
    } else if (isImprovement) {
      improvements.push({
        suite: c.suite,
        caseName: c.caseName,
        baselinePassed: b.passed,
        currentPassed: c.passed,
        baselineScore: b.score,
        currentScore: c.score,
        scoreDelta: delta,
        statusChanged,
      });
    } else {
      unchangedCases += 1;
    }
  }

  for (const [key, c] of currCases.entries()) {
    if (!baseCases.has(key)) {
      addedCases.push({ suite: c.suite, caseName: c.caseName, passed: c.passed, score: c.score });
    }
  }

  const sortCaseDiff = (a: ReportCaseDiffItem, b: ReportCaseDiffItem) =>
    compareOrdinal(a.suite, b.suite) || compareOrdinal(a.caseName, b.caseName);
  const sortCasePresence = (a: ReportCasePresenceItem, b: ReportCasePresenceItem) =>
    compareOrdinal(a.suite, b.suite) || compareOrdinal(a.caseName, b.caseName);
  regressions.sort(sortCaseDiff);
  improvements.sort(sortCaseDiff);
  addedCases.sort(sortCasePresence);
  removedCases.sort(sortCasePresence);

  const baseFindings = indexReportFindings(baseline);
  const currFindings = indexReportFindings(current);
  const newFindings: ReportFindingDiffItem[] = [];
  const resolvedFindings: ReportFindingDiffItem[] = [];
  for (const [key, f] of currFindings.entries()) {
    if (!baseFindings.has(key)) newFindings.push(f);
  }
  for (const [key, f] of baseFindings.entries()) {
    if (!currFindings.has(key)) resolvedFindings.push(f);
  }

  const deltas = {
    averageScore: roundDelta(current.summary.averageScore - baseline.summary.averageScore),
    passRate: roundDelta(current.summary.passRate - baseline.summary.passRate),
    casesPassed: current.summary.casesPassed - baseline.summary.casesPassed,
    casesFailed: current.summary.casesFailed - baseline.summary.casesFailed,
    findingsCount: current.summary.findingsCount - baseline.summary.findingsCount,
    findingsBySeverity: {
      error: severityCount(current, "error") - severityCount(baseline, "error"),
      warning: severityCount(current, "warning") - severityCount(baseline, "warning"),
      info: severityCount(current, "info") - severityCount(baseline, "info"),
    },
    totalDurationMs: roundDelta(current.summary.totalDurationMs - baseline.summary.totalDurationMs),
    totalTokens: current.summary.totalTokens - baseline.summary.totalTokens,
    totalCostUsd: roundDelta(current.summary.totalCostUsd - baseline.summary.totalCostUsd),
  };

  const statusDegraded =
    statusSeverityRank(current.status) > statusSeverityRank(baseline.status);
  const hasRegression =
    statusDegraded ||
    deltas.averageScore < 0 ||
    deltas.passRate < 0 ||
    regressions.length > 0 ||
    deltas.findingsBySeverity.error > 0 ||
    newFindings.some((f) => f.severity === "error" || f.severity === "warning");

  const report: ReportDiffV1 = {
    schemaVersion: "evalvcr.report-diff.v1",
    hasRegression,
    baseline: sideSummary(baseline),
    current: sideSummary(current),
    deltas,
    counts: {
      regressedCases: regressions.length,
      improvedCases: improvements.length,
      unchangedCases,
      addedCases: addedCases.length,
      removedCases: removedCases.length,
      newFindings: newFindings.length,
      resolvedFindings: resolvedFindings.length,
    },
    regressions,
    improvements,
    addedCases,
    removedCases,
    newFindings,
    resolvedFindings,
  };

  if (!budgetOptions || typeof budgetOptions !== "object" || !Object.values(budgetOptions).some((value) => value !== undefined)) {
    return report;
  }
  const result = evaluateReportRegressionBudgets(baseline, current, report, budgetOptions);
  return { ...report, hasRegression: !result.budgetPassed, ...result };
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

export function formatReportDiffMarkdown(diff: ReportDiffV1): string {
  const lines = [
    `## evalvcr Baseline Report Diff`,
    ``,
    `- **Baseline:** \`${diff.baseline.runId}\` (${diff.baseline.status}, avg ${(diff.baseline.averageScore * 100).toFixed(1)}%)`,
    `- **Current:** \`${diff.current.runId}\` (${diff.current.status}, avg ${(diff.current.averageScore * 100).toFixed(1)}%)`,
    `- **Has Regression:** \`${diff.hasRegression}\``,
    `- **Deltas:** score ${diff.deltas.averageScore >= 0 ? "+" : ""}${diff.deltas.averageScore.toFixed(4)}, latency ${diff.deltas.totalDurationMs >= 0 ? "+" : ""}${diff.deltas.totalDurationMs}ms, tokens ${diff.deltas.totalTokens >= 0 ? "+" : ""}${diff.deltas.totalTokens}, cost ${diff.deltas.totalCostUsd >= 0 ? "+" : ""}$${diff.deltas.totalCostUsd.toFixed(4)}`,
  ];
  if (diff.budgetChecks && diff.budgetChecks.length > 0) {
    lines.push("", "### Regression Budget Gates", "");
    for (const chk of diff.budgetChecks) {
      lines.push(`- **${chk.passed ? "PASS" : "BREACH"}** \`${chk.metric}\`: ${chk.message}`);
    }
  }
  if (diff.regressions.length > 0) {
    lines.push("", "### Regressed Cases", "");
    for (const item of diff.regressions) {
      lines.push(
        `- \`${item.suite} / ${item.caseName}\`: ${(item.baselineScore * 100).toFixed(1)}% -> ${(item.currentScore * 100).toFixed(1)}%`
      );
    }
  }
  return lines.join("\n");
}
