// apps/playground/src/markdown.ts
// language: TypeScript | runtime: Browser SPA (ES2022) | Markdown PR summary generator

import { computeCassetteDrift } from "./schema";
import type {
  CassetteV1,
  LoadedArtifact,
  ReportV1,
  SecurityFindingV1,
} from "./types";

function escapeCell(value: unknown): string {
  const str = String(value ?? "");
  return str
    .replace(/\\/g, "\\\\")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\|/g, "\\|")
    .replace(/`/g, "\\`")
    .replace(/\r?\n/g, " ")
    .trim();
}

function formatPct(value: number): string {
  return `${(value * 100).toFixed(1)}%`;
}

function formatCost(cost: number): string {
  return `$${cost.toFixed(4)}`;
}

export function collectReportFindings(report: ReportV1): SecurityFindingV1[] {
  if (Array.isArray(report.findings) && report.findings.length > 0) {
    return report.findings;
  }
  const collected: SecurityFindingV1[] = [];
  for (const suite of report.suites ?? []) {
    for (const c of suite.cases ?? []) {
      for (const trial of c.trials ?? []) {
        for (const score of trial.scores ?? []) {
          if (score?.findings) {
            collected.push(...score.findings);
          }
        }
      }
    }
  }
  return collected;
}

export function generateReportMarkdown(report: ReportV1): string {
  const icon =
    report.status === "passed"
      ? "✅"
      : report.status === "failed"
        ? "❌"
        : "⚠️";
  const lines: string[] = [
    `## ${icon} evalvcr Evaluation Summary (\`${escapeCell(report.status.toUpperCase())}\`)`,
    "",
    `- **Run ID:** \`${escapeCell(report.runId)}\` | **Mode:** \`${escapeCell(report.mode)}\` | **Runtime:** \`${escapeCell(report.runtime.language)} ${escapeCell(report.runtime.version)}\``,
    `- **Score:** **${formatPct(report.summary.averageScore)}** (threshold ${formatPct(report.threshold)}) | **Pass Rate:** ${formatPct(report.summary.passRate)} (${report.summary.casesPassed}/${report.summary.casesTotal} cases)`,
    `- **Usage:** ${report.summary.totalTokens.toLocaleString("en-US")} tokens · ${formatCost(report.summary.totalCostUsd)} · ${Math.round(report.summary.totalDurationMs)} ms`,
    "",
    "| Suite | Cases | Avg Score | Threshold | Duration | Status |",
    "| :--- | :---: | :---: | :---: | :---: | :---: |",
  ];

  for (const suite of report.suites) {
    const passedCases = suite.cases.filter((c) => c.passed).length;
    const statusBadge = suite.passed ? "PASS" : "FAIL";
    lines.push(
      `| ${escapeCell(suite.name)} | ${passedCases}/${suite.cases.length} | ${formatPct(suite.averageScore)} | ${formatPct(suite.threshold)} | ${Math.round(suite.durationMs)} ms | **${statusBadge}** |`
    );
  }

  const allFindings = collectReportFindings(report);
  if (allFindings.length > 0) {
    const errCount = allFindings.filter((f) => f.severity === "error").length;
    const warnCount = allFindings.filter((f) => f.severity === "warning").length;
    const infoCount = allFindings.filter((f) => f.severity === "info").length;
    lines.push("");
    lines.push(
      `### Security & Integrity Findings (${allFindings.length} total: ${errCount} error, ${warnCount} warning, ${infoCount} info)`
    );
    lines.push("");
    lines.push("| Severity | Rule | Location | Message |");
    lines.push("| :--- | :--- | :--- | :--- |");
    for (const finding of allFindings.slice(0, 15)) {
      const location =
        [finding.suite, finding.caseName].filter(Boolean).join(" / ") ||
        finding.file ||
        "-";
      lines.push(
        `| \`${escapeCell(finding.severity)}\` | \`${escapeCell(finding.ruleId)}\` | ${escapeCell(location)} | ${escapeCell(finding.message)} |`
      );
    }
  } else {
    lines.push("");
    lines.push("_No security or integrity findings detected._");
  }

  return lines.join("\n");
}

export function generateCassetteMarkdown(cassette: CassetteV1): string {
  let totalTokens = 0;
  let totalCost = 0;
  for (const item of cassette.interactions) {
    totalTokens +=
      item.usage?.totalTokens ??
      (item.usage?.inputTokens ?? 0) + (item.usage?.outputTokens ?? 0);
    totalCost += item.usage?.costUsd ?? 0;
  }

  const rulesSummary =
    cassette.scrubbing.rulesApplied.length > 0
      ? cassette.scrubbing.rulesApplied.map((r) => escapeCell(r)).join(", ")
      : "none";

  const lines: string[] = [
    `## 📼 evalvcr Cassette Summary: \`${escapeCell(cassette.name)}\``,
    "",
    `- **Schema:** \`${escapeCell(cassette.schemaVersion)}\` | **Runtime:** \`${escapeCell(cassette.runtime.language)} ${escapeCell(cassette.runtime.sdkVersion)}\``,
    `- **Interactions:** ${cassette.interactions.length} | **Scrubbed Secrets/PII:** ${cassette.scrubbing.redactedCount} (${rulesSummary})`,
    `- **Tokens & Cost:** ${totalTokens.toLocaleString("en-US")} tokens · ${formatCost(totalCost)}`,
    "",
    "| # | Kind | Provider | Target / Method | Duration | Scrubbed |",
    "| :---: | :--- | :--- | :--- | :---: | :---: |",
  ];

  for (const item of cassette.interactions) {
    const target =
      item.request.mcp?.method ??
      item.request.sdk?.operation ??
      item.request.target;
    lines.push(
      `| ${item.seq} | \`${escapeCell(item.kind)}\` | ${escapeCell(item.provider)} | \`${escapeCell(target)}\` | ${Math.round(item.durationMs)} ms | ${item.scrubbedFields?.length ?? 0} |`
    );
  }

  return lines.join("\n");
}

export interface MarkdownSummaryOptions {
  ignoreResponse?: boolean;
  customActualCassette?: CassetteV1 | null;
}

export function generateDriftMarkdown(
  name: string,
  expected: CassetteV1,
  actual: CassetteV1,
  ignoreResponse = false
): string {
  const drift = computeCassetteDrift(expected, actual, { ignoreResponse });
  const icon = drift.hasDrift ? "❌" : "✅";
  const lines: string[] = [
    `## ${icon} evalvcr Strict Replay Drift Report: \`${escapeCell(name)}\``,
    "",
    `- **Matched:** ${drift.matchedCount} | **Drifted:** ${drift.driftedCount} | **Missing:** ${drift.missingCount} | **Extra:** ${drift.extraCount}`,
    "",
    "| Seq | Status | Kind / Target | Diff Paths |",
    "| :---: | :---: | :--- | :--- |",
  ];

  for (const entry of drift.entries) {
    const target = entry.actualTarget ?? entry.expectedTarget ?? "-";
    const diffSummary =
      entry.diffs.length > 0
        ? entry.diffs
            .slice(0, 3)
            .map((d) => `\`${escapeCell(d.path)}\``)
            .join(", ")
        : "exact fingerprint match";
    lines.push(
      `| ${entry.seq} | **${escapeCell(entry.status.toUpperCase())}** | \`${escapeCell(target)}\` | ${diffSummary} |`
    );
  }

  return lines.join("\n");
}

export function generateMarkdownSummary(
  artifact: LoadedArtifact,
  options: MarkdownSummaryOptions = {}
): string {
  if (artifact.kind === "report") {
    return generateReportMarkdown(artifact.report);
  }
  if (artifact.kind === "cassette") {
    if (options.customActualCassette) {
      return generateDriftMarkdown(
        `${artifact.cassette.name} vs ${options.customActualCassette.name}`,
        artifact.cassette,
        options.customActualCassette,
        options.ignoreResponse === true
      );
    }
    return generateCassetteMarkdown(artifact.cassette);
  }
  if (artifact.kind === "diff") {
    const diff = artifact.diff;
    const lines = [
      `## evalvcr Cassette Diff: ${diff.hasDrift ? "DRIFT DETECTED" : "CLEAN"}`,
      "",
      `- **Baseline:** \`${escapeCell(diff.baseline.name)}\` (${diff.summary.baselineInteractions} interactions)`,
      `- **Actual:** \`${escapeCell(diff.actual.name)}\` (${diff.summary.actualInteractions} interactions)`,
      `- **Summary:** ${diff.summary.matchedCount} matched \u00b7 ${diff.summary.driftedCount} drifted \u00b7 ${diff.summary.missingCount} missing \u00b7 ${diff.summary.extraCount} extra (${diff.summary.totalDiffs} field diff(s))`,
      "",
      "| Seq | Status | Kind / Target | Diff Paths |",
      "| :---: | :---: | :--- | :--- |",
    ];
    for (const entry of diff.entries ?? []) {
      const target = entry.actualTarget ?? entry.expectedTarget ?? "-";
      const diffs = Array.isArray(entry.diffs) ? entry.diffs : [];
      const diffSummary =
        diffs.length > 0
          ? diffs
              .slice(0, 3)
              .map((d) => `\`${escapeCell(d.path)}\``)
              .join(", ")
          : "exact fingerprint match";
      lines.push(
        `| ${entry.seq} | **${escapeCell(String(entry.status ?? "").toUpperCase())}** | \`${escapeCell(target)}\` | ${diffSummary} |`
      );
    }
    return lines.join("\n");
  }
  return generateDriftMarkdown(
    artifact.name,
    artifact.expected,
    artifact.actual,
    options.ignoreResponse === true
  );
}
