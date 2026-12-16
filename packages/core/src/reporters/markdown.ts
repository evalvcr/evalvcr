// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/reporters/markdown.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | Markdown PR summary formatter

import type { ReportV1 } from "../types.js";

function escapeCell(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

export function toMarkdown(report: ReportV1): string {
  const statusIcon =
    report.status === "passed"
      ? "✅"
      : report.status === "failed"
        ? "❌"
        : "⚠️";
  const lines: string[] = [];

  lines.push(`## ${statusIcon} evalvcr Report — \`${report.status.toUpperCase()}\``);
  lines.push("");
  lines.push(
    `- **Mode:** \`${report.mode}\` | **Threshold:** \`${report.threshold}\` | **Duration:** \`${report.durationMs}ms\``
  );
  lines.push(
    `- **Suites:** ${report.summary.suitesPassed}/${report.summary.suitesTotal} passed | **Cases:** ${report.summary.casesPassed}/${report.summary.casesTotal} passed`
  );
  lines.push(
    `- **Average Score:** ${(report.summary.averageScore * 100).toFixed(1)}% | **Pass Rate:** ${(report.summary.passRate * 100).toFixed(1)}% | **Findings:** ${report.summary.findingsCount}`
  );
  lines.push("");

  if (report.suites.length > 0) {
    lines.push("| Suite | Cases | Avg Score | Status | Duration |");
    lines.push("| :--- | :---: | :---: | :---: | ---: |");
    for (const suite of report.suites) {
      const passedCases = suite.cases.filter((c) => c.passed).length;
      const badge = suite.passed ? "PASS" : "FAIL";
      lines.push(
        `| ${escapeCell(suite.name)} | ${passedCases}/${suite.cases.length} | ${(suite.averageScore * 100).toFixed(1)}% | ${badge} | ${suite.durationMs}ms |`
      );
    }
    lines.push("");
  }

  if (report.findings.length > 0) {
    lines.push("### Security & Integrity Findings");
    lines.push("");
    lines.push("| Severity | Rule | Message | Remediation |");
    lines.push("| :--- | :--- | :--- | :--- |");
    for (const f of report.findings) {
      lines.push(
        `| \`${f.severity}\` | \`${escapeCell(f.ruleId)}\` | ${escapeCell(f.message)} | ${escapeCell(f.remediation)} |`
      );
    }
    lines.push("");
  }

  return lines.join("\n");
}
