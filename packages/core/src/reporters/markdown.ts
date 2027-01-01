// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/reporters/markdown.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | Markdown PR summary formatter

import { scrubText } from "../scrub.js";
import type { ReportV1 } from "../types.js";

function escapeCell(value: string): string {
  return value
    .replace(/\\/g, "\\\\")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\[/g, "\\[")
    .replace(/\]/g, "\\]")
    .replace(/\|/g, "\\|")
    .replace(/\r\n|\r|\n/g, " ");
}

function formatInlineCode(value: string, inTableCell = false): string {
  let singleLine = value.replace(/\r\n|\r|\n/g, " ");
  if (inTableCell) {
    singleLine = singleLine.replace(/\\/g, "\\\\").replace(/\|/g, "\\|");
  }
  let maxTicks = 0;
  let current = 0;
  for (let i = 0; i < singleLine.length; i += 1) {
    if (singleLine[i] === "`") {
      current += 1;
      if (current > maxTicks) {
        maxTicks = current;
      }
    } else {
      current = 0;
    }
  }
  const fence = "`".repeat(maxTicks + 1);
  const needsPadding =
    singleLine.startsWith("`") ||
    singleLine.endsWith("`") ||
    (singleLine.length > 0 && singleLine.startsWith(" ") && singleLine.endsWith(" "));
  return needsPadding ? `${fence} ${singleLine} ${fence}` : `${fence}${singleLine}${fence}`;
}

export function toMarkdown(report: ReportV1): string {
  const statusIcon =
    report.status === "passed"
      ? "✅"
      : report.status === "failed"
        ? "❌"
        : "⚠️";
  const lines: string[] = [];

  lines.push(`## ${statusIcon} evalvcr Report — ${formatInlineCode(report.status.toUpperCase())}`);
  lines.push("");
  const evalMeta =
    report.evaluationState === "NOT_EVALUATED"
      ? " | **Evaluation:** `NOT_EVALUATED`"
      : "";
  lines.push(
    `- **Mode:** ${formatInlineCode(String(report.mode))} | **Threshold:** ${formatInlineCode(String(report.threshold))} | **Duration:** ${formatInlineCode(`${report.durationMs}ms`)}${evalMeta}`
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
        `| ${escapeCell(scrubText(suite.name))} | ${passedCases}/${suite.cases.length} | ${(suite.averageScore * 100).toFixed(1)}% | ${badge} | ${suite.durationMs}ms |`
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
        `| ${formatInlineCode(scrubText(String(f.severity)), true)} | ${formatInlineCode(scrubText(String(f.ruleId)), true)} | ${escapeCell(scrubText(f.message))} | ${escapeCell(scrubText(f.remediation))} |`
      );
    }
    lines.push("");
  }

  return lines.join("\n");
}
