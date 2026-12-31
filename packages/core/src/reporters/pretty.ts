// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/reporters/pretty.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | human-readable report formatter

import { relative } from "node:path";
import type { ReportV1 } from "../types.js";

export interface PrettyFormatOptions {
  color?: boolean;
}

function formatDuration(ms: number): string {
  const rounded = ms < 10 ? Math.round(ms * 100) / 100 : Math.round(ms * 10) / 10;
  return `${rounded}ms`;
}

function relativeSuiteFile(file: string): string {
  if (!file || file === "inline") return file;
  const rel = relative(process.cwd(), file).replace(/\\/g, "/");
  return rel.startsWith("..") ? file.replace(/\\/g, "/") : rel || file;
}
export function formatPretty(
  report: ReportV1,
  options: PrettyFormatOptions = {}
): string {
  const noColorSet =
    typeof process !== "undefined" &&
    Object.prototype.hasOwnProperty.call(process.env, "NO_COLOR");
  const useColor =
    options.color ??
    (!noColorSet && typeof process !== "undefined" && Boolean(process.stdout?.isTTY));
  const c = {
    reset: useColor ? "\x1b[0m" : "",
    bold: useColor ? "\x1b[1m" : "",
    dim: useColor ? "\x1b[2m" : "",
    green: useColor ? "\x1b[32m" : "",
    red: useColor ? "\x1b[31m" : "",
    yellow: useColor ? "\x1b[33m" : "",
    cyan: useColor ? "\x1b[36m" : "",
  };

  const lines: string[] = [];
  const badgeColor =
    report.status === "passed"
      ? c.green
      : report.status === "failed"
        ? c.red
        : c.yellow;

  const evalStateTag =
    report.evaluationState === "NOT_EVALUATED" ? " [NOT_EVALUATED]" : "";
  lines.push(
    `${c.bold}evalvcr${c.reset} ${badgeColor}${report.status.toUpperCase()}${c.reset}${evalStateTag} ${c.dim}(mode=${report.mode}, threshold=${report.threshold}, duration=${formatDuration(report.durationMs)})${c.reset}`
  );
  lines.push(
    `Suites: ${report.summary.suitesPassed}/${report.summary.suitesTotal} passed | Cases: ${report.summary.casesPassed}/${report.summary.casesTotal} passed | Avg Score: ${(report.summary.averageScore * 100).toFixed(1)}% | Pass Rate: ${(report.summary.passRate * 100).toFixed(1)}%`
  );

  for (const suite of report.suites) {
    const icon = suite.passed ? `${c.green}PASS${c.reset}` : `${c.red}FAIL${c.reset}`;
    const thresholdNote =
      suite.threshold !== report.threshold ? `, threshold=${suite.threshold}` : "";
    lines.push(
      `\n  [${icon}] ${c.bold}${suite.name}${c.reset} ${c.dim}(${relativeSuiteFile(suite.file)}${thresholdNote}, avg=${(suite.averageScore * 100).toFixed(1)}%, ${formatDuration(suite.durationMs)})${c.reset}`
    );
    for (const tc of suite.cases) {
      const tcIcon = tc.passed ? `${c.green}✓${c.reset}` : `${c.red}✗${c.reset}`;
      lines.push(
        `    ${tcIcon} ${tc.name} — score ${(tc.averageScore * 100).toFixed(1)}% (${formatDuration(tc.durationMs)})`
      );
      for (const trial of tc.trials) {
        if (!tc.passed) {
          for (const score of trial.scores) {
            const scorerFailed =
              score.passed === false ||
              (score.passed === undefined &&
                (typeof score.score !== "number" ||
                  !Number.isFinite(score.score) ||
                  score.score < suite.threshold));
            const gateFailed = score.required === true && scorerFailed;
            const gateNote = gateFailed ? " [REQUIRED GATE FAILED]" : "";
            lines.push(`      - ${score.name}: ${score.score}${gateNote}`);
          }
        }
        if (trial.evaluationState === "NOT_EVALUATED") {
          lines.push("      - NOT_EVALUATED (0 scorers)");
        }
        if (trial.error) {
          const isMissingCassette =
            trial.error.startsWith("Cassette file not found on disk:") ||
            trial.error.includes("Use --mode auto or --mode record to create it.");
          const shown =
            !isMissingCassette && trial.error.length > 200
              ? `${trial.error.slice(0, 200)}…`
              : trial.error;
          lines.push(`      ${c.red}trial #${trial.trialIndex} error:${c.reset} ${shown}`);
        }
      }
      if (tc.columns && tc.columns.length > 0) {
        const colsStr = tc.columns
          .map((col) => `${col.label}=${JSON.stringify(col.value)}`)
          .join(", ");
        lines.push(`      ${c.dim}${colsStr}${c.reset}`);
      }
    }
  }

  if (report.findings.length > 0) {
    lines.push(
      `\n${c.bold}Security & Integrity Findings (${report.findings.length}):${c.reset}`
    );
    for (const f of report.findings) {
      const sevColor =
        f.severity === "error"
          ? c.red
          : f.severity === "warning"
            ? c.yellow
            : c.cyan;
      lines.push(
        `  - ${sevColor}[${f.severity.toUpperCase()}]${c.reset} ${f.ruleId}: ${f.message}`
      );
      if (f.evidence) {
        lines.push(`    evidence: ${f.evidence}`);
      }
      lines.push(`    remediation: ${f.remediation}`);
    }
  }

  return lines.join("\n");
}
