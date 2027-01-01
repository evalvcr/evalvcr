// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/src/markdown.ts
// language: TypeScript | runtime: Browser SPA (ES2022) | Markdown PR summary generator

import {
  redactExportText,
  redactExportValue,
  shouldRedactExport,
  type ExportRedactionOptions,
} from "./export-redact";
import {
  computeNormalizedCassetteDrift,
  hasActiveNormalizers,
  type NormalizerSandboxConfig,
} from "./normalizers";
import { computeCassetteDrift, diffValues } from "./schema";
import { isSensitiveFieldKey } from "./scrub";
import { formatReportDiffMarkdown } from "./report-diff";
import type {
  CassetteV1,
  DriftDiffItem,
  LoadedArtifact,
  ReportV1,
  SecurityFindingV1,
  TimelineEntry,
} from "./types";

function findSensitivePathSegment(path: string): string | undefined {
  const len = path.length;
  const lastCloseBracket = path.lastIndexOf("]");
  let noMoreDoubleQuote = false;
  let noMoreSingleQuote = false;
  let i = 0;

  while (i < len) {
    const ch = path[i];
    if (ch === ".") {
      i += 1;
      continue;
    }
    if (ch === "[") {
      if (i >= lastCloseBracket) {
        i += 1;
        continue;
      }
      const next = path[i + 1];
      if (next === '"' || next === "'") {
        const quoteMissing = next === '"' ? noMoreDoubleQuote : noMoreSingleQuote;
        if (!quoteMissing) {
          const closeQuote = path.indexOf(next, i + 2);
          if (closeQuote === -1) {
            if (next === '"') {
              noMoreDoubleQuote = true;
            } else {
              noMoreSingleQuote = true;
            }
          } else if (path[closeQuote + 1] === "]") {
            const key = path.slice(i + 2, closeQuote);
            if (key && isSensitiveFieldKey(key)) {
              return key;
            }
            i = closeQuote + 2;
            continue;
          }
        }
        i += 1;
        continue;
      }
      const closeBracket = path.indexOf("]", i + 1);
      i = closeBracket === -1 ? i + 1 : closeBracket + 1;
      continue;
    }

    let end = i;
    while (end < len && path[end] !== "." && path[end] !== "[") {
      end += 1;
    }
    const seg = path.slice(i, end);
    if (seg && isSensitiveFieldKey(seg)) {
      return seg;
    }
    i = end;
  }
  return undefined;
}

function redactDiffValue(
  path: string,
  value: unknown,
  options?: ExportRedactionOptions
): unknown {
  if (!shouldRedactExport(options)) return value;
  const sensitiveKey = findSensitivePathSegment(path);
  if (sensitiveKey && value !== undefined && value !== null) {
    return redactExportValue({ [sensitiveKey]: value }, options)[sensitiveKey];
  }
  return redactExportValue(value, options);
}

function redactDiffItem(
  item: DriftDiffItem,
  options?: ExportRedactionOptions
): DriftDiffItem {
  if (!shouldRedactExport(options)) return item;
  return {
    path: redactExportText(item.path, options),
    expected: redactDiffValue(item.path, item.expected, options),
    actual: redactDiffValue(item.path, item.actual, options),
  };
}

function escapeCell(value: unknown): string {
  const str = String(value ?? "");
  return str
    .replace(/\\/g, "\\\\")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\[/g, "\\[")
    .replace(/\]/g, "\\]")
    .replace(/\|/g, "\\|")
    .replace(/`/g, "\\`")
    .replace(/\r\n|\r|\n/g, " ")
    .trim();
}

export function formatInlineCode(value: unknown): string {
  const raw = String(value ?? "")
    .replace(/\\/g, "\\\\")
    .replace(/\|/g, "\\|")
    .replace(/\r\n|\r|\n/g, " ")
    .trim();
  let maxRun = 0;
  let run = 0;
  for (let i = 0; i < raw.length; i += 1) {
    if (raw[i] === "`") {
      run += 1;
      if (run > maxRun) maxRun = run;
    } else {
      run = 0;
    }
  }
  const fence = "`".repeat(maxRun + 1);
  const needsPadding = raw.length > 0 && (raw.startsWith("`") || raw.endsWith("`"));
  return needsPadding ? `${fence} ${raw} ${fence}` : `${fence}${raw}${fence}`;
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

export function generateReportMarkdown(
  report: ReportV1,
  options?: ExportRedactionOptions
): string {
  const icon =
    report.status === "passed"
      ? "✅"
      : report.status === "failed"
        ? "❌"
        : "⚠️";
  const lines: string[] = [
    `## ${icon} evalvcr Evaluation Summary (${formatInlineCode(report.status.toUpperCase())})`,
    "",
    `- **Run ID:** ${formatInlineCode(redactExportText(report.runId, options))} | **Mode:** ${formatInlineCode(report.mode)} | **Runtime:** ${formatInlineCode(`${report.runtime.language} ${report.runtime.version}`)}`,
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
      `| ${escapeCell(redactExportText(suite.name, options))} | ${passedCases}/${suite.cases.length} | ${formatPct(suite.averageScore)} | ${formatPct(suite.threshold)} | ${Math.round(suite.durationMs)} ms | **${statusBadge}** |`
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
      const cleanSuite = finding.suite ? redactExportText(finding.suite, options) : "";
      const cleanCase = finding.caseName ? redactExportText(finding.caseName, options) : "";
      const cleanFile = finding.file ? redactExportText(finding.file, options) : "";
      const location =
        [cleanSuite, cleanCase].filter(Boolean).join(" / ") ||
        cleanFile ||
        "-";
      lines.push(
        `| ${formatInlineCode(finding.severity)} | ${formatInlineCode(redactExportText(finding.ruleId, options))} | ${escapeCell(location)} | ${escapeCell(redactExportText(finding.message, options))} |`
      );
    }
  } else {
    lines.push("");
    lines.push("_No security or integrity findings detected._");
  }

  return lines.join("\n");
}

export function generateCassetteMarkdown(
  cassette: CassetteV1,
  options?: ExportRedactionOptions
): string {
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
    `## 📼 evalvcr Cassette Summary: ${formatInlineCode(redactExportText(cassette.name, options))}`,
    "",
    `- **Schema:** ${formatInlineCode(cassette.schemaVersion)} | **Runtime:** ${formatInlineCode(`${cassette.runtime.language} ${cassette.runtime.sdkVersion}`)}`,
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
      `| ${item.seq} | ${formatInlineCode(item.kind)} | ${escapeCell(redactExportText(item.provider, options))} | ${formatInlineCode(redactExportText(target, options))} | ${Math.round(item.durationMs)} ms | ${item.scrubbedFields?.length ?? 0} |`
    );
  }

  return lines.join("\n");
}

export interface MarkdownSummaryOptions extends ExportRedactionOptions {
  ignoreResponse?: boolean;
  customBaselineCassette?: CassetteV1 | null;
  customActualCassette?: CassetteV1 | null;
  normalizerConfig?: NormalizerSandboxConfig;
}

export interface TimelineExportOptions extends ExportRedactionOptions {
  label?: string;
  spanFilter?: string;
  spanQuery?: string;
  totalCount?: number;
}

export function formatDiffCell(value: unknown, maxLen = 120): string {
  let raw: string;
  try {
    const serialized = JSON.stringify(value);
    raw = serialized !== undefined ? serialized : String(value ?? "undefined");
  } catch {
    raw = String(value ?? "undefined");
  }
  const singleLine = raw.replace(/\r\n|\r|\n/g, " ").trim();
  return singleLine.length > maxLen ? `${singleLine.slice(0, maxLen - 3)}...` : singleLine;
}

export function serializeTimelineMarkdown(
  entries: readonly TimelineEntry[],
  options: TimelineExportOptions = {}
): string {
  const total = options.totalCount ?? entries.length;
  const heading = options.label
    ? `## evalvcr Trace Timeline: ${formatInlineCode(redactExportText(options.label, options))}`
    : "## evalvcr Trace Timeline";
  const filterParts = [`Showing ${entries.length}/${total} spans`];
  if (options.spanFilter && options.spanFilter !== "all") {
    filterParts.push(`filter=${formatInlineCode(options.spanFilter)}`);
  }
  if (options.spanQuery && options.spanQuery.trim()) {
    filterParts.push(
      `query=${formatInlineCode(redactExportText(options.spanQuery.trim(), options))}`
    );
  }
  const lines: string[] = [heading, "", `- ${filterParts.join(" | ")}`, ""];
  if (entries.length === 0) {
    lines.push("_No matching spans._");
    return `${lines.join("\n")}\n`;
  }
  lines.push("| # | Kind | Span | Status | Start (ms) | Duration (ms) | Tokens | Cost |");
  lines.push("| :---: | :--- | :--- | :---: | :---: | :---: | :---: | :---: |");
  entries.forEach((entry, idx) => {
    const indent = entry.depth > 0 ? `${"↳ ".repeat(Math.min(entry.depth, 4))}` : "";
    const safeLabel = redactExportText(entry.label, options);
    const safeSublabel = entry.sublabel ? redactExportText(entry.sublabel, options) : "";
    const spanTitle = safeSublabel
      ? `${indent}${escapeCell(safeLabel)} (${escapeCell(safeSublabel)})`
      : `${indent}${escapeCell(safeLabel)}`;
    const tokens = typeof entry.tokens === "number" ? String(entry.tokens) : "-";
    const cost = typeof entry.costUsd === "number" ? formatCost(entry.costUsd) : "-";
    lines.push(
      `| ${idx + 1} | ${formatInlineCode(entry.kind)} | ${spanTitle} | **${escapeCell(entry.status.toUpperCase())}** | ${Math.round(entry.startMs)} | ${Math.round(entry.durationMs)} | ${tokens} | ${cost} |`
    );
  });
  return `${lines.join("\n")}\n`;
}

export function serializeTimelineJson(
  entries: readonly TimelineEntry[],
  options: TimelineExportOptions = {}
): string {
  const payload = {
    schemaVersion: "evalvcr.playground-timeline.v1",
    label: options.label ?? "",
    filter: {
      kind: options.spanFilter ?? "all",
      query: options.spanQuery ?? "",
    },
    totalSpans: options.totalCount ?? entries.length,
    exportedSpans: entries.length,
    entries: entries.map((e) => ({
      id: e.id,
      kind: e.kind,
      label: e.label,
      sublabel: e.sublabel,
      depth: e.depth,
      startMs: e.startMs,
      durationMs: e.durationMs,
      status: e.status,
      ...(e.tokens !== undefined ? { tokens: e.tokens } : {}),
      ...(e.costUsd !== undefined ? { costUsd: e.costUsd } : {}),
      ...(e.scrubbedCount !== undefined ? { scrubbedCount: e.scrubbedCount } : {}),
      detail: e.detail,
    })),
  };
  return `${JSON.stringify(redactExportValue(payload, options), null, 2)}\n`;
}

function computeEffectiveDrift(
  expected: CassetteV1,
  actual: CassetteV1,
  options: {
    ignoreResponse?: boolean;
    normalizerConfig?: NormalizerSandboxConfig;
  }
) {
  const ignoreResponse = options.ignoreResponse === true;
  if (options.normalizerConfig && hasActiveNormalizers(options.normalizerConfig)) {
    const normalized = computeNormalizedCassetteDrift(expected, actual, {
      ignoreResponse,
      normalizers: options.normalizerConfig,
    });
    return {
      ...normalized,
      usingNormalizers: true as const,
    };
  }
  const strict = computeCassetteDrift(expected, actual, { ignoreResponse });
  return {
    ...strict,
    usingNormalizers: false as const,
    activeNormalizerNames: [] as string[],
    resolvedDiffsCount: 0,
    normalizedMatchedCount: 0,
  };
}

export function serializeDriftExportMarkdown(
  artifact: LoadedArtifact,
  options: MarkdownSummaryOptions = {}
): string {
  if (artifact.kind === "report") {
    const lines: string[] = [
      `## evalvcr Report Diff: ${formatInlineCode(redactExportText(artifact.label, options))}`,
      "",
    ];
    let baselineCount = 0;
    for (const suite of artifact.report.suites) {
      for (const c of suite.cases) {
        if (c.expected === undefined) continue;
        baselineCount += 1;
        const diffs = diffValues(c.expected, c.output, "output");
        lines.push(
          `### ${escapeCell(redactExportText(suite.name, options))} / ${escapeCell(redactExportText(c.name, options))}`
        );
        lines.push("");
        if (diffs.length === 0) {
          lines.push("_Exact match._");
        } else {
          lines.push("| Path | Expected | Actual |");
          lines.push("| :--- | :--- | :--- |");
          for (const d of diffs) {
            const safePath = redactExportText(d.path, options);
            const safeExpected = redactDiffValue(d.path, d.expected, options);
            const safeActual = redactDiffValue(d.path, d.actual, options);
            lines.push(
              `| ${formatInlineCode(safePath)} | ${formatInlineCode(formatDiffCell(safeExpected))} | ${formatInlineCode(formatDiffCell(safeActual))} |`
            );
          }
        }
        lines.push("");
      }
    }
    if (baselineCount === 0) {
      lines.push("_No expected baselines found._");
    }
    return `${lines.join("\n").trimEnd()}\n`;
  }

  if (artifact.kind === "doctor") {
    return generateMarkdownSummary(artifact, options);
  }
  if (artifact.kind === "verify") {
    return generateMarkdownSummary(artifact, options);
  }
  if (artifact.kind === "report-diff") {
    return `${formatReportDiffMarkdown(artifact.reportDiff, options)}\n`;
  }

  const summaryMd = generateMarkdownSummary(artifact, options);
  const entries =
    artifact.kind === "diff"
      ? artifact.diff.entries ?? []
      : computeEffectiveDrift(
          artifact.kind === "drift-pair"
            ? artifact.expected
            : options.customBaselineCassette ?? artifact.cassette,
          artifact.kind === "drift-pair"
            ? artifact.actual
            : options.customActualCassette ?? artifact.cassette,
          {
            ignoreResponse: options.ignoreResponse === true,
            normalizerConfig: options.normalizerConfig,
          }
        ).entries;

  const lines = [summaryMd];
  for (const entry of entries) {
    if (!Array.isArray(entry.diffs) || entry.diffs.length === 0) continue;
    const target = redactExportText(
      entry.actualTarget ?? entry.expectedTarget ?? "-",
      options
    );
    lines.push("");
    lines.push(`### seq #${entry.seq} (${formatInlineCode(target)})`);
    lines.push("");
    lines.push("| Field Path | Expected | Actual |");
    lines.push("| :--- | :--- | :--- |");
    for (const d of entry.diffs) {
      const safePath = redactExportText(d.path, options);
      const safeExpected = redactDiffValue(d.path, d.expected, options);
      const safeActual = redactDiffValue(d.path, d.actual, options);
      lines.push(
        `| ${formatInlineCode(safePath)} | ${formatInlineCode(formatDiffCell(safeExpected))} | ${formatInlineCode(formatDiffCell(safeActual))} |`
      );
    }
  }
  return `${lines.join("\n").trimEnd()}\n`;
}

export function serializeDriftExportJson(
  artifact: LoadedArtifact,
  options: MarkdownSummaryOptions = {}
): string {
  if (artifact.kind === "doctor") {
    return `${JSON.stringify(redactExportValue(artifact.doctor, options), null, 2)}\n`;
  }
  if (artifact.kind === "verify") {
    return `${JSON.stringify(redactExportValue(artifact.verify, options), null, 2)}\n`;
  }
  if (artifact.kind === "report-diff") {
    return `${JSON.stringify(redactExportValue(artifact.reportDiff, options), null, 2)}\n`;
  }
  if (artifact.kind === "diff") {
    const payload =
      shouldRedactExport(options) && Array.isArray(artifact.diff.entries)
        ? {
            ...artifact.diff,
            entries: artifact.diff.entries.map((entry) => ({
              ...entry,
              ...(Array.isArray(entry.diffs)
                ? { diffs: entry.diffs.map((d) => redactDiffItem(d, options)) }
                : {}),
            })),
          }
        : artifact.diff;
    return `${JSON.stringify(redactExportValue(payload, options), null, 2)}\n`;
  }
  if (artifact.kind === "report") {
    const cases = artifact.report.suites.flatMap((suite) =>
      suite.cases.map((c) => ({
        suite: suite.name,
        caseName: c.name,
        hasExpected: c.expected !== undefined,
        diffs:
          c.expected !== undefined
            ? diffValues(c.expected, c.output, "output").map((d) =>
                redactDiffItem(d, options)
              )
            : [],
      }))
    );
    const payload = {
      schemaVersion: "evalvcr.report-diff.v1",
      runId: artifact.report.runId,
      label: artifact.label,
      cases,
    };
    return `${JSON.stringify(redactExportValue(payload, options), null, 2)}\n`;
  }
  const expected =
    artifact.kind === "drift-pair"
      ? artifact.expected
      : options.customBaselineCassette ?? artifact.cassette;
  const actual =
    artifact.kind === "drift-pair"
      ? artifact.actual
      : options.customActualCassette ?? artifact.cassette;
  const ignoreResponse = options.ignoreResponse === true;
  const drift = computeEffectiveDrift(expected, actual, {
    ignoreResponse,
    normalizerConfig: options.normalizerConfig,
  });
  const totalDiffs = drift.entries.reduce((sum, entry) => sum + entry.diffs.length, 0);
  const serializedEntries = drift.entries.map((entry) => ({
    seq: entry.seq,
    status: entry.status,
    ...(entry.expectedFingerprint !== undefined ? { expectedFingerprint: entry.expectedFingerprint } : {}),
    ...(entry.actualFingerprint !== undefined ? { actualFingerprint: entry.actualFingerprint } : {}),
    ...(entry.expectedKind !== undefined ? { expectedKind: entry.expectedKind } : {}),
    ...(entry.actualKind !== undefined ? { actualKind: entry.actualKind } : {}),
    ...(entry.expectedTarget !== undefined ? { expectedTarget: entry.expectedTarget } : {}),
    ...(entry.actualTarget !== undefined ? { actualTarget: entry.actualTarget } : {}),
    diffs: entry.diffs.map((d) => redactDiffItem(d, options)),
  }));
  const payload = {
    schemaVersion: "evalvcr.diff.v1",
    hasDrift: drift.hasDrift,
    ignoreResponse,
    ...(drift.usingNormalizers
      ? {
          normalizers: {
            active: drift.activeNormalizerNames,
            resolvedDiffsCount: drift.resolvedDiffsCount,
            normalizedMatchedCount: drift.normalizedMatchedCount,
          },
        }
      : {}),
    baseline: {
      name: expected.name,
      language: expected.runtime.language,
      sdkVersion: expected.runtime.sdkVersion,
      interactions: expected.interactions.length,
    },
    actual: {
      name: actual.name,
      language: actual.runtime.language,
      sdkVersion: actual.runtime.sdkVersion,
      interactions: actual.interactions.length,
    },
    summary: {
      baselineInteractions: expected.interactions.length,
      actualInteractions: actual.interactions.length,
      matchedCount: drift.matchedCount,
      driftedCount: drift.driftedCount,
      missingCount: drift.missingCount,
      extraCount: drift.extraCount,
      totalDiffs,
    },
    entries: serializedEntries,
  };
  return `${JSON.stringify(redactExportValue(payload, options), null, 2)}\n`;
}

export function generateDriftMarkdown(
  name: string,
  expected: CassetteV1,
  actual: CassetteV1,
  ignoreResponse = false,
  normalizerConfig?: NormalizerSandboxConfig,
  options?: ExportRedactionOptions
): string {
  const drift = computeEffectiveDrift(expected, actual, {
    ignoreResponse,
    normalizerConfig,
  });
  const icon = drift.hasDrift ? "❌" : "✅";
  const lines: string[] = [
    `## ${icon} evalvcr Strict Replay Drift Report: ${formatInlineCode(redactExportText(name, options))}`,
    "",
    `- **Matched:** ${drift.matchedCount} | **Drifted:** ${drift.driftedCount} | **Missing:** ${drift.missingCount} | **Extra:** ${drift.extraCount}`,
  ];
  if (drift.usingNormalizers) {
    lines.push(
      `- **Normalizers:** ${drift.activeNormalizerNames.map((n) => formatInlineCode(n)).join(", ")} (${drift.resolvedDiffsCount} volatile field(s) normalized)`
    );
  }
  lines.push(
    "",
    "| Seq | Status | Kind / Target | Diff Paths |",
    "| :---: | :---: | :--- | :--- |"
  );

  for (const entry of drift.entries) {
    const target = redactExportText(
      entry.actualTarget ?? entry.expectedTarget ?? "-",
      options
    );
    const resolvedByNorm =
      "resolvedByNormalizer" in entry && entry.resolvedByNormalizer === true;
    let diffSummary = resolvedByNorm
      ? "normalized fingerprint match"
      : "exact fingerprint match";
    if (entry.diffs.length > 0) {
      diffSummary = entry.diffs
        .slice(0, 3)
        .map((d) => formatInlineCode(redactExportText(d.path, options)))
        .join(", ");
    }
    lines.push(
      `| ${entry.seq} | **${escapeCell(entry.status.toUpperCase())}** | ${formatInlineCode(target)} | ${diffSummary} |`
    );
  }

  return lines.join("\n");
}

export function generateMarkdownSummary(
  artifact: LoadedArtifact,
  options: MarkdownSummaryOptions = {}
): string {
  if (artifact.kind === "report") {
    return generateReportMarkdown(artifact.report, options);
  }
  if (artifact.kind === "cassette") {
    if (options.customActualCassette) {
      const baseline = options.customBaselineCassette ?? artifact.cassette;
      return generateDriftMarkdown(
        `${baseline.name} vs ${options.customActualCassette.name}`,
        baseline,
        options.customActualCassette,
        options.ignoreResponse === true,
        options.normalizerConfig,
        options
      );
    }
    return generateCassetteMarkdown(artifact.cassette, options);
  }
  if (artifact.kind === "doctor") {
    const d = artifact.doctor;
    return [
      `## evalvcr Doctor Hygiene: ${d.ok ? "PASS" : "ISSUES FOUND"}`,
      "",
      `- **Checked:** ${d.checked} cassette(s)`,
      `- **Counts:** ${d.counts.error} error(s) \u00b7 ${d.counts.warning} warning(s) \u00b7 ${d.counts.info} info`,
      ...d.findings
        .slice(0, 15)
        .map(
          (f) =>
            `- [${f.severity}] ${formatInlineCode(redactExportText(f.ruleId, options))}: ${escapeCell(redactExportText(f.message, options))}`
        ),
    ].join("\n");
  }
  if (artifact.kind === "verify") {
    const v = artifact.verify;
    return [
      `## evalvcr Verify: ${v.ok ? "PASS" : "FAIL"}`,
      "",
      `- **Summary:** ${v.passed}/${v.checked} passed, ${v.failed} failed`,
      ...v.files
        .slice(0, 15)
        .map(
          (f) =>
            `- ${f.ok ? "PASS" : "FAIL"} ${formatInlineCode(redactExportText(f.file, options))} (${f.kind})`
        ),
    ].join("\n");
  }
  if (artifact.kind === "report-diff") {
    return formatReportDiffMarkdown(artifact.reportDiff, options);
  }
  if (artifact.kind === "diff") {
    const diff = artifact.diff;
    const lines = [
      `## evalvcr Cassette Diff: ${diff.hasDrift ? "DRIFT DETECTED" : "CLEAN"}`,
      "",
      `- **Baseline:** ${formatInlineCode(redactExportText(diff.baseline.name, options))} (${diff.summary.baselineInteractions} interactions)`,
      `- **Actual:** ${formatInlineCode(redactExportText(diff.actual.name, options))} (${diff.summary.actualInteractions} interactions)`,
      `- **Summary:** ${diff.summary.matchedCount} matched \u00b7 ${diff.summary.driftedCount} drifted \u00b7 ${diff.summary.missingCount} missing \u00b7 ${diff.summary.extraCount} extra (${diff.summary.totalDiffs} field diff(s))`,
      "",
      "| Seq | Status | Kind / Target | Diff Paths |",
      "| :---: | :---: | :--- | :--- |",
    ];
    for (const entry of diff.entries ?? []) {
      const target = redactExportText(
        entry.actualTarget ?? entry.expectedTarget ?? "-",
        options
      );
      const diffs = Array.isArray(entry.diffs) ? entry.diffs : [];
      const diffSummary =
        diffs.length > 0
          ? diffs
              .slice(0, 3)
              .map((d) => formatInlineCode(redactExportText(d.path, options)))
              .join(", ")
          : "exact fingerprint match";
      lines.push(
        `| ${entry.seq} | **${escapeCell(String(entry.status ?? "").toUpperCase())}** | ${formatInlineCode(target)} | ${diffSummary} |`
      );
    }
    return lines.join("\n");
  }
  return generateDriftMarkdown(
    artifact.name,
    artifact.expected,
    artifact.actual,
    options.ignoreResponse === true,
    options.normalizerConfig,
    options
  );
}
