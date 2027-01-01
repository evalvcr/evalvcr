// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/diff.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | deterministic Cassette v1 and Report v1 diff & formatters

import { diffValues } from "./cassette.js";
import {
  buildFingerprintEnvelope,
  canonicalJson,
  normalizeSemanticHeaderAllowlist,
  type FingerprintOptions,
} from "./schemas.js";
import { scrubText, scrubValue } from "./scrub.js";
import type {
  CassetteInteractionResponseV1,
  CassetteInteractionV1,
  CassetteV1,
  DriftDiffItem,
  ReportStatus,
  ReportV1,
  SecurityFindingV1,
  VCRMode,
} from "./types.js";

export type CassetteDiffStatus = "match" | "drifted" | "missing" | "extra";
export type CassetteDiffFormat = "pretty" | "json" | "markdown";

export interface CassetteDiffField {
  path: string;
  expected: unknown;
  actual: unknown;
}

export interface CassetteDiffEntry {
  seq: number;
  status: CassetteDiffStatus;
  expectedFingerprint?: string;
  actualFingerprint?: string;
  expectedKind?: string;
  actualKind?: string;
  expectedTarget?: string;
  actualTarget?: string;
  diffs: CassetteDiffField[];
  toolSummary?: string;
}

export interface CassetteDiffSummary {
  baselineInteractions: number;
  actualInteractions: number;
  matchedCount: number;
  driftedCount: number;
  missingCount: number;
  extraCount: number;
  totalDiffs: number;
}

export interface CassetteDiffMetadata {
  name: string;
  language: string;
  sdkVersion: string;
  interactions: number;
}

export interface CassetteDiffReport {
  schemaVersion: "evalvcr.diff.v1";
  hasDrift: boolean;
  ignoreResponse: boolean;
  baseline: CassetteDiffMetadata;
  actual: CassetteDiffMetadata;
  summary: CassetteDiffSummary;
  entries: CassetteDiffEntry[];
}

export interface DiffCassettesOptions {
  ignoreResponse?: boolean;
}

export interface FormatDiffOptions {
  compact?: boolean;
}

function stripVolatileChunkFields(chunks: unknown[]): unknown[] {
  return chunks.map((item) => {
    if (
      typeof item === "object" &&
      item !== null &&
      !Array.isArray(item) &&
      "deltaMs" in item
    ) {
      const { deltaMs: _ignoredDeltaMs, ...rest } = item as Record<string, unknown>;
      return rest;
    }
    return item;
  });
}

function buildComparableResponse(
  response: CassetteInteractionResponseV1
): Record<string, unknown> {
  const scrubbed = scrubValue(response) as unknown as Record<string, unknown>;
  const out: Record<string, unknown> = { ...scrubbed };
  if (Array.isArray(out.chunks)) {
    out.chunks = stripVolatileChunkFields(out.chunks);
  }
  if (out.sdk && typeof out.sdk === "object" && !Array.isArray(out.sdk)) {
    const sdkRec = out.sdk as Record<string, unknown>;
    if (Array.isArray(sdkRec.chunks)) {
      out.sdk = {
        ...sdkRec,
        chunks: stripVolatileChunkFields(sdkRec.chunks),
      };
    }
  }
  if (out.mcp && typeof out.mcp === "object" && !Array.isArray(out.mcp)) {
    const { id: _ignoredId, ...mcpRest } = out.mcp as Record<string, unknown>;
    out.mcp = mcpRest;
  }
  return out;
}

function normalizeDiffItems(items: DriftDiffItem[]): CassetteDiffField[] {
  return items.map((item) => ({
    path: item.path,
    expected: item.expected === undefined ? null : item.expected,
    actual: item.actual === undefined ? null : item.actual,
  }));
}

function toolSchemas(interaction: CassetteInteractionV1): Map<string, string> | undefined {
  if (
    (interaction.kind !== "mcp.http" && interaction.kind !== "mcp.stdio") ||
    interaction.request.mcp?.method !== "tools/list"
  ) return;
  const result = scrubValue(interaction.response.mcp?.result);
  if (!result || typeof result !== "object" || !("tools" in result) || !Array.isArray(result.tools)) return;
  const schemas = new Map<string, string>();
  for (const tool of result.tools) {
    if (!tool || typeof tool.name !== "string" || schemas.has(tool.name)) return;
    schemas.set(tool.name, canonicalJson(tool.inputSchema ?? null));
  }
  return schemas;
}

function displayToolName(name: string): string {
  // JSON escapes C0 controls. Also escape C1 controls and Unicode line separators.
  return JSON.stringify(name).slice(1, -1).replace(
    /[\u007f-\u009f\u2028\u2029]/gu,
    char => "\\u" + char.charCodeAt(0).toString(16).padStart(4, "0")
  );
}

function summarizeTools(before: CassetteInteractionV1, after: CassetteInteractionV1): string | undefined {
  const left = toolSchemas(before);
  const right = toolSchemas(after);
  if (!left || !right) return;
  const groups: [string, string[]][] = [
    ["added", [...right.keys()].filter(name => !left.has(name))],
    ["removed", [...left.keys()].filter(name => !right.has(name))],
    ["inputSchema changed", [...left.keys()].filter(name => right.has(name) && left.get(name) !== right.get(name))],
  ];
  // Use the same ordinal order as Python for MCP names, independent of host locale.
  const compareNames = (a: string, b: string) => {
    if (a === b) return 0;
    return a < b ? -1 : 1;
  };
  const changes = groups.filter(([, names]) => names.length)
    .map(([label, names]) => label + ": " + names.sort(compareNames).map(displayToolName).join(", "));
  if (changes.length) return "Tools " + changes.join("; ");
}

function comparePair(
  seq: number,
  expected: CassetteInteractionV1,
  actual: CassetteInteractionV1,
  ignoreResponse: boolean,
  expectedFpOpts?: FingerprintOptions,
  actualFpOpts?: FingerprintOptions
): CassetteDiffEntry {
  const expectedEnv = buildFingerprintEnvelope(
    expected.kind,
    expected.provider,
    expected.request,
    expectedFpOpts
  );
  const actualEnv = buildFingerprintEnvelope(
    actual.kind,
    actual.provider,
    actual.request,
    actualFpOpts
  );
  const envDiffs = normalizeDiffItems(diffValues(expectedEnv, actualEnv));
  const responseDiffs = ignoreResponse
    ? []
    : normalizeDiffItems(
        diffValues(
          buildComparableResponse(expected.response),
          buildComparableResponse(actual.response),
          "response"
        )
      );

  const fingerprintMismatch = expected.fingerprint !== actual.fingerprint;
  const combinedDiffs: CassetteDiffField[] = [...envDiffs, ...responseDiffs];

  if (fingerprintMismatch && envDiffs.length === 0) {
    combinedDiffs.unshift({
      path: "fingerprint",
      expected: expected.fingerprint,
      actual: actual.fingerprint,
    });
  }

  const toolSummary = responseDiffs.length ? summarizeTools(expected, actual) : undefined;
  const status: CassetteDiffStatus =
    fingerprintMismatch || combinedDiffs.length > 0 ? "drifted" : "match";

  return {
    seq,
    status,
    expectedFingerprint: expected.fingerprint,
    actualFingerprint: actual.fingerprint,
    expectedKind: expected.kind,
    actualKind: actual.kind,
    expectedTarget: expectedEnv.target as string,
    actualTarget: actualEnv.target as string,
    diffs: combinedDiffs,
    ...(toolSummary ? { toolSummary } : {}),
  };
}

export function diffCassettes(
  baseline: CassetteV1,
  actual: CassetteV1,
  options: DiffCassettesOptions = {}
): CassetteDiffReport {
  const ignoreResponse = options.ignoreResponse === true;
  const baselineAllowlist = normalizeSemanticHeaderAllowlist(
    baseline.matching?.semanticHeaderAllowlist
  );
  const actualAllowlist = normalizeSemanticHeaderAllowlist(
    actual.matching?.semanticHeaderAllowlist
  );
  const baselineFpOpts: FingerprintOptions | undefined =
    baselineAllowlist.length > 0
      ? { semanticHeaderAllowlist: baselineAllowlist }
      : undefined;
  const actualFpOpts: FingerprintOptions | undefined =
    actualAllowlist.length > 0
      ? { semanticHeaderAllowlist: actualAllowlist }
      : undefined;
  const maxLen = Math.max(
    baseline.interactions.length,
    actual.interactions.length
  );

  const entries: CassetteDiffEntry[] = [];
  let matchedCount = 0;
  let driftedCount = 0;
  let missingCount = 0;
  let extraCount = 0;
  let totalDiffs = 0;

  for (let i = 0; i < maxLen; i += 1) {
    const exp = baseline.interactions[i];
    const act = actual.interactions[i];

    if (exp && !act) {
      missingCount += 1;
      const expectedEnv = buildFingerprintEnvelope(
        exp.kind,
        exp.provider,
        exp.request,
        baselineFpOpts
      );
      const entry: CassetteDiffEntry = {
        seq: i,
        status: "missing",
        expectedFingerprint: exp.fingerprint,
        expectedKind: exp.kind,
        expectedTarget: expectedEnv.target as string,
        diffs: [
          {
            path: `interactions[${i}]`,
            expected: expectedEnv,
            actual: null,
          },
        ],
      };
      totalDiffs += entry.diffs.length;
      entries.push(entry);
      continue;
    }

    if (!exp && act) {
      extraCount += 1;
      const actualEnv = buildFingerprintEnvelope(
        act.kind,
        act.provider,
        act.request,
        actualFpOpts
      );
      const entry: CassetteDiffEntry = {
        seq: i,
        status: "extra",
        actualFingerprint: act.fingerprint,
        actualKind: act.kind,
        actualTarget: actualEnv.target as string,
        diffs: [
          {
            path: `interactions[${i}]`,
            expected: null,
            actual: actualEnv,
          },
        ],
      };
      totalDiffs += entry.diffs.length;
      entries.push(entry);
      continue;
    }

    if (exp && act) {
      const entry = comparePair(
        i,
        exp,
        act,
        ignoreResponse,
        baselineFpOpts,
        actualFpOpts
      );
      if (entry.status === "match") {
        matchedCount += 1;
      } else {
        driftedCount += 1;
      }
      totalDiffs += entry.diffs.length;
      entries.push(entry);
    }
  }

  return {
    schemaVersion: "evalvcr.diff.v1",
    hasDrift: driftedCount > 0 || missingCount > 0 || extraCount > 0,
    ignoreResponse,
    baseline: {
      name: scrubText(baseline.name),
      language: baseline.runtime.language,
      sdkVersion: baseline.runtime.sdkVersion,
      interactions: baseline.interactions.length,
    },
    actual: {
      name: scrubText(actual.name),
      language: actual.runtime.language,
      sdkVersion: actual.runtime.sdkVersion,
      interactions: actual.interactions.length,
    },
    summary: {
      baselineInteractions: baseline.interactions.length,
      actualInteractions: actual.interactions.length,
      matchedCount,
      driftedCount,
      missingCount,
      extraCount,
      totalDiffs,
    },
    entries,
  };
}

function summarizeValue(value: unknown, maxLen = 140): string {
  const raw = JSON.stringify(value) ?? "null";
  if (raw.length <= maxLen) {
    return raw;
  }
  return `${raw.slice(0, maxLen - 3)}...`;
}

function escapeMarkdownCell(text: string): string {
  const escaped = text
    .replace(/\r?\n/g, " ")
    .replace(/\\/g, "\\\\")
    .replace(/\|/g, "\\|")
    .replace(/`/g, "'");
  return `\`${escaped}\``;
}

function formatEntryHeader(entry: CassetteDiffEntry): string {
  const kind = entry.actualKind ?? entry.expectedKind ?? "unknown";
  const target = entry.actualTarget ?? entry.expectedTarget ?? "";
  return `#${entry.seq} [${entry.status.toUpperCase()}] ${kind} -> ${target}`;
}

export function formatCassetteDiffPretty(
  report: CassetteDiffReport,
  options: FormatDiffOptions = {}
): string {
  const compact = options.compact === true;
  const verdict = report.hasDrift ? "DRIFT DETECTED" : "CLEAN";
  const { summary } = report;
  const lines: string[] = [
    `evalvcr diff: ${verdict}`,
    `Baseline: ${report.baseline.name} (${report.baseline.language} ${report.baseline.sdkVersion}, ${report.baseline.interactions} interactions)`,
    `Actual:   ${report.actual.name} (${report.actual.language} ${report.actual.sdkVersion}, ${report.actual.interactions} interactions)`,
    `Summary:  matched=${summary.matchedCount} | drifted=${summary.driftedCount} | missing=${summary.missingCount} | extra=${summary.extraCount} | diffs=${summary.totalDiffs}`,
  ];

  if (report.ignoreResponse) {
    lines.push("Scope:    request envelopes & fingerprints only (--ignore-response)");
  }

  if (compact) {
    const changed = report.entries.filter((entry) => entry.status !== "match");
    if (changed.length === 0) {
      lines.push("  No drifted, missing, or extra interactions.");
      return `${lines.join("\n")}\n`;
    }
    for (const entry of changed) {
      const paths = entry.diffs.map((d) => d.path).slice(0, 5).join(", ");
      const more = entry.diffs.length > 5 ? `, +${entry.diffs.length - 5} more` : "";
      const pathDetail = paths ? ` (${paths}${more})` : "";
      lines.push(`  ${formatEntryHeader(entry)}${pathDetail}`);
      if (entry.toolSummary) lines.push(`    ${entry.toolSummary}`);
    }
    return `${lines.join("\n")}\n`;
  }

  for (const entry of report.entries) {
    if (entry.status === "match") {
      lines.push(`  [MATCH]   #${entry.seq} [${entry.expectedKind}] ${entry.expectedTarget}`);
      continue;
    }
    lines.push(`  ${formatEntryHeader(entry)}`);
    if (entry.toolSummary) lines.push(`    ${entry.toolSummary}`);
    if (
      entry.expectedFingerprint &&
      entry.actualFingerprint &&
      entry.expectedFingerprint !== entry.actualFingerprint
    ) {
      lines.push(
        `    fp: ${entry.expectedFingerprint.slice(0, 12)} -> ${entry.actualFingerprint.slice(0, 12)}`
      );
    }
    for (const diff of entry.diffs) {
      lines.push(`    path: ${diff.path}`);
      lines.push(`      - expected: ${summarizeValue(diff.expected)}`);
      lines.push(`      + actual:   ${summarizeValue(diff.actual)}`);
    }
  }

  return `${lines.join("\n")}\n`;
}

export function formatCassetteDiffMarkdown(
  report: CassetteDiffReport,
  options: FormatDiffOptions = {}
): string {
  const compact = options.compact === true;
  const badge = report.hasDrift ? "DRIFT DETECTED" : "CLEAN";
  const { summary } = report;
  const lines: string[] = [
    `## evalvcr Cassette Diff: ${badge}`,
    "",
    `- **Baseline:** \`${report.baseline.name}\` (${report.baseline.language} ${report.baseline.sdkVersion}, ${report.baseline.interactions} interactions)`,
    `- **Actual:** \`${report.actual.name}\` (${report.actual.language} ${report.actual.sdkVersion}, ${report.actual.interactions} interactions)`,
    `- **Summary:** ${summary.matchedCount} matched · ${summary.driftedCount} drifted · ${summary.missingCount} missing · ${summary.extraCount} extra (${summary.totalDiffs} field diff(s))`,
  ];

  if (report.ignoreResponse) {
    lines.push("- **Mode:** Request envelopes & fingerprints only (`--ignore-response`)");
  }

  const changedEntries = report.entries.filter((e) => e.status !== "match");
  if (changedEntries.length === 0) {
    lines.push("", "All recorded interactions match with zero drift.");
    return `${lines.join("\n")}\n`;
  }

  if (compact) {
    lines.push(
      "",
      "| Seq | Status | Kind | Target | Diffs |",
      "| ---: | :--- | :--- | :--- | :--- |"
    );
    for (const entry of changedEntries) {
      const kind = entry.actualKind ?? entry.expectedKind ?? "unknown";
      const target = entry.actualTarget ?? entry.expectedTarget ?? "";
      const summaryText =
        entry.toolSummary ??
        `${entry.diffs.length} diff(s): ${entry.diffs.map((d) => d.path).slice(0, 4).join(", ")}`;
      lines.push(
        `| ${entry.seq} | ${entry.status.toUpperCase()} | ${escapeMarkdownCell(kind)} | ${escapeMarkdownCell(target)} | ${escapeMarkdownCell(summaryText)} |`
      );
    }
    return `${lines.join("\n")}\n`;
  }

  lines.push(
    "",
    "| Seq | Status | Kind | Target | Field | Expected | Actual |",
    "| ---: | :--- | :--- | :--- | :--- | :--- | :--- |"
  );

  for (const entry of changedEntries) {
    const kind = entry.actualKind ?? entry.expectedKind ?? "unknown";
    const target = entry.actualTarget ?? entry.expectedTarget ?? "";
    if (entry.toolSummary) {
      lines.push(`| ${entry.seq} | ${entry.status.toUpperCase()} | ${escapeMarkdownCell(kind)} | ${escapeMarkdownCell(target)} | ${escapeMarkdownCell(entry.toolSummary)} | | |`);
    }
    for (const diff of entry.diffs) {
      lines.push(
        `| ${entry.seq} | ${entry.status.toUpperCase()} | ${escapeMarkdownCell(kind)} | ${escapeMarkdownCell(target)} | ${escapeMarkdownCell(diff.path)} | ${escapeMarkdownCell(summarizeValue(diff.expected, 96))} | ${escapeMarkdownCell(summarizeValue(diff.actual, 96))} |`
      );
    }
  }

  return `${lines.join("\n")}\n`;
}

export function formatCassetteDiff(
  report: CassetteDiffReport,
  format: CassetteDiffFormat,
  options: FormatDiffOptions = {}
): string {
  if (format === "json") {
    const payload =
      options.compact === true
        ? {
            ...report,
            entries: report.entries.filter((entry) => entry.status !== "match"),
          }
        : report;
    return `${JSON.stringify(payload, null, 2)}\n`;
  }
  if (format === "markdown") {
    return formatCassetteDiffMarkdown(report, options);
  }
  return formatCassetteDiffPretty(report, options);
}

export interface ReportCaseDiffItem {
  suite: string;
  caseName: string;
  baselinePassed: boolean;
  currentPassed: boolean;
  baselineScore: number;
  currentScore: number;
  scoreDelta: number;
  statusChanged: boolean;
}

export interface ReportCasePresenceItem {
  suite: string;
  caseName: string;
  passed: boolean;
  score: number;
}

export interface ReportFindingDiffItem {
  ruleId: string;
  severity: "error" | "warning" | "info";
  message: string;
  file?: string;
  suite?: string;
  caseName?: string;
  evidence?: string;
  remediation: string;
}

export interface ReportDiffSideSummary {
  runId: string;
  createdAt: string;
  mode: VCRMode;
  status: ReportStatus;
  averageScore: number;
  passRate: number;
  casesTotal: number;
  casesPassed: number;
  casesFailed: number;
  findingsCount: number;
}

export type ReportDiffFindingGate = "error" | "warning" | "info" | "off";

export interface ReportDiffBudgetOptions {
  maxScoreDrop?: number;
  maxLatencyIncreasePct?: number;
  maxTokenIncreasePct?: number;
  maxCostIncreaseUsd?: number;
  failOnNewFinding?: ReportDiffFindingGate;
}

export type RegressionBudgetPolicy = ReportDiffBudgetOptions;

export interface ReportDiffBudgetResult extends ReportDiffBudgetOptions {
  passed: boolean;
  breaches: string[];
}

export interface ReportBudgetCheck {
  metric: "scoreDrop" | "latencyIncreasePct" | "tokenIncreasePct" | "costIncreaseUsd" | "newFindings";
  passed: boolean;
  baseline: number;
  current: number;
  delta: number;
  pctChange?: number | null;
  limit: number | ReportDiffFindingGate;
  message: string;
}

export interface ReportDiffV1 {
  schemaVersion: "evalvcr.report-diff.v1";
  hasRegression: boolean;
  budget?: ReportDiffBudgetResult;
  budgetPassed?: boolean;
  budgetChecks?: ReportBudgetCheck[];
  baseline: ReportDiffSideSummary;
  current: ReportDiffSideSummary;
  deltas: {
    averageScore: number;
    passRate: number;
    casesPassed: number;
    casesFailed: number;
    findingsCount: number;
    findingsBySeverity: {
      error: number;
      warning: number;
      info: number;
    };
    totalDurationMs: number;
    totalTokens: number;
    totalCostUsd: number;
  };
  counts: {
    regressedCases: number;
    improvedCases: number;
    unchangedCases: number;
    addedCases: number;
    removedCases: number;
    newFindings: number;
    resolvedFindings: number;
  };
  regressions: ReportCaseDiffItem[];
  improvements: ReportCaseDiffItem[];
  addedCases: ReportCasePresenceItem[];
  removedCases: ReportCasePresenceItem[];
  newFindings: ReportFindingDiffItem[];
  resolvedFindings: ReportFindingDiffItem[];
}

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

function severityCount(report: ReportV1, sev: "error" | "warning" | "info"): number {
  const bySev = report.summary.findingsBySeverity;
  if (bySev && typeof bySev[sev] === "number" && Number.isFinite(bySev[sev])) {
    return bySev[sev];
  }
  return report.findings.filter((f) => f.severity === sev).length;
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
  const suites = Array.isArray(report.suites) ? report.suites : [];
  for (let sIdx = 0; sIdx < suites.length; sIdx += 1) {
    const suite = suites[sIdx];
    if (!suite || typeof suite !== "object") continue;
    const suiteId =
      typeof suite.id === "string" && suite.id.length > 0
        ? suite.id
        : typeof suite.name === "string" && suite.name.length > 0
          ? suite.name
          : `suite-${sIdx}`;
    const suiteDisplay = scrubText(
      typeof suite.name === "string" && suite.name.length > 0 ? suite.name : suiteId
    );
    const cases = Array.isArray(suite.cases) ? suite.cases : [];
    for (let cIdx = 0; cIdx < cases.length; cIdx += 1) {
      const tc = cases[cIdx];
      if (!tc || typeof tc !== "object") continue;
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
      const occurrence = seen.get(baseKey) ?? 0;
      seen.set(baseKey, occurrence + 1);
      const uniqueKey = `${baseKey}\0${occurrence}`;
      out.set(uniqueKey, {
        key: uniqueKey,
        suite: suiteDisplay,
        caseName: caseDisplay,
        passed: Boolean(tc.passed),
        score:
          typeof tc.averageScore === "number" && Number.isFinite(tc.averageScore)
            ? tc.averageScore
            : 0,
      });
    }
  }
  return out;
}

function normalizeFinding(finding: SecurityFindingV1): ReportFindingDiffItem {
  const severity: "error" | "warning" | "info" =
    finding.severity === "error" ||
    finding.severity === "warning" ||
    finding.severity === "info"
      ? finding.severity
      : "info";
  return {
    ruleId: scrubText(String(finding.ruleId ?? "evalvcr/finding")),
    severity,
    message: scrubText(String(finding.message ?? "")),
    ...(typeof finding.file === "string" ? { file: scrubText(finding.file) } : {}),
    ...(typeof finding.suite === "string" ? { suite: scrubText(finding.suite) } : {}),
    ...(typeof finding.caseName === "string"
      ? { caseName: scrubText(finding.caseName) }
      : {}),
    ...(typeof finding.evidence === "string"
      ? { evidence: scrubText(finding.evidence) }
      : {}),
    remediation: scrubText(String(finding.remediation ?? "")),
  };
}

function findingIdentityKey(item: ReportFindingDiffItem): string {
  return [
    item.ruleId,
    item.severity,
    item.file ?? "",
    item.suite ?? "",
    item.caseName ?? "",
    item.message,
  ].join("\0");
}

function compareFindingItems(
  a: ReportFindingDiffItem,
  b: ReportFindingDiffItem
): number {
  return compareOrdinal(findingIdentityKey(a), findingIdentityKey(b));
}

function summarizeReportSide(report: ReportV1): ReportDiffSideSummary {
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

export function diffReports(
  baseline: ReportV1,
  current: ReportV1,
  budgetOptions?: ReportDiffBudgetOptions
): ReportDiffV1 {
  const baseCases = indexReportCases(baseline);
  const currCases = indexReportCases(current);

  const allCaseKeys = Array.from(
    new Set([...baseCases.keys(), ...currCases.keys()])
  ).sort(compareOrdinal);

  const regressions: ReportCaseDiffItem[] = [];
  const improvements: ReportCaseDiffItem[] = [];
  const addedCases: ReportCasePresenceItem[] = [];
  const removedCases: ReportCasePresenceItem[] = [];
  let unchangedCases = 0;

  for (const key of allCaseKeys) {
    const base = baseCases.get(key);
    const curr = currCases.get(key);

    if (base && !curr) {
      removedCases.push({
        suite: base.suite,
        caseName: base.caseName,
        passed: base.passed,
        score: base.score,
      });
      continue;
    }

    if (!base && curr) {
      addedCases.push({
        suite: curr.suite,
        caseName: curr.caseName,
        passed: curr.passed,
        score: curr.score,
      });
      continue;
    }

    if (base && curr) {
      const scoreDelta = roundDelta(curr.score - base.score);
      const statusChanged = base.passed !== curr.passed;
      const item: ReportCaseDiffItem = {
        suite: curr.suite,
        caseName: curr.caseName,
        baselinePassed: base.passed,
        currentPassed: curr.passed,
        baselineScore: base.score,
        currentScore: curr.score,
        scoreDelta,
        statusChanged,
      };
      if ((base.passed && !curr.passed) || scoreDelta < 0) {
        regressions.push(item);
      } else if ((!base.passed && curr.passed) || scoreDelta > 0) {
        improvements.push(item);
      } else {
        unchangedCases += 1;
      }
    }
  }

  const baseFindings = (Array.isArray(baseline.findings) ? baseline.findings : []).map(
    normalizeFinding
  );
  const currFindings = (Array.isArray(current.findings) ? current.findings : []).map(
    normalizeFinding
  );

  const baseFindingCounts = new Map<string, number>();
  for (const item of baseFindings) {
    const key = findingIdentityKey(item);
    baseFindingCounts.set(key, (baseFindingCounts.get(key) ?? 0) + 1);
  }
  const currFindingCounts = new Map<string, number>();
  for (const item of currFindings) {
    const key = findingIdentityKey(item);
    currFindingCounts.set(key, (currFindingCounts.get(key) ?? 0) + 1);
  }

  const newFindings: ReportFindingDiffItem[] = [];
  const remainingBase = new Map(baseFindingCounts);
  for (const item of currFindings) {
    const key = findingIdentityKey(item);
    const left = remainingBase.get(key) ?? 0;
    if (left > 0) {
      remainingBase.set(key, left - 1);
    } else {
      newFindings.push(item);
    }
  }

  const resolvedFindings: ReportFindingDiffItem[] = [];
  const remainingCurr = new Map(currFindingCounts);
  for (const item of baseFindings) {
    const key = findingIdentityKey(item);
    const left = remainingCurr.get(key) ?? 0;
    if (left > 0) {
      remainingCurr.set(key, left - 1);
    } else {
      resolvedFindings.push(item);
    }
  }

  newFindings.sort(compareFindingItems);
  resolvedFindings.sort(compareFindingItems);

  const averageScoreDelta = roundDelta(
    current.summary.averageScore - baseline.summary.averageScore
  );
  const passRateDelta = roundDelta(
    current.summary.passRate - baseline.summary.passRate
  );
  const casesPassedDelta =
    current.summary.casesPassed - baseline.summary.casesPassed;
  const casesFailedDelta =
    current.summary.casesFailed - baseline.summary.casesFailed;
  const findingsCountDelta =
    current.summary.findingsCount - baseline.summary.findingsCount;
  const findingsBySeverityDelta = {
    error: severityCount(current, "error") - severityCount(baseline, "error"),
    warning: severityCount(current, "warning") - severityCount(baseline, "warning"),
    info: severityCount(current, "info") - severityCount(baseline, "info"),
  };
  const totalDurationMsDelta = roundDelta(
    current.summary.totalDurationMs - baseline.summary.totalDurationMs
  );
  const totalTokensDelta =
    current.summary.totalTokens - baseline.summary.totalTokens;
  const totalCostUsdDelta = roundDelta(
    current.summary.totalCostUsd - baseline.summary.totalCostUsd
  );

  const hasRegression =
    statusSeverityRank(current.status) > statusSeverityRank(baseline.status) ||
    averageScoreDelta < 0 ||
    passRateDelta < 0 ||
    regressions.length > 0 ||
    findingsBySeverityDelta.error > 0 ||
    newFindings.some(
      (f) => f.severity === "error" || f.severity === "warning"
    );

  const report: ReportDiffV1 = {
    schemaVersion: "evalvcr.report-diff.v1",
    hasRegression,
    baseline: summarizeReportSide(baseline),
    current: summarizeReportSide(current),
    deltas: {
      averageScore: averageScoreDelta,
      passRate: passRateDelta,
      casesPassed: casesPassedDelta,
      casesFailed: casesFailedDelta,
      findingsCount: findingsCountDelta,
      findingsBySeverity: findingsBySeverityDelta,
      totalDurationMs: totalDurationMsDelta,
      totalTokens: totalTokensDelta,
      totalCostUsd: totalCostUsdDelta,
    },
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
  if (!budgetOptions || !Object.values(budgetOptions).some((value) => value !== undefined)) {
    return report;
  }
  const result = evaluateReportRegressionBudgets(baseline, current, budgetOptions, report);
  return { ...report, hasRegression: !result.budgetPassed, ...result };
}

export function evaluateReportRegressionBudgets(
  baseline: ReportV1,
  current: ReportV1,
  policy: RegressionBudgetPolicy,
  diff: ReportDiffV1 = diffReports(baseline, current)
): { budget: ReportDiffBudgetResult; budgetPassed: boolean; budgetChecks: ReportBudgetCheck[] } {
  const { maxScoreDrop, maxLatencyIncreasePct, maxTokenIncreasePct, maxCostIncreaseUsd } = policy;
  for (const [key, value] of Object.entries({
    maxScoreDrop, maxLatencyIncreasePct, maxTokenIncreasePct, maxCostIncreaseUsd,
  })) {
    if (value !== undefined && (!Number.isFinite(value) || value < 0 || (key === "maxScoreDrop" && value > 1))) {
      throw new RangeError(`Invalid ${key}: expected finite number ${key === "maxScoreDrop" ? "in 0..1" : ">= 0"}`);
    }
  }
  const gate = policy.failOnNewFinding === undefined
    ? "warning"
    : typeof policy.failOnNewFinding === "string" ? policy.failOnNewFinding.toLowerCase() : "";
  if (gate !== "off" && gate !== "info" && gate !== "warning" && gate !== "error") {
    throw new RangeError("Invalid failOnNewFinding: expected error|warning|info|off");
  }

  const breaches: string[] = [];
  const budgetChecks: ReportBudgetCheck[] = [];
  function check(item: ReportBudgetCheck): void {
    budgetChecks.push(item);
    if (!item.passed) breaches.push(item.message);
  }

  const base = baseline.summary;
  const curr = current.summary;
  const { deltas, counts } = diff;
  if (maxScoreDrop !== undefined) {
    const drop = roundDelta(base.averageScore - curr.averageScore);
    check({
      metric: "scoreDrop", passed: drop <= maxScoreDrop,
      baseline: base.averageScore, current: curr.averageScore, delta: deltas.averageScore,
      limit: maxScoreDrop,
      message: `Average score dropped by ${drop.toFixed(4)} (max allowed: ${maxScoreDrop.toFixed(4)})`,
    });
    if (current.status === "error" && baseline.status !== "error") {
      breaches.push(`Run status degraded from ${baseline.status} to error`);
    }
    const newlyFailed = diff.regressions.filter((item) => item.baselinePassed && !item.currentPassed);
    if (newlyFailed.length) breaches.push(`${newlyFailed.length} newly failing case(s) detected`);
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
    if (counts.regressedCases) breaches.push(`${counts.regressedCases} regressed case(s) detected`);
  }
  const addedFailures = diff.addedCases.filter((item) => !item.passed);
  if (addedFailures.length) breaches.push(`${addedFailures.length} added failing case(s) detected`);

  for (const [metric, label, key, limit] of [
    ["latencyIncreasePct", "Latency", "totalDurationMs", maxLatencyIncreasePct],
    ["tokenIncreasePct", "Tokens", "totalTokens", maxTokenIncreasePct],
  ] as const) {
    if (limit === undefined) continue;
    const before = base[key];
    const after = curr[key];
    const pct = before === 0 ? (after === 0 ? 0 : null) : ((after - before) / before) * 100;
    const pctChange = pct !== null && Number.isFinite(pct) ? roundDelta(pct) : null;
    check({
      metric, passed: pctChange !== null && pctChange <= limit,
      baseline: before, current: after, delta: deltas[key], pctChange, limit,
      message: pctChange === null
        ? `${label} increase is unbounded (${before === 0 ? "zero baseline" : "percentage overflow"})`
        : `${label} change: ${pctChange}% (max increase: ${limit}%)`,
    });
  }
  if (maxCostIncreaseUsd !== undefined) {
    check({
      metric: "costIncreaseUsd", passed: deltas.totalCostUsd <= maxCostIncreaseUsd,
      baseline: base.totalCostUsd, current: curr.totalCostUsd, delta: deltas.totalCostUsd,
      limit: maxCostIncreaseUsd,
      message: `Total cost increased by $${deltas.totalCostUsd.toFixed(4)} (max allowed: $${maxCostIncreaseUsd.toFixed(4)})`,
    });
  }

  const matching = diff.newFindings.filter(({ severity }) =>
    gate === "info" || (gate === "warning" && severity !== "info") || (gate === "error" && severity === "error")
  ).length;
  const errors = deltas.findingsBySeverity.error;
  const passed = gate === "off" || (!matching && errors <= 0);
  if (policy.failOnNewFinding !== undefined || !passed) {
    check({
      metric: "newFindings", passed, baseline: 0, current: matching, delta: matching, limit: gate,
      message: !matching && !passed
        ? `Error finding count increased by ${errors}`
        : `${matching} new finding(s) at severity >= ${gate}`,
    });
  }
  const budgetPassed = breaches.length === 0;
  const budget: ReportDiffBudgetResult = {
    passed: budgetPassed,
    breaches,
    ...(maxScoreDrop !== undefined ? { maxScoreDrop } : {}),
    ...(maxLatencyIncreasePct !== undefined ? { maxLatencyIncreasePct } : {}),
    ...(maxTokenIncreasePct !== undefined ? { maxTokenIncreasePct } : {}),
    ...(maxCostIncreaseUsd !== undefined ? { maxCostIncreaseUsd } : {}),
    ...(policy.failOnNewFinding !== undefined ? { failOnNewFinding: gate } : {}),
  };
  return { budget, budgetPassed, budgetChecks };
}

function formatSignedDelta(value: number, digits = 4): string {
  const fixed = Number.isInteger(value) ? String(value) : value.toFixed(digits);
  return value > 0 ? `+${fixed}` : fixed;
}

export function formatReportDiffPretty(
  report: ReportDiffV1,
  options: FormatDiffOptions = {}
): string {
  const compact = options.compact === true;
  const verdict = report.hasRegression ? "REGRESSION DETECTED" : "CLEAN";
  const { baseline, current, deltas, counts } = report;
  const lines: string[] = [
    `evalvcr diff: ${verdict}`,
    `Baseline: ${scrubText(baseline.runId)} (${baseline.status}, ${baseline.casesPassed}/${baseline.casesTotal} passed, avgScore=${baseline.averageScore.toFixed(4)}, passRate=${(baseline.passRate * 100).toFixed(1)}%, findings=${baseline.findingsCount})`,
    `Current:  ${scrubText(current.runId)} (${current.status}, ${current.casesPassed}/${current.casesTotal} passed, avgScore=${current.averageScore.toFixed(4)} [${formatSignedDelta(deltas.averageScore)}], passRate=${(current.passRate * 100).toFixed(1)}% [${formatSignedDelta(deltas.passRate * 100, 1)}%], findings=${current.findingsCount})`,
    `Summary:  regressed=${counts.regressedCases} | improved=${counts.improvedCases} | unchanged=${counts.unchangedCases} | added=${counts.addedCases} | removed=${counts.removedCases} | newFindings=${counts.newFindings} | resolvedFindings=${counts.resolvedFindings}`,
  ];

  if (report.budget && report.budget.breaches.length > 0) {
    lines.push("Budget Breaches:");
    for (const breach of report.budget.breaches) {
      lines.push(`  [BUDGET] ${scrubText(breach)}`);
    }
  }

  const newlyFailingAdded = report.addedCases.filter((c) => !c.passed);

  if (compact) {
    if (
      report.regressions.length === 0 &&
      newlyFailingAdded.length === 0 &&
      report.newFindings.length === 0
    ) {
      lines.push("  No regressions or newly failing cases.");
      return `${lines.join("\n")}\n`;
    }
    for (const item of report.regressions) {
      const statusNote = item.statusChanged
        ? ` (${item.baselinePassed ? "PASS" : "FAIL"} -> ${item.currentPassed ? "PASS" : "FAIL"})`
        : "";
      lines.push(
        `  [REGRESSED] ${scrubText(item.suite)} / ${scrubText(item.caseName)}: ${item.baselineScore.toFixed(4)} -> ${item.currentScore.toFixed(4)} (${formatSignedDelta(item.scoreDelta)})${statusNote}`
      );
    }
    for (const item of newlyFailingAdded) {
      lines.push(
        `  [NEW FAIL]  ${scrubText(item.suite)} / ${scrubText(item.caseName)}: score=${item.score.toFixed(4)}`
      );
    }
    for (const finding of report.newFindings) {
      lines.push(
        `  [FINDING]   [${finding.severity.toUpperCase()}] ${scrubText(finding.ruleId)}: ${scrubText(finding.message)}`
      );
    }
    return `${lines.join("\n")}\n`;
  }

  for (const item of report.regressions) {
    lines.push(
      `  [REGRESSED] ${scrubText(item.suite)} / ${scrubText(item.caseName)}: ${item.baselineScore.toFixed(4)} -> ${item.currentScore.toFixed(4)} (${formatSignedDelta(item.scoreDelta)}) [${item.baselinePassed ? "PASS" : "FAIL"} -> ${item.currentPassed ? "PASS" : "FAIL"}]`
    );
  }
  for (const item of report.improvements) {
    lines.push(
      `  [IMPROVED]  ${scrubText(item.suite)} / ${scrubText(item.caseName)}: ${item.baselineScore.toFixed(4)} -> ${item.currentScore.toFixed(4)} (${formatSignedDelta(item.scoreDelta)}) [${item.baselinePassed ? "PASS" : "FAIL"} -> ${item.currentPassed ? "PASS" : "FAIL"}]`
    );
  }
  for (const item of report.addedCases) {
    lines.push(
      `  [ADDED]     ${scrubText(item.suite)} / ${scrubText(item.caseName)}: score=${item.score.toFixed(4)} [${item.passed ? "PASS" : "FAIL"}]`
    );
  }
  for (const item of report.removedCases) {
    lines.push(
      `  [REMOVED]   ${scrubText(item.suite)} / ${scrubText(item.caseName)}: score=${item.score.toFixed(4)} [${item.passed ? "PASS" : "FAIL"}]`
    );
  }
  for (const finding of report.newFindings) {
    lines.push(
      `  [NEW FINDING] [${finding.severity.toUpperCase()}] ${scrubText(finding.ruleId)}: ${scrubText(finding.message)}`
    );
  }
  for (const finding of report.resolvedFindings) {
    lines.push(
      `  [RESOLVED]  [${finding.severity.toUpperCase()}] ${scrubText(finding.ruleId)}: ${scrubText(finding.message)}`
    );
  }
  if (
    report.regressions.length === 0 &&
    report.improvements.length === 0 &&
    report.addedCases.length === 0 &&
    report.removedCases.length === 0 &&
    report.newFindings.length === 0 &&
    report.resolvedFindings.length === 0
  ) {
    lines.push("  All cases and findings match with zero changes.");
  }

  return `${lines.join("\n")}\n`;
}

export function formatReportDiffMarkdown(
  report: ReportDiffV1,
  options: FormatDiffOptions = {}
): string {
  const compact = options.compact === true;
  const badge = report.hasRegression ? "REGRESSION DETECTED" : "CLEAN";
  const { baseline, current, counts } = report;
  const lines: string[] = [
    `## evalvcr Report Diff: ${badge}`,
    "",
    `- **Baseline:** \`${scrubText(baseline.runId)}\` (${baseline.casesPassed}/${baseline.casesTotal} passed, avgScore=${baseline.averageScore.toFixed(4)})`,
    `- **Current:** \`${scrubText(current.runId)}\` (${current.casesPassed}/${current.casesTotal} passed, avgScore=${current.averageScore.toFixed(4)})`,
    `- **Summary:** ${counts.regressedCases} regressed · ${counts.improvedCases} improved · ${counts.unchangedCases} unchanged · ${counts.addedCases} added · ${counts.removedCases} removed · ${counts.newFindings} new finding(s)`,
  ];

  if (report.budget && report.budget.breaches.length > 0) {
    lines.push("", "### Budget Breaches", "");
    for (const breach of report.budget.breaches) {
      lines.push(`- ${scrubText(breach)}`);
    }
  }

  const newlyFailingAdded = report.addedCases.filter((c) => !c.passed);
  const rows: string[] = [];

  for (const item of report.regressions) {
    rows.push(
      `| REGRESSED | ${escapeMarkdownCell(scrubText(item.suite))} | ${escapeMarkdownCell(scrubText(item.caseName))} | ${item.baselineScore.toFixed(4)} -> ${item.currentScore.toFixed(4)} (${formatSignedDelta(item.scoreDelta)}) |`
    );
  }
  if (compact) {
    for (const item of newlyFailingAdded) {
      rows.push(
        `| NEW FAIL | ${escapeMarkdownCell(scrubText(item.suite))} | ${escapeMarkdownCell(scrubText(item.caseName))} | ${item.score.toFixed(4)} |`
      );
    }
  } else {
    for (const item of report.improvements) {
      rows.push(
        `| IMPROVED | ${escapeMarkdownCell(scrubText(item.suite))} | ${escapeMarkdownCell(scrubText(item.caseName))} | ${item.baselineScore.toFixed(4)} -> ${item.currentScore.toFixed(4)} (${formatSignedDelta(item.scoreDelta)}) |`
      );
    }
    for (const item of report.addedCases) {
      rows.push(
        `| ADDED | ${escapeMarkdownCell(scrubText(item.suite))} | ${escapeMarkdownCell(scrubText(item.caseName))} | ${item.score.toFixed(4)} (${item.passed ? "PASS" : "FAIL"}) |`
      );
    }
    for (const item of report.removedCases) {
      rows.push(
        `| REMOVED | ${escapeMarkdownCell(scrubText(item.suite))} | ${escapeMarkdownCell(scrubText(item.caseName))} | ${item.score.toFixed(4)} (${item.passed ? "PASS" : "FAIL"}) |`
      );
    }
  }

  if (rows.length === 0 && report.newFindings.length === 0) {
    lines.push(
      "",
      compact
        ? "No regressions or newly failing cases."
        : "All cases and findings match with zero changes."
    );
    return `${lines.join("\n")}\n`;
  }

  if (rows.length > 0) {
    lines.push(
      "",
      "| Status | Suite | Case | Score |",
      "| :--- | :--- | :--- | :--- |",
      ...rows
    );
  }
  if (report.newFindings.length > 0) {
    lines.push("", "### New Findings", "");
    for (const finding of report.newFindings) {
      lines.push(
        `- **[${finding.severity.toUpperCase()}]** \`${scrubText(finding.ruleId)}\`: ${scrubText(finding.message)}`
      );
    }
  }

  return `${lines.join("\n")}\n`;
}

export function formatReportDiff(
  report: ReportDiffV1,
  format: CassetteDiffFormat,
  options: FormatDiffOptions = {}
): string {
  if (format === "json") {
    const payload =
      options.compact === true
        ? {
            schemaVersion: report.schemaVersion,
            hasRegression: report.hasRegression,
            baseline: report.baseline,
            current: report.current,
            deltas: report.deltas,
            counts: report.counts,
            regressions: report.regressions,
            newlyFailingCases: report.addedCases.filter((c) => !c.passed),
            newFindings: report.newFindings,
            ...(report.budget !== undefined ? {
              budget: report.budget,
              budgetPassed: report.budgetPassed,
              budgetChecks: report.budgetChecks,
            } : {}),
          }
        : report;
    return `${JSON.stringify(payload, null, 2)}\n`;
  }
  if (format === "markdown") {
    return formatReportDiffMarkdown(report, options);
  }
  return formatReportDiffPretty(report, options);
}
