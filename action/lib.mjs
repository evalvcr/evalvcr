// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// action/lib.mjs
// language: JavaScript (ESM) | runtime: Node >= 20 | shared GitHub Action helpers for evalvcr

import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { dirname, isAbsolute, relative } from "node:path";

export const ACTION_EVALVCR_VERSION = "0.6.0";
export const PR_COMMENT_MAX_CHARS = 65000;
export const STEP_SUMMARY_MAX_BYTES = 999_000;

const SARIF_URI_DEFAULT = "evalvcr.report.json";
const MAX_SUMMARY_SUITES = 50;
const MAX_SUMMARY_FINDINGS = 20;
const GITHUB_OUTPUT_KEY_RE = /^[A-Za-z0-9_-]+$/;
const DECIMAL_NUMBER_RE = /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/;

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function finiteNumber(value, fallback = 0) {
  return typeof value === "number" && Number.isFinite(value) ? value : fallback;
}

function isLocalhostHost(hostname) {
  return (
    hostname === "127.0.0.1" ||
    hostname === "localhost" ||
    hostname === "::1" ||
    hostname === "[::1]"
  );
}

function hasAsciiControlChar(text) {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function stripTrailingSlashes(text) {
  let end = text.length;
  while (end > 0 && text.charCodeAt(end - 1) === 0x2f) {
    end -= 1;
  }
  return end === text.length ? text : text.slice(0, end);
}

function sanitizeGitHubOutputText(value) {
  const text = String(value ?? "");
  let out = "";
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code === 0x0d && text.charCodeAt(i + 1) === 0x0a) {
      out += " ";
      i += 1;
    } else if (
      code === 0x0a ||
      code === 0x0d ||
      code === 0x00 ||
      code === 0x2028 ||
      code === 0x2029
    ) {
      out += " ";
    } else {
      out += text[i];
    }
  }
  return out;
}

function trimTrailingSpacesAndNewlines(text) {
  let end = text.length;
  while (end > 0) {
    const code = text.charCodeAt(end - 1);
    if (code === 0x20 || code === 0x09 || code === 0x0a) {
      end -= 1;
    } else {
      break;
    }
  }
  return end === text.length ? text : text.slice(0, end);
}

export function normalizeSarifUri(rawFile) {
  if (typeof rawFile !== "string" || /[\x00-\x1f\x7f-\x9f]/.test(rawFile)) {
    return SARIF_URI_DEFAULT;
  }
  const trimmed = rawFile.trim();
  if (!trimmed || /^(?:\\\\|\/\/)/.test(trimmed)) return SARIF_URI_DEFAULT;
  if (process.platform === "win32" && /^[\\/]/.test(trimmed)) return SARIF_URI_DEFAULT;

  // Drive-relative paths are ambiguous even on Windows. A foreign drive or a
  // Windows-rooted path is not a native absolute path on POSIX runners.
  const drive = /^[a-zA-Z]:/.test(trimmed);
  if (drive && !/^[a-zA-Z]:[\\/]/.test(trimmed)) return SARIF_URI_DEFAULT;
  if (process.platform !== "win32" && (drive || trimmed.startsWith("\\"))) {
    return SARIF_URI_DEFAULT;
  }
  if (!drive && /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)) {
    return SARIF_URI_DEFAULT;
  }
  if (trimmed.split(/[\\/]/).includes("..")) return SARIF_URI_DEFAULT;

  let target = trimmed;
  if (isAbsolute(trimmed)) {
    target = relative(process.cwd(), trimmed);
    if (!target || isAbsolute(target)) return SARIF_URI_DEFAULT;
  }
  target = target.replace(/\\/g, "/");
  if (/^[a-zA-Z]:/.test(target) || target.startsWith("/") || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(target)) {
    return SARIF_URI_DEFAULT;
  }
  const segments = target.split("/");
  if (segments.includes("..")) return SARIF_URI_DEFAULT;
  const cleanSegments = segments.filter((part) => part !== "" && part !== ".");
  const rawResult = cleanSegments.join("/");
  if (!rawResult || /^[a-zA-Z]:/.test(rawResult) || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(rawResult)) {
    return SARIF_URI_DEFAULT;
  }
  try {
    return cleanSegments.map((segment) => encodeURIComponent(segment)).join("/");
  } catch {
    return SARIF_URI_DEFAULT;
  }
}

function severityRank(level) {
  if (level === "error") return 3;
  if (level === "warning") return 2;
  return 1;
}

function validateNextLinkUrl(rawNextUrl, apiUrl) {
  if (typeof rawNextUrl !== "string" || hasAsciiControlChar(rawNextUrl)) {
    return null;
  }
  const trimmed = rawNextUrl.trim();
  if (!trimmed) {
    return null;
  }
  let baseUrl;
  let parsed;
  try {
    baseUrl = new URL(apiUrl);
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  const allowedProtocol =
    parsed.protocol === "https:" ||
    (parsed.protocol === "http:" &&
      baseUrl.protocol === "http:" &&
      isLocalhostHost(baseUrl.hostname));
  if (!allowedProtocol) {
    return null;
  }
  if (parsed.origin !== baseUrl.origin) {
    return null;
  }
  if (parsed.username || parsed.password) {
    return null;
  }
  const apiBasePath = stripTrailingSlashes(baseUrl.pathname);
  const requiredPrefix = `${apiBasePath}/repos/`;
  if (!parsed.pathname.startsWith(requiredPrefix)) {
    return null;
  }
  return parsed.toString();
}

function parseNextLinkHeader(linkHeader, apiUrl = "https://api.github.com") {
  if (typeof linkHeader !== "string" || !linkHeader) {
    return null;
  }
  for (const part of linkHeader.split(",")) {
    if (!/;\s{0,16}rel="next"(?:\s{0,16};|\s{0,16}$)/i.test(part)) {
      continue;
    }
    const start = part.indexOf("<");
    const end = start === -1 ? -1 : part.indexOf(">", start + 1);
    if (start !== -1 && end > start + 1) {
      return validateNextLinkUrl(part.slice(start + 1, end), apiUrl);
    }
  }
  return null;
}

export const PR_COMMENT_MARKER = "<!-- evalvcr-pr-comment -->";
export const SARIF_SCHEMA_URL =
  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json";

const VALID_MODES = new Set(["record", "replay", "auto", "strict"]);
const VALID_STATUSES = new Set(["passed", "failed", "error"]);
const VALID_FAIL_ON = new Set(["error", "warning", "off"]);

export function parseReport(jsonText) {
  if (typeof jsonText !== "string") {
    throw new Error("Invalid evalvcr report JSON: expected a string");
  }
  const cleaned = jsonText.charCodeAt(0) === 0xfeff ? jsonText.slice(1) : jsonText;
  let parsed;
  try {
    parsed = JSON.parse(cleaned);
  } catch (err) {
    throw new Error(`Invalid evalvcr report JSON: ${err.message}`);
  }
  if (!isPlainObject(parsed)) {
    throw new Error("evalvcr report must be a JSON object");
  }
  if (parsed.schemaVersion !== "evalvcr.report.v1") {
    throw new Error(
      `Unsupported report schemaVersion: ${String(parsed.schemaVersion)} (expected "evalvcr.report.v1")`
    );
  }
  if (!VALID_STATUSES.has(parsed.status)) {
    throw new Error(`Invalid report status: ${String(parsed.status)}`);
  }
  if (parsed.mode !== undefined && !VALID_MODES.has(parsed.mode)) {
    throw new Error(`Invalid report mode: ${String(parsed.mode)}`);
  }
  if (!isPlainObject(parsed.summary)) {
    throw new Error("evalvcr report missing summary object");
  }
  if (!Array.isArray(parsed.suites)) {
    throw new Error("evalvcr report missing suites array");
  }
  for (let i = 0; i < parsed.suites.length; i += 1) {
    if (!isPlainObject(parsed.suites[i])) {
      throw new Error(`evalvcr report suites[${i}] must be an object`);
    }
  }
  if (!Array.isArray(parsed.findings)) {
    throw new Error("evalvcr report missing findings array");
  }
  for (let i = 0; i < parsed.findings.length; i += 1) {
    if (!isPlainObject(parsed.findings[i])) {
      throw new Error(`evalvcr report findings[${i}] must be an object`);
    }
  }
  return parsed;
}

export function readReportFile(filePath) {
  const raw = readFileSync(filePath, "utf8");
  return parseReport(raw);
}

export function mapSeverityToSarifLevel(severity) {
  if (severity === "error") return "error";
  if (severity === "warning") return "warning";
  return "note";
}

function sarifSecuritySeverity(severity) {
  if (severity === "error") return "8.0";
  if (severity === "warning") return "5.0";
  return "2.0";
}

function stableRuleText(ruleId) {
  return `evalvcr: ${String(ruleId).replace(/^evalvcr\//, "")}`;
}

function primaryLocationLineHash(ruleId, uri, suite, caseName, message) {
  return createHash("sha256")
    .update(`${ruleId}\0${uri}\0${suite}\0${caseName}\0${message}`, "utf8")
    .digest("hex")
    .slice(0, 32);
}

export function reportToSarif(report, toolVersion = ACTION_EVALVCR_VERSION) {
  const findings = Array.isArray(report?.findings)
    ? report.findings.filter(isPlainObject)
    : [];
  const rulesMap = new Map();

  for (const finding of findings) {
    const ruleId = String(finding.ruleId || "evalvcr/finding");
    const level = mapSeverityToSarifLevel(finding.severity);
    const existing = rulesMap.get(ruleId);
    if (!existing || severityRank(level) > severityRank(existing.defaultConfiguration.level)) {
      rulesMap.set(ruleId, {
        id: ruleId,
        name: ruleId,
        shortDescription: {
          text: stableRuleText(ruleId),
        },
        help: {
          text:
            typeof finding.remediation === "string" && finding.remediation.trim().length > 0
              ? finding.remediation
              : stableRuleText(ruleId),
        },
        defaultConfiguration: {
          level,
        },
        properties: {
          tags: ["security"],
          "security-severity": sarifSecuritySeverity(finding.severity),
        },
      });
    }
  }

  const results = findings.map((finding) => {
    const uri = normalizeSarifUri(finding.file);
    const ruleId = String(finding.ruleId || "evalvcr/finding");
    const message = String(finding.message || "Finding detected");
    const textParts = [message];
    if (finding.evidence) {
      textParts.push(`Evidence: ${String(finding.evidence)}`);
    }
    if (finding.remediation) {
      textParts.push(`Remediation: ${String(finding.remediation)}`);
    }
    return {
      ruleId,
      level: mapSeverityToSarifLevel(finding.severity),
      message: {
        text: textParts.join(" | "),
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri,
            },
            region: { startLine: 1 },
          },
        },
      ],
      partialFingerprints: {
        primaryLocationLineHash: primaryLocationLineHash(
          ruleId,
          uri,
          String(finding.suite || ""),
          String(finding.caseName || ""),
          message
        ),
      },
      ...(finding.suite || finding.caseName
        ? {
            properties: {
              ...(finding.suite ? { suite: String(finding.suite) } : {}),
              ...(finding.caseName ? { caseName: String(finding.caseName) } : {}),
            },
          }
        : {}),
    };
  });

  return {
    $schema: SARIF_SCHEMA_URL,
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "evalvcr",
            version: String(toolVersion),
            informationUri: "https://github.com/evalvcr/evalvcr",
            rules: Array.from(rulesMap.values()),
          },
        },
        results,
      },
    ],
  };
}

export function writeSarifFile(report, sarifPath) {
  const sarif = reportToSarif(report);
  mkdirSync(dirname(sarifPath), { recursive: true });
  writeFileSync(sarifPath, `${JSON.stringify(sarif, null, 2)}\n`, "utf8");
  return sarifPath;
}

export function normalizeThreshold(thresholdInput) {
  if (thresholdInput === undefined || thresholdInput === null) {
    return undefined;
  }
  if (typeof thresholdInput === "number") {
    if (!Number.isFinite(thresholdInput) || thresholdInput < 0 || thresholdInput > 1) {
      throw new Error(
        `Invalid threshold value "${thresholdInput}". Expected a finite number between 0 and 1`
      );
    }
    return thresholdInput;
  }
  if (typeof thresholdInput === "string") {
    const trimmed = thresholdInput.trim();
    if (trimmed === "") {
      return undefined;
    }
    if (!DECIMAL_NUMBER_RE.test(trimmed)) {
      throw new Error(
        `Invalid threshold value "${thresholdInput}". Expected a finite number between 0 and 1`
      );
    }
    const num = Number(trimmed);
    if (!Number.isFinite(num) || num < 0 || num > 1) {
      throw new Error(
        `Invalid threshold value "${thresholdInput}". Expected a finite number between 0 and 1`
      );
    }
    return num;
  }
  throw new Error(
    `Invalid threshold value "${String(thresholdInput)}". Expected a finite number between 0 and 1`
  );
}

function isThresholdBreached(report, threshold) {
  if (threshold === undefined) {
    return false;
  }
  const avgScore = finiteNumber(report?.summary?.averageScore, 0);
  return avgScore < threshold;
}

export function computeOutputs(report, sarifFile = "", options = {}) {
  const failOn = options.failOn ?? "off";
  const reportFile = options.reportFile ?? "";
  const status = effectiveStatus(report, failOn, { threshold: options.threshold });
  const score = finiteNumber(report?.summary?.averageScore, 0);
  const findingsCount = Array.isArray(report?.findings)
    ? report.findings.filter(isPlainObject).length
    : finiteNumber(report?.summary?.findingsCount, 0);

  return {
    passed: status === "passed" ? "true" : "false",
    status,
    score: String(score),
    "findings-count": String(findingsCount),
    "sarif-file": String(sarifFile || ""),
    "report-file": String(reportFile || ""),
  };
}

export function appendGitHubOutputs(outputFile, outputs) {
  if (!outputFile) {
    return;
  }
  const lines = Object.entries(outputs).map(([key, value]) => {
    if (!GITHUB_OUTPUT_KEY_RE.test(key)) {
      throw new Error(
        `Invalid GitHub output key "${sanitizeGitHubOutputText(key)}"`
      );
    }
    const safeVal = sanitizeGitHubOutputText(value);
    return `${key}=${safeVal}`;
  });
  appendFileSync(outputFile, `${lines.join("\n")}\n`, "utf8");
}

function escapeCell(value) {
  return String(value ?? "")
    .replace(/\\/g, "\\\\")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\[/g, "\\[")
    .replace(/\]/g, "\\]")
    .replace(/\|/g, "\\|")
    .replace(/`/g, "\\`")
    .replace(/\r\n|\r|\n/g, " ");
}

export function formatInlineCode(value, options = {}) {
  const inTable = options.inTable === true;
  let raw = String(value ?? "").replace(/\r\n|\r|\n/g, " ");
  if (inTable) {
    raw = raw.replace(/\\/g, "\\\\").replace(/\|/g, "\\|");
  }
  if (raw === "") {
    return "";
  }
  let maxRun = 0;
  const matches = raw.match(/`+/g);
  if (matches) {
    for (const run of matches) {
      if (run.length > maxRun) {
        maxRun = run.length;
      }
    }
  }
  const fence = "`".repeat(maxRun + 1);
  const needsPad =
    raw.startsWith("`") ||
    raw.endsWith("`") ||
    (raw.length > 0 && raw.startsWith(" ") && raw.endsWith(" "));
  return needsPad ? `${fence} ${raw} ${fence}` : `${fence}${raw}${fence}`;
}

function displayScalarRaw(value) {
  if (value === undefined || value === null || value === "") return "n/a";
  if (typeof value === "number" && !Number.isFinite(value)) return "n/a";
  return String(value);
}

function deriveFindingsBySeverity(report) {
  const summary = isPlainObject(report?.summary) ? report.summary : undefined;
  if (summary && isPlainObject(summary.findingsBySeverity)) {
    return {
      error: finiteNumber(summary.findingsBySeverity.error, 0),
      warning: finiteNumber(summary.findingsBySeverity.warning, 0),
      info: finiteNumber(summary.findingsBySeverity.info, 0),
    };
  }
  const counts = { error: 0, warning: 0, info: 0 };
  if (Array.isArray(report?.findings) && report.findings.length > 0) {
    for (const finding of report.findings) {
      if (!isPlainObject(finding)) continue;
      if (finding.severity === "error") counts.error += 1;
      else if (finding.severity === "warning") counts.warning += 1;
      else counts.info += 1;
    }
  }
  return counts;
}

export function renderMarkdownSummary(report, options = {}) {
  const includeMarker = options.includeMarker !== false;
  const thresholdOverride = normalizeThreshold(options.threshold);
  const status = effectiveStatus(report, options.failOn ?? "off", {
    threshold: thresholdOverride,
  });
  const s = isPlainObject(report?.summary) ? report.summary : {};
  const bySev = deriveFindingsBySeverity(report);
  const statusIcon = status === "passed" ? "PASS" : status === "error" ? "ERROR" : "FAIL";
  const avgPct = `${(finiteNumber(s.averageScore, 0) * 100).toFixed(1)}%`;
  const passRatePct = `${(finiteNumber(s.passRate, 0) * 100).toFixed(1)}%`;
  const effectiveThreshold =
    thresholdOverride !== undefined ? thresholdOverride : report?.threshold;

  const lines = [];
  if (includeMarker) {
    lines.push(PR_COMMENT_MARKER);
  }
  lines.push(`## evalvcr Evaluation Report — ${statusIcon}`);
  lines.push("");
  lines.push(
    `**Mode:** ${formatInlineCode(displayScalarRaw(report?.mode))} | **Threshold:** ${formatInlineCode(displayScalarRaw(effectiveThreshold))} | **Average Score:** ${formatInlineCode(avgPct)} | **Pass Rate:** ${formatInlineCode(passRatePct)}`
  );
  lines.push("");
  lines.push("| Metric | Value |");
  lines.push("| :--- | :--- |");
  lines.push(
    `| Suites Passed | ${finiteNumber(s.suitesPassed, 0)} / ${finiteNumber(s.suitesTotal, 0)} |`
  );
  lines.push(
    `| Cases Passed | ${finiteNumber(s.casesPassed, 0)} / ${finiteNumber(s.casesTotal, 0)} |`
  );
  lines.push(`| Trials | ${finiteNumber(s.trialsTotal, 0)} |`);
  lines.push(
    `| Duration | ${finiteNumber(s.totalDurationMs, finiteNumber(report?.durationMs, 0))} ms |`
  );
  lines.push(
    `| Tokens / Cost | ${finiteNumber(s.totalTokens, 0)} / $${finiteNumber(s.totalCostUsd, 0).toFixed(4)} |`
  );
  lines.push(
    `| Findings (E / W / I) | ${finiteNumber(bySev.error, 0)} / ${finiteNumber(bySev.warning, 0)} / ${finiteNumber(bySev.info, 0)} |`
  );

  const suites = Array.isArray(report?.suites)
    ? report.suites.filter(isPlainObject)
    : [];
  if (suites.length > 0) {
    const orderedSuites = [...suites].sort(
      (a, b) => Number(Boolean(a.passed)) - Number(Boolean(b.passed))
    );
    const visibleSuites = orderedSuites.slice(0, MAX_SUMMARY_SUITES);
    lines.push("");
    lines.push("### Suites");
    lines.push("");
    lines.push("| Suite | Score | Status | Cases |");
    lines.push("| :--- | :--- | :--- | :--- |");
    for (const suite of visibleSuites) {
      const suitePct = `${(finiteNumber(suite.averageScore, 0) * 100).toFixed(1)}%`;
      const suiteStatus = suite.passed ? "passed" : "failed";
      const caseCount = Array.isArray(suite.cases) ? suite.cases.length : 0;
      lines.push(
        `| ${escapeCell(suite.name)} | ${suitePct} | ${suiteStatus} | ${caseCount} |`
      );
    }
    if (suites.length > MAX_SUMMARY_SUITES) {
      lines.push("");
      lines.push(`_Showing ${visibleSuites.length} of ${suites.length} suites._`);
    }
  }

  const findings = Array.isArray(report?.findings)
    ? report.findings.filter(isPlainObject)
    : [];
  if (findings.length > 0) {
    lines.push("");
    lines.push("### Security & Integrity Findings");
    lines.push("");
    lines.push("| Severity | Rule | Message | Remediation |");
    lines.push("| :--- | :--- | :--- | :--- |");
    for (const finding of findings.slice(0, MAX_SUMMARY_FINDINGS)) {
      const sevCell = formatInlineCode(finding.severity ?? "info", { inTable: true });
      const ruleCell = formatInlineCode(finding.ruleId ?? "evalvcr/finding", { inTable: true });
      lines.push(
        `| ${sevCell} | ${ruleCell} | ${escapeCell(finding.message)} | ${escapeCell(finding.remediation)} |`
      );
    }
    if (findings.length > MAX_SUMMARY_FINDINGS) {
      lines.push("");
      lines.push(`_Showing first ${MAX_SUMMARY_FINDINGS} of ${findings.length} findings._`);
    }
  }

  lines.push("");
  return lines.join("\n");
}

function sliceSurrogateSafe(text, maxCodeUnits) {
  if (maxCodeUnits <= 0) {
    return "";
  }
  if (text.length <= maxCodeUnits) {
    return text;
  }
  let end = maxCodeUnits;
  const lastCode = text.charCodeAt(end - 1);
  if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
    end -= 1;
  }
  return text.slice(0, end);
}

function sliceUtf8Safe(text, maxBytes) {
  if (maxBytes <= 0) {
    return "";
  }
  if (Buffer.byteLength(text, "utf8") <= maxBytes) {
    return text;
  }
  let lo = 0;
  let hi = Math.min(text.length, maxBytes);
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    const code = text.charCodeAt(mid - 1);
    let probe = mid;
    if (code >= 0xd800 && code <= 0xdbff) {
      if (mid < hi) {
        probe = mid + 1;
      } else {
        hi = mid - 1;
        continue;
      }
    }
    if (Buffer.byteLength(text.slice(0, probe), "utf8") <= maxBytes) {
      lo = probe;
    } else {
      hi = mid - 1;
    }
  }
  return sliceSurrogateSafe(text, lo);
}

function snapToCleanMarkdownBoundary(raw, cut, budgetLength) {
  if (cut.length < raw.length && raw.charCodeAt(cut.length) !== 0x0a) {
    const lastNewline = cut.lastIndexOf("\n");
    if (lastNewline > 0) {
      const trailingLine = cut.slice(lastNewline + 1);
      if (
        trailingLine.trimStart().startsWith("|") ||
        lastNewline >= Math.floor(budgetLength * 0.5)
      ) {
        cut = cut.slice(0, lastNewline);
      }
    }
  }
  return trimTrailingSpacesAndNewlines(cut);
}

export function truncateMarkdown(text, maxChars, notice) {
  const raw = typeof text === "string" ? text : String(text ?? "");
  if (raw.length < maxChars) {
    return raw;
  }
  const budget = Math.max(0, maxChars - notice.length - 1);
  const initialCut = sliceSurrogateSafe(raw, budget);
  const cleanCut = snapToCleanMarkdownBoundary(raw, initialCut, budget);
  return `${cleanCut}${notice}`;
}

export function truncateMarkdownByBytes(text, maxBytes, notice) {
  const raw = typeof text === "string" ? text : String(text ?? "");
  if (Buffer.byteLength(raw, "utf8") <= maxBytes) {
    return raw;
  }
  const noticeBytes = Buffer.byteLength(notice, "utf8");
  const budgetBytes = Math.max(0, maxBytes - noticeBytes);
  const initialCut = sliceUtf8Safe(raw, budgetBytes);
  const cleanCut = snapToCleanMarkdownBoundary(raw, initialCut, initialCut.length);
  return `${cleanCut}${notice}`;
}

export function normalizeFailOn(failOnInput = "off") {
  const failOn = String(failOnInput || "off").toLowerCase();
  if (!VALID_FAIL_ON.has(failOn)) {
    throw new Error(
      `Invalid fail-on value "${failOnInput}". Expected one of: error, warning, off`
    );
  }
  return failOn;
}

export function shouldFail(report, failOnInput = "off", options = {}) {
  const failOn = normalizeFailOn(failOnInput);
  const threshold = normalizeThreshold(options?.threshold);
  if (failOn === "off") {
    return {
      fail: false,
      reason: "fail-on=off (report-only mode)",
    };
  }

  const findings = Array.isArray(report?.findings)
    ? report.findings.filter(isPlainObject)
    : [];
  const errorCount = findings.filter((f) => f.severity === "error").length;
  const warningCount = findings.filter((f) => f.severity === "warning").length;

  if (report?.status === "error") {
    return {
      fail: true,
      reason: "evalvcr run encountered unhandled trial error(s)",
    };
  }
  if (report?.status === "failed") {
    const effectiveThreshold = threshold !== undefined ? threshold : report?.threshold;
    return {
      fail: true,
      reason: `evalvcr run failed threshold or cassette verification (averageScore=${finiteNumber(report?.summary?.averageScore, 0)}, threshold=${effectiveThreshold})`,
    };
  }
  if (isThresholdBreached(report, threshold)) {
    const avgScore = finiteNumber(report?.summary?.averageScore, 0);
    return {
      fail: true,
      reason: `evalvcr run failed threshold (averageScore=${avgScore}, threshold=${threshold})`,
    };
  }
  if (failOn === "error" && errorCount > 0) {
    return {
      fail: true,
      reason: `${errorCount} error-level finding(s) reported (fail-on=error)`,
    };
  }
  if (failOn === "warning" && (errorCount > 0 || warningCount > 0)) {
    return {
      fail: true,
      reason: `${errorCount} error and ${warningCount} warning finding(s) reported (fail-on=warning)`,
    };
  }

  return {
    fail: false,
    reason: `All suites passed within fail-on=${failOn}`,
  };
}

export function effectiveStatus(report, failOnInput = "off", options = {}) {
  const failOn = normalizeFailOn(failOnInput);
  const threshold = normalizeThreshold(options?.threshold);
  if (report?.status === "error") return "error";
  if (
    report?.status === "failed" ||
    isThresholdBreached(report, threshold) ||
    shouldFail(report, failOn, { threshold }).fail
  ) {
    return "failed";
  }
  return "passed";
}

export async function upsertStickyPrComment({
  repository,
  prNumber,
  token,
  body,
  fetchImpl = globalThis.fetch,
  apiUrl = "https://api.github.com",
}) {
  if (!repository || !prNumber || !token) {
    return { action: "skipped", reason: "Missing repository, PR number, or token" };
  }

  const base = `${apiUrl.replace(/\/$/, "")}/repos/${repository}/issues/${prNumber}/comments`;
  const headers = {
    Accept: "application/vnd.github+json",
    Authorization: `Bearer ${token}`,
    "User-Agent": "evalvcr-action",
    "X-GitHub-Api-Version": "2022-11-28",
    "Content-Type": "application/json",
  };

  let existing;
  let nextUrl = `${base}?per_page=100`;
  let pages = 0;
  while (nextUrl && pages < 20) {
    pages += 1;
    const listRes = await fetchImpl(nextUrl, { headers });
    if (!listRes.ok) {
      throw new Error(`Failed to list PR comments: HTTP ${listRes.status}`);
    }
    const comments = await listRes.json();
    if (Array.isArray(comments)) {
      existing = comments.find(
        (c) =>
          c?.user?.type === "Bot" &&
          typeof c?.body === "string" &&
          c.body.includes(PR_COMMENT_MARKER)
      );
      if (existing) {
        break;
      }
    }
    const linkHeader =
      typeof listRes.headers?.get === "function"
        ? listRes.headers.get("link")
        : undefined;
    nextUrl = parseNextLinkHeader(linkHeader, apiUrl);
  }

  const notice = "\n\n_Comment truncated to fit GitHub's size limit._";
  const commentBody = truncateMarkdown(body, PR_COMMENT_MAX_CHARS, notice);

  if (existing && existing.id) {
    const patchUrl = `${apiUrl.replace(/\/$/, "")}/repos/${repository}/issues/comments/${existing.id}`;
    const patchRes = await fetchImpl(patchUrl, {
      method: "PATCH",
      headers,
      body: JSON.stringify({ body: commentBody }),
    });
    if (!patchRes.ok) {
      throw new Error(`Failed to update PR comment: HTTP ${patchRes.status}`);
    }
    return { action: "updated", commentId: existing.id };
  }

  const postRes = await fetchImpl(base, {
    method: "POST",
    headers,
    body: JSON.stringify({ body: commentBody }),
  });
  if (!postRes.ok) {
    throw new Error(`Failed to create PR comment: HTTP ${postRes.status}`);
  }
  const created = await postRes.json();
  return { action: "created", commentId: created?.id };
}
