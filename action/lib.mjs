// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// action/lib.mjs
// language: JavaScript (ESM) | runtime: Node >= 20 | shared GitHub Action helpers for evalvcr

import { appendFileSync, existsSync, mkdirSync, readFileSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";

function resolveRealpathOrParent(targetPath) {
  const abs = resolve(targetPath);
  if (existsSync(abs)) {
    try {
      return realpathSync(abs);
    } catch {
      return abs;
    }
  }
  const parent = dirname(abs);
  if (parent === abs) return abs;
  return join(resolveRealpathOrParent(parent), basename(abs));
}

export const ACTION_EVALVCR_VERSION = "0.7.0";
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

export function tryNormalizeSarifUri(rawFile) {
  if (typeof rawFile !== "string" || /[\x00-\x1f\x7f-\x9f]/.test(rawFile)) {
    return null;
  }
  const trimmed = rawFile.trim();
  if (!trimmed || /^(?:\\\\|\/\/)/.test(trimmed)) return null;
  if (process.platform === "win32" && /^[\\/]/.test(trimmed)) return null;

  // Drive-relative paths are ambiguous even on Windows. A foreign drive or a
  // Windows-rooted path is not a native absolute path on POSIX runners.
  const drive = /^[a-zA-Z]:/.test(trimmed);
  if (drive && !/^[a-zA-Z]:[\\/]/.test(trimmed)) return null;
  if (process.platform !== "win32" && (drive || trimmed.startsWith("\\"))) {
    return null;
  }
  if (!drive && /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)) {
    return null;
  }
  if (trimmed.split(/[\\/]/).includes("..")) return null;

  let target = trimmed;
  if (isAbsolute(trimmed)) {
    const cwdReal = resolveRealpathOrParent(process.cwd());
    const targetReal = resolveRealpathOrParent(trimmed);
    target = relative(cwdReal, targetReal);
    if (!target || isAbsolute(target)) return null;
  }
  target = target.replace(/\\/g, "/");
  if (/^[a-zA-Z]:/.test(target) || target.startsWith("/") || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(target)) {
    return null;
  }
  const segments = target.split("/");
  if (segments.includes("..")) return null;
  const cleanSegments = segments.filter((part) => part !== "" && part !== ".");
  const rawResult = cleanSegments.join("/");
  if (!rawResult || /^[a-zA-Z]:/.test(rawResult) || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(rawResult)) {
    return null;
  }
  try {
    return cleanSegments
      .map((segment) =>
        encodeURIComponent(segment).replace(
          /[!'()*]/g,
          (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`
        )
      )
      .join("/");
  } catch {
    return null;
  }
}

export function normalizeSarifUri(rawFile) {
  return tryNormalizeSarifUri(rawFile) ?? SARIF_URI_DEFAULT;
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

function passesLuhnDigits(digits) {
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let n = digits.charCodeAt(i) - 48;
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

function redactUrlCredsLinear(text) {
  if (!text.includes("://") || !text.includes("@")) return text;
  let out = "";
  let cursor = 0;
  while (cursor < text.length) {
    const sep = text.indexOf("://", cursor);
    if (sep === -1) break;
    let s = sep - 1;
    while (s >= cursor && /[A-Za-z0-9+.-]/.test(text[s])) s -= 1;
    const schemeStart = s + 1;
    if (schemeStart === sep) {
      out += text.slice(cursor, sep + 3);
      cursor = sep + 3;
      continue;
    }
    const authStart = sep + 3;
    let authEnd = authStart;
    while (authEnd < text.length && !/[\s/?#"<>()}\\']/.test(text[authEnd])) {
      authEnd += 1;
    }
    const atIdx = text.lastIndexOf("@", authEnd - 1);
    if (atIdx > authStart) {
      const colonIdx = text.indexOf(":", authStart);
      if (colonIdx !== -1 && colonIdx < atIdx) {
        out += text.slice(cursor, colonIdx + 1) + "[REDACTED:SECRET]" + text.slice(atIdx, authEnd);
        cursor = authEnd;
        continue;
      }
    }
    out += text.slice(cursor, authEnd);
    cursor = authEnd;
  }
  return out + text.slice(cursor);
}

function redactPemLinear(text) {
  const lower = text.toLowerCase();
  if (!lower.includes("-----begin ")) return text;
  let out = "";
  let cursor = 0;
  while (cursor < text.length) {
    const start = lower.indexOf("-----begin ", cursor);
    if (start === -1) break;
    const endMarker = lower.indexOf("private key", start + 11);
    if (endMarker === -1) break;
    const closeIdx = lower.indexOf("-----end ", endMarker);
    if (closeIdx !== -1) {
      const lineEnd = text.indexOf("-----", closeIdx + 9);
      if (lineEnd !== -1) {
        out += text.slice(cursor, start) + "[REDACTED:SECRET]";
        cursor = lineEnd + 5;
        continue;
      }
    }
    out += text.slice(cursor, start + 11);
    cursor = start + 11;
  }
  return out + text.slice(cursor);
}

function redactEmailsLinear(text) {
  if (!text.includes("@")) return text;
  const isLocal = (ch) => /[A-Za-z0-9._%+-]/.test(ch);
  const isDom = (ch) => /[A-Za-z0-9.-]/.test(ch);
  let out = "";
  let cursor = 0;
  let pos = 0;
  while (pos < text.length) {
    const at = text.indexOf("@", pos);
    if (at === -1) break;
    let l = at - 1;
    while (l >= cursor && isLocal(text[l]) && at - l <= 64) l -= 1;
    const localStart = l + 1;
    let r = at + 1;
    while (r < text.length && isDom(text[r]) && r - at <= 253) r += 1;
    const dom = text.slice(at + 1, r);
    const dot = dom.lastIndexOf(".");
    if (
      localStart < at &&
      dot > 0 &&
      dom.length - dot - 1 >= 2 &&
      /^[A-Za-z]{2,}$/.test(dom.slice(dot + 1))
    ) {
      out += text.slice(cursor, localStart) + "[REDACTED:PII]";
      cursor = r;
      pos = r;
    } else {
      pos = at + 1;
    }
  }
  return cursor === 0 ? text : out + text.slice(cursor);
}

function scrubSarifText(text) {
  let out = String(text ?? "");
  out = redactPemLinear(out);
  out = redactUrlCredsLinear(out);
  out = out.replace(/\bBearer[ \t]{1,8}[A-Za-z0-9._~+/=-]{8,}/gi, "Bearer [REDACTED:SECRET]");
  out = out.replace(/\bBasic[ \t]{1,8}[A-Za-z0-9+/=]{8,}/gi, "Basic [REDACTED:SECRET]");
  out = out.replace(
    /\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}={0,2}/g,
    "[REDACTED:SECRET]"
  );
  out = out.replace(
    /(?<![A-Za-z0-9])(?:sk-(?:proj-|ant-[A-Za-z0-9-]+)?[A-Za-z0-9_-]{12,}|sk_(?:live|test)_[A-Za-z0-9]{12,}|whsec_[A-Za-z0-9]{12,}|gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|glpat-[A-Za-z0-9_-]{12,}|lin_api_[A-Za-z0-9]{16,}|sbp_[A-Za-z0-9]{16,}|npg_[A-Za-z0-9]{12,}|hf_[A-Za-z0-9]{16,}|(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|ya29\.[0-9A-Za-z_.-]{16,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|xox[baprs]-[0-9A-Za-z-]{10,})/g,
    "[REDACTED:SECRET]"
  );
  out = out.replace(
    /([?&](?:api_key|apikey|access_token|auth_token|token|secret|password|key)=)([^&#\s"']+)/gi,
    "$1[REDACTED:SECRET]"
  );
  out = out.replace(/\b\d{3}-\d{2}-\d{4}\b/g, "[REDACTED:PII]");
  out = out.replace(/\b\d(?:[ -]?\d){12,18}\b/g, (m) => {
    const digits = m.replace(/[ -]/g, "");
    return digits.length >= 13 && digits.length <= 19 && passesLuhnDigits(digits)
      ? "[REDACTED:PII]"
      : m;
  });
  out = redactEmailsLinear(out);
  return out;
}

export function reportToSarif(report, toolVersion = ACTION_EVALVCR_VERSION, options = {}) {
  const includeDrift = options?.includeDrift !== false;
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

  if (includeDrift && Array.isArray(report?.suites)) {
    for (const suite of report.suites) {
      if (!isPlainObject(suite)) continue;
      const suiteName = typeof suite.name === "string" ? scrubSarifText(suite.name) : "";
      const cases = Array.isArray(suite.cases) ? suite.cases : [];
      for (const evalCase of cases) {
        if (!isPlainObject(evalCase)) continue;
        const caseName = typeof evalCase.name === "string" ? scrubSarifText(evalCase.name) : "";
        const trials = Array.isArray(evalCase.trials) ? evalCase.trials : [];
        for (let tIdx = 0; tIdx < trials.length; tIdx += 1) {
          const trial = trials[tIdx];
          if (!isPlainObject(trial)) continue;
          const hasDriftObj = isPlainObject(trial.drift);
          const rawError = typeof trial.error === "string" ? trial.error.trim() : "";
          const isDriftErr = /Cassette strict drift/i.test(rawError);
          const isMissErr = /Cassette (?:replay )?miss/i.test(rawError);
          if (!hasDriftObj && !isDriftErr && !isMissErr) {
            continue;
          }

          const drift = hasDriftObj ? trial.drift : undefined;
          const seqVal =
            typeof drift?.seq === "number" &&
            Number.isInteger(drift.seq) &&
            drift.seq >= 0 &&
            drift.seq <= Number.MAX_SAFE_INTEGER
              ? drift.seq
              : undefined;
          const isStrictDrift = seqVal !== undefined || isDriftErr;
          const ruleId = isStrictDrift ? "evalvcr/cassette-drift" : "evalvcr/cassette-miss";

          if (!rulesMap.has(ruleId)) {
            rulesMap.set(ruleId, {
              id: ruleId,
              name: ruleId,
              shortDescription: { text: stableRuleText(ruleId) },
              help: {
                text: isStrictDrift
                  ? "Inspect request differences with 'evalvcr diff' or refresh the cassette with '--mode record' if the change is intentional."
                  : "No matching recorded interaction was found during replay. Inspect the cassette with 'evalvcr inspect' or re-record with '--mode record'.",
              },
              defaultConfiguration: { level: "error" },
              properties: {
                tags: ["reliability", "vcr-drift"],
                "security-severity": "5.0",
              },
            });
          }

          const rawCassettePath =
            typeof evalCase.cassettePath === "string"
              ? scrubSarifText(evalCase.cassettePath)
              : undefined;
          const rawSuiteFile =
            typeof suite.file === "string" ? scrubSarifText(suite.file) : undefined;
          const uri =
            tryNormalizeSarifUri(rawCassettePath) ??
            tryNormalizeSarifUri(rawSuiteFile) ??
            SARIF_URI_DEFAULT;

          const baseMsg =
            rawError.length > 0
              ? scrubSarifText(rawError)
              : isStrictDrift
                ? "Strict VCR cassette drift detected"
                : "VCR cassette replay miss detected";
          const cleanFirstDiffPath =
            typeof drift?.firstDiffPath === "string" && drift.firstDiffPath.trim().length > 0
              ? scrubSarifText(drift.firstDiffPath.trim())
              : undefined;
          const cleanCassette =
            typeof drift?.cassette === "string" && drift.cassette.trim().length > 0
              ? scrubSarifText(drift.cassette.trim())
              : undefined;
          const msgText =
            cleanFirstDiffPath && !baseMsg.includes(cleanFirstDiffPath)
              ? `${baseMsg} | First diff: ${cleanFirstDiffPath}`
              : baseMsg;

          const trialIdx =
            typeof trial.trialIndex === "number" &&
            Number.isInteger(trial.trialIndex) &&
            trial.trialIndex >= 0 &&
            trial.trialIndex <= Number.MAX_SAFE_INTEGER
              ? trial.trialIndex
              : tIdx;

          results.push({
            ruleId,
            level: "error",
            message: { text: msgText },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri },
                  region: { startLine: 1 },
                },
              },
            ],
            partialFingerprints: {
              primaryLocationLineHash: primaryLocationLineHash(
                ruleId,
                uri,
                suiteName,
                caseName,
                `${trialIdx}:${msgText}`
              ),
            },
            properties: {
              suite: suiteName,
              caseName,
              ...(cleanCassette ? { cassette: cleanCassette } : {}),
              ...(seqVal !== undefined ? { seq: seqVal } : {}),
              ...(cleanFirstDiffPath ? { firstDiffPath: cleanFirstDiffPath } : {}),
            },
          });
        }
      }
    }
  }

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

function roundDelta(value) {
  if (Math.abs(value) >= Number.MAX_SAFE_INTEGER / 1_000_000) return value;
  return Math.round(value * 1_000_000) / 1_000_000 || 0;
}

function validateComparisonReport(report) {
  const metrics = [
    "suitesTotal", "suitesPassed", "casesTotal", "casesPassed", "casesFailed",
    "trialsTotal", "averageScore", "passRate", "totalDurationMs", "totalTokens",
    "totalCostUsd", "findingsCount",
  ];
  if (
    typeof report.runId !== "string" || !report.runId || typeof report.createdAt !== "string" ||
    !VALID_MODES.has(report.mode) || ![0, 1, 2].includes(report.exitCode) ||
    !["python", "typescript"].includes(report.runtime?.language) ||
    typeof report.runtime?.version !== "string" || !Number.isFinite(report.threshold) ||
    !Number.isFinite(report.durationMs) || report.durationMs < 0 ||
    !isPlainObject(report.summary.findingsBySeverity) ||
    metrics.some((key) => !Number.isFinite(report.summary[key]) || report.summary[key] < 0) ||
    report.summary.averageScore > 1 || report.summary.passRate > 1 ||
    report.suites.some((suite) => !Array.isArray(suite.cases) || suite.cases.some((item) =>
      !isPlainObject(item) || typeof item.passed !== "boolean" || !Number.isFinite(item.averageScore)))
  ) {
    throw new Error("Invalid Report v1 data for baseline comparison");
  }
}

function readBaseline(path, env) {
  try {
    if (hasAsciiControlChar(path) || /^(?:\\\\|\/\/)/.test(path)) {
      throw new Error("Invalid path");
    }
    const real = realpathSync(path);
    const roots = [env.GITHUB_WORKSPACE, env.RUNNER_TEMP].filter(Boolean);
    if (roots.length && !roots.some((root) => {
      const rel = relative(realpathSync(root), real);
      return !isAbsolute(rel) && rel !== ".." && !rel.startsWith(`..${sep}`);
    })) {
      throw new Error("Path outside workspace or runner temp");
    }
    if (!statSync(real).isFile()) throw new Error("Expected a file");
    const report = parseReport(new TextDecoder("utf-8", { fatal: true }).decode(readFileSync(real)));
    validateComparisonReport(report);
    return report;
  } catch {
    // Paths, JSON parser errors and invalid values may contain untrusted data.
    throw new Error("Invalid baseline-report: expected a readable evalvcr.report.v1 file in the workspace or runner temp");
  }
}

function indexCases(report) {
  const cases = new Map();
  const seen = new Map();
  report.suites.forEach((suite, s) => {
    const suiteId = suite.id || suite.name || `suite-${s}`;
    suite.cases.forEach((item, i) => {
      const key = JSON.stringify([suiteId, item.id || item.name || `case-${i}`]);
      const occurrence = seen.get(key) ?? 0;
      seen.set(key, occurrence + 1);
      cases.set(`${key}#${occurrence}`, item);
    });
  });
  return cases;
}

function countNewFindings(base, current, gate) {
  if (gate === "off") return 0;
  const counts = new Map();
  const key = (f) => JSON.stringify([
    f.ruleId ?? "evalvcr/finding", f.severity ?? "info", f.file ?? "",
    f.suite ?? "", f.caseName ?? "", f.message ?? "",
  ].map(scrubSarifText));
  for (const f of base.findings) {
    const id = key(f);
    counts.set(id, (counts.get(id) ?? 0) + 1);
  }
  let added = 0;
  for (const f of current.findings) {
    if (severityRank(f.severity) < severityRank(gate)) continue;
    const id = key(f);
    const remaining = counts.get(id) ?? 0;
    if (remaining) counts.set(id, remaining - 1);
    else added++;
  }
  return added;
}

export function compareBaseline(report, env = process.env) {
  const path = env.INPUT_BASELINE_REPORT;
  const checks = [];
  function limit(name) {
    const raw = env[`INPUT_${name.toUpperCase().replaceAll("-", "_")}`];
    if (raw === undefined || raw === "") return undefined;
    const value = Number(raw);
    if (!DECIMAL_NUMBER_RE.test(raw.trim()) || !Number.isFinite(value) ||
        value < 0 || (name === "max-score-drop" && value > 1)) {
      throw new Error(`Invalid ${name}: expected a finite non-negative number${name === "max-score-drop" ? " in 0..1" : ""}`);
    }
    return value;
  }
  const score = limit("max-score-drop");
  const latency = limit("max-latency-increase-pct");
  const tokens = limit("max-token-increase-pct");
  const cost = limit("max-cost-increase-usd");
  const gate = env.INPUT_FAIL_ON_NEW_FINDING?.toLowerCase() || "warning";
  if (!["error", "warning", "info", "off"].includes(gate)) {
    throw new Error("Invalid fail-on-new-finding: expected error, warning, info or off");
  }
  const configured = [score, latency, tokens, cost].some((n) => n !== undefined)
    || Boolean(env.INPUT_FAIL_ON_NEW_FINDING);
  if (!path) {
    if (configured) throw new Error("Regression budgets require baseline-report");
    return undefined;
  }
  const baseline = readBaseline(path, env);
  validateComparisonReport(report);
  const base = baseline.summary;
  const curr = report.summary;
  const deltas = {};
  for (const key of ["averageScore", "passRate", "totalDurationMs", "totalTokens", "totalCostUsd"]) {
    deltas[key] = roundDelta(curr[key] - base[key]);
  }
  const before = indexCases(baseline);
  let regressed = 0;
  let newlyFailed = 0;
  for (const [key, item] of indexCases(report)) {
    const previous = before.get(key);
    if (!item.passed && (!previous || previous.passed)) newlyFailed++;
    if (previous && ((previous.passed && !item.passed) ||
        roundDelta(item.averageScore - previous.averageScore) < 0)) regressed++;
  }

  if (score !== undefined) {
    const drop = roundDelta(base.averageScore - curr.averageScore);
    checks.push(["Score drop", drop, score, drop <= score]);
  }
  for (const [label, key, max] of [
    ["Latency increase", "totalDurationMs", latency],
    ["Token increase", "totalTokens", tokens],
  ]) {
    if (max === undefined) continue;
    const pct = base[key] === 0
      ? (curr[key] === 0 ? 0 : null)
      : roundDelta(((curr[key] - base[key]) / base[key]) * 100);
    const display = pct === null ? "Unbounded (zero baseline)" : Number.isFinite(pct) ? `${pct}%` : "Unbounded";
    checks.push([label, display, `${max}%`, pct !== null && pct <= max]);
  }
  if (cost !== undefined) {
    checks.push(["Cost increase (USD)", deltas.totalCostUsd, cost, deltas.totalCostUsd <= cost]);
  }
  const findings = countNewFindings(baseline, report, gate);
  const errorDelta = deriveFindingsBySeverity(report).error - deriveFindingsBySeverity(baseline).error;
  const findingsFailed = gate !== "off" && (findings > 0 || errorDelta > 0);
  if (env.INPUT_FAIL_ON_NEW_FINDING || findingsFailed) {
    checks.push(["New findings", findings, gate, !findingsFailed]);
  }

  const rank = { passed: 0, failed: 1, error: 2 };
  const statusWorse = rank[report.status] > rank[baseline.status];
  const defaultRegression = score === undefined
    ? statusWorse || deltas.averageScore < 0 || deltas.passRate < 0 || regressed > 0
    : statusWorse && report.status === "error";
  const failed = defaultRegression || (configured && newlyFailed > 0) ||
    checks.some(([, , , passed]) => !passed);
  return { base, deltas, checks, regressed, newlyFailed, failed };
}

function renderComparison(summary, comparison) {
  const { base, deltas, checks, regressed, newlyFailed, failed } = comparison;
  const row = (cells) => `| ${cells.map(escapeCell).join(" | ")} |`;
  const lines = [
    "", "### Baseline vs Current Delta", "",
    "| Metric | Baseline | Current | Delta |", "| :--- | ---: | ---: | ---: |",
  ];
  for (const [label, key] of [
    ["Average score", "averageScore"], ["Pass rate", "passRate"],
    ["Duration (ms)", "totalDurationMs"], ["Tokens", "totalTokens"], ["Cost (USD)", "totalCostUsd"],
  ]) {
    const delta = deltas[key];
    lines.push(row([label, base[key], summary[key], delta > 0 ? `+${delta}` : delta]));
  }
  lines.push(row(["Regressed cases", "—", regressed, "—"]));
  lines.push(row(["Newly failing cases", "—", newlyFailed, "—"]));
  if (checks.length) {
    lines.push("", "| Budget | Change | Limit | Result |", "| :--- | ---: | ---: | :--- |");
    for (const [label, value, max, passed] of checks) {
      lines.push(row([label, value, max, passed ? "PASS" : "FAIL"]));
    }
  }
  lines.push("", failed ? "**Regression detected**" : "**No regression detected**");
  return lines;
}

export function computeOutputs(report, sarifFile = "", options = {}) {
  const failOn = options.failOn ?? "off";
  const reportFile = options.reportFile ?? "";
  const status = effectiveStatus(report, failOn, options);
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
    ...(options.comparison && {
      "regression-detected": String(options.comparison.failed),
      "score-delta": String(options.comparison.deltas.averageScore),
      "token-delta": String(options.comparison.deltas.totalTokens),
      "cost-delta-usd": String(options.comparison.deltas.totalCostUsd),
    }),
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
    comparison: options.comparison,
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

  if (options.comparison) lines.push(...renderComparison(s, options.comparison));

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

  if (options.comparison?.failed) {
    return { fail: true, reason: "Report regression detected against baseline-report" };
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
    shouldFail(report, failOn, options).fail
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
