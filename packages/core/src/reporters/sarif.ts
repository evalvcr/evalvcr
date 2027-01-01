// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/reporters/sarif.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | SARIF 2.1.0 report formatter

import { createHash } from "node:crypto";
import { existsSync, realpathSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";
import { scrubText } from "../scrub.js";
import type { FindingSeverity, ReportV1 } from "../types.js";
import { EVALVCR_VERSION } from "../version.js";

export const SARIF_SCHEMA_URL =
  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json";

function resolveRealpathOrParent(targetPath: string): string {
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

function severityRank(level: "error" | "warning" | "note"): number {
  if (level === "error") return 3;
  if (level === "warning") return 2;
  return 1;
}

function encodeSarifSegment(part: string): string {
  return encodeURIComponent(part).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`
  );
}

export function tryNormalizeSarifUri(rawFile?: unknown): string | null {
  if (typeof rawFile !== "string" || /[\x00-\x1f\x7f-\x9f]/.test(rawFile)) return null;
  const trimmed = rawFile.trim();
  if (!trimmed || /^(?:\\\\|\/\/)/.test(trimmed)) return null;
  if (process.platform === "win32" && /^[\\/]/.test(trimmed)) return null;
  // Drive-relative paths are ambiguous even on Windows; foreign drives and
  // Windows-rooted paths are not valid native absolute paths on POSIX runners.
  const drive = /^[a-zA-Z]:/.test(trimmed);
  if (drive && !/^[a-zA-Z]:[\\/]/.test(trimmed)) return null;
  if (process.platform !== "win32" && (drive || trimmed.startsWith("\\"))) return null;
  if (!drive && /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)) return null;
  if (trimmed.split(/[\\/]/).includes("..")) return null;
  let target = trimmed;
  if (isAbsolute(target)) {
    const cwdReal = resolveRealpathOrParent(process.cwd());
    const targetReal = resolveRealpathOrParent(target);
    target = relative(cwdReal, targetReal);
    if (!target || isAbsolute(target) || target.split(/[\\/]/).includes("..")) return null;
  }
  target = target.replace(/\\/g, "/");
  if (/^[a-zA-Z]:/.test(target) || target.startsWith("/") || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(target)) return null;
  const parts = target.split("/").filter((part) => part && part !== ".");
  const normalized = parts.join("/");
  if (!normalized || /^[a-zA-Z]:/.test(normalized) || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(normalized)) return null;
  try {
    return parts.map(encodeSarifSegment).join("/");
  } catch {
    return null;
  }
}

export function normalizeSarifUri(rawFile?: unknown): string {
  return tryNormalizeSarifUri(rawFile) ?? "evalvcr.report.json";
}

export interface SarifLog {
  $schema: string;
  version: "2.1.0";
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: Array<{
          id: string;
          name?: string;
          shortDescription: { text: string };
          help: { text: string };
          defaultConfiguration: { level: "error" | "warning" | "note" };
          properties?: { tags: string[]; "security-severity": string };
        }>;
      };
    };
    results: Array<{
      ruleId: string;
      level: "error" | "warning" | "note";
      message: { text: string };
      locations: Array<{
        physicalLocation: {
          artifactLocation: {
            uri: string;
          };
          region?: { startLine: number };
        };
      }>;
      partialFingerprints?: { primaryLocationLineHash: string };
      properties?: Record<string, unknown>;
    }>;
  }>;
}

export function mapSeverityToSarifLevel(
  severity: FindingSeverity
): "error" | "warning" | "note" {
  if (severity === "error") {
    return "error";
  }
  if (severity === "warning") {
    return "warning";
  }
  return "note";
}

function sarifSecuritySeverity(severity: FindingSeverity): string {
  if (severity === "error") return "8.0";
  if (severity === "warning") return "5.0";
  return "2.0";
}

export function stableRuleText(ruleId: string): string {
  return `evalvcr: ${ruleId.replace(/^evalvcr\//, "")}`;
}

export function primaryLocationLineHash(
  ruleId: string,
  uri: string,
  suite: string,
  caseName: string,
  message: string
): string {
  return createHash("sha256")
    .update(`${ruleId}\0${uri}\0${suite}\0${caseName}\0${message}`, "utf8")
    .digest("hex")
    .slice(0, 32);
}

export interface ToSarifOptions {
  includeDrift?: boolean;
}

type SarifRule = SarifLog["runs"][0]["tool"]["driver"]["rules"][0];
type SarifResult = SarifLog["runs"][0]["results"][0];

const DRIFT_HELP_TEXT =
  "Inspect request differences with 'evalvcr diff' or refresh the cassette with '--mode record' if the change is intentional.";
const MISS_HELP_TEXT =
  "No matching recorded interaction was found during replay. Inspect the cassette with 'evalvcr inspect' or re-record with '--mode record'.";

function safeNonNegInt(value: unknown): number | undefined {
  return typeof value === "number" &&
    Number.isInteger(value) &&
    value >= 0 &&
    value <= Number.MAX_SAFE_INTEGER
    ? value
    : undefined;
}

function ensureDriftRule(rulesMap: Map<string, SarifRule>, isStrictDrift: boolean): string {
  const ruleId = isStrictDrift ? "evalvcr/cassette-drift" : "evalvcr/cassette-miss";
  if (!rulesMap.has(ruleId)) {
    rulesMap.set(ruleId, {
      id: ruleId,
      name: ruleId,
      shortDescription: { text: stableRuleText(ruleId) },
      help: { text: isStrictDrift ? DRIFT_HELP_TEXT : MISS_HELP_TEXT },
      defaultConfiguration: { level: "error" },
      properties: { tags: ["reliability", "vcr-drift"], "security-severity": "5.0" },
    });
  }
  return ruleId;
}

function buildDriftSarifResult(
  suite: ReportV1["suites"][number],
  evalCase: ReportV1["suites"][number]["cases"][number],
  trial: ReportV1["suites"][number]["cases"][number]["trials"][number],
  tIdx: number,
  rulesMap: Map<string, SarifRule>
): SarifResult | null {
  if (!trial || typeof trial !== "object") return null;
  const drift = trial.drift && typeof trial.drift === "object" ? trial.drift : undefined;
  const rawError = typeof trial.error === "string" ? trial.error.trim() : "";
  const isDriftErr = /Cassette strict drift/i.test(rawError);
  if (!drift && !isDriftErr && !/Cassette (?:replay )?miss/i.test(rawError)) return null;

  const seqVal = safeNonNegInt(drift?.seq);
  const isStrictDrift = seqVal !== undefined || isDriftErr;
  const ruleId = ensureDriftRule(rulesMap, isStrictDrift);
  const suiteName = typeof suite?.name === "string" ? scrubText(suite.name) : "";
  const caseName = typeof evalCase?.name === "string" ? scrubText(evalCase.name) : "";
  const uri =
    tryNormalizeSarifUri(typeof evalCase.cassettePath === "string" ? scrubText(evalCase.cassettePath) : undefined) ??
    tryNormalizeSarifUri(typeof suite?.file === "string" ? scrubText(suite.file) : undefined) ??
    "evalvcr.report.json";

  const baseMsg = rawError
    ? scrubText(rawError)
    : isStrictDrift
      ? "Strict VCR cassette drift detected"
      : "VCR cassette replay miss detected";
  const cleanFirstDiffPath =
    typeof drift?.firstDiffPath === "string" && drift.firstDiffPath.trim()
      ? scrubText(drift.firstDiffPath.trim())
      : undefined;
  const cleanCassette =
    typeof drift?.cassette === "string" && drift.cassette.trim()
      ? scrubText(drift.cassette.trim())
      : undefined;
  const msgText =
    cleanFirstDiffPath && !baseMsg.includes(cleanFirstDiffPath)
      ? `${baseMsg} | First diff: ${cleanFirstDiffPath}`
      : baseMsg;
  const trialIdx = safeNonNegInt(trial.trialIndex) ?? tIdx;

  return {
    ruleId,
    level: "error",
    message: { text: msgText },
    locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: 1 } } }],
    partialFingerprints: {
      primaryLocationLineHash: primaryLocationLineHash(ruleId, uri, suiteName, caseName, `${trialIdx}:${msgText}`),
    },
    properties: {
      suite: suiteName,
      caseName,
      ...(cleanCassette ? { cassette: cleanCassette } : {}),
      ...(seqVal !== undefined ? { seq: seqVal } : {}),
      ...(cleanFirstDiffPath ? { firstDiffPath: cleanFirstDiffPath } : {}),
    },
  };
}

export function toSarif(
  report: ReportV1,
  version = EVALVCR_VERSION,
  options: ToSarifOptions = {}
): SarifLog {
  const includeDrift = options.includeDrift !== false;
  const rulesMap = new Map<string, SarifRule>();

  for (const finding of report.findings) {
    const level = mapSeverityToSarifLevel(finding.severity);
    const cleanRuleId = scrubText(finding.ruleId);
    const cleanRemediation =
      typeof finding.remediation === "string" && finding.remediation.trim().length > 0
        ? scrubText(finding.remediation)
        : stableRuleText(cleanRuleId);
    const existing = rulesMap.get(cleanRuleId);
    if (!existing || severityRank(level) > severityRank(existing.defaultConfiguration.level)) {
      rulesMap.set(cleanRuleId, {
        id: cleanRuleId,
        name: cleanRuleId,
        shortDescription: { text: stableRuleText(cleanRuleId) },
        help: {
          text: cleanRemediation,
        },
        defaultConfiguration: { level },
        properties: {
          tags: ["security"],
          "security-severity": sarifSecuritySeverity(finding.severity),
        },
      });
    }
  }

  const results: SarifResult[] = report.findings.map((finding) => {
    const level = mapSeverityToSarifLevel(finding.severity);
    const cleanRuleId = scrubText(finding.ruleId);
    const cleanFile = typeof finding.file === "string" ? scrubText(finding.file) : undefined;
    const cleanMessage = scrubText(finding.message);
    const cleanEvidence = finding.evidence ? scrubText(finding.evidence) : undefined;
    const cleanRemediation =
      typeof finding.remediation === "string" && finding.remediation.trim().length > 0
        ? scrubText(finding.remediation)
        : undefined;
    const cleanSuite = finding.suite ? scrubText(finding.suite) : undefined;
    const cleanCaseName = finding.caseName ? scrubText(finding.caseName) : undefined;
    const uri = normalizeSarifUri(cleanFile);
    const textParts = [cleanMessage];
    if (cleanEvidence) {
      textParts.push(`Evidence: ${cleanEvidence}`);
    }
    if (cleanRemediation) {
      textParts.push(`Remediation: ${cleanRemediation}`);
    }

    return {
      ruleId: cleanRuleId,
      level,
      message: { text: textParts.join(" | ") },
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
          cleanRuleId,
          uri,
          cleanSuite ?? "",
          cleanCaseName ?? "",
          cleanMessage
        ),
      },
      ...(cleanSuite || cleanCaseName
        ? {
            properties: {
              ...(cleanSuite ? { suite: cleanSuite } : {}),
              ...(cleanCaseName ? { caseName: cleanCaseName } : {}),
            },
          }
        : {}),
    };
  });

  if (includeDrift && Array.isArray(report.suites)) {
    for (const suite of report.suites) {
      for (const evalCase of suite?.cases ?? []) {
        const trials = evalCase?.trials ?? [];
        for (let tIdx = 0; tIdx < trials.length; tIdx += 1) {
          const entry = buildDriftSarifResult(suite, evalCase, trials[tIdx]!, tIdx, rulesMap);
          if (entry) results.push(entry);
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
            version,
            informationUri: "https://github.com/evalvcr/evalvcr",
            rules: Array.from(rulesMap.values()),
          },
        },
        results,
      },
    ],
  };
}
