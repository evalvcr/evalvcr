// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/src/sarif.ts
// language: TypeScript | runtime: Browser SPA (ES2022) | SARIF 2.1.0 exporters for report, doctor, verify & drift

import { redactExportText, type ExportRedactionOptions } from "./export-redact";
import { collectReportFindings } from "./markdown";
import { sha256Hex as sha256SyncHex } from "./sha256";
import type {
  DoctorSummaryV1,
  EvalVcrDiffV1,
  FindingSeverity,
  ReportV1,
  VerifySummaryV1,
} from "./types";

export const SARIF_SCHEMA_URL =
  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json";

export interface SarifRule {
  id: string;
  name: string;
  shortDescription: { text: string };
  help: { text: string };
  defaultConfiguration: { level: "error" | "warning" | "note" };
  properties: { tags: string[]; "security-severity": string };
}

export interface SarifResult {
  ruleId: string;
  level: "error" | "warning" | "note";
  message: { text: string };
  locations: Array<{
    physicalLocation: {
      artifactLocation: { uri: string };
      region: { startLine: number };
    };
  }>;
  partialFingerprints: { primaryLocationLineHash: string };
  properties?: Record<string, unknown>;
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
        rules: SarifRule[];
      };
    };
    results: SarifResult[];
  }>;
}

function mapSeverityToSarifLevel(severity: FindingSeverity): "error" | "warning" | "note" {
  if (severity === "error") return "error";
  if (severity === "warning") return "warning";
  return "note";
}

function sarifSecuritySeverity(severity: FindingSeverity): string {
  if (severity === "error") return "8.0";
  if (severity === "warning") return "5.0";
  return "2.0";
}

function stableRuleText(ruleId: string): string {
  return `evalvcr: ${ruleId.replace(/^evalvcr\//, "")}`;
}

function encodeSarifSegment(part: string): string {
  return encodeURIComponent(part).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`
  );
}

export function normalizeSarifUri(rawFile: unknown, fallback = "evalvcr.report.json"): string {
  if (typeof rawFile !== "string" || !rawFile || /[\x00-\x1f\x7f-\x9f]/.test(rawFile)) {
    return fallback;
  }
  const trimmed = rawFile.trim();
  if (/^[\\/]/.test(trimmed) || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)) {
    return fallback;
  }
  const rawParts = trimmed.split(/[\\/]/);
  if (rawParts.includes("..")) return fallback;
  const segments = rawParts.filter((part) => part && part !== ".");
  if (segments.length === 0) return fallback;
  const joined = segments.join("/");
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(joined)) return fallback;
  try {
    return segments.map(encodeSarifSegment).join("/");
  } catch {
    return fallback;
  }
}

function lineHash(
  ruleId: string,
  uri: string,
  suite: string,
  caseName: string,
  message: string
): string {
  return sha256SyncHex(`${ruleId}\0${uri}\0${suite}\0${caseName}\0${message}`).slice(0, 32);
}

function wrapSarif(toolVersion: string, rules: SarifRule[], results: SarifResult[]): SarifLog {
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
            rules,
          },
        },
        results,
      },
    ],
  };
}

export interface ToSarifOptions extends ExportRedactionOptions {
  includeDrift?: boolean;
}

const DRIFT_HELP_TEXT =
  "Inspect request differences with 'evalvcr diff' or refresh the cassette with '--mode record' if the change is intentional.";
const MISS_HELP_TEXT =
  "No matching recorded interaction was found during replay. Inspect the cassette with 'evalvcr inspect' or re-record with '--mode record'.";

export function reportToSarif(
  report: ReportV1,
  toolVersion = "0.7.0",
  options: ToSarifOptions = {}
): SarifLog {
  const includeDrift = options.includeDrift !== false;
  const findings = collectReportFindings(report);
  const rulesMap = new Map<string, SarifRule>();
  for (const finding of findings) {
    const ruleId = redactExportText(String(finding.ruleId || "evalvcr/finding"), options);
    const level = mapSeverityToSarifLevel(finding.severity);
    const rank = level === "error" ? 3 : level === "warning" ? 2 : 1;
    const existing = rulesMap.get(ruleId);
    const existingRank = existing
      ? existing.defaultConfiguration.level === "error"
        ? 3
        : existing.defaultConfiguration.level === "warning"
          ? 2
          : 1
      : 0;
    if (!existing || rank > existingRank) {
      rulesMap.set(ruleId, {
        id: ruleId,
        name: ruleId,
        shortDescription: { text: stableRuleText(ruleId) },
        help: {
          text:
            typeof finding.remediation === "string" && finding.remediation.trim().length > 0
              ? redactExportText(finding.remediation, options)
              : stableRuleText(ruleId),
        },
        defaultConfiguration: { level },
        properties: {
          tags: ["security"],
          "security-severity": sarifSecuritySeverity(finding.severity),
        },
      });
    }
  }
  const results: SarifResult[] = findings.map((finding) => {
    const cleanFile =
      typeof finding.file === "string" ? redactExportText(finding.file, options) : finding.file;
    const uri = normalizeSarifUri(cleanFile);
    const ruleId = redactExportText(String(finding.ruleId || "evalvcr/finding"), options);
    const message = redactExportText(String(finding.message || "Finding detected"), options);
    const cleanEvidence = finding.evidence
      ? redactExportText(String(finding.evidence), options)
      : undefined;
    const cleanRemediation =
      typeof finding.remediation === "string" && finding.remediation.trim().length > 0
        ? redactExportText(finding.remediation, options)
        : undefined;
    const cleanSuite = finding.suite
      ? redactExportText(String(finding.suite), options)
      : undefined;
    const cleanCaseName = finding.caseName
      ? redactExportText(String(finding.caseName), options)
      : undefined;
    const textParts = [message];
    if (cleanEvidence) textParts.push(`Evidence: ${cleanEvidence}`);
    if (cleanRemediation) textParts.push(`Remediation: ${cleanRemediation}`);
    return {
      ruleId,
      level: mapSeverityToSarifLevel(finding.severity),
      message: { text: textParts.join(" | ") },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri },
            region: { startLine: 1 },
          },
        },
      ],
      partialFingerprints: {
        primaryLocationLineHash: lineHash(
          ruleId,
          uri,
          cleanSuite ?? "",
          cleanCaseName ?? "",
          message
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
          const trial = trials[tIdx];
          if (!trial) continue;
          const drift = trial.drift;
          const rawError = typeof trial.error === "string" ? trial.error.trim() : "";
          const isDriftErr = /Cassette strict drift/i.test(rawError);
          if (!drift && !isDriftErr && !/Cassette (?:replay )?miss/i.test(rawError)) continue;

          const isStrictDrift = drift?.seq !== undefined || isDriftErr;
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
          const suiteName = redactExportText(suite.name ?? "", options);
          const caseName = redactExportText(evalCase.name ?? "", options);
          const uri = normalizeSarifUri(
            evalCase.cassettePath
              ? redactExportText(evalCase.cassettePath, options)
              : redactExportText(suite.file ?? "", options)
          );
          const baseMsg = rawError
            ? redactExportText(rawError, options)
            : isStrictDrift
              ? "Strict VCR cassette drift detected"
              : "VCR cassette replay miss detected";
          const cleanFirstDiffPath = drift?.firstDiffPath
            ? redactExportText(drift.firstDiffPath, options)
            : undefined;
          const msgText =
            cleanFirstDiffPath && !baseMsg.includes(cleanFirstDiffPath)
              ? `${baseMsg} | First diff: ${cleanFirstDiffPath}`
              : baseMsg;
          const trialIdx = trial.trialIndex ?? tIdx;
          results.push({
            ruleId,
            level: "error",
            message: { text: msgText },
            locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: 1 } } }],
            partialFingerprints: {
              primaryLocationLineHash: lineHash(ruleId, uri, suiteName, caseName, `${trialIdx}:${msgText}`),
            },
            properties: {
              suite: suiteName,
              caseName,
              ...(drift?.cassette ? { cassette: redactExportText(drift.cassette, options) } : {}),
              ...(drift?.seq !== undefined ? { seq: drift.seq } : {}),
              ...(cleanFirstDiffPath ? { firstDiffPath: cleanFirstDiffPath } : {}),
            },
          });
        }
      }
    }
  }

  return wrapSarif(toolVersion, Array.from(rulesMap.values()), results);
}

export function doctorToSarif(
  summary: DoctorSummaryV1,
  toolVersion = "0.7.0",
  options?: ExportRedactionOptions
): SarifLog {
  const rulesMap = new Map<string, SarifRule>();
  const results: SarifResult[] = [];
  for (const finding of summary.findings) {
    const ruleId = redactExportText(finding.ruleId, options);
    const level = mapSeverityToSarifLevel(finding.severity);
    const rem = redactExportText(finding.remediation, options);
    if (!rulesMap.has(ruleId)) {
      rulesMap.set(ruleId, {
        id: ruleId,
        name: ruleId,
        shortDescription: { text: stableRuleText(ruleId) },
        help: { text: rem },
        defaultConfiguration: { level },
        properties: {
          tags: ["reliability", "determinism"],
          "security-severity": sarifSecuritySeverity(finding.severity),
        },
      });
    }
    const uri = normalizeSarifUri(
      redactExportText(finding.file, options),
      "cassette.evalvcr.json"
    );
    const msg = redactExportText(finding.message, options);
    const cleanPath = finding.path ? redactExportText(finding.path, options) : "";
    const cleanNormalizer = finding.suggestedNormalizer
      ? redactExportText(finding.suggestedNormalizer, options)
      : "";
    results.push({
      ruleId,
      level,
      message: { text: `${msg} Remediation: ${rem}` },
      locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: 1 } } }],
      partialFingerprints: {
        primaryLocationLineHash: lineHash(ruleId, uri, "doctor", cleanPath, msg),
      },
      ...(finding.interactionSeq !== undefined || cleanPath || cleanNormalizer
        ? {
            properties: {
              ...(finding.interactionSeq !== undefined ? { interactionSeq: finding.interactionSeq } : {}),
              ...(cleanPath ? { path: cleanPath } : {}),
              ...(cleanNormalizer ? { suggestedNormalizer: cleanNormalizer } : {}),
            },
          }
        : {}),
    });
  }
  return wrapSarif(toolVersion, Array.from(rulesMap.values()), results);
}

export function verifyToSarif(
  summary: VerifySummaryV1,
  toolVersion = "0.7.0",
  options?: ExportRedactionOptions
): SarifLog {
  const rulesMap = new Map<string, SarifRule>();
  const results: SarifResult[] = [];
  for (const entry of summary.files) {
    const uri = normalizeSarifUri(
      redactExportText(entry.file, options),
      "artifact.evalvcr.json"
    );
    for (const rawIssue of entry.issues) {
      const issue = redactExportText(rawIssue, options);
      const ruleId = /unscrubbed secret or pii|scrubbing is disabled/i.test(issue)
        ? "evalvcr/verify-unscrubbed-secret"
        : /fingerprint|integrity digest/i.test(issue)
          ? "evalvcr/verify-fingerprint-mismatch"
          : "evalvcr/verify-schema-invalid";
      if (!rulesMap.has(ruleId)) {
        rulesMap.set(ruleId, {
          id: ruleId,
          name: ruleId,
          shortDescription: { text: stableRuleText(ruleId) },
          help: { text: "Run 'evalvcr verify' or 'evalvcr scrub --write' to remediate." },
          defaultConfiguration: { level: "error" },
          properties: { tags: ["security", "integrity"], "security-severity": "6.5" },
        });
      }
      results.push({
        ruleId,
        level: "error",
        message: { text: issue },
        locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: 1 } } }],
        partialFingerprints: {
          primaryLocationLineHash: lineHash(ruleId, uri, "verify", entry.kind, issue),
        },
        properties: { kind: entry.kind },
      });
    }
  }
  return wrapSarif(toolVersion, Array.from(rulesMap.values()), results);
}

export function driftToSarif(
  diff: EvalVcrDiffV1,
  toolVersion = "0.7.0",
  options?: ExportRedactionOptions
): SarifLog {
  const rulesMap = new Map<string, SarifRule>();
  const results: SarifResult[] = [];
  const uri = normalizeSarifUri(
    redactExportText(diff.actual.name, options),
    "cassette.evalvcr.json"
  );

  for (const entry of diff.entries) {
    if (entry.status === "match") continue;
    const ruleId =
      entry.status === "missing"
        ? "evalvcr/cassette-miss"
        : entry.status === "extra"
          ? "evalvcr/cassette-extra"
          : "evalvcr/cassette-drift";
    if (!rulesMap.has(ruleId)) {
      rulesMap.set(ruleId, {
        id: ruleId,
        name: ruleId,
        shortDescription: { text: stableRuleText(ruleId) },
        help: {
          text: "Inspect request differences with 'evalvcr diff' or refresh the cassette with '--mode record'.",
        },
        defaultConfiguration: { level: "error" },
        properties: { tags: ["reliability", "vcr-drift"], "security-severity": "5.0" },
      });
    }
    const rawFirstPath = entry.diffs[0]?.path;
    const cleanFirstPath = rawFirstPath ? redactExportText(rawFirstPath, options) : undefined;
    const msg =
      entry.status === "drifted"
        ? `Seq #${entry.seq} drifted (${entry.diffs.length} field diff(s))${cleanFirstPath ? ` | First diff: ${cleanFirstPath}` : ""}`
        : `Seq #${entry.seq} ${entry.status}: ${redactExportText(entry.expectedTarget ?? entry.actualTarget ?? "interaction", options)}`;
    results.push({
      ruleId,
      level: "error",
      message: { text: msg },
      locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: 1 } } }],
      partialFingerprints: {
        primaryLocationLineHash: lineHash(ruleId, uri, "drift", `seq-${entry.seq}`, msg),
      },
      properties: {
        seq: entry.seq,
        status: entry.status,
        ...(cleanFirstPath ? { firstDiffPath: cleanFirstPath } : {}),
      },
    });
  }
  return wrapSarif(toolVersion, Array.from(rulesMap.values()), results);
}
