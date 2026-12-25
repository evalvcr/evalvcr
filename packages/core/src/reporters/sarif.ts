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

function mapSeverityToSarifLevel(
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

function stableRuleText(ruleId: string): string {
  return `evalvcr: ${ruleId.replace(/^evalvcr\//, "")}`;
}

function primaryLocationLineHash(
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

export function toSarif(
  report: ReportV1,
  version = EVALVCR_VERSION,
  options: ToSarifOptions = {}
): SarifLog {
  const includeDrift = options.includeDrift !== false;
  const rulesMap = new Map<
    string,
    {
      id: string;
      name?: string;
      shortDescription: { text: string };
      help: { text: string };
      defaultConfiguration: { level: "error" | "warning" | "note" };
      properties?: { tags: string[]; "security-severity": string };
    }
  >();

  for (const finding of report.findings) {
    const level = mapSeverityToSarifLevel(finding.severity);
    const existing = rulesMap.get(finding.ruleId);
    if (!existing || severityRank(level) > severityRank(existing.defaultConfiguration.level)) {
      rulesMap.set(finding.ruleId, {
        id: finding.ruleId,
        name: finding.ruleId,
        shortDescription: { text: stableRuleText(finding.ruleId) },
        help: {
          text:
            typeof finding.remediation === "string" && finding.remediation.trim().length > 0
              ? finding.remediation
              : stableRuleText(finding.ruleId),
        },
        defaultConfiguration: { level },
        properties: {
          tags: ["security"],
          "security-severity": sarifSecuritySeverity(finding.severity),
        },
      });
    }
  }

  const results = report.findings.map((finding) => {
    const level = mapSeverityToSarifLevel(finding.severity);
    const uri = normalizeSarifUri(finding.file);
    const textParts = [finding.message];
    if (finding.evidence) {
      textParts.push(`Evidence: ${finding.evidence}`);
    }
    if (typeof finding.remediation === "string" && finding.remediation.trim().length > 0) {
      textParts.push(`Remediation: ${finding.remediation}`);
    }

    return {
      ruleId: finding.ruleId,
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
          finding.ruleId,
          uri,
          finding.suite ?? "",
          finding.caseName ?? "",
          finding.message
        ),
      },
      ...(finding.suite || finding.caseName
        ? {
            properties: {
              ...(finding.suite ? { suite: finding.suite } : {}),
              ...(finding.caseName ? { caseName: finding.caseName } : {}),
            },
          }
        : {}),
    };
  });

  if (includeDrift && Array.isArray(report.suites)) {
    for (const suite of report.suites) {
      const suiteName = typeof suite?.name === "string" ? scrubText(suite.name) : "";
      const cases = Array.isArray(suite?.cases) ? suite.cases : [];
      for (const evalCase of cases) {
        const caseName = typeof evalCase?.name === "string" ? scrubText(evalCase.name) : "";
        const trials = Array.isArray(evalCase?.trials) ? evalCase.trials : [];
        for (let tIdx = 0; tIdx < trials.length; tIdx += 1) {
          const trial = trials[tIdx];
          if (!trial || typeof trial !== "object") continue;
          const hasDriftObj = Boolean(trial.drift && typeof trial.drift === "object");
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
            typeof evalCase.cassettePath === "string" ? scrubText(evalCase.cassettePath) : undefined;
          const rawSuiteFile =
            typeof suite?.file === "string" ? scrubText(suite.file) : undefined;
          const uri =
            tryNormalizeSarifUri(rawCassettePath) ??
            tryNormalizeSarifUri(rawSuiteFile) ??
            "evalvcr.report.json";

          const baseMsg =
            rawError.length > 0
              ? scrubText(rawError)
              : isStrictDrift
                ? "Strict VCR cassette drift detected"
                : "VCR cassette replay miss detected";
          const cleanFirstDiffPath =
            typeof drift?.firstDiffPath === "string" && drift.firstDiffPath.trim().length > 0
              ? scrubText(drift.firstDiffPath.trim())
              : undefined;
          const cleanCassette =
            typeof drift?.cassette === "string" && drift.cassette.trim().length > 0
              ? scrubText(drift.cassette.trim())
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
    $schema:
      "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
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
