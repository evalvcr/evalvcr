// packages/core/src/reporters/sarif.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | SARIF 2.1.0 report formatter

import { createHash } from "node:crypto";
import { isAbsolute, relative } from "node:path";
import type { FindingSeverity, ReportV1 } from "../types.js";
import { EVALVCR_VERSION } from "../version.js";

function normalizeSarifUri(rawFile?: string): string {
  if (!rawFile || rawFile.trim().length === 0) {
    return "evalvcr.report.json";
  }
  let target = rawFile.trim();
  if (isAbsolute(target)) {
    const rel = relative(process.cwd(), target);
    if (rel && !rel.startsWith("..") && !isAbsolute(rel)) {
      target = rel;
    }
  }
  return target.replace(/\\/g, "/").replace(/^\.\//, "") || "evalvcr.report.json";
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

export function toSarif(report: ReportV1, version = EVALVCR_VERSION): SarifLog {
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
    if (!rulesMap.has(finding.ruleId)) {
      rulesMap.set(finding.ruleId, {
        id: finding.ruleId,
        name: finding.ruleId,
        shortDescription: { text: stableRuleText(finding.ruleId) },
        help: { text: finding.remediation },
        defaultConfiguration: {
          level: mapSeverityToSarifLevel(finding.severity),
        },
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
    textParts.push(`Remediation: ${finding.remediation}`);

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
