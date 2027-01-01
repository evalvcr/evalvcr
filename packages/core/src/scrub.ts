// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/scrub.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | deterministic 7-step ASCII scrubber + cassette scrubbing

import {
  computeCassetteIntegrityDigest,
  computeFingerprintFromScrubbed,
  normalizeSemanticHeaderAllowlist,
} from "./schemas.js";
import {
  recordRule,
  scrubText,
  scrubTextDetailed,
  scrubValue,
  scrubValueDetailed,
  type ScrubOptions,
} from "./scrub-core.js";
import type {
  CassetteV1,
  ReportCaseV1,
  ReportSuiteV1,
  ReportTrialV1,
  ReportV1,
  ScorerResultV1,
  SecurityFindingV1,
  TraceSpanV1,
} from "./types.js";

export * from "./scrub-core.js";

export function scrubCassetteDetailed(
  cassette: CassetteV1,
  options?: ScrubOptions
): {
  cassette: CassetteV1;
  deltaRedacted: number;
} {
  let totalRedacted = 0;
  const allRules: string[] = [];

  const nameRes = scrubTextDetailed(cassette.name, options);
  totalRedacted += nameRes.redactedCount;
  for (const r of nameRes.rulesApplied) recordRule(allRules, r);

  const metaRes =
    cassette.metadata !== undefined
      ? scrubValueDetailed(cassette.metadata, "metadata", options)
      : undefined;
  if (metaRes) {
    totalRedacted += metaRes.redactedCount;
    for (const r of metaRes.rulesApplied) recordRule(allRules, r);
  }

  let semanticHeaderAllowlist: string[] = [];
  if (cassette.matching?.semanticHeaderAllowlist !== undefined) {
    try {
      semanticHeaderAllowlist = normalizeSemanticHeaderAllowlist(
        cassette.matching.semanticHeaderAllowlist
      );
    } catch {
      semanticHeaderAllowlist = [];
    }
  }
  const fpOpts =
    semanticHeaderAllowlist.length > 0
      ? { semanticHeaderAllowlist }
      : undefined;

  const interactions = cassette.interactions.map((interaction) => {
    const reqRes = scrubValueDetailed(interaction.request, "request", options);
    const respRes = scrubValueDetailed(interaction.response, "response", options);
    totalRedacted += reqRes.redactedCount + respRes.redactedCount;
    for (const r of [...reqRes.rulesApplied, ...respRes.rulesApplied]) {
      recordRule(allRules, r);
    }
    const existingFields = interaction.scrubbedFields ?? [];
    const mergedFields = Array.from(
      new Set([...existingFields, ...reqRes.scrubbedFields, ...respRes.scrubbedFields])
    );
    const fingerprint = computeFingerprintFromScrubbed(
      interaction.kind,
      interaction.provider,
      reqRes.value,
      fpOpts
    );

    return {
      ...interaction,
      fingerprint,
      request: reqRes.value,
      response: respRes.value,
      ...(mergedFields.length > 0 ? { scrubbedFields: mergedFields } : {}),
    };
  });

  const existingRules = cassette.scrubbing?.rulesApplied ?? [];
  for (const r of existingRules) recordRule(allRules, r);

  const nextCassette: CassetteV1 = {
    ...cassette,
    name: nameRes.text,
    ...(metaRes ? { metadata: metaRes.value } : {}),
    scrubbing: {
      enabled: true,
      redactedCount: (cassette.scrubbing?.redactedCount ?? 0) + totalRedacted,
      rulesApplied: allRules,
    },
    interactions,
  };

  let finalCassette: CassetteV1 = nextCassette;
  if (cassette.integrity !== undefined && cassette.integrity !== null) {
    let digestSource: CassetteV1 = nextCassette;
    try {
      digestSource = JSON.parse(JSON.stringify(nextCassette)) as CassetteV1;
    } catch {
      digestSource = nextCassette;
    }
    finalCassette = {
      ...nextCassette,
      integrity: {
        algorithm: "sha256",
        digest: computeCassetteIntegrityDigest(digestSource),
      },
    };
  }

  return {
    deltaRedacted: totalRedacted,
    cassette: finalCassette,
  };
}

export function scrubCassette(
  cassette: CassetteV1,
  options?: ScrubOptions
): CassetteV1 {
  return scrubCassetteDetailed(cassette, options).cassette;
}

function scrubStringIfPresent(value: unknown): unknown {
  return typeof value === "string" ? scrubText(value) : value;
}

function sanitizeFindingForPersistence(
  finding: SecurityFindingV1
): SecurityFindingV1 {
  if (!finding || typeof finding !== "object") {
    return finding;
  }
  return {
    ...finding,
    ...(finding.ruleId !== undefined
      ? { ruleId: scrubStringIfPresent(finding.ruleId) as string }
      : {}),
    ...(finding.message !== undefined
      ? { message: scrubStringIfPresent(finding.message) as string }
      : {}),
    ...(finding.remediation !== undefined
      ? { remediation: scrubStringIfPresent(finding.remediation) as string }
      : {}),
    ...(finding.file !== undefined
      ? { file: scrubStringIfPresent(finding.file) as string }
      : {}),
    ...(finding.suite !== undefined
      ? { suite: scrubStringIfPresent(finding.suite) as string }
      : {}),
    ...(finding.caseName !== undefined
      ? { caseName: scrubStringIfPresent(finding.caseName) as string }
      : {}),
    ...(finding.evidence !== undefined
      ? { evidence: scrubStringIfPresent(finding.evidence) as string }
      : {}),
  };
}

function sanitizeScorerResultForPersistence(
  scorer: ScorerResultV1
): ScorerResultV1 {
  if (!scorer || typeof scorer !== "object") {
    return scorer;
  }
  return {
    ...scorer,
    ...(scorer.name !== undefined
      ? { name: scrubStringIfPresent(scorer.name) as string }
      : {}),
    ...(scorer.metadata !== undefined
      ? { metadata: scrubValue(scorer.metadata) as Record<string, unknown> }
      : {}),
    ...(Array.isArray(scorer.findings)
      ? { findings: scorer.findings.map(sanitizeFindingForPersistence) }
      : {}),
  };
}

function sanitizeTraceSpanForPersistence(span: TraceSpanV1): TraceSpanV1 {
  if (!span || typeof span !== "object") {
    return span;
  }
  return {
    ...span,
    ...(span.name !== undefined
      ? { name: scrubStringIfPresent(span.name) as string }
      : {}),
    ...(span.attributes !== undefined
      ? { attributes: scrubValue(span.attributes) as Record<string, unknown> }
      : {}),
  };
}

function sanitizeTrialForPersistence(trial: ReportTrialV1): ReportTrialV1 {
  if (!trial || typeof trial !== "object") {
    return trial;
  }
  return {
    ...trial,
    ...(trial.output !== undefined ? { output: scrubValue(trial.output) } : {}),
    ...(trial.error !== undefined
      ? { error: scrubStringIfPresent(trial.error) as string }
      : {}),
    ...(trial.drift !== undefined && trial.drift !== null
      ? {
          drift: {
            ...trial.drift,
            ...(trial.drift.cassette !== undefined
              ? { cassette: scrubStringIfPresent(trial.drift.cassette) as string }
              : {}),
            ...(trial.drift.firstDiffPath !== undefined
              ? {
                  firstDiffPath: scrubStringIfPresent(
                    trial.drift.firstDiffPath
                  ) as string,
                }
              : {}),
          },
        }
      : {}),
    ...(Array.isArray(trial.failedGates)
      ? {
          failedGates: trial.failedGates.map(
            (gate) => scrubStringIfPresent(gate) as string
          ),
        }
      : {}),
    ...(Array.isArray(trial.scores)
      ? { scores: trial.scores.map(sanitizeScorerResultForPersistence) }
      : {}),
    ...(Array.isArray(trial.traces)
      ? { traces: trial.traces.map(sanitizeTraceSpanForPersistence) }
      : {}),
    ...(trial.usage !== undefined && trial.usage !== null
      ? { usage: { ...trial.usage } }
      : {}),
  };
}

function sanitizeCaseForPersistence(tc: ReportCaseV1): ReportCaseV1 {
  if (!tc || typeof tc !== "object") {
    return tc;
  }
  return {
    ...tc,
    ...(tc.id !== undefined ? { id: scrubStringIfPresent(tc.id) as string } : {}),
    ...(tc.name !== undefined
      ? { name: scrubStringIfPresent(tc.name) as string }
      : {}),
    ...(tc.input !== undefined ? { input: scrubValue(tc.input) } : {}),
    ...(tc.expected !== undefined ? { expected: scrubValue(tc.expected) } : {}),
    ...(tc.output !== undefined ? { output: scrubValue(tc.output) } : {}),
    ...(tc.cassettePath !== undefined
      ? { cassettePath: scrubStringIfPresent(tc.cassettePath) as string }
      : {}),
    ...(Array.isArray(tc.columns)
      ? {
          columns: tc.columns.map((col) =>
            col && typeof col === "object"
              ? {
                  ...col,
                  ...(col.label !== undefined
                    ? { label: scrubStringIfPresent(col.label) as string }
                    : {}),
                  ...(col.value !== undefined
                    ? { value: scrubValue(col.value) }
                    : {}),
                }
              : col
          ),
        }
      : {}),
    ...(Array.isArray(tc.trials)
      ? { trials: tc.trials.map(sanitizeTrialForPersistence) }
      : {}),
  };
}

function sanitizeSuiteForPersistence(suite: ReportSuiteV1): ReportSuiteV1 {
  if (!suite || typeof suite !== "object") {
    return suite;
  }
  return {
    ...suite,
    ...(suite.id !== undefined
      ? { id: scrubStringIfPresent(suite.id) as string }
      : {}),
    ...(suite.name !== undefined
      ? { name: scrubStringIfPresent(suite.name) as string }
      : {}),
    ...(suite.file !== undefined
      ? { file: scrubStringIfPresent(suite.file) as string }
      : {}),
    ...(Array.isArray(suite.cases)
      ? { cases: suite.cases.map(sanitizeCaseForPersistence) }
      : {}),
  };
}

export function sanitizeReportForPersistence(report: ReportV1): ReportV1 {
  return {
    ...report,
    ...(report.runtime && typeof report.runtime === "object"
      ? {
          runtime: {
            ...report.runtime,
            ...(report.runtime.branch !== undefined
              ? { branch: scrubStringIfPresent(report.runtime.branch) as string }
              : {}),
            ...(report.runtime.gitSha !== undefined
              ? { gitSha: scrubStringIfPresent(report.runtime.gitSha) as string }
              : {}),
          },
        }
      : {}),
    ...(report.notEvaluatedReason !== undefined
      ? {
          notEvaluatedReason: scrubStringIfPresent(
            report.notEvaluatedReason
          ) as string,
        }
      : {}),
    ...(report.summary && typeof report.summary === "object"
      ? {
          summary: {
            ...report.summary,
            ...(report.summary.findingsBySeverity &&
            typeof report.summary.findingsBySeverity === "object"
              ? { findingsBySeverity: { ...report.summary.findingsBySeverity } }
              : {}),
          },
        }
      : {}),
    ...(Array.isArray(report.suites)
      ? { suites: report.suites.map(sanitizeSuiteForPersistence) }
      : {}),
    ...(Array.isArray(report.findings)
      ? { findings: report.findings.map(sanitizeFindingForPersistence) }
      : {}),
  };
}
