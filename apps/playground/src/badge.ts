// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/src/badge.ts
// language: TypeScript | runtime: Browser SPA (ES2022) | dynamic WCAG-AA SVG status/score badge generator

import { redactExportText, type ExportRedactionOptions } from "./export-redact";
import {
  computeNormalizedCassetteDrift,
  hasActiveNormalizers,
  type NormalizerSandboxConfig,
} from "./normalizers";
import { computeCassetteDrift } from "./schema";
import type { CassetteV1, LoadedArtifact } from "./types";

export interface BadgeSpec {
  label: string;
  message: string;
  color: string;
  ariaLabel?: string;
}

function sanitizeXmlText(value: string): string {
  let out = "";
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (
      (code <= 0x08) ||
      code === 0x0b ||
      code === 0x0c ||
      (code >= 0x0e && code <= 0x1f) ||
      code === 0x7f
    ) {
      continue;
    }
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < value.length ? value.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        out += value[i]! + value[i + 1]!;
        i += 1;
      }
      continue;
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      continue;
    }
    out += value[i]!;
  }
  return out;
}

export function escapeXml(value: string): string {
  return sanitizeXmlText(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function estimateTextWidth(text: string): number {
  // Badge text uses 11px monospace, where glyphs have uniform advance width (~6.8px).
  return Math.ceil(Array.from(text).length * 6.8);
}

export interface BadgeArtifactOptions extends ExportRedactionOptions {
  ignoreResponse?: boolean;
  customBaselineCassette?: CassetteV1 | null;
  customActualCassette?: CassetteV1 | null;
  normalizerConfig?: NormalizerSandboxConfig;
  verified?: boolean;
}

function buildDriftBadgeSpec(
  label: string,
  expected: CassetteV1,
  actual: CassetteV1,
  options: BadgeArtifactOptions
): BadgeSpec {
  const ignoreResponse = options.ignoreResponse === true;
  let normalizedMatchedCount = 0;
  let drift: {
    hasDrift: boolean;
    matchedCount: number;
    driftedCount: number;
    missingCount: number;
    extraCount: number;
  };
  if (options.normalizerConfig && hasActiveNormalizers(options.normalizerConfig)) {
    const normalized = computeNormalizedCassetteDrift(expected, actual, {
      ignoreResponse,
      normalizers: options.normalizerConfig,
    });
    drift = normalized;
    normalizedMatchedCount = normalized.normalizedMatchedCount;
  } else {
    drift = computeCassetteDrift(expected, actual, { ignoreResponse });
  }
  if (drift.hasDrift) {
    return {
      label,
      message: `drift (${drift.driftedCount + drift.missingCount + drift.extraCount} diffs)`,
      color: "#be123c",
    };
  }
  return {
    label,
    message:
      normalizedMatchedCount > 0
        ? `normalized match (${drift.matchedCount})`
        : `strict match (${drift.matchedCount})`,
    color: "#047857",
  };
}

export function buildBadgeSpecFromArtifact(
  artifact: LoadedArtifact,
  customLabel = "evalvcr",
  options: BadgeArtifactOptions = {}
): BadgeSpec {
  const label = redactExportText(customLabel.trim() || "evalvcr", options);

  if (artifact.kind === "report") {
    const { report } = artifact;
    const pct = Math.round(report.summary.averageScore * 100);
    if (report.status === "passed" && report.summary.findingsBySeverity.error === 0) {
      const hasWarnings = report.summary.findingsBySeverity.warning > 0;
      return {
        label,
        message: hasWarnings
          ? `passed ${pct}% (${report.summary.findingsBySeverity.warning} warn)`
          : `passed ${pct}%`,
        color: hasWarnings ? "#b45309" : "#047857",
      };
    }
    if (report.status === "error") {
      return {
        label,
        message: `error (${report.summary.casesFailed} failed)`,
        color: "#b91c1c",
      };
    }
    return {
      label,
      message: `failed ${pct}%`,
      color: "#be123c",
    };
  }

  if (artifact.kind === "cassette") {
    if (options.customActualCassette) {
      return buildDriftBadgeSpec(
        label,
        options.customBaselineCassette ?? artifact.cassette,
        options.customActualCassette,
        options
      );
    }
    const { cassette } = artifact;
    const count = cassette.interactions.length;
    const redacted = cassette.scrubbing.redactedCount;
    const message =
      options.verified === true
        ? redacted > 0
          ? `${count} interactions · ${redacted} scrubbed · verified`
          : `${count} interactions · verified`
        : redacted > 0
          ? `${count} interactions · ${redacted} scrubbed`
          : `${count} interactions · 0 scrubbed`;
    return {
      label,
      message,
      color: "#0369a1",
    };
  }

  if (artifact.kind === "diff") {
    const { diff } = artifact;
    return {
      label,
      message: diff.hasDrift
        ? `drift (${diff.summary.totalDiffs} diffs)`
        : `strict match (${diff.summary.matchedCount})`,
      color: diff.hasDrift ? "#be123c" : "#047857",
    };
  }

  if (artifact.kind === "doctor") {
    const d = artifact.doctor;
    return {
      label,
      message: d.ok
        ? `doctor clean (${d.checked})`
        : `doctor ${d.counts.error}E/${d.counts.warning}W`,
      color: d.counts.error > 0 ? "#be123c" : d.counts.warning > 0 ? "#b45309" : "#047857",
    };
  }

  if (artifact.kind === "verify") {
    const v = artifact.verify;
    return {
      label,
      message: v.ok ? `verified ${v.passed}/${v.checked}` : `verify failed (${v.failed})`,
      color: v.ok ? "#047857" : "#be123c",
    };
  }

  if (artifact.kind === "report-diff") {
    const rd = artifact.reportDiff;
    return {
      label,
      message: rd.hasRegression
        ? `regression (${rd.counts.regressedCases})`
        : `no regression`,
      color: rd.hasRegression ? "#be123c" : "#047857",
    };
  }

  return buildDriftBadgeSpec(label, artifact.expected, artifact.actual, options);
}

export function generateSvgBadge(
  spec: BadgeSpec,
  options?: ExportRedactionOptions
): string {
  const rawLabel = spec.label.trim() || "evalvcr";
  const rawMessage = spec.message.trim() || "ready";
  const label = redactExportText(rawLabel, options);
  const message = redactExportText(rawMessage, options);
  const labelWidth = Math.max(52, estimateTextWidth(label) + 18);
  const messageWidth = Math.max(60, estimateTextWidth(message) + 18);
  const totalWidth = labelWidth + messageWidth;
  const labelX = Math.round((labelWidth / 2) * 10) / 10;
  const messageX = Math.round((labelWidth + messageWidth / 2) * 10) / 10;
  const aria = escapeXml(
    redactExportText(spec.ariaLabel ?? `${label}: ${message}`, options)
  );
  const safeColor = /^#[0-9a-fA-F]{3,8}$/.test(spec.color) ? spec.color : "#047857";

  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${totalWidth}" height="22" role="img" aria-label="${aria}">`,
    `  <title>${aria}</title>`,
    `  <linearGradient id="evalvcr-grad" x2="0" y2="100%">`,
    `    <stop offset="0" stop-color="#ffffff" stop-opacity=".14"/>`,
    `    <stop offset="1" stop-opacity=".12"/>`,
    `  </linearGradient>`,
    `  <clipPath id="evalvcr-clip">`,
    `    <rect width="${totalWidth}" height="22" rx="4" fill="#fff"/>`,
    `  </clipPath>`,
    `  <g clip-path="url(#evalvcr-clip)">`,
    `    <rect width="${labelWidth}" height="22" fill="#1e293b"/>`,
    `    <rect x="${labelWidth}" width="${messageWidth}" height="22" fill="${safeColor}"/>`,
    `    <rect width="${totalWidth}" height="22" fill="url(#evalvcr-grad)"/>`,
    `  </g>`,
    `  <g fill="#ffffff" text-anchor="middle" font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="11">`,
    `    <text x="${labelX}" y="15" fill="#0f172a" fill-opacity=".35">${escapeXml(label)}</text>`,
    `    <text x="${labelX}" y="14.2">${escapeXml(label)}</text>`,
    `    <text x="${messageX}" y="15" fill="#0f172a" fill-opacity=".35">${escapeXml(message)}</text>`,
    `    <text x="${messageX}" y="14.2" font-weight="600">${escapeXml(message)}</text>`,
    `  </g>`,
    `</svg>`,
  ].join("\n");
}
