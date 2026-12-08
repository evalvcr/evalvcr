// apps/playground/src/badge.ts
// language: TypeScript | runtime: Browser SPA (ES2022) | dynamic WCAG-AA SVG status/score badge generator

import { computeCassetteDrift } from "./schema";
import type { CassetteV1, LoadedArtifact } from "./types";

export interface BadgeSpec {
  label: string;
  message: string;
  color: string;
  ariaLabel?: string;
}

export function escapeXml(value: string): string {
  return value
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

export interface BadgeArtifactOptions {
  ignoreResponse?: boolean;
  customActualCassette?: CassetteV1 | null;
}

export function buildBadgeSpecFromArtifact(
  artifact: LoadedArtifact,
  customLabel = "evalvcr",
  options: BadgeArtifactOptions = {}
): BadgeSpec {
  const label = customLabel.trim() || "evalvcr";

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
      const drift = computeCassetteDrift(artifact.cassette, options.customActualCassette, {
        ignoreResponse: options.ignoreResponse === true,
      });
      if (drift.hasDrift) {
        return {
          label,
          message: `drift (${drift.driftedCount + drift.missingCount + drift.extraCount} diffs)`,
          color: "#be123c",
        };
      }
      return {
        label,
        message: `strict match (${drift.matchedCount})`,
        color: "#047857",
      };
    }
    const { cassette } = artifact;
    const count = cassette.interactions.length;
    const redacted = cassette.scrubbing.redactedCount;
    return {
      label,
      message:
        redacted > 0
          ? `${count} interactions · ${redacted} scrubbed`
          : `${count} interactions · verified`,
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

  const drift = computeCassetteDrift(artifact.expected, artifact.actual, {
    ignoreResponse: options.ignoreResponse === true,
  });
  if (drift.hasDrift) {
    return {
      label,
      message: `drift (${drift.driftedCount + drift.missingCount + drift.extraCount} diffs)`,
      color: "#be123c",
    };
  }
  return {
    label,
    message: `strict match (${drift.matchedCount})`,
    color: "#047857",
  };
}

export function generateSvgBadge(spec: BadgeSpec): string {
  const label = spec.label.trim() || "evalvcr";
  const message = spec.message.trim() || "ready";
  const labelWidth = Math.max(52, estimateTextWidth(label) + 18);
  const messageWidth = Math.max(60, estimateTextWidth(message) + 18);
  const totalWidth = labelWidth + messageWidth;
  const labelX = Math.round((labelWidth / 2) * 10) / 10;
  const messageX = Math.round((labelWidth + messageWidth / 2) * 10) / 10;
  const aria = escapeXml(spec.ariaLabel ?? `${label}: ${message}`);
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
