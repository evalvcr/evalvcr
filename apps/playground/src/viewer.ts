// apps/playground/src/viewer.ts
// language: TypeScript | runtime: Browser SPA (ES2022) | Geist/Linear split-pane evalvcr Playground

import { buildBadgeSpecFromArtifact, generateSvgBadge } from "./badge";
import { escapeHtml, highlightJson, highlightRedactedText } from "./highlight";
import { collectReportFindings, generateMarkdownSummary } from "./markdown";
import { SAMPLE_PRESETS, type SampleId, type SamplePreset } from "./samples";
import {
  computeCassetteDrift,
  diffValues,
  parseEvalVcrJson,
  validateCassetteV1,
} from "./schema";
import { buildTimelineFromCassette, buildTimelineFromReport } from "./timeline";
import type {
  CassetteInteractionV1,
  CassetteV1,
  FindingSeverity,
  LoadedArtifact,
  TimelineEntry,
} from "./types";

export { escapeHtml };

type ActiveTab = "timeline" | "diff" | "findings" | "export";
type SpanFilter = "all" | "llm" | "mcp" | "tool" | "eval" | "http" | "custom" | "error";

function normalizeTab(raw: string | null): ActiveTab {
  if (raw === "diff") return "diff";
  if (raw === "findings") return "findings";
  if (raw === "export") return "export";
  return "timeline";
}

export function resolveInitialTab(
  sampleId: string | null,
  tabParam: string | null
): ActiveTab {
  if (
    tabParam === "timeline" ||
    tabParam === "diff" ||
    tabParam === "findings" ||
    tabParam === "export"
  ) {
    return normalizeTab(tabParam);
  }
  if (sampleId === "drift-pair") return "diff";
  return "timeline";
}

interface PlaygroundState {
  theme: "dark" | "light";
  activeSampleId: SampleId | "custom";
  activeTab: ActiveTab;
  loaderOpen: boolean;
  artifact: LoadedArtifact;
  rawInput: string;
  actualCassetteInput: string;
  customActualCassette: CassetteV1 | null;
  validationErrors: string[];
  findingFilter: "all" | FindingSeverity;
  spanFilter: SpanFilter;
  spanQuery: string;
  selectedEntryId: string | null;
  badgeLabel: string;
  copyStatus: string;
  ignoreResponseDiffs: boolean;
  companionFindings: LoadedArtifact | null;
}

const ICONS = {
  logo: `<svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="5" width="20" height="14" rx="3"/><circle cx="8.5" cy="12" r="2.2"/><circle cx="15.5" cy="12" r="2.2"/><line x1="10.7" y1="12" x2="13.3" y2="12"/></svg>`,
  lock: `<svg class="icon icon-sm" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>`,
  upload: `<svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>`,
  book: `<svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/></svg>`,
  github: `<svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="currentColor"><path d="M12 2C6.48 2 2 6.58 2 12.26c0 4.53 2.87 8.37 6.84 9.73.5.09.68-.22.68-.49 0-.24-.01-.88-.01-1.72-2.78.62-3.37-1.37-3.37-1.37-.45-1.18-1.11-1.5-1.11-1.5-.91-.64.07-.63.07-.63 1 .07 1.53 1.06 1.53 1.06.89 1.56 2.34 1.11 2.91.85.09-.66.35-1.11.63-1.37-2.22-.26-4.56-1.14-4.56-5.08 0-1.12.39-2.04 1.03-2.76-.1-.26-.45-1.31.1-2.73 0 0 .84-.28 2.75 1.05a9.35 9.35 0 0 1 5 0c1.91-1.33 2.75-1.05 2.75-1.05.55 1.42.2 2.47.1 2.73.64.72 1.03 1.64 1.03 2.76 0 3.95-2.34 4.82-4.57 5.07.36.32.68.94.68 1.9 0 1.37-.01 2.47-.01 2.81 0 .27.18.59.69.49A10.27 10.27 0 0 0 22 12.26C22 6.58 17.52 2 12 2z"/></svg>`,
  sun: `<svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32 1.41 1.41M2 12h2m16 0h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>`,
  moon: `<svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>`,
  search: `<svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>`,
  copy: `<svg class="icon icon-sm" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>`,
  download: `<svg class="icon icon-sm" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>`,
  layers: `<svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/></svg>`,
  diff: `<svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="18" cy="18" r="3"/><circle cx="6" cy="6" r="3"/><path d="M13 6h3a2 2 0 0 1 2 2v7"/><line x1="6" y1="9" x2="6" y2="21"/></svg>`,
  shield: `<svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>`,
  share: `<svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 12v8a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-8"/><polyline points="16 6 12 2 8 6"/><line x1="12" y1="2" x2="12" y2="15"/></svg>`,
  close: `<svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>`,
  check: `<svg class="icon icon-sm" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>`,
};

function formatJson(value: unknown): string {
  try {
    return JSON.stringify(value, null, 2) ?? "undefined";
  } catch {
    return String(value);
  }
}

function artifactFromPreset(presetId: SampleId): {
  artifact: LoadedArtifact;
  rawInput: string;
  companionFindings: LoadedArtifact | null;
} {
  const preset =
    SAMPLE_PRESETS.find((item) => item.id === presetId) ?? SAMPLE_PRESETS[0];
  if (!preset) {
    throw new Error(`Built-in sample "${presetId}" is missing`);
  }
  const rawInput = JSON.stringify(preset.payload, null, 2);
  const parsed = parseEvalVcrJson(rawInput, preset.title);
  if (!parsed.ok) {
    throw new Error(`Built-in sample "${presetId}" failed validation`);
  }
  let companionFindings: LoadedArtifact | null = null;
  if (preset.findings) {
    const findings = parseEvalVcrJson(
      JSON.stringify(preset.findings, null, 2),
      `${preset.title} findings`
    );
    if (findings.ok && findings.artifact.kind === "report") {
      companionFindings = findings.artifact;
    }
  }
  return { artifact: parsed.artifact, rawInput, companionFindings };
}

function getTimelineSummary(artifact: LoadedArtifact) {
  if (artifact.kind === "report") {
    return buildTimelineFromReport(artifact.report);
  }
  if (artifact.kind === "cassette") {
    return buildTimelineFromCassette(artifact.cassette);
  }
  if (artifact.kind === "diff") {
    return { entries: [], totalDurationMs: 1, totalTokens: 0, totalCostUsd: 0 };
  }
  return buildTimelineFromCassette(artifact.actual);
}

export function resolveSelectedEntry(
  visible: readonly TimelineEntry[],
  selectedEntryId: string | null
): TimelineEntry | null {
  if (visible.length === 0) {
    return null;
  }
  return (
    visible.find((e) => e.id === selectedEntryId) ??
    visible.find((e) => e.status === "error") ??
    visible[0]
  );
}

export const TIMELINE_CSV_COLUMNS = [
  "id",
  "kind",
  "label",
  "sublabel",
  "startMs",
  "durationMs",
  "status",
  "tokens",
  "costUsd",
] as const;

export function escapeCsvField(
  value: string | number | undefined | null
): string {
  if (value === undefined || value === null) {
    return "";
  }
  let str = String(value);
  // Mitigate CSV/spreadsheet formula injection (CWE-1236) on string fields.
  if (typeof value === "string" && /^[\t\r]*[=+\-@]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replaceAll('"', '""')}"`;
  }
  return str;
}

export function serializeTimelineCsv(entries: readonly TimelineEntry[]): string {
  const header = TIMELINE_CSV_COLUMNS.join(",");
  const rows = entries.map((entry) =>
    [
      entry.id,
      entry.kind,
      entry.label,
      entry.sublabel,
      entry.startMs,
      entry.durationMs,
      entry.status,
      entry.tokens,
      entry.costUsd,
    ]
      .map(escapeCsvField)
      .join(",")
  );
  return [header, ...rows].join("\r\n");
}

function trimDashes(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && value[start] === "-") start += 1;
  while (end > start && value[end - 1] === "-") end -= 1;
  return value.slice(start, end);
}

function slugifyFilename(value: string): string {
  const slug = trimDashes(value.toLowerCase().replace(/[^a-z0-9]+/g, "-")).slice(
    0,
    48
  );
  return slug || "artifact";
}

export function filterEntries(
  entries: TimelineEntry[],
  filter: SpanFilter,
  query: string
): TimelineEntry[] {
  const q = query.trim().toLowerCase();
  return entries.filter((entry) => {
    if (filter === "error" && entry.status !== "error") {
      return false;
    }
    if (
      filter !== "all" &&
      filter !== "error" &&
      entry.kind !== filter
    ) {
      return false;
    }
    if (!q) {
      return true;
    }
    let detailText = "";
    try {
      detailText = JSON.stringify(entry.detail) ?? "";
    } catch {
      detailText = "";
    }
    return (
      entry.label.toLowerCase().includes(q) ||
      entry.sublabel.toLowerCase().includes(q) ||
      entry.kind.toLowerCase().includes(q) ||
      entry.id.toLowerCase().includes(q) ||
      detailText.toLowerCase().includes(q)
    );
  });
}

function sampleDotClass(id: SampleId): string {
  if (id === "report-passing") return "dot-ok";
  if (id === "report-findings") return "dot-err";
  if (id === "cassette-mcp") return "dot-mcp";
  if (id === "streaming-gemini-guard") return "dot-info";
  return "dot-warn";
}

function sampleShortTag(id: SampleId): string {
  if (id === "report-findings") return "report.v1";
  if (id === "report-passing") return "report.v1";
  if (id === "cassette-mcp") return "cassette.v1";
  if (id === "streaming-gemini-guard") return "stream";
  return "drift.v1";
}

function formatCostKpi(costUsd: number, hasCost: boolean): string {
  if (!hasCost) {
    return "\u2014";
  }
  return `$${costUsd.toFixed(4)}`;
}

function cassetteHasCost(cassette: CassetteV1): boolean {
  return cassette.interactions.some(
    (item) => typeof item.usage?.costUsd === "number"
  );
}

function isCassetteInteraction(value: unknown): value is CassetteInteractionV1 {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const record = value as { request?: unknown; response?: unknown; fingerprint?: unknown };
  return (
    typeof record.fingerprint === "string" &&
    typeof record.request === "object" &&
    record.request !== null &&
    typeof record.response === "object" &&
    record.response !== null
  );
}

function renderStreamChunksPanel(interaction: CassetteInteractionV1): string {
  const chunks = interaction.response.sdk?.chunks;
  if (!chunks || chunks.length === 0) {
    return "";
  }
  const reconstructed =
    interaction.response.sdk?.text ??
    chunks
      .map((chunk) => {
        if (typeof chunk === "string") return chunk;
        if (chunk && typeof chunk === "object" && "text" in chunk) {
          const text = (chunk as { text?: unknown }).text;
          return typeof text === "string" ? text : "";
        }
        return "";
      })
      .join("");
  return `
      <div class="stream-panel">
        <div class="stream-panel-head">
          <span class="status-badge status-info">STREAM \u00b7 ${chunks.length} chunks</span>
          <span class="section-hint">Reconstructed text</span>
        </div>
        <pre class="code-block stream-preview"><code>${highlightRedactedText(reconstructed)}</code></pre>
        <details class="stream-details">
          <summary>Chunk list</summary>
          <ol class="stream-chunk-list">
            ${chunks
              .map(
                (chunk, index) =>
                  `<li class="stream-chunk-row"><span class="stream-chunk-index">#${index}</span><code>${highlightJson(chunk)}</code></li>`
              )
              .join("")}
          </ol>
        </details>
      </div>
    `;
}

function detailForInspector(detail: unknown): unknown {
  if (!isCassetteInteraction(detail) || !detail.response.sdk?.chunks?.length) {
    return detail;
  }
  return {
    ...detail,
    response: {
      ...detail.response,
      sdk: {
        ...detail.response.sdk,
        chunks: undefined,
      },
    },
  };
}

function renderTreeGuides(depth: number): string {
  if (depth <= 0) return "";
  let html = `<span class="tree-indent" aria-hidden="true">`;
  for (let i = 0; i < depth; i++) {
    const isLast = i === depth - 1;
    html += `<span class="tree-guide ${isLast ? "tree-guide-last" : ""}"></span>`;
  }
  html += `</span>`;
  return html;
}

function renderTimelineSection(state: PlaygroundState): string {
  const summary = getTimelineSummary(state.artifact);
  if (summary.entries.length === 0) {
    return `<div class="empty-state">No trace spans or interactions recorded in this artifact.</div>`;
  }

  const visible = filterEntries(
    summary.entries,
    state.spanFilter,
    state.spanQuery
  );

  const selected = resolveSelectedEntry(visible, state.selectedEntryId);

  const countBy = (fn: (e: TimelineEntry) => boolean) =>
    summary.entries.filter(fn).length;

  const filterSpecs: Array<{ id: SpanFilter; label: string; count: number }> = [
    { id: "all", label: "All", count: summary.entries.length },
    { id: "llm", label: "LLM", count: countBy((e) => e.kind === "llm") },
    { id: "mcp", label: "MCP", count: countBy((e) => e.kind === "mcp") },
    { id: "tool", label: "Tool", count: countBy((e) => e.kind === "tool") },
    { id: "eval", label: "Eval", count: countBy((e) => e.kind === "eval") },
    { id: "http", label: "HTTP", count: countBy((e) => e.kind === "http") },
    { id: "custom", label: "Custom", count: countBy((e) => e.kind === "custom") },
    {
      id: "error",
      label: "Errors",
      count: countBy((e) => e.status === "error"),
    },
  ];

  const filterButtons = filterSpecs
    .filter((spec) => spec.id === "all" || spec.count > 0)
    .map(
      (spec) => `
      <button
        type="button"
        class="filter-pill ${state.spanFilter === spec.id ? "active" : ""}"
        data-span-filter="${spec.id}"
        aria-pressed="${state.spanFilter === spec.id ? "true" : "false"}"
      >
        ${escapeHtml(spec.label)} <span class="mono">${spec.count}</span>
      </button>
    `
    )
    .join("");

  const totalMs = Math.max(1, summary.totalDurationMs);
  const ticks = [0, 0.25, 0.5, 0.75, 1].map(
    (ratio) => `${Math.round(totalMs * ratio)}ms`
  );

  const rowsHtml =
    visible.length === 0
      ? `<div class="empty-state">No spans match your current filter.</div>`
      : visible
          .map((entry) => {
            const leftPct = Math.min(
              95,
              Math.max(0, (entry.startMs / totalMs) * 100)
            );
            const widthPct = Math.min(
              100 - leftPct,
              Math.max(2.5, (entry.durationMs / totalMs) * 100)
            );
            const barColor =
              entry.status === "error"
                ? "var(--err)"
                : entry.kind === "llm"
                  ? "var(--kind-llm)"
                  : entry.kind === "mcp"
                    ? "var(--kind-mcp)"
                    : entry.kind === "tool"
                      ? "var(--kind-tool)"
                      : entry.kind === "eval"
                        ? "var(--kind-eval)"
                        : "var(--kind-http)";
            const isSelected = selected?.id === entry.id;
            const rowClasses = [
              "wf-row",
              isSelected ? "selected" : "",
              entry.status === "error" ? "is-error" : "",
            ]
              .filter(Boolean)
              .join(" ");

            return `
              <button
                type="button"
                role="option"
                aria-selected="${isSelected ? "true" : "false"}"
                class="${rowClasses}"
                data-entry-id="${escapeHtml(entry.id)}"
              >
                <span class="wf-tree-cell">
                  ${renderTreeGuides(entry.depth)}
                  <span class="kind-chip kind-${escapeHtml(entry.kind)}">${escapeHtml(entry.kind)}</span>
                  <span class="wf-titles">
                    <span class="wf-label">${escapeHtml(entry.label)}</span>
                    <span class="wf-sub">${escapeHtml(entry.sublabel)}</span>
                  </span>
                </span>
                <span class="wf-track" aria-hidden="true" title="start ${Math.round(entry.startMs)}ms · duration ${Math.round(entry.durationMs)}ms">
                  <span class="wf-bar" style="left:${leftPct.toFixed(1)}%;width:${widthPct.toFixed(1)}%;background:${barColor}"></span>
                </span>
                <span class="wf-duration ${entry.status === "error" ? "wf-duration-err" : ""}">
                  ${Math.round(entry.durationMs)} ms
                </span>
              </button>
            `;
          })
          .join("");

  const inspectorHtml = selected
    ? `
      <div class="inspector-head">
        <div class="inspector-title-row">
          <div class="inspector-title-group">
            <span class="kind-chip kind-${escapeHtml(selected.kind)}">${escapeHtml(selected.kind)}</span>
            <h3 class="inspector-title" title="${escapeHtml(selected.label)}">${escapeHtml(selected.label)}</h3>
          </div>
          <span class="status-badge ${selected.status === "ok" ? "status-ok" : "status-err"}">${escapeHtml(selected.status)}</span>
        </div>
        <div class="inspector-sub">${escapeHtml(selected.sublabel)}</div>
      </div>

      <div class="inspector-metrics">
        <div class="metric-mini">
          <div class="metric-mini-label">Offset</div>
          <div class="metric-mini-val">+${Math.round(selected.startMs)} ms</div>
        </div>
        <div class="metric-mini">
          <div class="metric-mini-label">Duration</div>
          <div class="metric-mini-val">${Math.round(selected.durationMs)} ms</div>
        </div>
        <div class="metric-mini">
          <div class="metric-mini-label">Tokens</div>
          <div class="metric-mini-val">${typeof selected.tokens === "number" ? selected.tokens.toLocaleString("en-US") : "—"}</div>
        </div>
        <div class="metric-mini">
          <div class="metric-mini-label">Scrubbed</div>
          <div class="metric-mini-val">${selected.scrubbedCount ? `${selected.scrubbedCount} field(s)` : "0"}</div>
        </div>
      </div>

      <div class="inspector-body">
        ${isCassetteInteraction(selected.detail) ? renderStreamChunksPanel(selected.detail) : ""}
        <div class="inspector-bar">
          <span class="section-hint">Span Payload &amp; Attributes</span>
          <button type="button" class="btn btn-xs" data-action="copy-span-json">
            ${ICONS.copy} Copy JSON
          </button>
        </div>
        <pre class="code-block"><code>${highlightJson(detailForInspector(selected.detail))}</code></pre>
      </div>
    `
    : `<div class="empty-state">Select a span on the left to inspect its payload and attributes.</div>`;

  return `
    <div class="waterfall-toolbar">
      <div class="search-box">
        ${ICONS.search}
        <input
          id="span-search-input"
          class="search-input"
          type="text"
          placeholder="Filter spans, tools, models..."
          aria-label="Filter spans"
          value="${escapeHtml(state.spanQuery)}"
        />
        ${state.spanQuery ? `<button type="button" class="search-clear" data-action="clear-span-query" aria-label="Clear span filter">${ICONS.close}</button>` : `<span class="kbd search-kbd" aria-hidden="true">/</span>`}
      </div>
      <div class="waterfall-toolbar-actions">
        <div class="filter-pills" role="group" aria-label="Span kind filters">${filterButtons}</div>
        <button
          type="button"
          class="btn btn-xs"
          data-action="export-csv"
          title="Export currently filtered spans as CSV"
          ${visible.length === 0 ? "disabled" : ""}
        >
          ${ICONS.download} Export CSV
        </button>
      </div>
    </div>

    <div class="split-pane">
      <div class="waterfall-pane">
        <div class="ruler-row">
          <span>Span / Operation (${visible.length}/${summary.entries.length})</span>
          <span class="ruler-axis" aria-hidden="true">
            ${ticks.map((t) => `<span>${t}</span>`).join("")}
          </span>
          <span class="ruler-right">Duration</span>
        </div>
        <div class="waterfall-rows" role="listbox" aria-label="Trace spans">
          ${rowsHtml}
        </div>
      </div>

      <aside class="inspector-pane" aria-label="Selected Span Inspector">
        ${inspectorHtml}
      </aside>
    </div>
  `;
}

function renderDiffArtifact(diff: import("./types").EvalVcrDiffV1): string {
  const statusPill = diff.hasDrift
    ? `<span class="status-badge status-err">DRIFT DETECTED \u00b7 ${diff.summary.driftedCount} drifted \u00b7 ${diff.summary.missingCount} missing \u00b7 ${diff.summary.extraCount} extra</span>`
    : `<span class="status-badge status-ok">STRICT MATCH \u00b7 ${diff.summary.matchedCount} interactions</span>`;
  const cards = diff.entries
    .map((entry) => {
      const badgeClass =
        entry.status === "match"
          ? "status-ok"
          : entry.status === "drifted"
            ? "status-err"
            : "status-warn";
      const body =
        entry.diffs.length > 0
          ? `
            <div class="table-scroll">
              <table class="diff-table">
                <thead>
                  <tr>
                    <th style="width:24%">Field Path</th>
                    <th style="width:38%">Expected (Baseline)</th>
                    <th style="width:38%">Actual (Replay)</th>
                  </tr>
                </thead>
                <tbody>
                  ${entry.diffs
                    .map(
                      (d) => `
                    <tr>
                      <td><code>${escapeHtml(d.path)}</code></td>
                      <td class="cell-expected"><span class="diff-sign diff-sign-del" aria-hidden="true">\u2212</span><code>${highlightJson(d.expected)}</code></td>
                      <td class="cell-actual"><span class="diff-sign diff-sign-add" aria-hidden="true">+</span><code>${highlightJson(d.actual)}</code></td>
                    </tr>
                  `
                    )
                    .join("")}
                </tbody>
              </table>
            </div>
          `
          : `<div class="diff-body"><span class="fp-chip">SHA-256 ${escapeHtml(entry.expectedFingerprint ?? entry.actualFingerprint ?? "")}</span></div>`;
      return `
        <div class="diff-card">
          <div class="diff-header">
            <div>
              <strong class="mono">seq #${entry.seq}</strong>
              <span class="section-hint"> \u00b7 ${escapeHtml(entry.actualKind ?? entry.expectedKind ?? "")} \u00b7 <code>${escapeHtml(entry.actualTarget ?? entry.expectedTarget ?? "")}</code></span>
            </div>
            <span class="status-badge ${badgeClass}">${escapeHtml(entry.status)}</span>
          </div>
          ${body}
        </div>
      `;
    })
    .join("");
  return `
    <div class="tab-content">
      <div class="section-head">
        <div>
          <h3 class="section-title">Cassette Diff: ${escapeHtml(diff.baseline.name)} vs ${escapeHtml(diff.actual.name)}</h3>
          <div class="section-hint">evalvcr.diff.v1 \u00b7 ${diff.summary.totalDiffs} field diff(s)${diff.ignoreResponse ? " \u00b7 response diffs ignored" : ""}</div>
        </div>
        ${statusPill}
      </div>
      <div class="diff-summary-grid">
        <span>matched ${diff.summary.matchedCount}</span>
        <span>drifted ${diff.summary.driftedCount}</span>
        <span>missing ${diff.summary.missingCount}</span>
        <span>extra ${diff.summary.extraCount}</span>
      </div>
      ${cards}
    </div>
  `;
}

function canSwapDrift(state: PlaygroundState): boolean {
  if (state.artifact.kind === "drift-pair") return true;
  return state.artifact.kind === "cassette" && state.customActualCassette !== null;
}

function renderDiffControls(state: PlaygroundState): string {
  const swap = canSwapDrift(state)
    ? `<button type="button" class="btn btn-xs" data-action="swap-drift" aria-label="Swap baseline and actual cassettes">Swap</button>`
    : "";
  return `
    <div class="diff-controls">
      ${swap}
      <label class="diff-ignore">
        <input type="checkbox" data-action="toggle-ignore-response" ${state.ignoreResponseDiffs ? "checked" : ""} />
        Ignore response diffs
      </label>
    </div>
  `;
}

function renderDriftRows(
  expected: CassetteV1,
  actual: CassetteV1,
  title: string,
  ignoreResponse = false
): string {
  const drift = computeCassetteDrift(expected, actual, { ignoreResponse });
  const statusPill = drift.hasDrift
    ? `<span class="status-badge status-err">DRIFT DETECTED · ${drift.driftedCount} drifted · ${drift.missingCount} missing · ${drift.extraCount} extra</span>`
    : `<span class="status-badge status-ok">STRICT MATCH · ${drift.matchedCount} interactions</span>`;

  const cards = drift.entries
    .map((entry) => {
      const badgeClass =
        entry.status === "match"
          ? "status-ok"
          : entry.status === "drifted"
            ? "status-err"
            : "status-warn";

      const body =
        entry.diffs.length > 0
          ? `
            <div class="table-scroll">
              <table class="diff-table">
                <thead>
                  <tr>
                    <th style="width:24%">Field Path</th>
                    <th style="width:38%">Expected (Baseline)</th>
                    <th style="width:38%">Actual (Replay)</th>
                  </tr>
                </thead>
                <tbody>
                  ${entry.diffs
                    .map(
                      (d) => `
                    <tr>
                      <td><code>${escapeHtml(d.path)}</code></td>
                      <td class="cell-expected"><span class="diff-sign diff-sign-del" aria-hidden="true">−</span><code>${highlightJson(d.expected)}</code></td>
                      <td class="cell-actual"><span class="diff-sign diff-sign-add" aria-hidden="true">+</span><code>${highlightJson(d.actual)}</code></td>
                    </tr>
                  `
                    )
                    .join("")}
                </tbody>
              </table>
            </div>
          `
          : `
            <div class="diff-body">
              <span class="fp-chip">SHA-256 ${escapeHtml(entry.expectedFingerprint ?? "")}</span>
            </div>
          `;

      return `
        <div class="diff-card">
          <div class="diff-header">
            <div>
              <strong class="mono">seq #${entry.seq}</strong>
              <span class="section-hint"> · ${escapeHtml(entry.actualKind ?? entry.expectedKind ?? "")} · <code>${escapeHtml(entry.actualTarget ?? entry.expectedTarget ?? "")}</code></span>
            </div>
            <span class="status-badge ${badgeClass}">${escapeHtml(entry.status)}</span>
          </div>
          ${body}
        </div>
      `;
    })
    .join("");

  return `
    <div class="section-head">
      <div>
        <h3 class="section-title">${escapeHtml(title)}</h3>
        <div class="section-hint">Canonical JCS SHA-256 comparison · expected (${escapeHtml(expected.runtime.language)}) vs actual (${escapeHtml(actual.runtime.language)})</div>
      </div>
      ${statusPill}
    </div>
    ${cards}
  `;
}

function renderDiffSection(state: PlaygroundState): string {
  const { artifact } = state;
  if (artifact.kind === "diff") {
    return renderDiffArtifact(artifact.diff);
  }
  const controls = renderDiffControls(state);
  if (artifact.kind === "drift-pair") {
    return `<div class="tab-content">${controls}${renderDriftRows(
      artifact.expected,
      artifact.actual,
      `Strict Replay Drift: ${artifact.name}`,
      state.ignoreResponseDiffs
    )}</div>`;
  }

  if (artifact.kind === "cassette") {
    const compareBlock = `
      <div class="diff-card">
        <div class="diff-header">
          <div>
            <strong>Compare Against Actual Cassette v1 JSON</strong>
            <div class="section-hint">Paste another Cassette v1 payload to compute strict sequence, SHA-256 fingerprint, and field-level drift against <code>${escapeHtml(artifact.cassette.name)}</code>.</div>
          </div>
          <div class="btn-group">
            <button type="button" class="btn btn-primary btn-xs" data-action="compare-cassette">Compute Drift</button>
            <button type="button" class="btn btn-xs" data-action="clear-compare">Reset</button>
          </div>
        </div>
        <div class="diff-body">
          <label class="sr-only" for="actual-cassette-input">Actual Cassette v1 JSON payload</label>
          <textarea id="actual-cassette-input" class="mono-input" aria-label="Actual Cassette v1 JSON payload" placeholder="Paste actual evalvcr.cassette.v1 JSON here..."></textarea>
        </div>
      </div>
    `;
    const actual = state.customActualCassette ?? artifact.cassette;
    const label = state.customActualCassette
      ? `Cassette Drift (${artifact.cassette.name} vs ${actual.name})`
      : `Baseline Self-Check (${artifact.cassette.name})`;
    return `<div class="tab-content">${controls}${compareBlock}${renderDriftRows(artifact.cassette, actual, label, state.ignoreResponseDiffs)}</div>`;
  }

  const caseCards: string[] = [];
  for (const suite of artifact.report.suites) {
    for (const c of suite.cases) {
      const diffs =
        c.expected !== undefined
          ? diffValues(c.expected, c.output, "output")
          : [];
      const diffMarkup =
        c.expected === undefined
          ? `<div class="diff-body"><span class="section-hint">No <code>expected</code> baseline attached to this case.</span></div>`
          : diffs.length === 0
            ? `<div class="diff-body"><span class="status-badge status-ok">Exact structural match with expected</span></div>`
            : `
              <div class="table-scroll">
                <table class="diff-table">
                  <thead>
                    <tr><th style="width:24%">Path</th><th style="width:38%">Expected</th><th style="width:38%">Actual</th></tr>
                  </thead>
                  <tbody>
                    ${diffs
                      .map(
                        (d) => `
                      <tr>
                        <td><code>${escapeHtml(d.path)}</code></td>
                        <td class="cell-expected"><span class="diff-sign diff-sign-del" aria-hidden="true">−</span><code>${highlightJson(d.expected)}</code></td>
                        <td class="cell-actual"><span class="diff-sign diff-sign-add" aria-hidden="true">+</span><code>${highlightJson(d.actual)}</code></td>
                      </tr>
                    `
                      )
                      .join("")}
                  </tbody>
                </table>
              </div>
            `;

      caseCards.push(`
        <div class="diff-card">
          <div class="diff-header">
            <div>
              <strong>${escapeHtml(suite.name)} / ${escapeHtml(c.name)}</strong>
              ${c.cassettePath ? `<div class="section-hint">Cassette: <code>${escapeHtml(c.cassettePath)}</code></div>` : ""}
            </div>
            <span class="status-badge ${c.passed ? "status-ok" : "status-err"}">${c.passed ? "PASS" : "FAIL"} ${(c.averageScore * 100).toFixed(1)}%</span>
          </div>
          ${diffMarkup}
        </div>
      `);
    }
  }

  return `
    <div class="tab-content">
      <div class="section-head">
        <div>
          <h3 class="section-title">Case Expected vs Actual Diffs</h3>
          <div class="section-hint">Structural diffs across ${artifact.report.summary.casesTotal} case(s). Switch to Replay Drift Demo above for wire-level cassette diffs.</div>
        </div>
      </div>
      ${caseCards.join("") || '<div class="empty-state">No cases in report.</div>'}
    </div>
  `;
}

function renderSecurityFindingsBlock(
  allFindings: ReturnType<typeof collectReportFindings>,
  findingFilter: PlaygroundState["findingFilter"]
): string {
  const filtered =
    findingFilter === "all"
      ? allFindings
      : allFindings.filter((f) => f.severity === findingFilter);

  const filterBtns = (["all", "error", "warning", "info"] as const)
    .map((sev) => {
      const count =
        sev === "all"
          ? allFindings.length
          : allFindings.filter((f) => f.severity === sev).length;
      return `<button type="button" class="filter-pill ${findingFilter === sev ? "active" : ""}" data-finding-filter="${sev}" aria-pressed="${findingFilter === sev ? "true" : "false"}">${escapeHtml(sev.toUpperCase())} <span class="mono">${count}</span></button>`;
    })
    .join("");

  const cards =
    filtered.length === 0
      ? `<div class="empty-state">No ${findingFilter === "all" ? "" : escapeHtml(findingFilter) + " "}security or integrity findings in this report.</div>`
      : filtered
          .map((f) => {
            const loc = [f.file, f.suite, f.caseName].filter(Boolean).join(" · ");
            return `
              <div class="finding-card sev-border-${escapeHtml(f.severity)}">
                <div class="finding-top">
                  <span class="status-badge sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
                  <span class="finding-rule">${escapeHtml(f.ruleId)}</span>
                  ${loc ? `<span class="finding-loc">${escapeHtml(loc)}</span>` : ""}
                </div>
                <p class="finding-msg">${escapeHtml(f.message)}</p>
                ${
                  f.evidence
                    ? `<pre class="code-block"><code>${highlightRedactedText(`Evidence (scrubbed): ${f.evidence}`)}</code></pre>`
                    : ""
                }
                <div class="remediation-box"><strong>Remediation:</strong> ${escapeHtml(f.remediation)}</div>
              </div>
            `;
          })
          .join("");

  return `
    <div class="section-head">
      <div>
        <h3 class="section-title">Security &amp; Integrity Findings (SARIF 2.1.0 Compatible)</h3>
        <div class="section-hint">All evidence snippets are scrubbed before persistence and rendering.</div>
      </div>
      <div class="filter-pills" role="group" aria-label="Finding severity filters">${filterBtns}</div>
    </div>
    ${cards}
  `;
}

function renderFindingsSection(state: PlaygroundState): string {
  const { artifact, findingFilter } = state;

  if (artifact.kind === "diff") {
    return `
      <div class="tab-content">
        <div class="empty-state">Imported diffs have no security findings. Open a report or a cassette with a companion findings file.</div>
      </div>
    `;
  }

  if (artifact.kind === "report") {
    const report =
      state.companionFindings?.kind === "report"
        ? state.companionFindings.report
        : artifact.report;
    const allFindings = collectReportFindings(report);
    return `
      <div class="tab-content">
        ${renderSecurityFindingsBlock(allFindings, findingFilter)}
      </div>
    `;
  }

  const cassettes: CassetteV1[] =
    artifact.kind === "cassette"
      ? [artifact.cassette]
      : artifact.kind === "drift-pair"
        ? [artifact.expected, artifact.actual]
        : [];

  const scrubbedCards = cassettes
    .map((c) => {
      const scrubbedInteractions = c.interactions.filter(
        (item) => (item.scrubbedFields?.length ?? 0) > 0
      );
      return `
        <div class="finding-card sev-border-info">
          <div class="finding-top">
            <span class="status-badge status-info">SCRUBBING ${c.scrubbing.enabled ? "ENABLED" : "DISABLED"}</span>
            <span class="finding-rule">${escapeHtml(c.name)}</span>
            <span class="finding-loc">${c.scrubbing.redactedCount} redaction(s)</span>
          </div>
          <p class="finding-msg">Rules applied: <code>${escapeHtml(c.scrubbing.rulesApplied.join(", ") || "none")}</code></p>
          ${
            scrubbedInteractions.length > 0
              ? `<pre class="code-block"><code>${escapeHtml(
                  scrubbedInteractions
                    .map(
                      (item) =>
                        `seq #${item.seq} (${item.provider}): ${item.scrubbedFields?.join(", ")}`
                    )
                    .join("\n")
                )}</code></pre>`
              : `<div class="section-hint">No fields required redaction in this cassette.</div>`
          }
        </div>
      `;
    })
    .join("");

  const companionFindingsHtml =
    state.companionFindings?.kind === "report"
      ? renderSecurityFindingsBlock(
          collectReportFindings(state.companionFindings.report),
          findingFilter
        )
      : "";

  return `
    <div class="tab-content">
      ${companionFindingsHtml}
      <div class="section-head">
        <div>
          <h3 class="section-title">Pre-Disk Secret &amp; PII Scrubbing Audit</h3>
          <div class="section-hint">Switch to Security Fail Demo to inspect scorer security guards (<code>evalvcr/secret-leak</code>, <code>evalvcr/prompt-injection</code>, etc.).</div>
        </div>
      </div>
      ${scrubbedCards || '<div class="empty-state">No cassette scrubbing audit is available for this artifact.</div>'}
    </div>
  `;
}

function renderExportSection(state: PlaygroundState): string {
  const badgeOptions = { ignoreResponse: state.ignoreResponseDiffs };
  const badgeSpec = buildBadgeSpecFromArtifact(
    state.artifact,
    state.badgeLabel,
    badgeOptions
  );
  const svg = generateSvgBadge(badgeSpec);
  const svgDataUri = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`;

  return `
    <div class="tab-content">
      <div class="export-grid">
        <div class="studio-card">
          <div class="section-head">
            <div>
              <h3 class="section-title">Markdown PR Summary</h3>
              <div class="section-hint">Ready for GitHub Pull Request comments or Job Summaries</div>
            </div>
            <button type="button" class="btn btn-primary btn-xs" data-action="copy-markdown">
              ${ICONS.copy} Copy Markdown
            </button>
          </div>
          <label class="sr-only" for="pr-markdown-output">Markdown PR Summary</label>
          <textarea id="pr-markdown-output" class="mono-input" aria-label="Markdown PR Summary" readonly rows="15"></textarea>
        </div>

        <div class="studio-card">
          <div class="section-head">
            <div>
              <h3 class="section-title">SVG Status Badge</h3>
              <div class="section-hint">Self-contained vector badge generated locally</div>
            </div>
            <div class="btn-group">
              <button type="button" class="btn btn-xs" data-action="copy-svg">${ICONS.copy} Copy SVG</button>
              <button type="button" class="btn btn-primary btn-xs" data-action="download-svg">${ICONS.download} Download .svg</button>
            </div>
          </div>
          <label class="section-hint" for="badge-label-input">Badge Label</label>
          <input id="badge-label-input" class="label-input" type="text" value="${escapeHtml(state.badgeLabel)}" maxlength="36" />
          <div class="badge-canvas">
            <img src="${svgDataUri}" alt="${escapeHtml(badgeSpec.label)}: ${escapeHtml(badgeSpec.message)}" />
          </div>
          <pre class="code-block"><code id="svg-raw-output">${escapeHtml(svg)}</code></pre>
        </div>
      </div>
    </div>
  `;
}

function renderKpis(artifact: LoadedArtifact, state: PlaygroundState): string {
  if (artifact.kind === "report") {
    const r = artifact.report;
    const ok = r.status === "passed";
    const { error: errCnt, warning: warnCnt, info: infoCnt } =
      r.summary.findingsBySeverity;
    const findingsSub =
      r.summary.findingsCount === 0
        ? "Clean · 0 issues"
        : `${errCnt} err · ${warnCnt} warn · ${infoCnt} info`;
    return `
      <section class="kpi-strip" aria-label="Run Telemetry">
        <div class="kpi-cell">
          <div class="kpi-label">Status <span class="dot ${ok ? "dot-ok" : "dot-err"}" aria-hidden="true"></span></div>
          <div class="kpi-value"><span class="status-badge ${ok ? "status-ok" : "status-err"}">${escapeHtml(r.status)}</span></div>
          <div class="kpi-sub">mode=${escapeHtml(r.mode)} · exit=${r.exitCode}</div>
        </div>
        <div class="kpi-cell">
          <div class="kpi-label">Avg Score</div>
          <div class="kpi-value">${(r.summary.averageScore * 100).toFixed(1)}%</div>
          <div class="kpi-sub">Threshold ${(r.threshold * 100).toFixed(0)}%</div>
        </div>
        <div class="kpi-cell">
          <div class="kpi-label">Cases Passed</div>
          <div class="kpi-value">${r.summary.casesPassed}/${r.summary.casesTotal}</div>
          <div class="kpi-sub">${(r.summary.passRate * 100).toFixed(1)}% pass rate</div>
        </div>
        <div class="kpi-cell">
          <div class="kpi-label">Latency</div>
          <div class="kpi-value">${Math.round(r.summary.totalDurationMs)} ms</div>
          <div class="kpi-sub">${escapeHtml(r.runtime.language)} ${escapeHtml(r.runtime.version)}</div>
        </div>
        <div class="kpi-cell">
          <div class="kpi-label">Tokens</div>
          <div class="kpi-value">${r.summary.totalTokens.toLocaleString("en-US")}</div>
          <div class="kpi-sub">${formatCostKpi(r.summary.totalCostUsd, r.summary.totalCostUsd > 0 || r.summary.totalTokens === 0)}</div>
        </div>
        <div class="kpi-cell">
          <div class="kpi-label">Findings</div>
          <div class="kpi-value">${r.summary.findingsCount}</div>
          <div class="kpi-sub">${findingsSub}</div>
        </div>
      </section>
    `;
  }

  if (artifact.kind === "cassette") {
    const c = artifact.cassette;
    const stats = buildTimelineFromCassette(c);
    return `
      <section class="kpi-strip" aria-label="Cassette Telemetry">
        <div class="kpi-cell">
          <div class="kpi-label">Artifact <span class="dot dot-mcp" aria-hidden="true"></span></div>
          <div class="kpi-value"><span class="status-badge status-info">CASSETTE v1</span></div>
          <div class="kpi-sub">${escapeHtml(c.name)}</div>
        </div>
        <div class="kpi-cell">
          <div class="kpi-label">Interactions</div>
          <div class="kpi-value">${c.interactions.length}</div>
          <div class="kpi-sub">${escapeHtml(c.runtime.language)} ${escapeHtml(c.runtime.sdkVersion)}</div>
        </div>
        <div class="kpi-cell">
          <div class="kpi-label">Redacted</div>
          <div class="kpi-value">${c.scrubbing.redactedCount}</div>
          <div class="kpi-sub">${escapeHtml(c.scrubbing.rulesApplied.join(", ") || "none")}</div>
        </div>
        <div class="kpi-cell">
          <div class="kpi-label">Latency</div>
          <div class="kpi-value">${Math.round(stats.totalDurationMs)} ms</div>
          <div class="kpi-sub">Total recorded duration</div>
        </div>
        <div class="kpi-cell">
          <div class="kpi-label">Tokens</div>
          <div class="kpi-value">${stats.totalTokens.toLocaleString("en-US")}</div>
          <div class="kpi-sub">Across LLM turns</div>
        </div>
        <div class="kpi-cell">
          <div class="kpi-label">Recorded Spend</div>
          <div class="kpi-value">${formatCostKpi(stats.totalCostUsd, cassetteHasCost(c))}</div>
          <div class="kpi-sub">Model API estimate</div>
        </div>
      </section>
    `;
  }

  if (artifact.kind === "diff") {
    const diff = artifact.diff;
    return `
      <section class="kpi-strip" aria-label="Imported Diff Telemetry">
        <div class="kpi-cell">
          <div class="kpi-label">Imported Diff</div>
          <div class="kpi-value"><span class="status-badge ${diff.hasDrift ? "status-err" : "status-ok"}">${diff.hasDrift ? "DRIFT" : "MATCH"}</span></div>
          <div class="kpi-sub">${escapeHtml(diff.baseline.name)} \u2192 ${escapeHtml(diff.actual.name)}</div>
        </div>
        <div class="kpi-cell"><div class="kpi-label">Matched</div><div class="kpi-value">${diff.summary.matchedCount}</div></div>
        <div class="kpi-cell"><div class="kpi-label">Drifted</div><div class="kpi-value">${diff.summary.driftedCount}</div></div>
        <div class="kpi-cell"><div class="kpi-label">Missing</div><div class="kpi-value">${diff.summary.missingCount}</div></div>
        <div class="kpi-cell"><div class="kpi-label">Extra</div><div class="kpi-value">${diff.summary.extraCount}</div></div>
        <div class="kpi-cell"><div class="kpi-label">Field Diffs</div><div class="kpi-value">${diff.summary.totalDiffs}</div></div>
      </section>
    `;
  }

  const drift = computeCassetteDrift(artifact.expected, artifact.actual, {
    ignoreResponse: state.ignoreResponseDiffs,
  });
  return `
    <section class="kpi-strip" aria-label="Drift Telemetry">
      <div class="kpi-cell">
        <div class="kpi-label">Strict Replay <span class="dot ${drift.hasDrift ? "dot-err" : "dot-ok"}" aria-hidden="true"></span></div>
        <div class="kpi-value"><span class="status-badge ${drift.hasDrift ? "status-err" : "status-ok"}">${drift.hasDrift ? "DRIFT" : "MATCH"}</span></div>
        <div class="kpi-sub">${escapeHtml(artifact.name)}</div>
      </div>
      <div class="kpi-cell">
        <div class="kpi-label">Matched</div>
        <div class="kpi-value">${drift.matchedCount}</div>
        <div class="kpi-sub">Exact SHA-256</div>
      </div>
      <div class="kpi-cell">
        <div class="kpi-label">Drifted</div>
        <div class="kpi-value">${drift.driftedCount}</div>
        <div class="kpi-sub">Field / hash mismatch</div>
      </div>
      <div class="kpi-cell">
        <div class="kpi-label">Missing</div>
        <div class="kpi-value">${drift.missingCount}</div>
        <div class="kpi-sub">Unconsumed baseline</div>
      </div>
      <div class="kpi-cell">
        <div class="kpi-label">Extra</div>
        <div class="kpi-value">${drift.extraCount}</div>
        <div class="kpi-sub">Unexpected calls</div>
      </div>
      <div class="kpi-cell">
        <div class="kpi-label">Runtimes</div>
        <div class="kpi-value">${escapeHtml(artifact.expected.runtime.language)} → ${escapeHtml(artifact.actual.runtime.language)}</div>
        <div class="kpi-sub">Cross-language parity</div>
      </div>
    </section>
  `;
}

export function mountPlayground(root: HTMLElement): void {
  const params = new URLSearchParams(window.location.search);
  const sampleParam = params.get("sample");
  const tabParam = params.get("tab");
  const matchedPreset = SAMPLE_PRESETS.find((preset) => preset.id === sampleParam);
  const initialSample: SampleId = matchedPreset ? matchedPreset.id : "report-passing";
  const initialTab: ActiveTab = resolveInitialTab(sampleParam, tabParam);
  const initial = artifactFromPreset(initialSample);
  const prefersLight =
    typeof window !== "undefined" &&
    window.matchMedia?.("(prefers-color-scheme: light)").matches;
  let storedTheme: "dark" | "light" = prefersLight ? "light" : "dark";
  try {
    const saved = window.localStorage.getItem("evalvcr-playground-theme");
    if (saved === "light" || saved === "dark") {
      storedTheme = saved;
    }
  } catch {
    // ignore storage restrictions
  }

  const initialEntries = getTimelineSummary(initial.artifact).entries;
  const firstInteresting = resolveSelectedEntry(initialEntries, null)?.id ?? null;

  const state: PlaygroundState = {
    theme: storedTheme,
    activeSampleId: initialSample,
    activeTab: initialTab,
    loaderOpen: false,
    artifact: initial.artifact,
    rawInput: initial.rawInput,
    actualCassetteInput: "",
    customActualCassette: null,
    validationErrors: [],
    findingFilter: "all",
    spanFilter: "all",
    spanQuery: "",
    selectedEntryId: firstInteresting,
    badgeLabel: "evalvcr",
    copyStatus: "",
    ignoreResponseDiffs: false,
    companionFindings: initial.companionFindings,
  };

  let copyTimer: number | null = null;
  const updateToastDom = () => {
    const pill = root.querySelector<HTMLElement>("#toast-pill");
    if (!pill) return;
    pill.innerHTML = state.copyStatus
      ? `${ICONS.check} ${escapeHtml(state.copyStatus)}`
      : "";
  };

  const setToast = (msg: string) => {
    state.copyStatus = msg;
    updateToastDom();
    if (copyTimer !== null) {
      window.clearTimeout(copyTimer);
    }
    copyTimer = window.setTimeout(() => {
      state.copyStatus = "";
      updateToastDom();
    }, 2600);
  };

  const applyTheme = () => {
    document.documentElement.setAttribute("data-theme", state.theme);
    try {
      window.localStorage.setItem("evalvcr-playground-theme", state.theme);
    } catch {
      // ignore
    }
  };

  const pickDefaultEntry = (artifact: LoadedArtifact): string | null => {
    const entries = getTimelineSummary(artifact).entries;
    return resolveSelectedEntry(entries, null)?.id ?? null;
  };

  const syncUrl = () => {
    if (typeof history === "undefined") return;
    const params = new URLSearchParams();
    if (state.activeSampleId !== "custom") {
      params.set("sample", state.activeSampleId);
    }
    params.set("tab", state.activeTab);
    const next = `${location.pathname}?${params.toString()}${location.hash}`;
    try {
      history.replaceState(null, "", next);
    } catch {
      // ignore restricted history APIs
    }
  };

  const loadJsonText = (rawText: string, sourceLabel: string) => {
    state.rawInput = rawText;
    const res = parseEvalVcrJson(rawText, sourceLabel);
    if (!res.ok) {
      state.validationErrors = res.errors;
      state.loaderOpen = true;
      render();
      return;
    }
    state.validationErrors = [];
    state.activeSampleId = "custom";
    state.artifact = res.artifact;
    state.customActualCassette = null;
    state.companionFindings = null;
    state.findingFilter = "all";
    state.spanFilter = "all";
    state.spanQuery = "";
    state.selectedEntryId = pickDefaultEntry(res.artifact);
    state.loaderOpen = false;
    state.activeTab = res.artifact.kind === "drift-pair" || res.artifact.kind === "diff" ? "diff" : "timeline";
    render();
    setToast(`Loaded ${sourceLabel}`);
  };

  const copyText = async (text: string, label: string) => {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
        setToast(`${label} copied`);
      } else {
        setToast(`Clipboard unavailable — select and copy ${label}`);
      }
    } catch {
      setToast(`Select and copy ${label}`);
    }
  };

  const readFiles = (files: FileList | File[]) => {
    const list = Array.from(files).filter((file) => file);
    if (list.length === 2) {
      const [left, right] = list;
      const readOne = (file: File) =>
        new Promise<string>((resolve, reject) => {
          const reader = new FileReader();
          reader.onload = () =>
            resolve(typeof reader.result === "string" ? reader.result : "");
          reader.onerror = () => reject(reader.error ?? new Error("read failed"));
          reader.onerror = () => {
      state.validationErrors = [
        `Could not read ${file.name}: ${reader.error?.message ?? "read failed"}`,
      ];
      state.loaderOpen = true;
      render();
    };
    reader.readAsText(file);
        });
      void Promise.all([readOne(left), readOne(right)])
        .then(([leftText, rightText]) => {
          const expected = parseEvalVcrJson(leftText, left.name);
          const actual = parseEvalVcrJson(rightText, right.name);
          if (
            !expected.ok ||
            expected.artifact.kind !== "cassette" ||
            !actual.ok ||
            actual.artifact.kind !== "cassette"
          ) {
            if (list[0]) readFileAndLoad(list[0]);
            return;
          }
          state.validationErrors = [];
          state.activeSampleId = "custom";
          state.artifact = {
            kind: "drift-pair",
            name: `${expected.artifact.cassette.name} vs ${actual.artifact.cassette.name}`,
            expected: expected.artifact.cassette,
            actual: actual.artifact.cassette,
            label: `${left.name} vs ${right.name}`,
          };
          state.rawInput = leftText;
          state.actualCassetteInput = "";
          state.customActualCassette = null;
          state.companionFindings = null;
          state.findingFilter = "all";
          state.spanFilter = "all";
          state.spanQuery = "";
          state.loaderOpen = false;
          state.activeTab = "diff";
          state.selectedEntryId = pickDefaultEntry(state.artifact);
          render();
          setToast("Opened drift pair");
        })
        .catch((err: unknown) => {
          state.validationErrors = [
            `Could not read dropped files: ${err instanceof Error ? err.message : "read failed"}`,
          ];
          state.loaderOpen = true;
          render();
        });
      return;
    }
    if (list[0]) {
      readFileAndLoad(list[0]);
    }
  };

  const readFileAndLoad = (file: File) => {
    const reader = new FileReader();
    reader.onload = () => {
      const text = typeof reader.result === "string" ? reader.result : "";
      loadJsonText(text, file.name);
    };
    reader.onerror = () => {
      state.validationErrors = [
        `Could not read ${file.name}: ${reader.error?.message ?? "read failed"}`,
      ];
      state.loaderOpen = true;
      render();
    };
    reader.readAsText(file);
  };

  let dragDepth = 0;
  let isComposingSearch = false;

  const toggleDragOverlay = (visible: boolean) => {
    const overlay = root.querySelector<HTMLElement>("#window-drag-overlay");
    if (overlay) {
      overlay.classList.toggle("visible", visible);
    }
  };

  window.addEventListener("dragenter", (e) => {
    if (e.dataTransfer?.types?.includes("Files")) {
      e.preventDefault();
      dragDepth += 1;
      toggleDragOverlay(true);
    }
  });
  window.addEventListener("dragover", (e) => {
    if (e.dataTransfer?.types?.includes("Files")) {
      e.preventDefault();
    }
  });
  window.addEventListener("dragleave", () => {
    dragDepth = Math.max(0, dragDepth - 1);
    if (dragDepth === 0) {
      toggleDragOverlay(false);
    }
  });
  window.addEventListener("drop", (e) => {
    if (e.dataTransfer?.files?.length) {
      e.preventDefault();
      dragDepth = 0;
      toggleDragOverlay(false);
      const file = e.dataTransfer.files[0];
      if (file) {
        readFiles(e.dataTransfer.files);
      }
    }
  });

  window.addEventListener("keydown", (e) => {
    if (e.ctrlKey || e.metaKey || e.altKey) {
      return;
    }

    const target = e.target as HTMLElement | null;
    const isTyping =
      target?.tagName === "INPUT" ||
      target?.tagName === "TEXTAREA" ||
      target?.isContentEditable;

    if (e.key === "Escape") {
      if (target?.id === "span-search-input") {
        state.spanQuery = "";
        render();
        return;
      }
      if (state.loaderOpen) {
        state.loaderOpen = false;
        render();
        return;
      }
      if (!isTyping && state.spanQuery) {
        state.spanQuery = "";
        render();
      }
      return;
    }

    if (state.loaderOpen || isTyping) {
      return;
    }

    if (e.key === "/") {
      e.preventDefault();
      if (state.activeTab !== "timeline") {
        state.activeTab = "timeline";
        render();
      }
      const searchEl = root.querySelector<HTMLInputElement>("#span-search-input");
      searchEl?.focus();
      return;
    }

    if (e.key === "1" || e.key === "2" || e.key === "3" || e.key === "4") {
      const order: ActiveTab[] = ["timeline", "diff", "findings", "export"];
      const next = order[Number(e.key) - 1];
      if (next && next !== state.activeTab) {
        state.activeTab = next;
        render();
      }
      return;
    }

    if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
      if (isTyping) return;
      const order: ActiveTab[] = ["timeline", "diff", "findings", "export"];
      const idx = order.indexOf(state.activeTab);
      const step = e.key === "ArrowRight" ? 1 : -1;
      const next = order[(idx + step + order.length) % order.length];
      if (next && next !== state.activeTab) {
        e.preventDefault();
        state.activeTab = next;
        render();
      }
      return;
    }

    if (
      state.activeTab === "timeline" &&
      (e.key === "ArrowDown" || e.key === "ArrowUp" || e.key === "j" || e.key === "k")
    ) {
      const visible = filterEntries(
        getTimelineSummary(state.artifact).entries,
        state.spanFilter,
        state.spanQuery
      );
      if (visible.length === 0) return;
      e.preventDefault();
      const current = resolveSelectedEntry(visible, state.selectedEntryId);
      const idx = current ? visible.findIndex((item) => item.id === current.id) : 0;
      const step = e.key === "ArrowDown" || e.key === "j" ? 1 : -1;
      const nextIdx = Math.min(visible.length - 1, Math.max(0, idx + step));
      const nextEntry = visible[nextIdx];
      if (nextEntry && nextEntry.id !== current?.id) {
        state.selectedEntryId = nextEntry.id;
        render();
        root.querySelector(".wf-row.selected")?.scrollIntoView({ block: "nearest" });
      }
    }
  });

  const render = () => {
    isComposingSearch = false;
    syncUrl();
    applyTheme();

    const timelineSummary = getTimelineSummary(state.artifact);
    const timelineCount = timelineSummary.entries.length;

    const companionReport =
      state.companionFindings?.kind === "report" ? state.companionFindings.report : null;
    const findingsCount =
      companionReport
        ? collectReportFindings(companionReport).length
        : state.artifact.kind === "report"
          ? collectReportFindings(state.artifact.report).length
          : state.artifact.kind === "cassette"
            ? state.artifact.cassette.scrubbing.redactedCount
            : state.artifact.kind === "diff"
              ? 0
              : state.artifact.expected.scrubbing.redactedCount +
                state.artifact.actual.scrubbing.redactedCount;

    const diffCount =
      state.artifact.kind === "diff"
        ? state.artifact.diff.entries.filter((e) => e.status !== "match").length
        : state.artifact.kind === "drift-pair"
          ? computeCassetteDrift(state.artifact.expected, state.artifact.actual, {
              ignoreResponse: state.ignoreResponseDiffs,
            }).entries.filter((e) => e.status !== "match").length
          : state.artifact.kind === "cassette" && state.customActualCassette
            ? computeCassetteDrift(
                state.artifact.cassette,
                state.customActualCassette,
                { ignoreResponse: state.ignoreResponseDiffs }
              ).entries.filter((e) => e.status !== "match").length
            : state.artifact.kind === "report"
            ? state.artifact.report.suites.reduce(
                (acc, suite) =>
                  acc +
                  suite.cases.filter(
                    (c) =>
                      !c.passed ||
                      (c.expected !== undefined &&
                        diffValues(c.expected, c.output, "output").length > 0)
                  ).length,
                0
              )
            : 0;

    const samplePills = SAMPLE_PRESETS.map(
      (preset) => `
      <button
        type="button"
        class="sample-pill ${state.activeSampleId === preset.id ? "active" : ""}"
        data-sample-id="${escapeHtml(preset.id)}"
        aria-pressed="${state.activeSampleId === preset.id ? "true" : "false"}"
        title="${escapeHtml(preset.subtitle)}"
      >
        <span class="dot ${sampleDotClass(preset.id)}" aria-hidden="true"></span>
        <span>${escapeHtml(preset.title)}</span>
        <span class="scenario-tag">${sampleShortTag(preset.id)}</span>
      </button>
    `
    ).join("");

    const loaderDrawer = state.loaderOpen
      ? `
        <section class="loader-drawer" aria-label="Load or Paste JSON Artifact">
          <div class="section-head" style="margin-bottom:10px">
            <div>
              <h2 class="section-title">Load Local Artifact or Paste JSON</h2>
              <div class="section-hint">Supports <code>evalvcr.report.v1</code>, <code>evalvcr.cassette.v1</code>, <code>evalvcr.diff.v1</code>, and <code>evalvcr.drift-pair.v1</code>. Drop two cassette files to open a drift pair — parsed entirely in-browser.</div>
            </div>
            <button type="button" class="btn btn-ghost btn-icon" data-action="toggle-loader" aria-label="Close loader">
              ${ICONS.close}
            </button>
          </div>
          <div class="loader-grid">
            <label class="dropzone" id="file-dropzone" tabindex="0">
              <div class="dropzone-icon">${ICONS.upload}</div>
              <p class="dropzone-title">Drop <code>.evalvcr.json</code> or <code>report.json</code></p>
              <p class="dropzone-sub">Click to browse local files, or drop two cassettes for a drift pair — data never leaves your browser</p>
              <input id="file-picker" class="file-input-hidden" type="file" accept=".json,application/json" multiple />
            </label>
            <div>
              <label class="sr-only" for="json-paste-input">Paste evalvcr JSON payload</label>
              <textarea id="json-paste-input" class="mono-input" spellcheck="false" aria-label="Paste evalvcr JSON payload"></textarea>
              <div class="drawer-actions">
                <div class="btn-group">
                  <button type="button" class="btn btn-primary btn-xs" data-action="load-pasted">Inspect JSON</button>
                  <button type="button" class="btn btn-xs" data-action="format-pasted">Format</button>
                  <button type="button" class="btn btn-xs" data-action="clear-pasted">Clear</button>
                </div>
                <span class="section-hint">Active: ${escapeHtml(state.artifact.label)}</span>
              </div>
            </div>
          </div>
        </section>
      `
      : "";

    const errorBanner =
      state.validationErrors.length > 0
        ? `
        <div class="error-banner" role="alert">
          <div>
            <strong>Schema / JSON Validation Failed</strong>
            <ul>
              ${state.validationErrors.map((e) => `<li>${escapeHtml(e)}</li>`).join("")}
            </ul>
          </div>
          <button type="button" class="btn btn-xs" data-action="dismiss-error">Dismiss</button>
        </div>
      `
        : "";

    let tabBody = "";
    if (state.activeTab === "timeline") {
      tabBody = renderTimelineSection(state);
    } else if (state.activeTab === "diff") {
      tabBody = renderDiffSection(state);
    } else if (state.activeTab === "findings") {
      tabBody = renderFindingsSection(state);
    } else {
      tabBody = renderExportSection(state);
    }

    const waterfallScroll = root.querySelector<HTMLElement>(".waterfall-rows");
    const savedScrollTop = waterfallScroll?.scrollTop ?? 0;

    root.innerHTML = `
      <div class="drag-overlay" id="window-drag-overlay" aria-hidden="true">
        <div class="drag-overlay-card">
          <div class="dropzone-icon" style="margin:0 auto 10px">${ICONS.upload}</div>
          <h3 style="margin:0 0 4px">Drop evalvcr JSON to inspect</h3>
          <p class="section-hint" style="margin:0">Cassettes, evaluation reports, or drift pairs are parsed locally in your browser.</p>
        </div>
      </div>

      <div class="toast-region" role="status" aria-live="polite">
        <span class="toast-pill" id="toast-pill">${state.copyStatus ? `${ICONS.check} ${escapeHtml(state.copyStatus)}` : ""}</span>
      </div>

      <header class="topbar">
        <div class="topbar-left">
          <a class="brand-link" href="https://github.com/evalvcr/evalvcr" target="_blank" rel="noopener noreferrer">
            <span class="brand-logo">${ICONS.logo}</span>
            <span>evalvcr</span>
          </a>
          <span class="crumb-sep" aria-hidden="true">/</span>
          <h1 class="crumb-page">Playground</h1>
          <span class="privacy-pill" title="Strict Content-Security-Policy (connect-src 'none') ensures cassettes and reports never leave your browser.">
            ${ICONS.lock} Local Browser · No Uploads
          </span>
        </div>

        <div class="topbar-right">
          <button
            type="button"
            class="btn ${state.loaderOpen ? "" : "btn-primary"}"
            data-action="toggle-loader"
            aria-expanded="${state.loaderOpen ? "true" : "false"}"
          >
            ${ICONS.upload} ${state.loaderOpen ? "Hide Loader" : "Load JSON"}
          </button>
          <a class="nav-link" href="https://evalvcr.mintlify.site" target="_blank" rel="noopener noreferrer" aria-label="Documentation">
            ${ICONS.book} <span class="nav-link-label">Docs</span>
          </a>
          <a class="nav-link" href="https://github.com/evalvcr/evalvcr" target="_blank" rel="noopener noreferrer" aria-label="GitHub repository">
            ${ICONS.github} <span class="nav-link-label">GitHub</span>
          </a>
          <button type="button" class="btn btn-icon" data-action="toggle-theme" title="Toggle dark/light theme" aria-label="Toggle theme">
            ${state.theme === "dark" ? ICONS.sun : ICONS.moon}
          </button>
        </div>
      </header>

      <div class="workspace">
        <div class="scenario-bar" role="region" aria-label="Sample Scenarios">
          <div class="scenario-pills">
            <span class="scenario-label">Samples</span>
            ${samplePills}
            ${state.activeSampleId === "custom" ? `<span class="sample-pill active"><span class="dot dot-ok" aria-hidden="true"></span><span>${escapeHtml(state.artifact.label)}</span><span class="scenario-tag">custom</span></span>` : ""}
          </div>
          <div class="scenario-meta">
            <span class="section-hint">Drop any <code>.evalvcr.json</code> file anywhere</span>
          </div>
        </div>

        ${loaderDrawer}
        ${errorBanner}
        ${renderKpis(state.artifact, state)}

        <main class="workbench">
          <div class="tabs-header">
            <div class="tabs-list" role="tablist" aria-label="Inspector Views">
              <button
                type="button"
                role="tab"
                id="tab-timeline"
                aria-selected="${state.activeTab === "timeline" ? "true" : "false"}"
                class="tab-btn ${state.activeTab === "timeline" ? "active" : ""}"
                data-tab="timeline"
              >
                ${ICONS.layers} Waterfall <span class="tab-count">${timelineCount}</span>
              </button>
              <button
                type="button"
                role="tab"
                id="tab-diff"
                aria-selected="${state.activeTab === "diff" ? "true" : "false"}"
                class="tab-btn ${state.activeTab === "diff" ? "active" : ""}"
                data-tab="diff"
              >
                ${ICONS.diff} Drift &amp; Diffs <span class="tab-count">${diffCount}</span>
              </button>
              <button
                type="button"
                role="tab"
                id="tab-findings"
                aria-selected="${state.activeTab === "findings" ? "true" : "false"}"
                class="tab-btn ${state.activeTab === "findings" ? "active" : ""}"
                data-tab="findings"
              >
                ${ICONS.shield} Security <span class="tab-count">${findingsCount}</span>
              </button>
              <button
                type="button"
                role="tab"
                id="tab-export"
                aria-selected="${state.activeTab === "export" ? "true" : "false"}"
                class="tab-btn ${state.activeTab === "export" ? "active" : ""}"
                data-tab="export"
              >
                ${ICONS.share} PR &amp; Badge
              </button>
            </div>
            <div class="kbd-hint" aria-hidden="true">
              <span class="kbd">←</span><span class="kbd">→</span> views · <span class="kbd">↑</span><span class="kbd">↓</span> spans · <span class="kbd">/</span> filter · <span class="kbd">1</span>–<span class="kbd">4</span> views
            </div>
          </div>

          <div role="tabpanel" aria-labelledby="${state.activeTab === "diff" ? "tab-diff" : state.activeTab === "findings" ? "tab-findings" : state.activeTab === "export" ? "tab-export" : "tab-timeline"}">
            ${tabBody}
          </div>
        </main>

        <footer class="footer-bar">
          <span>evalvcr · MIT Open Source · Browser-isolated inspection (<code>connect-src 'none'</code>) · TypeScript &amp; Python v1 parity</span>
          <div class="footer-links">
            <a href="https://evalvcr.mintlify.site" target="_blank" rel="noopener noreferrer">Documentation</a>
            <a href="https://www.npmjs.com/package/evalvcr" target="_blank" rel="noopener noreferrer">npm</a>
            <a href="https://pypi.org/project/evalvcr/" target="_blank" rel="noopener noreferrer">PyPI</a>
            <a href="https://hub.docker.com/r/evalvcr/evalvcr" target="_blank" rel="noopener noreferrer">Docker</a>
            <a href="https://github.com/evalvcr/evalvcr" target="_blank" rel="noopener noreferrer">GitHub</a>
          </div>
        </footer>
      </div>
    `;

    const nextWaterfall = root.querySelector<HTMLElement>(".waterfall-rows");
    if (nextWaterfall) {
      nextWaterfall.scrollTop = savedScrollTop;
    }

    // Safe textarea hydration
    const pasteBox = root.querySelector<HTMLTextAreaElement>("#json-paste-input");
    if (pasteBox) {
      pasteBox.value = state.rawInput;
      pasteBox.addEventListener("input", () => {
        state.rawInput = pasteBox.value;
      });
    }

    const actualCassetteBox = root.querySelector<HTMLTextAreaElement>(
      "#actual-cassette-input"
    );
    if (actualCassetteBox) {
      actualCassetteBox.value = state.actualCassetteInput;
      actualCassetteBox.addEventListener("input", () => {
        state.actualCassetteInput = actualCassetteBox.value;
      });
    }

    const mdOutput = root.querySelector<HTMLTextAreaElement>("#pr-markdown-output");
    if (mdOutput) {
      mdOutput.value = generateMarkdownSummary(state.artifact, {
        ignoreResponse: state.ignoreResponseDiffs,
        customActualCassette: state.customActualCassette,
      });
    }

    // IME-safe span search input (preserves caret when re-rendering)
    const spanSearch = root.querySelector<HTMLInputElement>("#span-search-input");
    if (spanSearch) {
      const commitSearch = () => {
        const pos = spanSearch.selectionStart ?? spanSearch.value.length;
        state.spanQuery = spanSearch.value;
        render();
        const nextInput = root.querySelector<HTMLInputElement>("#span-search-input");
        if (nextInput) {
          nextInput.focus();
          nextInput.setSelectionRange(pos, pos);
        }
      };
      spanSearch.addEventListener("compositionstart", () => {
        isComposingSearch = true;
      });
      spanSearch.addEventListener("compositionend", () => {
        isComposingSearch = false;
        commitSearch();
      });
      spanSearch.addEventListener("input", () => {
        if (!isComposingSearch) {
          commitSearch();
        }
      });
    }

    // Live SVG badge label editor
    const badgeInput = root.querySelector<HTMLInputElement>("#badge-label-input");
    if (badgeInput) {
      badgeInput.addEventListener("input", () => {
        state.badgeLabel = badgeInput.value;
        const spec = buildBadgeSpecFromArtifact(
          state.artifact,
          state.badgeLabel,
          { ignoreResponse: state.ignoreResponseDiffs }
        );
        const svg = generateSvgBadge(spec);
        const img = root.querySelector<HTMLImageElement>(".badge-canvas img");
        if (img) {
          img.src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`;
          img.alt = `${spec.label}: ${spec.message}`;
        }
        const rawCode = root.querySelector<HTMLElement>("#svg-raw-output");
        if (rawCode) {
          rawCode.textContent = svg;
        }
      });
    }

    // Sample scenario switcher
    root.querySelectorAll<HTMLButtonElement>("[data-sample-id]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const id = btn.dataset.sampleId as SampleId;
        const loaded = artifactFromPreset(id);
        state.activeSampleId = id;
        state.artifact = loaded.artifact;
        state.rawInput = loaded.rawInput;
        state.validationErrors = [];
        state.customActualCassette = null;
        state.actualCassetteInput = "";
        state.companionFindings = loaded.companionFindings;
        state.findingFilter = "all";
        state.spanFilter = "all";
        state.spanQuery = "";
        state.selectedEntryId = pickDefaultEntry(loaded.artifact);
        if (id === "drift-pair") {
          state.findingFilter = "all";
          state.spanFilter = "all";
          state.spanQuery = "";
          state.loaderOpen = false;
          state.activeTab = "diff";
        } else {
          state.activeTab = "timeline";
        }
        render();
      });
    });

    // Inspector tab switching
    root.querySelectorAll<HTMLButtonElement>("[data-tab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.activeTab = normalizeTab(btn.dataset.tab ?? null);
        render();
      });
    });

    // Waterfall row selection
    root.querySelectorAll<HTMLButtonElement>("[data-entry-id]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.selectedEntryId = btn.dataset.entryId ?? null;
        render();
      });
    });

    // Waterfall kind filters
    root.querySelectorAll<HTMLButtonElement>("[data-span-filter]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.spanFilter = btn.dataset.spanFilter as SpanFilter;
        render();
      });
    });

    // Finding severity filters
    root
      .querySelectorAll<HTMLButtonElement>("[data-finding-filter]")
      .forEach((btn) => {
        btn.addEventListener("click", () => {
          state.findingFilter = btn.dataset.findingFilter as
            | "all"
            | FindingSeverity;
          render();
        });
      });

    // Local file dropzone inside drawer
    const dropzone = root.querySelector<HTMLElement>("#file-dropzone");
    const filePicker = root.querySelector<HTMLInputElement>("#file-picker");
    if (dropzone && filePicker) {
      dropzone.addEventListener("click", () => filePicker.click());
      dropzone.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          filePicker.click();
        }
      });
      dropzone.addEventListener("dragover", (e) => {
        e.preventDefault();
        dropzone.classList.add("dragover");
      });
      dropzone.addEventListener("dragleave", () => {
        dropzone.classList.remove("dragover");
      });
      dropzone.addEventListener("drop", (e) => {
        e.preventDefault();
        e.stopPropagation();
        dragDepth = 0;
        toggleDragOverlay(false);
        dropzone.classList.remove("dragover");
        const files = e.dataTransfer?.files;
        if (files && files.length > 0) {
          readFiles(files);
        }
      });
      filePicker.addEventListener("change", () => {
        const files = filePicker.files;
        if (files && files.length > 0) {
          readFiles(files);
          filePicker.value = "";
        }
      });
    }

    // Action buttons
    root.querySelectorAll<HTMLButtonElement>("[data-action]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const action = btn.dataset.action;
        if (action === "toggle-theme") {
          state.theme = state.theme === "dark" ? "light" : "dark";
          render();
        } else if (action === "toggle-loader") {
          state.loaderOpen = !state.loaderOpen;
          render();
        } else if (action === "load-pasted") {
          loadJsonText(state.rawInput, "Pasted JSON");
        } else if (action === "format-pasted") {
          try {
            const parsed = JSON.parse(state.rawInput);
            state.rawInput = JSON.stringify(parsed, null, 2);
            state.validationErrors = [];
          } catch (err) {
            state.validationErrors = [
              `Cannot format invalid JSON: ${err instanceof Error ? err.message : "Syntax error"}`,
            ];
          }
          render();
        } else if (action === "clear-pasted") {
          state.rawInput = "";
          state.validationErrors = [];
          render();
        } else if (action === "dismiss-error") {
          state.validationErrors = [];
          render();
        } else if (action === "clear-span-query") {
          state.spanQuery = "";
          render();
        } else if (action === "swap-drift") {
          if (state.artifact.kind === "drift-pair") {
            const expected = state.artifact.actual;
            const actual = state.artifact.expected;
            state.artifact = {
              ...state.artifact,
              expected,
              actual,
              name: `${expected.name} vs ${actual.name}`,
            };
            render();
          } else if (state.artifact.kind === "cassette" && state.customActualCassette) {
            const baseline = state.customActualCassette;
            const previousLabel = state.artifact.label;
            state.customActualCassette = state.artifact.cassette;
            state.artifact = {
              kind: "cassette",
              cassette: baseline,
              label: previousLabel,
            };
            state.activeSampleId = "custom";
            render();
          }
        } else if (action === "toggle-ignore-response") {
          state.ignoreResponseDiffs = !state.ignoreResponseDiffs;
          render();
        } else if (action === "compare-cassette") {
          try {
            const parsed = JSON.parse(state.actualCassetteInput);
            const validated = validateCassetteV1(parsed);
            if (!validated.valid) {
              state.validationErrors = validated.errors.map(
                (err) => `Actual Cassette: ${err}`
              );
            } else {
              state.validationErrors = [];
              state.customActualCassette = validated.data;
            }
          } catch (err) {
            state.validationErrors = [
              `Actual Cassette JSON error: ${err instanceof Error ? err.message : "Syntax error"}`,
            ];
          }
          render();
        } else if (action === "clear-compare") {
          state.actualCassetteInput = "";
          state.customActualCassette = null;
          state.validationErrors = [];
          render();
        } else if (action === "copy-span-json") {
          const visible = filterEntries(
            getTimelineSummary(state.artifact).entries,
            state.spanFilter,
            state.spanQuery
          );
          const sel = resolveSelectedEntry(visible, state.selectedEntryId);
          if (sel) {
            void copyText(formatJson(sel.detail), "Span JSON");
          }
        } else if (action === "copy-markdown") {
          void copyText(
            generateMarkdownSummary(state.artifact, {
              ignoreResponse: state.ignoreResponseDiffs,
              customActualCassette: state.customActualCassette,
            }),
            "Markdown"
          );
        } else if (action === "copy-svg") {
            const svg = generateSvgBadge(
              buildBadgeSpecFromArtifact(state.artifact, state.badgeLabel, {
                ignoreResponse: state.ignoreResponseDiffs,
              })
            );
          void copyText(svg, "SVG");
        } else if (action === "export-csv") {
          const visible = filterEntries(
            getTimelineSummary(state.artifact).entries,
            state.spanFilter,
            state.spanQuery
          );
          if (visible.length === 0) {
            setToast("No spans to export");
            return;
          }
          const csv = serializeTimelineCsv(visible);
          const filename = `evalvcr-${slugifyFilename(state.artifact.label)}-timeline.csv`;
          const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
          const url = URL.createObjectURL(blob);
          const link = document.createElement("a");
          link.href = url;
          link.download = filename;
          document.body.appendChild(link);
          link.click();
          document.body.removeChild(link);
          window.setTimeout(() => URL.revokeObjectURL(url), 1000);
          setToast(
            `Exported ${visible.length} ${visible.length === 1 ? "span" : "spans"} to ${filename}`
          );
        } else if (action === "download-svg") {
            const svg = generateSvgBadge(
              buildBadgeSpecFromArtifact(state.artifact, state.badgeLabel, {
                ignoreResponse: state.ignoreResponseDiffs,
              })
            );
          const blob = new Blob([svg], { type: "image/svg+xml;charset=utf-8" });
          const url = URL.createObjectURL(blob);
          const link = document.createElement("a");
          link.href = url;
          link.download = "evalvcr-badge.svg";
          document.body.appendChild(link);
          link.click();
          document.body.removeChild(link);
          window.setTimeout(() => URL.revokeObjectURL(url), 1000);
          setToast("Downloaded evalvcr-badge.svg");
        }
      });
    });
  };

  render();
}
