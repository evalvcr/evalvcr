// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/src/diagnostics-ui.ts
// language: TypeScript | runtime: Browser SPA (ES2022) | Playground v2 UI renderers for normalizers, miss diff, MCP schema & policy

import {
  buildChaosRulesFromControls,
  renderChaosPySnippet,
  renderChaosTsSnippet,
  simulateChaosReplay,
  type ChaosPresetControls,
} from "./chaos";
import { doctorCassetteInBrowser } from "./doctor";
import { escapeHtml, highlightJson, highlightRedactedText } from "./highlight";
import {
  computeNormalizedCassetteDrift,
  DEFAULT_VOLATILE_KEYS,
  describeActiveNormalizers,
  hasActiveNormalizers,
  type ClosestCandidateMatch,
  type NormalizerSandboxConfig,
  type NormalizedCassetteDriftReport,
} from "./normalizers";
import {
  evaluatePolicySuite,
  formatPerToolMaxSpec,
  generateScorerCodeSnippet,
  inspectArtifactSchema,
  inspectDraft202012Schema,
  type PolicyScorerConfig,
  type SchemaInspectionReport,
} from "./policy";
import type { CassetteInteractionV1, CassetteV1, LoadedArtifact } from "./types";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function getHeaderCI(
  headers: Record<string, string> | undefined,
  target: string
): string | undefined {
  if (!headers) return undefined;
  const lower = target.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) return v;
  }
  return undefined;
}

export function renderMcpSessionToolsPanel(
  interaction: CassetteInteractionV1
): string {
  if (interaction.kind !== "mcp.http" && interaction.kind !== "mcp.stdio") {
    return "";
  }
  const reqSession = getHeaderCI(interaction.request.headers, "Mcp-Session-Id");
  const respSession = getHeaderCI(interaction.response.headers, "Mcp-Session-Id");
  const lastEventId = getHeaderCI(interaction.request.headers, "Last-Event-ID");
  const method = interaction.request.mcp?.method ?? "";
  const transport = interaction.request.mcp?.transport ?? "stdio";
  const status = interaction.response.status;
  const mcpErr = interaction.response.mcp?.error;

  const resultObj = isRecord(interaction.response.mcp?.result)
    ? interaction.response.mcp.result
    : null;
  const toolsList =
    method === "tools/list" && Array.isArray(resultObj?.tools)
      ? resultObj.tools.filter((t): t is Record<string, unknown> =>
          isRecord(t) && typeof t.name === "string"
        )
      : [];

  const hasSessionMeta = Boolean(
    reqSession || respSession || lastEventId || transport === "streamable-http"
  );
  if (!hasSessionMeta && toolsList.length === 0) {
    return "";
  }

  const metaItems: string[] = [
    `<span><strong>transport</strong> <code>${escapeHtml(transport)}</code></span>`,
  ];
  if (method) {
    metaItems.push(`<span><strong>rpc</strong> <code>${escapeHtml(method)}</code></span>`);
  }
  if (reqSession || respSession) {
    const label =
      reqSession && respSession && reqSession !== respSession
        ? `${reqSession} -> ${respSession}`
        : (respSession ?? reqSession ?? "");
    metaItems.push(
      `<span><strong>Mcp-Session-Id</strong> <code>${escapeHtml(label)}</code></span>`
    );
  }
  if (lastEventId) {
    metaItems.push(
      `<span><strong>Last-Event-ID</strong> <code>${escapeHtml(lastEventId)}</code></span>`
    );
  }
  if (typeof status === "number") {
    const tone = status >= 400 ? "status-err" : "status-ok";
    metaItems.push(
      `<span class="status-badge ${tone}">HTTP ${status}${mcpErr ? ` · ${escapeHtml(mcpErr.message)}` : ""}</span>`
    );
  }

  const toolsTable =
    toolsList.length > 0
      ? `
      <div class="mcp-tools-schema">
        <div class="section-hint" style="margin:8px 0 6px">tools/list Schema View (${toolsList.length} tool(s))</div>
        <div class="table-scroll">
          <table class="diff-table compact-table">
            <thead>
              <tr>
                <th style="width:24%">Tool</th>
                <th style="width:36%">Description</th>
                <th style="width:40%">inputSchema Parameters</th>
              </tr>
            </thead>
            <tbody>
              ${toolsList
                .map((tool) => {
                  const schema = isRecord(tool.inputSchema) ? tool.inputSchema : null;
                  const props =
                    schema && isRecord(schema.properties) ? schema.properties : null;
                  const reqSet = new Set(
                    schema && Array.isArray(schema.required)
                      ? schema.required.filter((r): r is string => typeof r === "string")
                      : []
                  );
                  const paramSummary = props
                    ? Object.entries(props)
                        .map(([pName, pDef]) => {
                          const pType =
                            isRecord(pDef) && typeof pDef.type === "string"
                              ? pDef.type
                              : "any";
                          const reqMark = reqSet.has(pName) ? "*" : "?";
                          return `${pName}${reqMark}: ${pType}`;
                        })
                        .join(", ")
                    : "none";
                  return `
                  <tr>
                    <td><code>${escapeHtml(tool.name)}</code></td>
                    <td>${escapeHtml(typeof tool.description === "string" ? tool.description : "-")}</td>
                    <td><code>${escapeHtml(paramSummary)}</code></td>
                  </tr>
                `;
                })
                .join("")}
            </tbody>
          </table>
        </div>
      </div>
    `
      : "";

  return `
    <div class="diag-subpanel mcp-session-panel">
      <div class="diag-subpanel-head">
        <span class="status-badge status-info">MCP ${escapeHtml(transport)}</span>
        <span class="section-hint">Session &amp; Protocol Metadata</span>
      </div>
      <div class="diag-kv-strip">${metaItems.join("")}</div>
      ${toolsTable}
    </div>
  `;
}

export function renderAgentHandoffPanel(
  interaction: CassetteInteractionV1
): string {
  if (interaction.kind !== "agent.turn") {
    return "";
  }
  const reqBody = isRecord(interaction.request.body) ? interaction.request.body : null;
  const respBody = isRecord(interaction.response.body) ? interaction.response.body : null;
  const handoffFrom =
    typeof reqBody?.handoffFrom === "string" ? reqBody.handoffFrom : null;
  const handoffTo =
    typeof respBody?.handoffTo === "string" ? respBody.handoffTo : null;
  const decision =
    typeof respBody?.decision === "string" ? respBody.decision : null;
  const toolCalls = Array.isArray(respBody?.tool_calls)
    ? respBody.tool_calls
    : Array.isArray(respBody?.toolCalls)
      ? respBody.toolCalls
      : [];

  const chainParts: string[] = [];
  if (handoffFrom) chainParts.push(handoffFrom);
  chainParts.push(interaction.request.target);
  if (handoffTo) chainParts.push(handoffTo);

  const callsHtml =
    toolCalls.length > 0
      ? `<div class="diag-kv-strip" style="margin-top:6px">
          ${toolCalls
            .map((tc) => {
              const name =
                isRecord(tc) && typeof tc.name === "string" ? tc.name : "tool";
              return `<span class="policy-tool-chip">${escapeHtml(name)}</span>`;
            })
            .join("")}
        </div>`
      : "";

  return `
    <div class="diag-subpanel handoff-panel">
      <div class="diag-subpanel-head">
        <span class="status-badge status-ok">AGENT TURN</span>
        <span class="mono">${escapeHtml(chainParts.join(" -> "))}</span>
      </div>
      ${decision ? `<div class="section-hint" style="margin-top:4px">Decision: <strong>${escapeHtml(decision)}</strong></div>` : ""}
      ${callsHtml}
    </div>
  `;
}

export interface PolicyInputDrafts {
  forbiddenTools: string;
  allowedTools: string;
  expectedOrder: string;
  perToolMax: string;
  maxCalls: string;
  minCalls: string;
}

export function policyDraftsFromConfig(config: PolicyScorerConfig): PolicyInputDrafts {
  return {
    forbiddenTools: config.forbiddenTools.join(", "),
    allowedTools: config.allowedTools.join(", "),
    expectedOrder: config.expectedOrder.join(", "),
    perToolMax: formatPerToolMaxSpec(config.perToolMax),
    maxCalls: config.maxCalls !== null ? String(config.maxCalls) : "",
    minCalls: String(config.minCalls),
  };
}

export function renderNormalizerSandboxPanel(
  config: NormalizerSandboxConfig,
  report: NormalizedCassetteDriftReport,
  options: {
    showProbeAction?: boolean;
    hasProbeActive?: boolean;
    extraKeysDraft?: string;
  } = {}
): string {
  const active = hasActiveNormalizers(config);
  const impactBadge = !active
    ? `<span class="status-badge status-info">Strict raw mode (0 normalizers active)</span>`
    : report.rawHasDrift && !report.hasDrift
      ? `<span class="status-badge status-ok">All volatile drift resolved · ${report.resolvedDiffsCount} field(s) normalized</span>`
      : report.resolvedDiffsCount > 0
        ? `<span class="status-badge status-ok">${report.resolvedDiffsCount} volatile field(s) normalized · ${report.normalizedTotalDiffs} semantic diff(s) left</span>`
        : `<span class="status-badge status-warn">Active (${report.activeNormalizerNames.length}) · 0 volatile diffs matched</span>`;

  const probeBtn = options.showProbeAction
    ? options.hasProbeActive
      ? `<button type="button" class="btn btn-xs" data-action="clear-compare">Clear Probe</button>`
      : `<button type="button" class="btn btn-primary btn-xs" data-action="simulate-volatile-probe">Simulate Volatile Replay Drift</button>`
    : "";

  const extraKeysVal = options.extraKeysDraft ?? config.extraKeys.join(", ");

  return `
    <section class="diag-panel normalizer-sandbox" aria-label="Volatile-Field Normalizer Sandbox">
      <div class="diag-panel-head">
        <div>
          <h3 class="section-title">Volatile-Field Normalizer Sandbox</h3>
          <div class="section-hint">Toggle shape-preserving request normalizers to recompute JCS SHA-256 fingerprints and closest-candidate miss diffs live offline.</div>
        </div>
        <div class="btn-group">
          ${probeBtn}
          <button type="button" class="btn btn-xs" data-action="norm-enable-all">Enable All</button>
          <button type="button" class="btn btn-xs" data-action="norm-reset">Reset</button>
          <button type="button" class="btn btn-xs" data-action="copy-normalizer-config">Copy TS Config</button>
        </div>
      </div>

      <div class="normalizer-toggles" role="group" aria-label="Volatile normalizer switches">
        <label class="toggle-chip ${config.uuid ? "is-on" : ""}">
          <input type="checkbox" data-norm-toggle="uuid" ${config.uuid ? "checked" : ""} />
          <span><code>uuidNormalizer</code></span>
          <span class="toggle-hint">&lt;uuid&gt;</span>
        </label>
        <label class="toggle-chip ${config.iso8601 ? "is-on" : ""}">
          <input type="checkbox" data-norm-toggle="iso8601" ${config.iso8601 ? "checked" : ""} />
          <span><code>iso8601Normalizer</code></span>
          <span class="toggle-hint">&lt;iso8601&gt;</span>
        </label>
        <label class="toggle-chip ${config.unixTimestamp ? "is-on" : ""}">
          <input type="checkbox" data-norm-toggle="unixTimestamp" ${config.unixTimestamp ? "checked" : ""} />
          <span><code>unixTimestampNormalizer</code></span>
          <span class="toggle-hint">&lt;unix-s/ms&gt;</span>
        </label>
        <label class="toggle-chip ${config.volatileFieldsPreset ? "is-on" : ""}">
          <input type="checkbox" data-norm-toggle="volatileFieldsPreset" ${config.volatileFieldsPreset ? "checked" : ""} />
          <span><code>volatileFieldsPreset</code></span>
          <span class="toggle-hint">${escapeHtml(DEFAULT_VOLATILE_KEYS.join(", "))}</span>
        </label>
        <label class="toggle-chip ${config.inline ? "is-on" : ""}">
          <input type="checkbox" data-norm-toggle="inline" ${config.inline ? "checked" : ""} />
          <span><code>inline: true</code></span>
          <span class="toggle-hint">substrings</span>
        </label>
      </div>

      <div class="normalizer-extra-row">
        <label class="section-hint" for="norm-extra-keys-input">Preset extraKeys (comma-separated):</label>
        <input
          id="norm-extra-keys-input"
          class="inline-mono-input"
          type="text"
          placeholder="traceId, correlation_id, nonce"
          value="${escapeHtml(extraKeysVal)}"
        />
      </div>

      <div class="impact-strip" data-norm-impact>
        <div class="impact-metrics">
          <span><strong>Before:</strong> ${report.rawDriftedCount} drifted · ${report.rawTotalDiffs} diff(s)</span>
          <span aria-hidden="true">-&gt;</span>
          <span><strong>After:</strong> ${report.driftedCount} drifted · ${report.normalizedTotalDiffs} diff(s)</span>
          ${report.normalizedMatchedCount > 0 ? `<span class="ledger-ok"><strong>+${report.normalizedMatchedCount}</strong> interaction(s) matched</span>` : ""}
        </div>
        ${impactBadge}
      </div>
    </section>
  `;
}

function renderClosestCandidateBox(
  candidate: ClosestCandidateMatch,
  activeNormalizers: boolean
): string {
  const verdict = candidate.normalizedMatch
    ? `<span class="status-badge status-ok">MATCH AFTER NORMALIZATION</span>`
    : `<span class="status-badge status-warn">CLOSEST CANDIDATE index=${candidate.candidateIndex} (seq #${candidate.candidateSeq})</span>`;

  const resolvedRows = candidate.resolvedPaths
    .map(
      (item) => `
      <tr class="diff-row-resolved">
        <td><code>${escapeHtml(item.path)}</code> <span class="status-badge status-ok">normalized</span></td>
        <td class="cell-expected"><code>${highlightJson(item.rawExpected)}</code></td>
        <td class="cell-actual"><code>${highlightJson(item.rawActual)}</code></td>
        <td class="cell-normalized"><code>${highlightJson(item.normalizedValue)}</code></td>
      </tr>
    `
    )
    .join("");

  const remainingRows = candidate.normalizedDiffs
    .map(
      (d) => `
      <tr>
        <td><code>${escapeHtml(d.path)}</code> <span class="status-badge status-err">drift</span></td>
        <td class="cell-expected"><span class="diff-sign diff-sign-del" aria-hidden="true">-</span><code>${highlightJson(d.expected)}</code></td>
        <td class="cell-actual"><span class="diff-sign diff-sign-add" aria-hidden="true">+</span><code>${highlightJson(d.actual)}</code></td>
        <td class="cell-normalized"><span class="section-hint">${activeNormalizers ? "unresolved" : "strict"}</span></td>
      </tr>
    `
    )
    .join("");

  const missLine = `Cassette miss [closest candidate index=${candidate.candidateIndex}] ${candidate.candidateKind} (${candidate.candidateProvider}) target "${candidate.candidateTarget}"`;

  return `
    <div class="miss-candidate-box" data-closest-candidate="${candidate.candidateIndex}">
      <div class="miss-candidate-head">
        <div>
          <strong>Closest-Candidate Miss Inspector</strong>
          <span class="section-hint"> · rank: provider ${candidate.providerMatch ? "match" : "miss"} · target ${candidate.targetMatch ? "match" : "miss"} · leaf overlap ${candidate.exactMatches}/${candidate.keyMatches}</span>
        </div>
        ${verdict}
      </div>
      <div class="miss-summary-line mono">${highlightRedactedText(missLine)}</div>
      ${
        resolvedRows || remainingRows
          ? `
        <div class="table-scroll">
          <table class="diff-table">
            <thead>
              <tr>
                <th style="width:24%">Scrubbed Field Path</th>
                <th style="width:28%">Expected (Baseline)</th>
                <th style="width:28%">Actual (Replay)</th>
                <th style="width:20%">Normalizer Impact</th>
              </tr>
            </thead>
            <tbody>
              ${resolvedRows}
              ${remainingRows}
            </tbody>
          </table>
        </div>
      `
          : ""
      }
    </div>
  `;
}

export function renderNormalizedDriftRows(
  expected: CassetteV1,
  actual: CassetteV1,
  title: string,
  ignoreResponse: boolean,
  normalizerConfig: NormalizerSandboxConfig,
  options: {
    showProbeAction?: boolean;
    hasProbeActive?: boolean;
    extraKeysDraft?: string;
  } = {}
): string {
  const report = computeNormalizedCassetteDrift(expected, actual, {
    ignoreResponse,
    normalizers: normalizerConfig,
  });
  const activeNorm = hasActiveNormalizers(normalizerConfig);
  const statusPill = report.hasDrift
    ? `<span class="status-badge status-err">DRIFT DETECTED · ${report.driftedCount} drifted · ${report.missingCount} missing · ${report.extraCount} extra</span>`
    : report.normalizedMatchedCount > 0
      ? `<span class="status-badge status-ok">MATCHED (NORMALIZED) · ${report.matchedCount} interactions</span>`
      : `<span class="status-badge status-ok">STRICT MATCH · ${report.matchedCount} interactions</span>`;

  const cards = report.entries
    .map((entry) => {
      const badgeClass =
        entry.status === "match"
          ? "status-ok"
          : entry.status === "drifted"
            ? "status-err"
            : "status-warn";
      const badgeText = entry.resolvedByNormalizer
        ? "match (normalized)"
        : entry.status;

      const resolvedTable =
        entry.resolvedDiffs.length > 0 && entry.status === "match"
          ? `
          <div class="table-scroll">
            <table class="diff-table">
              <thead>
                <tr>
                  <th style="width:26%">Volatile Field Path</th>
                  <th style="width:26%">Expected (Raw)</th>
                  <th style="width:26%">Actual (Raw)</th>
                  <th style="width:22%">Normalized Value</th>
                </tr>
              </thead>
              <tbody>
                ${entry.resolvedDiffs
                  .map(
                    (d) => `
                  <tr class="diff-row-resolved">
                    <td><code>${escapeHtml(d.path)}</code> <span class="status-badge status-ok">resolved</span></td>
                    <td class="cell-expected"><code>${highlightJson(d.rawExpected)}</code></td>
                    <td class="cell-actual"><code>${highlightJson(d.rawActual)}</code></td>
                    <td class="cell-normalized"><code>${highlightJson(d.normalizedValue)}</code></td>
                  </tr>
                `
                  )
                  .join("")}
              </tbody>
            </table>
          </div>
        `
          : "";

      const diffsTable =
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
                    <td class="cell-expected"><span class="diff-sign diff-sign-del" aria-hidden="true">-</span><code>${highlightJson(d.expected)}</code></td>
                    <td class="cell-actual"><span class="diff-sign diff-sign-add" aria-hidden="true">+</span><code>${highlightJson(d.actual)}</code></td>
                  </tr>
                `
                  )
                  .join("")}
              </tbody>
            </table>
          </div>
        `
          : "";

      const fpExp = entry.normalizedExpectedFingerprint ?? entry.expectedFingerprint;
      const fpAct = entry.normalizedActualFingerprint ?? entry.actualFingerprint;
      const fpStrip =
        fpExp && fpAct && fpExp === fpAct
          ? `<div class="diff-body"><button type="button" class="fp-chip" data-action="copy-fp-chip" data-fp="${escapeHtml(fpExp)}">SHA-256${activeNorm ? " (normalized)" : ""} ${escapeHtml(fpExp)}</button></div>`
          : fpExp || fpAct
            ? `<div class="diff-body fp-pair">
                <button type="button" class="fp-chip" data-action="copy-fp-chip" data-fp="${escapeHtml(fpExp ?? "")}">expected ${escapeHtml(fpExp ?? "n/a")}</button>
                <button type="button" class="fp-chip" data-action="copy-fp-chip" data-fp="${escapeHtml(fpAct ?? "")}">actual ${escapeHtml(fpAct ?? "n/a")}</button>
              </div>`
            : "";

      const candidateHtml =
        entry.closestCandidate && (entry.rawStatus === "drifted" || entry.status === "extra")
          ? renderClosestCandidateBox(entry.closestCandidate, activeNorm)
          : "";

      const bodyHtml =
        entry.closestCandidate && entry.status === "drifted"
          ? `${candidateHtml}${diffsTable && entry.diffs.some((d) => d.path.startsWith("response.")) ? `<div class="diff-subhead">Response Diffs (Scrubbed)</div>${diffsTable}` : ""}${fpStrip}`
          : `${resolvedTable}${diffsTable}${candidateHtml}${fpStrip}`;

      return `
        <div class="diff-card ${entry.resolvedByNormalizer ? "diff-card-normalized" : ""}">
          <div class="diff-header">
            <div>
              <strong class="mono">seq #${entry.seq}</strong>
              <span class="section-hint"> · ${escapeHtml(entry.actualKind ?? entry.expectedKind ?? "")} · <code>${escapeHtml(entry.actualTarget ?? entry.expectedTarget ?? "")}</code></span>
            </div>
            <span class="status-badge ${badgeClass}">${escapeHtml(badgeText)}</span>
          </div>
          ${bodyHtml}
        </div>
      `;
    })
    .join("");

  const sandboxHtml = renderNormalizerSandboxPanel(
    normalizerConfig,
    report,
    options
  );

  return `
    ${sandboxHtml}
    <div class="section-head">
      <div>
        <h3 class="section-title">${escapeHtml(title)}</h3>
        <div class="section-hint">Canonical JCS SHA-256 comparison · expected (${escapeHtml(expected.runtime.language)}) vs actual (${escapeHtml(actual.runtime.language)})${activeNorm ? ` · ${report.activeNormalizerNames.length} normalizer(s) active` : ""}</div>
      </div>
      ${statusPill}
    </div>
    ${cards}
  `;
}

export function renderNormalizerTsCode(config: NormalizerSandboxConfig): string {
  const active = describeActiveNormalizers(config);
  if (active.length === 0) {
    return "// Enable at least one volatile normalizer toggle to generate VCREngine config.";
  }
  const importNames = new Set<string>(["VCREngine"]);
  if (config.uuid) importNames.add("uuidNormalizer");
  if (config.iso8601) importNames.add("iso8601Normalizer");
  if (config.unixTimestamp) importNames.add("unixTimestampNormalizer");
  if (config.volatileFieldsPreset) importNames.add("volatileFieldsPreset");

  return [
    `import { ${Array.from(importNames).join(", ")} } from "evalvcr";`,
    "",
    "const vcr = new VCREngine({",
    '  name: "my-agent-trace",',
    '  mode: "strict",',
    "  requestNormalizers: [",
    ...active.map((call) => `    ${call},`),
    "  ],",
    "});",
  ].join("\n");
}

function renderSchemaReportCard(
  report: SchemaInspectionReport,
  heading: string
): string {
  const allIssues = [...report.runtimeIssues, ...report.typedIssues];
  const rows = report.checks
    .map(
      (check) => `
      <tr>
        <td>${escapeHtml(check.label)}</td>
        <td><code>${escapeHtml(check.boundary)}</code></td>
        <td><span class="status-badge ${check.passed ? "status-ok" : "status-err"}">${check.passed ? "pass" : "fail"}</span></td>
        <td class="section-hint">${escapeHtml(check.detail)}</td>
      </tr>
    `
    )
    .join("");

  const issuesHtml =
    allIssues.length > 0
      ? `
      <div class="schema-issues">
        <div class="section-hint" style="margin:10px 0 6px">${allIssues.length} schema violation(s)</div>
        <ul class="schema-issue-list">
          ${allIssues
            .map(
              (issue) => `
            <li>
              <span class="status-badge status-err">${escapeHtml(issue.boundary)}</span>
              <code>${escapeHtml(issue.pointer)}</code>
              <span class="section-hint">[${escapeHtml(issue.keyword)}]</span>
              <span>${escapeHtml(issue.message)}</span>
            </li>
          `
            )
            .join("")}
        </ul>
      </div>
    `
      : "";

  return `
    <div class="diag-panel" data-schema-report="${escapeHtml(report.schemaId)}">
      <div class="diag-panel-head">
        <div>
          <h3 class="section-title">${escapeHtml(heading)}</h3>
          <div class="section-hint"><code>${escapeHtml(report.schemaId)}</code> · Draft 2020-12 (<code>${escapeHtml(report.metaSchema)}</code>) · ref <code>${escapeHtml(report.typedDefRef)}</code></div>
        </div>
        <div class="btn-group">
          <span class="status-badge ${report.runtimeValid ? "status-ok" : "status-err"}">Runtime (#): ${report.runtimeValid ? "PASS" : "FAIL"}</span>
          <span class="status-badge ${report.typedValid ? "status-ok" : "status-err"}">Typed (${escapeHtml(report.typedDefRef)}): ${report.typedValid ? "PASS" : "FAIL"}</span>
        </div>
      </div>

      <div class="table-scroll">
        <table class="diff-table compact-table">
          <thead>
            <tr>
              <th style="width:42%">Structural Rule</th>
              <th style="width:12%">Boundary</th>
              <th style="width:12%">Status</th>
              <th style="width:34%">Verification Detail</th>
            </tr>
          </thead>
          <tbody>
            ${rows}
          </tbody>
        </table>
      </div>
      ${issuesHtml}
    </div>
  `;
}

export function renderChaosSimulatorPanel(params: {
  artifact: LoadedArtifact;
  chaosControls: ChaosPresetControls;
}): string {
  const { artifact, chaosControls } = params;
  const cassette =
    artifact.kind === "cassette"
      ? artifact.cassette
      : artifact.kind === "drift-pair"
        ? artifact.actual
        : null;
  if (!cassette) {
    return "";
  }
  const rules = buildChaosRulesFromControls(chaosControls);
  const sim = simulateChaosReplay(cassette, rules, chaosControls.seed);
  const tsSnippet = renderChaosTsSnippet(rules, chaosControls.seed);
  const pySnippet = renderChaosPySnippet(rules, chaosControls.seed);
  const probDraft =
    chaosControls.probability !== undefined ? String(chaosControls.probability) : "";

  const rowsHtml =
    sim.outcomes.length === 0
      ? `<tr><td colspan="5" class="section-hint">No interactions in cassette.</td></tr>`
      : sim.outcomes
          .map(
            (o) => `
          <tr class="${o.injected ? "chaos-row-injected" : ""}">
            <td class="mono">#${o.seq}</td>
            <td><code>${escapeHtml(o.kind)}</code></td>
            <td><code>${escapeHtml(o.provider)}</code></td>
            <td><span class="status-badge ${o.injected ? "status-err" : "status-ok"}">${o.injected ? escapeHtml(o.event?.ruleId ?? "injected") : "pass"}</span></td>
            <td>${escapeHtml(o.detail)}</td>
          </tr>
        `
          )
          .join("");

  return `
    <section class="diag-panel" aria-label="Deterministic Chaos Fault-Injection Simulator">
      <div class="diag-panel-head">
        <div>
          <h3 class="section-title">Chaos Fault-Injection Simulator</h3>
          <div class="section-hint">Simulate Mulberry32 PRNG faults (<code>429</code>, <code>503</code>, timeout, truncated SSE, MCP error, malformed JSON) offline with matching TS/Python rules.</div>
        </div>
        <div class="btn-group">
          <span class="status-badge ${sim.injectedCount > 0 ? "status-info" : "status-ok"}">${sim.injectedCount}/${sim.totalInteractions} injected</span>
          <button type="button" class="btn btn-xs" data-action="copy-chaos-ts">Copy TS</button>
          <button type="button" class="btn btn-primary btn-xs" data-action="copy-chaos-py">Copy Python</button>
        </div>
      </div>

      <div class="chaos-presets-bar" role="group" aria-label="Chaos quick presets">
        <span class="section-hint">Quick presets:</span>
        <button type="button" class="btn btn-xs" data-chaos-preset="rate-limit-storm">Rate-Limit Storm</button>
        <button type="button" class="btn btn-xs" data-chaos-preset="flaky-sse-mcp">Flaky SSE + MCP</button>
        <button type="button" class="btn btn-xs" data-chaos-preset="full-chaos">Full Chaos</button>
        <button type="button" class="btn btn-xs" data-chaos-preset="clear-all">Clear All</button>
      </div>

      <div class="policy-controls-grid">
        <div class="policy-field">
          <label for="chaos-seed-input">Mulberry32 <code>seed</code> (int32)</label>
          <input id="chaos-seed-input" class="label-input" type="number" value="${chaosControls.seed}" />
        </div>
        <div class="policy-field">
          <label for="chaos-prob-input"><code>probability</code> (0..1, blank = occurrence: 1)</label>
          <input id="chaos-prob-input" class="label-input" type="number" min="0" max="1" step="0.05" placeholder="occurrence: 1" value="${escapeHtml(probDraft)}" />
        </div>
      </div>

      <div class="policy-flags-row">
        <label class="diff-ignore"><input type="checkbox" data-chaos-toggle="enableRateLimit429" ${chaosControls.enableRateLimit429 ? "checked" : ""} /> <code>HTTP 429</code></label>
        <label class="diff-ignore"><input type="checkbox" data-chaos-toggle="enableServiceUnavailable503" ${chaosControls.enableServiceUnavailable503 ? "checked" : ""} /> <code>HTTP 503</code></label>
        <label class="diff-ignore"><input type="checkbox" data-chaos-toggle="enableTimeout" ${chaosControls.enableTimeout ? "checked" : ""} /> <code>Timeout</code></label>
        <label class="diff-ignore"><input type="checkbox" data-chaos-toggle="enableTruncatedStream" ${chaosControls.enableTruncatedStream ? "checked" : ""} /> <code>Truncated SSE</code></label>
        <label class="diff-ignore"><input type="checkbox" data-chaos-toggle="enableMcpError" ${chaosControls.enableMcpError ? "checked" : ""} /> <code>MCP -32001</code></label>
        <label class="diff-ignore"><input type="checkbox" data-chaos-toggle="enableMalformedJson" ${chaosControls.enableMalformedJson ? "checked" : ""} /> <code>Malformed JSON</code></label>
      </div>

      <div class="table-scroll" style="margin-top:10px">
        <table class="diff-table compact-table">
          <thead>
            <tr>
              <th style="width:10%">Seq</th>
              <th style="width:14%">Kind</th>
              <th style="width:14%">Provider</th>
              <th style="width:20%">Outcome</th>
              <th style="width:42%">Fault Detail</th>
            </tr>
          </thead>
          <tbody>${rowsHtml}</tbody>
        </table>
      </div>

      <details class="stream-details" style="margin-top:10px">
        <summary>Generated <code>FaultEngine</code> TS &amp; Python snippets</summary>
        <pre class="code-block" style="margin-top:8px"><code>${escapeHtml(tsSnippet)}</code></pre>
        <pre class="code-block" style="margin-top:8px"><code>${escapeHtml(pySnippet)}</code></pre>
      </details>
    </section>
  `;
}

export function renderDoctorHygienePanel(artifact: LoadedArtifact): string {
  const doctor =
    artifact.kind === "doctor"
      ? artifact.doctor
      : artifact.kind === "cassette"
        ? doctorCassetteInBrowser(artifact.cassette, `${artifact.cassette.name}.evalvcr.json`)
        : artifact.kind === "drift-pair"
          ? doctorCassetteInBrowser(artifact.actual, `${artifact.actual.name}.evalvcr.json`)
          : null;
  if (!doctor) return "";

  const findingsHtml =
    doctor.findings.length === 0
      ? `<div class="empty-state">Clean cassette: 0 hygiene, fingerprint, or volatility findings.</div>`
      : doctor.findings
          .map(
            (f) => `
          <div class="policy-finding-card sev-border-${escapeHtml(f.severity)}">
            <div class="finding-top">
              <span class="status-badge sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
              <span class="finding-rule">${escapeHtml(f.ruleId)}</span>
              ${f.path ? `<code>${escapeHtml(f.path)}</code>` : ""}
              ${
                f.interactionSeq !== undefined &&
                typeof f.interactionSeq === "number" &&
                Number.isSafeInteger(f.interactionSeq) &&
                f.interactionSeq >= 0
                  ? `<button type="button" class="btn btn-xs" data-action="jump-seq" data-seq="${escapeHtml(String(f.interactionSeq))}">Jump to seq #${escapeHtml(String(f.interactionSeq))}</button>`
                  : ""
              }
            </div>
            <p class="finding-msg">${escapeHtml(f.message)}</p>
            <div class="remediation-box"><strong>Remediation:</strong> ${escapeHtml(f.remediation)}</div>
          </div>
        `
          )
          .join("");

  const doctorBadgeClass =
    doctor.findings.length === 0
      ? "status-ok"
      : doctor.counts.error > 0
        ? "status-err"
        : "status-warn";
  const doctorBadgeText =
    doctor.findings.length === 0
      ? "clean"
      : doctor.counts.error > 0
        ? `${doctor.counts.error}E · ${doctor.counts.warning}W · ${doctor.counts.info}I`
        : `${doctor.counts.warning}W · ${doctor.counts.info}I`;

  const doctorSummaryStrip =
    doctor.findings.length > 0
      ? `
        <div class="doctor-summary-strip" aria-label="Doctor finding counts">
          <span class="doctor-chip ${doctor.counts.error > 0 ? "is-err" : ""}"><strong>${doctor.counts.error}</strong> errors</span>
          <span class="doctor-chip ${doctor.counts.warning > 0 ? "is-warn" : ""}"><strong>${doctor.counts.warning}</strong> warnings</span>
          <span class="doctor-chip"><strong>${doctor.counts.info}</strong> info</span>
        </div>
      `
      : "";

  return `
    <section class="diag-panel" aria-label="Cassette Doctor Hygiene Linter">
      <div class="diag-panel-head">
        <div>
          <h3 class="section-title">Cassette Doctor Hygiene Linter</h3>
          <div class="section-hint">Detects unnormalized UUID/ISO/Unix fields, unscrubbed secrets, fingerprint mismatches, non-monotonic sequences, and duplicate fingerprints.</div>
        </div>
        <div class="btn-group">
          <span class="status-badge ${doctorBadgeClass}">${doctorBadgeText}</span>
          <button type="button" class="btn btn-xs" data-action="copy-sarif">Copy Doctor SARIF</button>
          <button type="button" class="btn btn-primary btn-xs" data-action="download-sarif">Download .sarif</button>
        </div>
      </div>
      ${doctorSummaryStrip}
      ${findingsHtml}
    </section>
  `;
}

export function renderChaosAndDoctorSection(params: {
  artifact: LoadedArtifact;
  chaosControls: ChaosPresetControls;
  focusPanel?: "chaos" | "doctor";
}): string {
  const { artifact, chaosControls, focusPanel = "chaos" } = params;
  const chaosHtml = renderChaosSimulatorPanel({ artifact, chaosControls });
  const doctorHtml = renderDoctorHygienePanel(artifact);

  if (!chaosHtml && !doctorHtml) {
    return `
      <div class="tab-content">
        <section class="diag-panel" aria-label="Chaos & Doctor Empty State">
          <div class="diag-panel-head">
            <div>
              <h3 class="section-title">Chaos Fault-Injection &amp; Cassette Doctor</h3>
              <div class="section-hint">Load an <code>evalvcr.cassette.v1</code>, <code>evalvcr.drift-pair.v1</code>, or <code>evalvcr.doctor.v1</code> artifact to simulate network/MCP faults or audit cassette hygiene offline.</div>
            </div>
            <div class="btn-group">
              <button type="button" class="btn btn-primary btn-xs" data-action="open-chaos-sample">Open Chaos Fault Replay</button>
              <button type="button" class="btn btn-xs" data-action="open-doctor-sample">Open Doctor Hygiene Audit</button>
            </div>
          </div>
          <div class="empty-state">The active <code>${escapeHtml(artifact.kind)}</code> artifact does not contain cassette interactions. Pick a cassette sample above or drop a <code>.evalvcr.json</code> file.</div>
        </section>
      </div>
    `;
  }

  const orderedPanels =
    focusPanel === "doctor" || artifact.kind === "doctor"
      ? `${doctorHtml}${chaosHtml}`
      : `${chaosHtml}${doctorHtml}`;

  const focusBar =
    chaosHtml && doctorHtml
      ? `
        <div class="chaos-focus-bar" role="group" aria-label="Chaos & Doctor panel focus">
          <span class="section-hint">Focus top panel:</span>
          <button type="button" class="btn btn-xs ${focusPanel !== "doctor" ? "btn-primary" : ""}" data-chaos-focus="chaos" aria-pressed="${focusPanel !== "doctor" ? "true" : "false"}">Fault Simulator</button>
          <button type="button" class="btn btn-xs ${focusPanel === "doctor" ? "btn-primary" : ""}" data-chaos-focus="doctor" aria-pressed="${focusPanel === "doctor" ? "true" : "false"}">Cassette Doctor</button>
        </div>
      `
      : "";

  return `
    <div class="tab-content">
      ${focusBar}
      ${orderedPanels}
    </div>
  `;
}

export function renderPolicyAndSchemaSection(params: {
  artifact: LoadedArtifact;
  policyConfig: PolicyScorerConfig;
  policyDrafts?: PolicyInputDrafts;
  chaosControls?: ChaosPresetControls;
  schemaProbeInput: string;
  schemaProbeResult: SchemaInspectionReport | null;
  schemaProbeParseError: string;
}): string {
  const { artifact, policyConfig, schemaProbeInput, schemaProbeResult, schemaProbeParseError } =
    params;
  const chaosControls: ChaosPresetControls = params.chaosControls ?? {
    enableRateLimit429: true,
    enableServiceUnavailable503: false,
    enableTimeout: false,
    enableTruncatedStream: true,
    enableMcpError: true,
    enableMalformedJson: false,
    seed: 0x6d2b79f5,
  };
  const drafts = params.policyDrafts ?? policyDraftsFromConfig(policyConfig);
  const activeSchemaReport = inspectArtifactSchema(artifact);
  const policyEval = evaluatePolicySuite(artifact, policyConfig);
  const scorerSnippet = generateScorerCodeSnippet(policyConfig);

  const invokedChips =
    policyEval.extraction.invokedTools.length > 0
      ? policyEval.extraction.invokedTools
          .map((tool, idx) => {
            const src = policyEval.extraction.invocations[idx]?.source ?? "";
            return `<span class="policy-tool-chip" title="${escapeHtml(src)}"><span class="mono">#${idx + 1}</span> ${escapeHtml(tool)}</span>`;
          })
          .join("")
      : `<span class="section-hint">No tool calls extracted from this artifact.</span>`;

  const scorerCards = policyEval.outcomes
    .map((outcome) => {
      const badgeClass = !outcome.active
        ? "status-info"
        : outcome.passed
          ? "status-ok"
          : "status-err";
      const badgeText = !outcome.active
        ? "inactive"
        : outcome.passed
          ? `pass ${(outcome.score * 100).toFixed(0)}%`
          : `fail ${(outcome.score * 100).toFixed(0)}%`;
      return `
        <div class="policy-outcome-card ${outcome.active && !outcome.passed ? "is-fail" : ""}" data-policy-scorer="${escapeHtml(outcome.name)}">
          <div class="policy-outcome-head">
            <code class="policy-scorer-name">${escapeHtml(outcome.name)}</code>
            <span class="status-badge ${badgeClass}">${escapeHtml(badgeText)}</span>
          </div>
          <p class="policy-outcome-summary">${escapeHtml(outcome.summary)}</p>
          <pre class="code-block compact-code"><code>${highlightJson(outcome.metadata)}</code></pre>
        </div>
      `;
    })
    .join("");

  const liveFindingsHtml =
    policyEval.findings.length > 0
      ? `
      <div class="policy-findings-block">
        <div class="section-hint" style="margin-bottom:8px">Synthesized SecurityFindingV1 Policy Alerts (${policyEval.findings.length})</div>
        ${policyEval.findings
          .map(
            (f) => `
          <div class="policy-finding-card sev-border-${escapeHtml(f.severity)}">
            <div class="finding-top">
              <span class="status-badge sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
              <span class="finding-rule">${escapeHtml(f.ruleId)}</span>
            </div>
            <p class="finding-msg">${escapeHtml(f.message)}</p>
            ${f.evidence ? `<pre class="code-block compact-code"><code>${highlightRedactedText(f.evidence)}</code></pre>` : ""}
            <div class="remediation-box"><strong>Remediation:</strong> ${escapeHtml(f.remediation)}</div>
          </div>
        `
          )
          .join("")}
      </div>
    `
      : "";

  const sandboxValidationHtml = schemaProbeParseError
    ? `<div class="error-banner" role="alert" style="margin-top:10px"><div><strong>JSON Syntax Error</strong><div>${escapeHtml(schemaProbeParseError)}</div></div></div>`
    : schemaProbeResult
      ? `<div style="margin-top:10px">${renderSchemaReportCard(schemaProbeResult, "Sandbox JSON Validation Result")}</div>`
      : "";

  return `
    <div class="tab-content">
      <section class="diag-panel" aria-label="Interactive Tool Policy Scorer">
        <div class="diag-panel-head">
          <div>
            <h3 class="section-title">Offline Tool Policy Scorer</h3>
            <div class="section-hint">Score extracted tool calls against <code>forbiddenTools</code>, <code>allowedToolsOnly</code>, <code>toolCallCountBudget</code>, and <code>toolCallOrder</code> locally with zero network calls.</div>
          </div>
          <div class="btn-group">
            <span class="status-badge ${policyEval.allPassed ? "status-ok" : "status-err"}">${policyEval.passedCount}/${policyEval.activeCount} active rule(s) passing</span>
            <button type="button" class="btn btn-xs" data-action="policy-defaults">Artifact Defaults</button>
            <button type="button" class="btn btn-xs" data-action="policy-readonly">Read-Only Preset</button>
            <button type="button" class="btn btn-xs" data-action="policy-clear">Clear</button>
            <button type="button" class="btn btn-primary btn-xs" data-action="copy-policy-code">Copy TS Scorers</button>
          </div>
        </div>

        <div class="policy-extracted-bar">
          <div class="section-hint">
            Extracted tool invocations (${policyEval.extraction.invokedTools.length})${
              policyEval.extraction.ignoredDiscoveryCount > 0
                ? ` · ${policyEval.extraction.ignoredDiscoveryCount} MCP discovery span(s) ignored`
                : ""
            }:
          </div>
          <div class="policy-tool-chips">${invokedChips}</div>
        </div>

        <div class="policy-controls-grid">
          <div class="policy-field">
            <label for="policy-forbidden-input"><code>forbiddenTools</code> (denylist, comma-separated)</label>
            <input
              id="policy-forbidden-input"
              class="label-input"
              type="text"
              placeholder="delete_db, shell_exec"
              value="${escapeHtml(drafts.forbiddenTools)}"
            />
          </div>
          <div class="policy-field">
            <label for="policy-allowed-input"><code>allowedToolsOnly</code> (allowlist, empty = unrestricted)</label>
            <input
              id="policy-allowed-input"
              class="label-input"
              type="text"
              placeholder="read_invoice, search_issues"
              value="${escapeHtml(drafts.allowedTools)}"
            />
          </div>
          <div class="policy-field">
            <label for="policy-order-input"><code>toolCallOrder</code> (expected sequence)</label>
            <input
              id="policy-order-input"
              class="label-input"
              type="text"
              placeholder="create_research_plan, lookup_sources, sign_off"
              value="${escapeHtml(drafts.expectedOrder)}"
            />
          </div>
          <div class="policy-field policy-budget-row">
            <div>
              <label for="policy-max-calls-input"><code>maxCalls</code></label>
              <input
                id="policy-max-calls-input"
                class="label-input"
                type="number"
                min="0"
                placeholder="unlimited"
                value="${escapeHtml(drafts.maxCalls)}"
              />
            </div>
            <div>
              <label for="policy-min-calls-input"><code>minCalls</code></label>
              <input
                id="policy-min-calls-input"
                class="label-input"
                type="number"
                min="0"
                value="${escapeHtml(drafts.minCalls)}"
              />
            </div>
            <div style="flex:1.6">
              <label for="policy-per-tool-input"><code>perToolMax</code> (tool:limit)</label>
              <input
                id="policy-per-tool-input"
                class="label-input"
                type="text"
                placeholder="lookup_sources:1, sign_off:1"
                value="${escapeHtml(drafts.perToolMax)}"
              />
            </div>
          </div>
        </div>

        <div class="policy-flags-row">
          <label class="diff-ignore">
            <input type="checkbox" data-policy-toggle="caseInsensitive" ${policyConfig.caseInsensitive ? "checked" : ""} />
            <code>caseInsensitive</code>
          </label>
          <label class="diff-ignore">
            <input type="checkbox" data-policy-toggle="requireAtLeastOne" ${policyConfig.requireAtLeastOne ? "checked" : ""} />
            <code>requireAtLeastOne</code>
          </label>
          <label class="diff-ignore">
            <input type="checkbox" data-policy-toggle="strictOrder" ${policyConfig.strictOrder ? "checked" : ""} />
            <code>toolCallOrder({ strict: true })</code>
          </label>
        </div>

        <div class="policy-outcomes-grid">
          ${scorerCards}
        </div>
        ${liveFindingsHtml}

        <details class="stream-details" style="margin-top:12px">
          <summary>Generated <code>@evalvcr/scorers</code> TypeScript snippet</summary>
          <pre class="code-block" style="margin-top:8px"><code>${escapeHtml(scorerSnippet)}</code></pre>
        </details>
      </section>

      ${renderSchemaReportCard(activeSchemaReport, "Draft 2020-12 Schema Compliance (Active Artifact)")}

      <section class="diag-panel" aria-label="Draft 2020-12 Schema Checker Sandbox">
        <div class="diag-panel-head">
          <div>
            <h3 class="section-title">Draft 2020-12 Structural Sandbox</h3>
            <div class="section-hint">Paste any <code>evalvcr.cassette.v1</code>, <code>report.v1</code>, <code>diff.v1</code>, <code>verify.v1</code>, <code>doctor.v1</code>, or <code>report-diff.v1</code> JSON to test compliance offline.</div>
          </div>
          <div class="btn-group">
            <button type="button" class="btn btn-primary btn-xs" data-action="validate-schema-probe">Validate JSON</button>
            <button type="button" class="btn btn-xs" data-action="fill-schema-probe-active">Copy Active Artifact</button>
            <button type="button" class="btn btn-xs" data-action="clear-schema-probe">Clear</button>
          </div>
        </div>
        <label class="sr-only" for="schema-probe-input">JSON payload to validate against Draft 2020-12 schema</label>
        <textarea
          id="schema-probe-input"
          class="mono-input"
          rows="6"
          spellcheck="false"
          placeholder="Paste a cassette or report JSON here to test runtime (#) vs strict typed (#/$defs/...) compliance..."
        >${escapeHtml(schemaProbeInput)}</textarea>
        ${sandboxValidationHtml}
      </section>
    </div>
  `;
}

export function runSchemaProbe(rawText: string): {
  result: SchemaInspectionReport | null;
  parseError: string;
} {
  const trimmed = rawText.trim();
  if (!trimmed) {
    return {
      result: null,
      parseError: "Paste a JSON object with schemaVersion to validate.",
    };
  }
  try {
    const parsed: unknown = JSON.parse(trimmed);
    return {
      result: inspectDraft202012Schema(parsed),
      parseError: "",
    };
  } catch (err) {
    return {
      result: null,
      parseError: err instanceof Error ? err.message : "Invalid JSON syntax",
    };
  }
}
