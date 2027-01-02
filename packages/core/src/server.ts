// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/server.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | hardened local zero-dependency Web UI & JSON API server

import { createHash, timingSafeEqual } from "node:crypto";
import { existsSync, readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import {
  diffCassettes,
  diffReports,
  type ReportDiffBudgetOptions,
  type ReportDiffFindingGate,
} from "./diff.js";
import { doctorCassette } from "./doctor.js";
import { cassetteToOtlp, reportToOtlp } from "./reporters/otlp.js";
import { toSarif } from "./reporters/sarif.js";
import { EvalVCRInputError } from "./runner.js";
import { validateCassetteV1 } from "./schemas.js";
import { createLocalStorage } from "./storage/index.js";
import type { CassetteV1, EvalStorage } from "./types.js";
import { EVALVCR_VERSION } from "./version.js";

const MIN_AUTH_TOKEN_LENGTH = 16;

export interface StartServerOptions {
  host?: string;
  port?: number;
  storageDir?: string;
  cassetteDir?: string;
  allowRemote?: boolean;
  authToken?: string;
  allowedHosts?: readonly string[];
}

export function isLoopbackHost(host: string): boolean {
  const clean = host.trim().toLowerCase();
  if (
    clean === "localhost" ||
    clean === "127.0.0.1" ||
    clean === "::1" ||
    clean === "[::1]"
  ) {
    return true;
  }
  const ipv4Match = /^127\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(clean);
  if (!ipv4Match) {
    return false;
  }
  return ipv4Match.slice(1).every((octet) => {
    if (octet.length > 1 && octet.startsWith("0")) {
      return false;
    }
    const n = Number(octet);
    return Number.isInteger(n) && n >= 0 && n <= 255;
  });
}

export interface EvalServerHandle {
  url: string;
  host: string;
  port: number;
  server: Server;
  close: () => Promise<void>;
}

const SECURITY_HEADERS: Record<string, string> = {
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "permissions-policy": "camera=(), microphone=(), geolocation=()",
  "content-security-policy":
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'none'",
};

const DASHBOARD_HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="color-scheme" content="dark light" />
  <title>evalvcr — Local Evaluation &amp; Cassette Inspector</title>
  <link
    rel="icon"
    type="image/svg+xml"
    href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%2309090b'/%3E%3Crect x='6' y='9' width='20' height='14' rx='3' fill='none' stroke='%2310b981' stroke-width='2'/%3E%3Ccircle cx='12' cy='16' r='2.3' fill='%23f4f4f5'/%3E%3Ccircle cx='20' cy='16' r='2.3' fill='%2310b981'/%3E%3C/svg%3E"
  />
  <style>
    :root {
      --bg: #09090b;
      --surface-1: #0f0f12;
      --surface-2: #141418;
      --surface-3: #1b1b21;
      --border: #232329;
      --border-strong: #32323c;
      --text: #f4f4f5;
      --secondary: #d4d4d8;
      --muted: #9ca3af;
      --accent: #10b981;
      --accent-soft: rgba(16, 185, 129, 0.14);
      --pass: #34d399;
      --fail: #fb7185;
      --warn: #fbbf24;
      --info: #38bdf8;
      --mono: "JetBrains Mono", "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      --sans: "Inter", "Geist", ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }
    :root[data-theme="light"] {
      --bg: #fafafa;
      --surface-1: #ffffff;
      --surface-2: #f4f4f5;
      --surface-3: #ededf0;
      --border: #e4e4e7;
      --border-strong: #d4d4d8;
      --text: #09090b;
      --secondary: #3f3f46;
      --muted: #52525b;
      --accent: #047857;
      --accent-soft: rgba(4, 120, 87, 0.1);
      --pass: #047857;
      --fail: #be123c;
      --warn: #b45309;
      --info: #0369a1;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: var(--sans);
      font-size: 13.5px;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
    }
    :where(button, a):focus-visible {
      outline: 2px solid var(--accent);
      outline-offset: 2px;
    }
    header {
      height: 52px;
      padding: 0 20px;
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      background: var(--surface-1);
      position: sticky;
      top: 0;
      z-index: 10;
    }
    .brand { display: flex; align-items: center; gap: 10px; min-width: 0; }
    .header-actions { display: flex; align-items: center; gap: 8px; flex-shrink: 0; }
    .logo {
      width: 26px; height: 26px; border-radius: 7px;
      background: var(--surface-2); border: 1px solid var(--border-strong);
      display: grid; place-items: center; color: var(--accent); flex-shrink: 0;
    }
    h1 { margin: 0; font-size: 14.5px; font-weight: 700; letter-spacing: -0.02em; white-space: nowrap; }
    .crumb { color: var(--muted); font-weight: 400; margin-left: 6px; font-size: 13px; }
    .badge {
      display: inline-flex;
      align-items: center;
      padding: 2px 7px;
      border-radius: 5px;
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 600;
      text-transform: uppercase;
      font-variant-numeric: tabular-nums;
    }
    .passed { background: rgba(16, 185, 129, 0.14); color: var(--pass); }
    .failed, .sev-error { background: rgba(244, 63, 94, 0.14); color: var(--fail); }
    .error, .sev-warning { background: rgba(245, 158, 11, 0.14); color: var(--warn); }
    .sev-info { background: rgba(56, 189, 248, 0.14); color: var(--info); }
    main {
      display: grid;
      grid-template-columns: 320px minmax(0, 1fr);
      min-height: calc(100vh - 52px);
      max-width: 1480px;
      margin: 0 auto;
    }
    aside {
      border-right: 1px solid var(--border);
      background: var(--surface-1);
      padding: 14px;
      display: flex;
      flex-direction: column;
      gap: 16px;
    }
    .section-label {
      margin: 0 0 8px;
      font-size: 11px;
      font-weight: 600;
      color: var(--muted);
      text-transform: uppercase;
      letter-spacing: 0.06em;
    }
    ul { list-style: none; padding: 0; margin: 0; display: flex; flex-direction: column; gap: 6px; }
    button.item-btn {
      width: 100%;
      text-align: left;
      padding: 9px 11px;
      border: 1px solid var(--border);
      border-left: 2px solid transparent;
      background: var(--surface-2);
      color: var(--text);
      border-radius: 7px;
      cursor: pointer;
      font-family: var(--sans);
      font-size: 13px;
      transition: background 0.12s ease, border-color 0.12s ease;
    }
    button.item-btn:hover { background: var(--surface-3); border-color: var(--border-strong); }
    button.item-btn.active { background: var(--surface-3); border-color: var(--border-strong); border-left-color: var(--accent); }
    .meta { font-size: 11.5px; color: var(--muted); font-family: var(--mono); font-variant-numeric: tabular-nums; }
    .workspace-pane { padding: 16px 20px; min-width: 0; }
    .tabs {
      display: flex; gap: 4px;
      border-bottom: 1px solid var(--border);
      margin-bottom: 14px;
    }
    button.tab {
      background: transparent;
      color: var(--secondary);
      border: none;
      border-bottom: 2px solid transparent;
      padding: 8px 12px;
      cursor: pointer;
      font-size: 12.5px;
      font-weight: 500;
    }
    button.tab:hover { color: var(--text); }
    button.tab.active { color: var(--text); border-bottom-color: var(--accent); font-weight: 600; }
    button.btn {
      background: var(--surface-2);
      color: var(--text);
      border: 1px solid var(--border);
      padding: 6px 11px;
      border-radius: 6px;
      cursor: pointer;
      font-size: 12.5px;
      font-weight: 500;
    }
    button.btn:hover { background: var(--surface-3); border-color: var(--border-strong); }
    .kpi-row {
      display: grid; grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 1px; background: var(--border);
      border: 1px solid var(--border); border-radius: 8px; overflow: hidden;
      margin-bottom: 14px;
    }
    .kpi-cell { padding: 10px 12px; background: var(--surface-1); min-width: 0; }
    .kpi-val { font-family: var(--mono); font-size: 16px; font-weight: 600; margin-top: 2px; font-variant-numeric: tabular-nums; }
    .card-row {
      margin: 8px 0; padding: 10px 12px;
      border: 1px solid var(--border); border-radius: 8px;
      background: var(--surface-1);
    }
    .remediation {
      margin-top: 6px; padding: 7px 10px;
      border-radius: 6px; background: var(--accent-soft);
      font-size: 12px;
    }
    .span-list { margin-top: 8px; padding-left: 12px; border-left: 1px solid var(--border-strong); }
    .span-line { font-family: var(--mono); font-size: 11.5px; color: var(--secondary); margin: 3px 0; }
    details.ix { margin-top: 6px; }
    details.ix summary { cursor: pointer; color: var(--secondary); font-size: 12px; }
    .trunc { white-space: pre-wrap; word-break: break-word; }
    .error-msg {
      padding: 10px 12px; border-radius: 8px;
      border: 1px solid var(--fail); color: var(--fail);
      background: rgba(244, 63, 94, 0.1); margin-bottom: 12px;
    }
    pre {
      background: var(--surface-1);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 12px 14px;
      overflow-x: auto;
      font-family: var(--mono);
      font-size: 12px;
      line-height: 1.55;
      color: var(--secondary);
    }
    @media (max-width: 900px) {
      main { grid-template-columns: 1fr; }
      aside { border-right: none; border-bottom: 1px solid var(--border); }
      .kpi-row { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      header { padding: 0 12px; }
      .crumb { display: none; }
      .workspace-pane { padding: 14px 12px; }
    }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <div class="logo" aria-hidden="true">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="5" width="20" height="14" rx="3"/><circle cx="8.5" cy="12" r="2.2"/><circle cx="15.5" cy="12" r="2.2"/><line x1="10.7" y1="12" x2="13.3" y2="12"/></svg>
      </div>
      <h1>evalvcr <span class="crumb">/ Local Inspector</span></h1>
    </div>
    <div class="header-actions">
      <button type="button" class="btn" id="themeBtn" aria-label="Toggle color theme">Theme</button>
      <button type="button" class="btn" id="refreshBtn">Refresh</button>
    </div>
  </header>
  <main>
    <aside>
      <div>
        <h2 class="section-label">Eval Runs</h2>
        <ul id="runsList"><li class="meta">Loading...</li></ul>
      </div>
      <div>
        <h2 class="section-label">Cassettes</h2>
        <ul id="cassettesList"><li class="meta">Loading...</li></ul>
      </div>
    </aside>
    <section class="workspace-pane">
      <div class="tabs" role="tablist" aria-label="Detail view">
        <button type="button" role="tab" aria-selected="true" class="tab active" id="viewPrettyBtn">Summary</button>
        <button type="button" role="tab" aria-selected="false" class="tab" id="viewRawBtn">Raw JSON</button>
      </div>
      <div id="detailPane"><p class="meta">Select a run or cassette to inspect.</p></div>
    </section>
  </main>
  <script src="/app.js"></script>
</body>
</html>
`;

const DASHBOARD_SCRIPT = `
    let currentData = null;
    let viewMode = "pretty";
    let activeKey = "";
    const runsList = document.getElementById("runsList");
    const cassettesList = document.getElementById("cassettesList");
    const detailPane = document.getElementById("detailPane");
    const viewPrettyBtn = document.getElementById("viewPrettyBtn");
    const viewRawBtn = document.getElementById("viewRawBtn");
    const themeBtn = document.getElementById("themeBtn");

    function initTheme() {
      let theme = window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
      try {
        const saved = localStorage.getItem("evalvcr-local-theme");
        if (saved === "light" || saved === "dark") theme = saved;
      } catch {}
      document.documentElement.setAttribute("data-theme", theme);
    }

    themeBtn.onclick = () => {
      const next = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
      document.documentElement.setAttribute("data-theme", next);
      try { localStorage.setItem("evalvcr-local-theme", next); } catch {}
    };

    function esc(s) {
      return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
    }

    function fmtMs(ms) {
      const n = Number(ms) || 0;
      return (n < 10 ? Math.round(n * 100) / 100 : Math.round(n * 10) / 10) + " ms";
    }
    function prettyJson(value) {
      return JSON.stringify(value, null, 2);
    }
    function chunkSummary(chunks) {
      if (!Array.isArray(chunks)) return "";
      return chunks.length + " chunk(s)";
    }
    function syncTabs() {
      viewPrettyBtn.classList.toggle("active", viewMode === "pretty");
      viewRawBtn.classList.toggle("active", viewMode === "raw");
      viewPrettyBtn.setAttribute("aria-selected", String(viewMode === "pretty"));
      viewRawBtn.setAttribute("aria-selected", String(viewMode === "raw"));
    }

    async function fetchJson(url) {
      let token = "";
      try { token = sessionStorage.getItem("evalvcr-auth-token") || ""; } catch {}
      const opts = token ? { headers: { "X-EvalVCR-Token": token } } : undefined;
      const res = await fetch(url, opts);
      if (!res.ok) {
        let msg = "HTTP " + res.status;
        try {
          const body = await res.json();
          if (body && body.error) msg = body.error;
        } catch {}
        const err = new Error(msg);
        err.status = res.status;
        throw err;
      }
      return res.json();
    }

    function renderAuthPrompt(message) {
      detailPane.innerHTML =
        '<div class="card-row">'
        + '<h3 style="margin:0 0 8px">Authentication Required</h3>'
        + '<p class="meta">' + esc(message || "Enter the evalvcr serve auth token to load API data.") + '</p>'
        + '<div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:8px">'
        + '<input type="password" id="evalvcrAuthTokenInput" autocomplete="off" placeholder="Auth token" style="flex:1;min-width:220px;padding:6px 10px;border-radius:6px;border:1px solid var(--border-strong);background:var(--surface-2);color:var(--text);font-family:var(--mono);font-size:12.5px" />'
        + '<button type="button" class="btn" id="evalvcrAuthSubmitBtn">Unlock</button>'
        + '</div>'
        + '</div>';
      const input = document.getElementById("evalvcrAuthTokenInput");
      const btn = document.getElementById("evalvcrAuthSubmitBtn");
      if (btn && input) {
        btn.onclick = () => {
          const nextToken = String(input.value || "").trim();
          if (!nextToken) return;
          try { sessionStorage.setItem("evalvcr-auth-token", nextToken); } catch {}
          boot();
        };
      }
    }

    function trunc(value, limit) {
      const text = typeof value === "string" ? value : JSON.stringify(value);
      const raw = text == null ? "" : String(text);
      return raw.length > limit ? raw.slice(0, limit) + "…" : raw;
    }

    function renderDetail() {
      syncTabs();
      if (!currentData) {
        detailPane.innerHTML = '<p class="meta">Select a run or cassette to inspect.</p>';
        return;
      }
      if (viewMode === "raw") {
        detailPane.innerHTML = "<pre>" + esc(prettyJson(currentData)) + "</pre>";
        return;
      }
      if (currentData.schemaVersion === "evalvcr.report.v1") {
        const s = currentData.summary || {};
        const runEnc = encodeURIComponent(currentData.runId || "");
        let html = '<h3 style="margin:0 0 10px">Run ' + esc(currentData.runId) + ' <span class="badge ' + esc(currentData.status) + '">' + esc(currentData.status) + '</span></h3>';
        html += '<div style="display:flex;gap:8px;flex-wrap:wrap;margin:0 0 12px">'
          + '<a class="item-btn" style="width:auto;padding:4px 10px;border:1px solid var(--border)" href="/api/runs/' + runEnc + '/sarif" download="evalvcr.sarif">Download SARIF</a>'
          + '<a class="item-btn" style="width:auto;padding:4px 10px;border:1px solid var(--border)" href="/api/runs/' + runEnc + '/otlp" download="evalvcr.otlp.json">Download OTLP</a>'
          + '</div>';
        html += '<div class="kpi-row">'
          + '<div class="kpi-cell"><div class="meta">MODE</div><div class="kpi-val">' + esc(currentData.mode) + '</div></div>'
          + '<div class="kpi-cell"><div class="meta">AVG SCORE</div><div class="kpi-val">' + esc(((s.averageScore || 0) * 100).toFixed(1)) + '%</div></div>'
          + '<div class="kpi-cell"><div class="meta">CASES</div><div class="kpi-val">' + esc(s.casesPassed || 0) + '/' + esc(s.casesTotal || 0) + '</div></div>'
          + '<div class="kpi-cell"><div class="meta">FINDINGS</div><div class="kpi-val">' + esc(s.findingsCount || 0) + '</div></div>'
          + '</div>';

        const findings = Array.isArray(currentData.findings) ? currentData.findings : [];
        if (findings.length > 0) {
          html += '<div style="margin:14px 0"><h4 class="section-label">Security &amp; Integrity Findings (' + esc(findings.length) + ')</h4>';
          for (const f of findings) {
            html += '<div class="card-row" style="border-left:3px solid ' + (f.severity === "error" ? "var(--fail)" : f.severity === "warning" ? "var(--warn)" : "var(--info)") + '">';
            html += '<div><span class="badge sev-' + esc(f.severity) + '">' + esc(f.severity) + '</span> <strong class="meta">' + esc(f.ruleId) + '</strong></div>';
            html += '<div style="margin-top:4px">' + esc(f.message) + '</div>';
            if (f.evidence) {
              html += '<pre style="margin:6px 0 0">' + esc(f.evidence) + '</pre>';
            }
            if (f.remediation) {
              html += '<div class="remediation"><strong>Remediation:</strong> ' + esc(f.remediation) + '</div>';
            }
            html += '</div>';
          }
          html += '</div>';
        }

        for (const suite of currentData.suites || []) {
          html += '<div style="margin-top:12px"><strong>' + esc(suite.name) + '</strong> <span class="meta">(' + esc(((suite.averageScore || 0) * 100).toFixed(1)) + '%)</span>';
          for (const tc of suite.cases || []) {
            html += '<div class="card-row" style="border-left:2px solid ' + (tc.passed ? 'var(--pass)' : 'var(--fail)') + '">';
            html += '<div>' + esc(tc.name) + ' — <span class="meta">' + esc(((tc.averageScore || 0) * 100).toFixed(1)) + '%</span></div>';
            html += '<div class="meta">' + esc((tc.trials || []).length) + ' trial(s) · ' + esc(fmtMs(tc.durationMs)) + '</div>';
            if (tc.input !== undefined) html += '<div class="trunc"><span class="meta">input</span> ' + esc(trunc(tc.input, 400)) + '</div>';
            if (tc.expected !== undefined) html += '<div class="trunc"><span class="meta">expected</span> ' + esc(trunc(tc.expected, 400)) + '</div>';
            if (tc.output !== undefined) html += '<div class="trunc"><span class="meta">output</span> ' + esc(trunc(tc.output, 400)) + '</div>';
            for (const trial of tc.trials || []) {
              if (trial.error) html += '<div class="error-msg">' + esc(trial.error) + '</div>';
              for (const sc of trial.scores || []) {
                html += '<div class="meta">- ' + esc(sc.name) + ': ' + esc(sc.score) + (sc.passed === false ? ' (failed)' : sc.passed === true ? ' (passed)' : '') + '</div>';
              }
            }
            const traces = (tc.trials || []).flatMap((t) => Array.isArray(t.traces) ? t.traces : []);
            if (traces.length > 0) {
              html += '<div class="span-list">';
              for (const sp of traces) {
                html += '<div class="span-line">[' + esc(sp.kind) + '] ' + esc(sp.name) + ' · ' + esc(fmtMs(sp.durationMs)) + ' (' + esc(sp.status) + ')</div>';
              }
              html += '</div>';
            }
            html += '</div>';
          }
          html += '</div>';
        }
        detailPane.innerHTML = html;
      } else {
        const casFile = activeKey && activeKey.startsWith("cas:") ? activeKey.slice(4) : (currentData.name || "");
        const casEnc = encodeURIComponent(casFile);
        let html = '<h3 style="margin:0 0 8px">Cassette: ' + esc(currentData.name) + '</h3>';
        html += '<p class="meta">Interactions: ' + esc((currentData.interactions || []).length) + ' · Redacted: ' + esc(currentData.scrubbing?.redactedCount || 0) + '</p>';
        html += '<div style="display:flex;gap:8px;flex-wrap:wrap;margin:0 0 12px">'
          + '<a class="item-btn" style="width:auto;padding:4px 10px;border:1px solid var(--border)" href="/api/cassettes/' + casEnc + '/doctor" target="_blank" rel="noopener noreferrer">Doctor JSON</a>'
          + '<a class="item-btn" style="width:auto;padding:4px 10px;border:1px solid var(--border)" href="/api/cassettes/' + casEnc + '/otlp" download="cassette.otlp.json">Download OTLP</a>'
          + '</div>';
        for (const ix of currentData.interactions || []) {
          html += '<div class="card-row">';
          html += '<div><strong>#' + esc(ix.seq) + ' ' + esc(ix.kind) + '</strong> <span class="meta">(' + esc(ix.provider) + ') · ' + esc(fmtMs(ix.durationMs)) + '</span></div>';
          html += '<div class="meta">Target: ' + esc(ix.request?.target || '') + '</div>';
          html += '<div class="meta">SHA-256: ' + esc(ix.fingerprint) + '</div>';
          html += '<details class="ix"><summary>request / response</summary>';
          html += '<pre>' + esc(prettyJson(ix.request)) + '</pre>';
          html += '<pre>' + esc(prettyJson(ix.response)) + '</pre>';
          if (ix.response && Array.isArray(ix.response.sdk && ix.response.sdk.chunks)) {
            html += '<div class="meta">' + esc(chunkSummary(ix.response.sdk.chunks)) + '</div>';
          }
          if (ix.scrubbedFields) html += '<div class="meta">scrubbed: ' + esc(trunc(ix.scrubbedFields, 500)) + '</div>';
          html += '</details>';
          html += '</div>';
        }
        detailPane.innerHTML = html;
      }
    }

    function markActive(key) {
      activeKey = key;
      document.querySelectorAll("button.item-btn").forEach((el) => {
        const isCurrent = el.dataset.key === activeKey;
        el.classList.toggle("active", isCurrent);
        el.setAttribute("aria-current", isCurrent ? "true" : "false");
      });
    }

    let sidebarSeq = 0;
    async function loadAll() {
      const seq = ++sidebarSeq;
      try {
        const [runsData, casData] = await Promise.all([fetchJson("/api/runs"), fetchJson("/api/cassettes")]);
        if (seq !== sidebarSeq) return;
        const runs = runsData.runs || [];
        const cassettes = casData.cassettes || [];
        runsList.innerHTML = runs.length ? "" : '<li class="meta">No eval runs recorded yet.</li>';
        for (const r of runs) {
          const li = document.createElement("li");
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "item-btn";
          btn.dataset.key = "run:" + r.runId;
          btn.innerHTML = '<div><span class="badge ' + esc(r.status) + '">' + esc(r.status) + '</span> <strong style="font-family:var(--mono)">' + esc(((r.averageScore || 0) * 100).toFixed(1)) + '%</strong></div><div class="meta">' + esc(r.createdAt) + '</div>';
          btn.onclick = async () => {
            const clickSeq = ++sidebarSeq;
            markActive(btn.dataset.key);
            try {
              const nextData = await fetchJson("/api/runs/" + encodeURIComponent(r.runId));
              if (clickSeq !== sidebarSeq) return;
              currentData = nextData;
              renderDetail();
            } catch (err) {
              if (clickSeq !== sidebarSeq) return;
              detailPane.innerHTML = '<div class="error-msg">Failed to load run: ' + esc(err.message) + '</div>';
            }
          };
          li.appendChild(btn);
          runsList.appendChild(li);
        }
        cassettesList.innerHTML = cassettes.length ? "" : '<li class="meta">No cassettes found.</li>';
        for (const c of cassettes) {
          const li = document.createElement("li");
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "item-btn";
          btn.dataset.key = "cas:" + c.file;
          btn.innerHTML = '<div><strong>' + esc(c.name) + '</strong></div><div class="meta">' + esc(c.interactionCount) + ' interaction(s)</div>';
          btn.onclick = async () => {
            const clickSeq = ++sidebarSeq;
            markActive(btn.dataset.key);
            try {
              const nextData = await fetchJson("/api/cassettes/" + encodeURIComponent(c.file));
              if (clickSeq !== sidebarSeq) return;
              currentData = nextData;
              renderDetail();
            } catch (err) {
              if (clickSeq !== sidebarSeq) return;
              detailPane.innerHTML = '<div class="error-msg">Failed to load cassette: ' + esc(err.message) + '</div>';
            }
          };
          li.appendChild(btn);
          cassettesList.appendChild(li);
        }
        if (activeKey) markActive(activeKey);
      } catch (err) {
        if (err && err.status === 401) {
          runsList.innerHTML = '<li class="meta">Authentication required.</li>';
          cassettesList.innerHTML = '<li class="meta">Authentication required.</li>';
          renderAuthPrompt("API returned 401 Unauthorized. Provide your auth token to continue.");
          return;
        }
        detailPane.innerHTML = '<div class="error-msg">Failed to refresh local data: ' + esc(err.message) + '</div>';
      }
    }

    async function refreshActive() {
      if (!activeKey) return;
      const btn = document.querySelector('button.item-btn[data-key="' + CSS.escape(activeKey) + '"]');
      if (btn) btn.click();
    }

    async function boot() {
      await loadAll();
      if (activeKey) return;
      const firstRun = runsList.querySelector("button.item-btn");
      const first = firstRun || cassettesList.querySelector("button.item-btn");
      if (first) first.click();
    }

    initTheme();
    document.getElementById("refreshBtn").onclick = async () => { await loadAll(); await refreshActive(); };
    viewPrettyBtn.onclick = () => { viewMode = "pretty"; renderDetail(); };
    viewRawBtn.onclick = () => { viewMode = "raw"; renderDetail(); };
    boot();
`;

function sendJson(
  res: ServerResponse,
  status: number,
  data: unknown,
  extraHeaders?: Record<string, string>
): void {
  const body = JSON.stringify(data, null, 2);
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    ...(extraHeaders ?? {}),
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
  });
  res.end(body);
}

function sendHtml(res: ServerResponse, status: number, html: string): void {
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    "content-type": "text/html; charset=utf-8",
    "cache-control": "no-store",
  });
  res.end(html);
}

function safeDecodeParam(raw: string): string | null {
  try {
    return decodeURIComponent(raw);
  } catch {
    return null;
  }
}

function parseHostHeaderHostname(hostHeader: string | undefined): string | null {
  if (typeof hostHeader !== "string") {
    return null;
  }
  const trimmed = hostHeader.trim();
  if (trimmed.length === 0) {
    return null;
  }
  if (/[\s\x00-\x1f\x7f/\\@?#]/.test(trimmed)) {
    return null;
  }
  const lower = trimmed.toLowerCase();
  if (lower.startsWith("[")) {
    const m = /^(\[[0-9a-f:.]+\])(?::(\d{1,5}))?$/.exec(lower);
    if (!m) {
      return null;
    }
    if (m[2] !== undefined) {
      const portNum = Number(m[2]);
      if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
        return null;
      }
    }
    return m[1]!;
  }
  const parts = lower.split(":");
  if (parts.length > 2) {
    return null;
  }
  const hostPart = parts[0] ?? "";
  if (
    hostPart.length === 0 ||
    !/^[a-z0-9.-]+$/.test(hostPart) ||
    hostPart.startsWith(".") ||
    hostPart.endsWith(".") ||
    hostPart.includes("..")
  ) {
    return null;
  }
  if (parts.length === 2) {
    const portStr = parts[1] ?? "";
    if (!/^\d{1,5}$/.test(portStr)) {
      return null;
    }
    const portNum = Number(portStr);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      return null;
    }
  }
  return hostPart;
}

function isAllowedHostHeader(
  hostHeader: string | undefined,
  boundHost: string,
  allowRemote: boolean,
  allowedHosts?: ReadonlySet<string>
): boolean {
  const hostname = parseHostHeaderHostname(hostHeader);
  if (hostname === null) {
    return false;
  }
  if (!allowRemote) {
    if (isLoopbackHost(hostname)) {
      return true;
    }
    const cleanBound = boundHost.trim().toLowerCase();
    return hostname === cleanBound || hostname === `[${cleanBound}]`;
  }
  if (allowedHosts && allowedHosts.size > 0) {
    return isLoopbackHost(hostname) || allowedHosts.has(hostname);
  }
  return true;
}

function isAllowedOriginHeader(
  originHeader: string | undefined,
  hostHeader: string | undefined
): boolean {
  if (originHeader === undefined) {
    return true;
  }
  if (typeof originHeader !== "string" || typeof hostHeader !== "string") {
    return false;
  }
  const trimmedHost = hostHeader.trim().toLowerCase();
  if (trimmedHost.length === 0) {
    return false;
  }
  const trimmedOrigin = originHeader.trim();
  let parsedOrigin: URL;
  try {
    parsedOrigin = new URL(trimmedOrigin);
  } catch {
    return false;
  }
  if (parsedOrigin.protocol !== "http:" && parsedOrigin.protocol !== "https:") {
    return false;
  }
  if (parsedOrigin.origin.toLowerCase() !== trimmedOrigin.toLowerCase()) {
    return false;
  }
  return parsedOrigin.host.toLowerCase() === trimmedHost;
}

function extractAuthToken(req: IncomingMessage): string | null {
  const authHeader = req.headers.authorization;
  if (typeof authHeader === "string") {
    const match = /^Bearer[ \t]+(\S+)$/i.exec(authHeader.trim());
    if (match?.[1]) {
      return match[1];
    }
  }
  const customHeader = req.headers["x-evalvcr-token"];
  if (typeof customHeader === "string") {
    const trimmed = customHeader.trim();
    if (trimmed.length > 0) {
      return trimmed;
    }
  }
  return null;
}

function verifyAuthToken(
  candidate: string | null,
  expectedDigest: Buffer
): boolean {
  if (!candidate) {
    return false;
  }
  const actualDigest = createHash("sha256").update(candidate, "utf8").digest();
  return timingSafeEqual(actualDigest, expectedDigest);
}

interface CassetteSummary {
  file: string;
  name: string;
  interactionCount: number;
  redactedCount: number;
  updatedAt: string;
}

function toPosixRelative(fromDir: string, fullPath: string): string {
  return relative(fromDir, fullPath).split(sep).join("/");
}

function isInsideDir(baseDir: string, fullPath: string): boolean {
  const rel = relative(baseDir, fullPath);
  return (
    rel !== "" &&
    rel !== ".." &&
    !rel.startsWith(`..${sep}`) &&
    !rel.startsWith("../") &&
    !rel.startsWith("..\\") &&
    !isAbsolute(rel)
  );
}

function listCassettes(cassetteDir: string): CassetteSummary[] {
  if (!existsSync(cassetteDir)) {
    return [];
  }
  let baseDir: string;
  try {
    baseDir = realpathSync(resolve(cassetteDir));
  } catch {
    return [];
  }
  const out: CassetteSummary[] = [];
  const walk = (dir: string): void => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
        a.name.localeCompare(b.name)
      );
    } catch {
      return;
    }
    for (const entry of entries) {
      const full = join(dir, entry.name);
      let realFull: string;
      try {
        realFull = realpathSync(full);
      } catch {
        continue;
      }
      if (!isInsideDir(baseDir, realFull) && realFull !== baseDir) {
        continue;
      }
      if (entry.isDirectory()) {
        walk(full);
        continue;
      }
      if (!entry.isFile() || !entry.name.endsWith(".json")) {
        continue;
      }
      try {
        const raw = JSON.parse(readFileSync(realFull, "utf8")) as unknown;
        const validated = validateCassetteV1(raw);
        if (validated.valid) {
          const c = validated.data;
          out.push({
            file: toPosixRelative(baseDir, realFull),
            name: c.name,
            interactionCount: c.interactions.length,
            redactedCount: c.scrubbing.redactedCount,
            updatedAt: c.updatedAt,
          });
        }
      } catch {
        // Skip unreadable/invalid cassette files
      }
    }
  };
  walk(baseDir);
  return out;
}

function readCassetteByName(
  cassetteDir: string,
  decodedName: string
): CassetteV1 | null {
  if (!existsSync(cassetteDir)) {
    return null;
  }
  if (!decodedName || decodedName === "." || decodedName === "..") {
    return null;
  }
  const normalized = decodedName.replace(/\\/g, "/");
  if (normalized.split("/").some((part) => part === ".." || part === "")) {
    return null;
  }
  let baseDir: string;
  try {
    baseDir = realpathSync(resolve(cassetteDir));
  } catch {
    return null;
  }
  const candidates = normalized.endsWith(".json")
    ? [normalized]
    : [`${normalized}.evalvcr.json`, `${normalized}.json`, normalized];

  for (const cand of candidates) {
    const full = resolve(baseDir, cand);
    const rel = relative(baseDir, full);
    if (rel.startsWith("..") || isAbsolute(rel) || !existsSync(full)) {
      continue;
    }
    try {
      const realFull = realpathSync(full);
      if (!isInsideDir(baseDir, realFull)) {
        continue;
      }
      if (!statSync(realFull).isFile()) {
        continue;
      }
      const parsed = JSON.parse(readFileSync(realFull, "utf8")) as unknown;
      const validated = validateCassetteV1(parsed);
      if (validated.valid) {
        return validated.data;
      }
    } catch {
      return null;
    }
  }
  return null;
}

export async function startServer(
  options: StartServerOptions = {}
): Promise<EvalServerHandle> {
  const host = (options.host ?? "127.0.0.1").trim();
  if (host.length === 0) {
    throw new EvalVCRInputError(
      "Invalid host: expected a non-empty hostname or IP address."
    );
  }
  const port = options.port ?? 4310;
  const storageDir = options.storageDir ?? ".evalvcr";
  const cassetteDir = options.cassetteDir ?? join(storageDir, "cassettes");
  const allowRemote = options.allowRemote === true;
  const loopback = isLoopbackHost(host);
  const trimmedToken =
    typeof options.authToken === "string" ? options.authToken.trim() : "";

  if (!loopback) {
    if (!allowRemote) {
      throw new EvalVCRInputError(
        `Refusing to bind evalvcr serve to non-loopback host "${host}" without --allow-remote (allowRemote: true) and an auth token (--auth-token or EVALVCR_SERVE_TOKEN).`
      );
    }
    if (trimmedToken.length < MIN_AUTH_TOKEN_LENGTH) {
      throw new EvalVCRInputError(
        `Refusing to bind evalvcr serve to non-loopback host "${host}": an auth token of at least ${MIN_AUTH_TOKEN_LENGTH} characters (--auth-token or EVALVCR_SERVE_TOKEN) is required.`
      );
    }
  } else if (
    options.authToken !== undefined &&
    trimmedToken.length < MIN_AUTH_TOKEN_LENGTH
  ) {
    throw new EvalVCRInputError(
      `Invalid auth token: expected at least ${MIN_AUTH_TOKEN_LENGTH} non-whitespace characters.`
    );
  }

  const expectedTokenDigest =
    trimmedToken.length >= MIN_AUTH_TOKEN_LENGTH
      ? createHash("sha256").update(trimmedToken, "utf8").digest()
      : undefined;

  const normalizedAllowedHosts = new Set<string>();
  if (options.allowedHosts) {
    for (const entry of options.allowedHosts) {
      const parsedHost = parseHostHeaderHostname(entry);
      if (parsedHost === null) {
        throw new EvalVCRInputError(
          `Invalid allowedHosts entry "${String(entry)}": expected a valid hostname or IP address.`
        );
      }
      normalizedAllowedHosts.add(parsedHost);
    }
  }

  const storage: EvalStorage = await createLocalStorage(storageDir);
  let storageClosed = false;
  const closeStorage = async (): Promise<void> => {
    if (storageClosed) {
      return;
    }
    storageClosed = true;
    await storage.close();
  };

  const server = createServer(
    async (req: IncomingMessage, res: ServerResponse) => {
      try {
        if (
          !isAllowedHostHeader(
            req.headers.host,
            host,
            allowRemote,
            normalizedAllowedHosts.size > 0 ? normalizedAllowedHosts : undefined
          )
        ) {
          sendJson(res, 403, { error: "Forbidden Host header" });
          return;
        }
        if (
          !isAllowedOriginHeader(
            typeof req.headers.origin === "string" ? req.headers.origin : undefined,
            req.headers.host
          )
        ) {
          sendJson(res, 403, { error: "Forbidden Origin header" });
          return;
        }

        const method = (req.method ?? "GET").toUpperCase();
        let urlObj: URL;
        try {
          const hostForUrl = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
          urlObj = new URL(req.url ?? "/", `http://${hostForUrl}`);
        } catch {
          sendJson(res, 400, { error: "Malformed URL" });
          return;
        }
        const pathname = urlObj.pathname;

        if (
          expectedTokenDigest !== undefined &&
          pathname.startsWith("/api/") &&
          !verifyAuthToken(extractAuthToken(req), expectedTokenDigest)
        ) {
          sendJson(
            res,
            401,
            { error: "Unauthorized" },
            { "www-authenticate": 'Bearer realm="evalvcr"' }
          );
          return;
        }

        if (method === "GET" && pathname === "/") {
          sendHtml(res, 200, DASHBOARD_HTML);
          return;
        }

        if (method === "GET" && pathname === "/app.js") {
          res.writeHead(200, {
            ...SECURITY_HEADERS,
            "content-type": "text/javascript; charset=utf-8",
            "cache-control": "no-store",
          });
          res.end(DASHBOARD_SCRIPT);
          return;
        }

        if (method === "GET" && pathname === "/api/health") {
          sendJson(res, 200, {
            ok: true,
            service: "evalvcr",
            version: EVALVCR_VERSION,
            timestamp: new Date().toISOString(),
          });
          return;
        }

        if (method === "GET" && pathname === "/api/diff") {
          const leftName = urlObj.searchParams.get("left") ?? urlObj.searchParams.get("baseline");
          const rightName = urlObj.searchParams.get("right") ?? urlObj.searchParams.get("actual");
          if (!leftName || !rightName) {
            sendJson(res, 400, { error: "Missing left and right cassette names" });
            return;
          }
          const left = readCassetteByName(cassetteDir, leftName);
          const right = readCassetteByName(cassetteDir, rightName);
          if (!left || !right) {
            sendJson(res, 404, { error: "Cassette not found" });
            return;
          }
          sendJson(res, 200, diffCassettes(left, right, {
            ignoreResponse: urlObj.searchParams.get("ignore-response") === "true",
          }));
          return;
        }

        if (method === "GET" && pathname === "/api/report-diff") {
          const baseId = urlObj.searchParams.get("baseline");
          const currId = urlObj.searchParams.get("current");
          if (!baseId || !currId) {
            sendJson(res, 400, { error: "Missing baseline and current run IDs" });
            return;
          }
          const baseRun = await storage.getRun(baseId);
          const currRun = await storage.getRun(currId);
          if (!baseRun || !currRun) {
            sendJson(res, 404, { error: "Run not found" });
            return;
          }
          const budget: ReportDiffBudgetOptions = {};
          const parseOptNum = (
            paramName: string,
            maxLimit?: number
          ): { ok: true; value: number | undefined } | { ok: false; error: string } => {
            const raw = urlObj.searchParams.get(paramName);
            if (raw === null || raw.trim() === "") return { ok: true, value: undefined };
            const n = Number(raw);
            if (!Number.isFinite(n) || n < 0 || (maxLimit !== undefined && n > maxLimit)) {
              return {
                ok: false,
                error: `Invalid ${paramName}: expected finite number ${maxLimit !== undefined ? `in 0..${maxLimit}` : ">= 0"}`,
              };
            }
            return { ok: true, value: n };
          };
          const scoreRes = parseOptNum("maxScoreDrop", 1);
          if (!scoreRes.ok) {
            sendJson(res, 400, { error: scoreRes.error });
            return;
          }
          const latRes = parseOptNum("maxLatencyIncreasePct");
          if (!latRes.ok) {
            sendJson(res, 400, { error: latRes.error });
            return;
          }
          const tokRes = parseOptNum("maxTokenIncreasePct");
          if (!tokRes.ok) {
            sendJson(res, 400, { error: tokRes.error });
            return;
          }
          const costRes = parseOptNum("maxCostIncreaseUsd");
          if (!costRes.ok) {
            sendJson(res, 400, { error: costRes.error });
            return;
          }
          const rawGate = urlObj.searchParams.get("failOnNewFinding");
          if (rawGate !== null && rawGate.trim() !== "") {
            const normGate = rawGate.trim().toLowerCase();
            if (
              normGate !== "error" &&
              normGate !== "warning" &&
              normGate !== "info" &&
              normGate !== "off"
            ) {
              sendJson(res, 400, {
                error: "Invalid failOnNewFinding: expected error|warning|info|off",
              });
              return;
            }
            budget.failOnNewFinding = normGate as ReportDiffFindingGate;
          }
          if (scoreRes.value !== undefined) budget.maxScoreDrop = scoreRes.value;
          if (latRes.value !== undefined) budget.maxLatencyIncreasePct = latRes.value;
          if (tokRes.value !== undefined) budget.maxTokenIncreasePct = tokRes.value;
          if (costRes.value !== undefined) budget.maxCostIncreaseUsd = costRes.value;
          sendJson(res, 200, diffReports(baseRun, currRun, budget));
          return;
        }

        if (method === "GET" && pathname === "/api/runs") {
          const limitParam = urlObj.searchParams.get("limit");
          const branchParam = urlObj.searchParams.get("branch") ?? undefined;
          let limit: number | undefined;
          if (limitParam !== null) {
            const parsedLimit = Number.parseInt(limitParam, 10);
            if (Number.isFinite(parsedLimit)) {
              limit = Math.min(200, Math.max(1, Math.trunc(parsedLimit)));
            }
          }
          const runs = await storage.listRuns({
            ...(limit !== undefined ? { limit } : {}),
            ...(branchParam ? { branch: branchParam } : {}),
          });
          sendJson(res, 200, { runs });
          return;
        }

        if (method === "GET" && pathname.startsWith("/api/runs/")) {
          const rest = pathname.slice("/api/runs/".length);
          let rawRunId = rest;
          let subRoute: "sarif" | "otlp" | null = null;
          if (rest.endsWith("/sarif")) {
            rawRunId = rest.slice(0, -"/sarif".length);
            subRoute = "sarif";
          } else if (rest.endsWith("/otlp")) {
            rawRunId = rest.slice(0, -"/otlp".length);
            subRoute = "otlp";
          }
          const runId = safeDecodeParam(rawRunId);
          if (runId === null) {
            sendJson(res, 400, { error: "Invalid URL encoding in run ID" });
            return;
          }
          const run = await storage.getRun(runId);
          if (!run) {
            sendJson(res, 404, { error: `Run not found: ${runId}` });
            return;
          }
          if (subRoute === "sarif") {
            const sarifBody = JSON.stringify(toSarif(run), null, 2);
            res.writeHead(200, {
              ...SECURITY_HEADERS,
              "content-type": "application/sarif+json; charset=utf-8",
              "cache-control": "no-store",
            });
            res.end(sarifBody);
            return;
          }
          if (subRoute === "otlp") {
            const includeContent = urlObj.searchParams.get("includeContent") === "1";
            sendJson(res, 200, reportToOtlp(run, { includeContent }));
            return;
          }
          sendJson(res, 200, run);
          return;
        }

        if (method === "GET" && pathname === "/api/cassettes") {
          const cassettes = listCassettes(cassetteDir);
          sendJson(res, 200, { cassettes });
          return;
        }

        if (method === "GET" && pathname.startsWith("/api/cassettes/")) {
          const rest = pathname.slice("/api/cassettes/".length);
          let rawName = rest;
          let subRoute: "doctor" | "otlp" | null = null;
          if (rest.endsWith("/doctor")) {
            rawName = rest.slice(0, -"/doctor".length);
            subRoute = "doctor";
          } else if (rest.endsWith("/otlp")) {
            rawName = rest.slice(0, -"/otlp".length);
            subRoute = "otlp";
          }
          const decodedName = safeDecodeParam(rawName);
          if (decodedName === null) {
            sendJson(res, 400, { error: "Invalid URL encoding in cassette name" });
            return;
          }
          const cassette = readCassetteByName(cassetteDir, decodedName);
          if (!cassette) {
            sendJson(res, 404, { error: `Cassette not found: ${decodedName}` });
            return;
          }
          if (subRoute === "doctor") {
            sendJson(res, 200, doctorCassette(cassette, decodedName));
            return;
          }
          if (subRoute === "otlp") {
            const includeContent = urlObj.searchParams.get("includeContent") === "1";
            sendJson(res, 200, cassetteToOtlp(cassette, { includeContent }));
            return;
          }
          sendJson(res, 200, cassette);
          return;
        }

        sendJson(res, 404, { error: "Not found" });
      } catch (err) {
        sendJson(res, 500, { error: "Internal server error" });
      }
    }
  );

  try {
    await new Promise<void>((resolveListen, rejectListen) => {
      const onError = (err: Error) => {
        server.off("listening", onListening);
        rejectListen(err);
      };
      const onListening = () => {
        server.off("error", onError);
        resolveListen();
      };
      server.once("error", onError);
      server.once("listening", onListening);
      server.listen(port, host);
    });
  } catch (err) {
    await closeStorage();
    throw err;
  }

  const addr = server.address();
  const actualPort =
    typeof addr === "object" && addr !== null ? addr.port : port;
  const rawHost =
    typeof addr === "object" && addr !== null && addr.address !== "::"
      ? addr.address
      : host;
  const actualHost = rawHost;
  const displayHost =
    actualHost.includes(":") && !actualHost.startsWith("[")
      ? `[${actualHost}]`
      : actualHost;
  const url = `http://${displayHost}:${actualPort}`;

  const close = async (): Promise<void> => {
    server.closeAllConnections?.();
    await new Promise<void>((resolveClose, rejectClose) => {
      server.close((err) => {
        if (err) {
          rejectClose(err);
        } else {
          resolveClose();
        }
      });
    });
    await closeStorage();
  };

  return {
    url,
    host: actualHost,
    port: actualPort,
    server,
    close,
  };
}
