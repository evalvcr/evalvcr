// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/src/otlp.ts
// language: TypeScript | runtime: Browser SPA (ES2022) | zero-dependency offline OTLP/JSON GenAI trace exporter

import { scrubText, scrubValue } from "./scrub";
import { sha256Hex } from "./sha256";
import type {
  CassetteInteractionV1,
  CassetteV1,
  ReportTrialV1,
  ReportV1,
  SecurityFindingV1,
} from "./types";

export interface OtlpAnyValue {
  stringValue?: string;
  intValue?: string;
  doubleValue?: number;
  boolValue?: boolean;
  arrayValue?: { values: OtlpAnyValue[] };
}

export interface OtlpKeyValue {
  key: string;
  value: OtlpAnyValue;
}

export interface OtlpEvent {
  timeUnixNano: string;
  name: string;
  attributes: OtlpKeyValue[];
}

export interface OtlpSpan {
  traceId: string;
  spanId: string;
  parentSpanId?: string;
  name: string;
  kind: number;
  startTimeUnixNano: string;
  endTimeUnixNano: string;
  attributes: OtlpKeyValue[];
  events: OtlpEvent[];
  status: {
    code: number;
    message?: string;
  };
}

export interface OtlpTraceExport {
  resourceSpans: Array<{
    resource: { attributes: OtlpKeyValue[] };
    scopeSpans: Array<{
      scope: { name: string; version: string };
      spans: OtlpSpan[];
    }>;
  }>;
}

export interface OtlpExportOptions {
  serviceName?: string;
  version?: string;
  includeContent?: boolean;
}

const SPAN_KIND_INTERNAL = 1;
const SPAN_KIND_CLIENT = 3;
const STATUS_CODE_OK = 1;
const STATUS_CODE_ERROR = 2;

function makeTraceId(rootId: string): string {
  const hex = sha256Hex(`evalvcr:trace:${rootId}`).slice(0, 32);
  return /^0+$/.test(hex) ? `${hex.slice(0, 31)}1` : hex;
}

function makeSpanId(rootId: string, spanKey: string): string {
  const hex = sha256Hex(`evalvcr:span:${rootId}:${spanKey}`).slice(0, 16);
  return /^0+$/.test(hex) ? `${hex.slice(0, 15)}1` : hex;
}

function parseIsoMs(iso: unknown): bigint | null {
  if (typeof iso !== "string" || !iso.trim()) return null;
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return null;
  return BigInt(Math.trunc(ms));
}

function durationMsToNs(durationMs: unknown): bigint {
  if (typeof durationMs !== "number" || !Number.isFinite(durationMs) || durationMs <= 0) {
    return 0n;
  }
  return BigInt(Math.trunc(durationMs * 1_000_000));
}

function timeRangeNanos(iso: unknown, durationMs: unknown): { startNs: string; endNs: string } {
  const baseMs = parseIsoMs(iso);
  if (baseMs === null) return { startNs: "0", endNs: "0" };
  const start = baseMs * 1_000_000n;
  const end = start + durationMsToNs(durationMs);
  return { startNs: start.toString(10), endNs: end.toString(10) };
}

function sortAttrs(attrs: OtlpKeyValue[]): OtlpKeyValue[] {
  return attrs.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
}

function strAttr(key: string, val: string): OtlpKeyValue {
  return { key, value: { stringValue: scrubText(val) } };
}

function intAttr(key: string, val: number): OtlpKeyValue {
  return { key, value: { intValue: String(Math.trunc(val)) } };
}

function dblAttr(key: string, val: number): OtlpKeyValue {
  return { key, value: { doubleValue: Number.isFinite(val) ? val : 0 } };
}

function boolAttr(key: string, val: boolean): OtlpKeyValue {
  return { key, value: { boolValue: val } };
}

function strArrayAttr(key: string, vals: string[]): OtlpKeyValue {
  return {
    key,
    value: { arrayValue: { values: vals.map((v) => ({ stringValue: scrubText(v) })) } },
  };
}

function attrFromUnknown(key: string, val: unknown): OtlpKeyValue | null {
  if (typeof val === "string") return strAttr(key, val);
  if (typeof val === "boolean") return boolAttr(key, val);
  if (typeof val === "number" && Number.isFinite(val)) {
    return Number.isInteger(val) ? intAttr(key, val) : dblAttr(key, val);
  }
  if (Array.isArray(val) && val.every((v) => typeof v === "string")) {
    return strArrayAttr(key, val);
  }
  return null;
}

function isPlainRecord(val: unknown): val is Record<string, unknown> {
  return val !== null && typeof val === "object" && !Array.isArray(val);
}

function buildResourceAttrs(
  serviceName: string,
  language: string,
  version: string
): OtlpKeyValue[] {
  return sortAttrs([
    strAttr("service.name", serviceName),
    strAttr("telemetry.sdk.language", language),
    strAttr("telemetry.sdk.name", "evalvcr"),
    strAttr("telemetry.sdk.version", version),
  ]);
}

function extractRequestModel(ix: CassetteInteractionV1): string | undefined {
  if (ix.request.sdk?.model) return ix.request.sdk.model;
  if (isPlainRecord(ix.request.body) && typeof ix.request.body.model === "string") {
    return ix.request.body.model;
  }
  return undefined;
}

function extractToolName(ix: CassetteInteractionV1): string | undefined {
  const params = ix.request.mcp?.params;
  if (isPlainRecord(params) && typeof params.name === "string") return params.name;
  return undefined;
}

function interactionSpanName(ix: CassetteInteractionV1): string {
  if (ix.kind === "mcp.stdio" || ix.kind === "mcp.http") {
    const method = ix.request.mcp?.method ?? ix.kind;
    const tool = extractToolName(ix);
    return scrubText(tool ? `mcp ${method} ${tool}` : `mcp ${method}`);
  }
  if (ix.kind === "http.fetch") {
    const method = ix.request.method ?? "GET";
    return scrubText(`HTTP ${method} ${ix.request.target}`);
  }
  const model = extractRequestModel(ix);
  return scrubText(model ? `${ix.kind} ${model}` : ix.kind);
}

export function cassetteToOtlp(
  cassette: CassetteV1,
  options?: OtlpExportOptions
): OtlpTraceExport {
  const serviceName = options?.serviceName ?? "evalvcr";
  const version = options?.version ?? cassette.runtime?.sdkVersion ?? "0.7.0";
  const language = cassette.runtime?.language ?? "typescript";
  const includeContent = options?.includeContent === true;

  const rootId = cassette.id || cassette.name || "cassette";
  const traceId = makeTraceId(rootId);
  const rootSpanId = makeSpanId(rootId, "cassette");
  const interactions = cassette.interactions ?? [];
  const totalDurationMs = interactions.reduce(
    (sum, item) => sum + (typeof item.durationMs === "number" && item.durationMs > 0 ? item.durationMs : 0),
    0
  );
  const { startNs, endNs } = timeRangeNanos(cassette.createdAt, totalDurationMs);

  const rootSpan: OtlpSpan = {
    traceId,
    spanId: rootSpanId,
    name: scrubText(cassette.name || "cassette"),
    kind: SPAN_KIND_INTERNAL,
    startTimeUnixNano: startNs,
    endTimeUnixNano: endNs,
    attributes: sortAttrs([
      strAttr("evalvcr.cassette.id", cassette.id),
      strAttr("evalvcr.cassette.name", cassette.name),
      intAttr("evalvcr.cassette.interactions", interactions.length),
    ]),
    events: [],
    status: { code: STATUS_CODE_OK },
  };

  const spans: OtlpSpan[] = [
    rootSpan,
    ...interactions.map((ix) => {
      const spanId = makeSpanId(rootId, `interaction:${ix.seq}`);
      const range = timeRangeNanos(ix.timestamp, ix.durationMs);
      const attrs: OtlpKeyValue[] = [
        intAttr("evalvcr.interaction.seq", ix.seq),
        strAttr("evalvcr.interaction.fingerprint", ix.fingerprint),
      ];
      if (ix.kind === "llm.chat" || ix.kind === "llm.responses" || ix.kind === "agent.turn") {
        attrs.push(strAttr("gen_ai.operation.name", ix.kind === "agent.turn" ? "invoke_agent" : "chat"));
        attrs.push(strAttr("gen_ai.provider.name", ix.provider));
        const model = extractRequestModel(ix);
        if (model) attrs.push(strAttr("gen_ai.request.model", model));
        if (ix.response.sdk?.finishReason) {
          attrs.push(strArrayAttr("gen_ai.response.finish_reasons", [ix.response.sdk.finishReason]));
        }
        if (ix.usage?.inputTokens !== undefined) {
          attrs.push(intAttr("gen_ai.usage.input_tokens", ix.usage.inputTokens));
        }
        if (ix.usage?.outputTokens !== undefined) {
          attrs.push(intAttr("gen_ai.usage.output_tokens", ix.usage.outputTokens));
        }
        if (ix.usage?.costUsd !== undefined) {
          attrs.push(dblAttr("evalvcr.usage.cost_usd", ix.usage.costUsd));
        }
      } else if (ix.kind === "mcp.stdio" || ix.kind === "mcp.http") {
        attrs.push(strAttr("rpc.system", "jsonrpc"));
        if (ix.request.mcp?.method) attrs.push(strAttr("rpc.method", ix.request.mcp.method));
        if (ix.request.mcp?.transport) attrs.push(strAttr("mcp.transport", ix.request.mcp.transport));
        if (ix.request.mcp?.method === "tools/call") {
          attrs.push(strAttr("gen_ai.operation.name", "execute_tool"));
          const toolName = extractToolName(ix);
          if (toolName) attrs.push(strAttr("gen_ai.tool.name", toolName));
        }
      } else if (ix.kind === "http.fetch") {
        if (ix.request.method) attrs.push(strAttr("http.request.method", ix.request.method));
        attrs.push(strAttr("url.full", ix.request.target));
        if (ix.response.status !== undefined) {
          attrs.push(intAttr("http.response.status_code", ix.response.status));
        }
      }
      if (includeContent) {
        if (ix.request.body !== undefined) {
          attrs.push(strAttr("evalvcr.request.body", JSON.stringify(scrubValue(ix.request.body))));
        }
        if (ix.response.body !== undefined) {
          attrs.push(strAttr("evalvcr.response.body", JSON.stringify(scrubValue(ix.response.body))));
        } else if (ix.response.sdk?.text !== undefined) {
          attrs.push(strAttr("evalvcr.response.text", ix.response.sdk.text));
        }
      }
      let statusCode = STATUS_CODE_OK;
      let statusMessage: string | undefined;
      if (ix.response.error) {
        statusCode = STATUS_CODE_ERROR;
        statusMessage = scrubText(ix.response.error.message);
      } else if (ix.response.mcp?.error) {
        statusCode = STATUS_CODE_ERROR;
        statusMessage = scrubText(ix.response.mcp.error.message);
      } else if (ix.response.status !== undefined && ix.response.status >= 400) {
        statusCode = STATUS_CODE_ERROR;
        statusMessage = `HTTP ${ix.response.status}`;
      }
      return {
        traceId,
        spanId,
        parentSpanId: rootSpanId,
        name: interactionSpanName(ix),
        kind: SPAN_KIND_CLIENT,
        startTimeUnixNano: range.startNs,
        endTimeUnixNano: range.endNs,
        attributes: sortAttrs(attrs),
        events: [],
        status: statusMessage ? { code: statusCode, message: statusMessage } : { code: statusCode },
      };
    }),
  ];

  return {
    resourceSpans: [
      {
        resource: { attributes: buildResourceAttrs(serviceName, language, version) },
        scopeSpans: [{ scope: { name: "evalvcr", version }, spans }],
      },
    ],
  };
}

function findingToEvent(timeUnixNano: string, finding: SecurityFindingV1): OtlpEvent {
  const attrs: OtlpKeyValue[] = [
    strAttr("evalvcr.finding.rule_id", finding.ruleId),
    strAttr("evalvcr.finding.severity", finding.severity),
    strAttr("evalvcr.finding.message", finding.message),
    strAttr("evalvcr.finding.remediation", finding.remediation),
  ];
  if (finding.evidence) attrs.push(strAttr("evalvcr.finding.evidence", finding.evidence));
  return { timeUnixNano, name: "evalvcr.finding", attributes: sortAttrs(attrs) };
}

function buildTrialEvents(trial: ReportTrialV1, timeUnixNano: string): OtlpEvent[] {
  const events: OtlpEvent[] = [];
  for (const scorer of trial.scores ?? []) {
    events.push({
      timeUnixNano,
      name: "evalvcr.scorer",
      attributes: sortAttrs([
        strAttr("evalvcr.scorer.name", scorer.name),
        boolAttr("evalvcr.scorer.passed", scorer.passed ?? true),
        dblAttr("evalvcr.scorer.score", scorer.score),
      ]),
    });
    for (const finding of scorer.findings ?? []) {
      events.push(findingToEvent(timeUnixNano, finding));
    }
  }
  return events;
}

export function reportToOtlp(
  report: ReportV1,
  options?: OtlpExportOptions
): OtlpTraceExport {
  const serviceName = options?.serviceName ?? "evalvcr";
  const version = options?.version ?? report.runtime?.version ?? "0.7.0";
  const language = report.runtime?.language ?? "typescript";
  const includeContent = options?.includeContent === true;

  const rootId = report.runId || "report";
  const traceId = makeTraceId(rootId);
  const runSpanId = makeSpanId(rootId, "run");
  const { startNs: runStartNs, endNs: runEndNs } = timeRangeNanos(report.createdAt, report.durationMs);
  const runBaseMs = parseIsoMs(report.createdAt);

  const spans: OtlpSpan[] = [
    {
      traceId,
      spanId: runSpanId,
      name: `evalvcr.run ${report.mode}`,
      kind: SPAN_KIND_INTERNAL,
      startTimeUnixNano: runStartNs,
      endTimeUnixNano: runEndNs,
      attributes: sortAttrs([
        strAttr("evalvcr.mode", report.mode),
        strAttr("evalvcr.run_id", report.runId),
        strAttr("evalvcr.status", report.status),
        dblAttr("evalvcr.threshold", report.threshold),
        intAttr("evalvcr.summary.cases_total", report.summary.casesTotal),
        intAttr("evalvcr.summary.cases_passed", report.summary.casesPassed),
        intAttr("evalvcr.summary.cases_failed", report.summary.casesFailed),
        intAttr("evalvcr.summary.total_tokens", report.summary.totalTokens),
        dblAttr("evalvcr.usage.cost_usd", report.summary.totalCostUsd),
      ]),
      events: (report.findings ?? []).map((f) => findingToEvent(runStartNs, f)),
      status: { code: report.status === "passed" ? STATUS_CODE_OK : STATUS_CODE_ERROR },
    },
  ];

  for (const suite of report.suites ?? []) {
    const suiteSpanId = makeSpanId(rootId, `suite:${suite.id}`);
    const sRange = timeRangeNanos(report.createdAt, suite.durationMs);
    spans.push({
      traceId,
      spanId: suiteSpanId,
      parentSpanId: runSpanId,
      name: scrubText(suite.name),
      kind: SPAN_KIND_INTERNAL,
      startTimeUnixNano: sRange.startNs,
      endTimeUnixNano: sRange.endNs,
      attributes: sortAttrs([
        dblAttr("evalvcr.average_score", suite.averageScore),
        boolAttr("evalvcr.passed", suite.passed),
        strAttr("evalvcr.suite.file", suite.file),
        strAttr("evalvcr.suite.id", suite.id),
      ]),
      events: [],
      status: { code: suite.passed ? STATUS_CODE_OK : STATUS_CODE_ERROR },
    });

    for (const c of suite.cases ?? []) {
      const caseSpanId = makeSpanId(rootId, `case:${suite.id}:${c.id}`);
      const cRange = timeRangeNanos(report.createdAt, c.durationMs);
      const caseAttrs: OtlpKeyValue[] = [
        dblAttr("evalvcr.average_score", c.averageScore),
        strAttr("evalvcr.case.id", c.id),
        boolAttr("evalvcr.passed", c.passed),
      ];
      if (c.cassettePath) caseAttrs.push(strAttr("evalvcr.cassette_path", c.cassettePath));
      if (includeContent && c.input !== undefined) {
        caseAttrs.push(strAttr("evalvcr.case.input", JSON.stringify(scrubValue(c.input))));
      }
      spans.push({
        traceId,
        spanId: caseSpanId,
        parentSpanId: suiteSpanId,
        name: scrubText(c.name),
        kind: SPAN_KIND_INTERNAL,
        startTimeUnixNano: cRange.startNs,
        endTimeUnixNano: cRange.endNs,
        attributes: sortAttrs(caseAttrs),
        events: [],
        status: { code: c.passed ? STATUS_CODE_OK : STATUS_CODE_ERROR },
      });

      for (const trial of c.trials ?? []) {
        const trialKey = `trial:${suite.id}:${c.id}:${trial.trialIndex}`;
        const trialSpanId = makeSpanId(rootId, trialKey);
        const tRange = timeRangeNanos(report.createdAt, trial.durationMs);
        const trialAttrs: OtlpKeyValue[] = [
          strAttr("evalvcr.mode", report.mode),
          boolAttr("evalvcr.passed", trial.passed),
          dblAttr("evalvcr.score", trial.score),
          intAttr("evalvcr.trial.index", trial.trialIndex),
        ];
        if (trial.usage) {
          trialAttrs.push(intAttr("gen_ai.usage.input_tokens", trial.usage.inputTokens));
          trialAttrs.push(intAttr("gen_ai.usage.output_tokens", trial.usage.outputTokens));
          trialAttrs.push(dblAttr("evalvcr.usage.cost_usd", trial.usage.costUsd));
        }
        if (trial.drift?.cassette) trialAttrs.push(strAttr("evalvcr.drift.cassette", trial.drift.cassette));
        if (trial.drift?.seq !== undefined) trialAttrs.push(intAttr("evalvcr.drift.seq", trial.drift.seq));
        if (trial.drift?.firstDiffPath) {
          trialAttrs.push(strAttr("evalvcr.drift.first_diff_path", trial.drift.firstDiffPath));
        }
        if (includeContent && trial.output !== undefined) {
          trialAttrs.push(strAttr("evalvcr.trial.output", JSON.stringify(scrubValue(trial.output))));
        }
        spans.push({
          traceId,
          spanId: trialSpanId,
          parentSpanId: caseSpanId,
          name: scrubText(`${c.name} [trial ${trial.trialIndex}]`),
          kind: SPAN_KIND_INTERNAL,
          startTimeUnixNano: tRange.startNs,
          endTimeUnixNano: tRange.endNs,
          attributes: sortAttrs(trialAttrs),
          events: buildTrialEvents(trial, tRange.startNs),
          status: trial.error
            ? { code: STATUS_CODE_ERROR, message: scrubText(trial.error) }
            : { code: trial.passed ? STATUS_CODE_OK : STATUS_CODE_ERROR },
        });

        for (const traceSpan of trial.traces ?? []) {
          const childSpanId = makeSpanId(rootId, `${trialKey}:trace:${traceSpan.spanId}`);
          const parentSpanId = traceSpan.parentSpanId
            ? makeSpanId(rootId, `${trialKey}:trace:${traceSpan.parentSpanId}`)
            : trialSpanId;
          let childStartNs = "0";
          let childEndNs = "0";
          if (runBaseMs !== null) {
            const start = runBaseMs * 1_000_000n + durationMsToNs(traceSpan.startMs);
            const end = start + durationMsToNs(traceSpan.durationMs);
            childStartNs = start.toString(10);
            childEndNs = end.toString(10);
          }
          const childAttrs: OtlpKeyValue[] = [strAttr("evalvcr.trace.kind", traceSpan.kind)];
          const safeTraceAttrs = traceSpan.attributes
            ? (scrubValue(traceSpan.attributes) as Record<string, unknown>)
            : {};
          for (const [k, v] of Object.entries(safeTraceAttrs)) {
            const converted = attrFromUnknown(k, v);
            if (converted) childAttrs.push(converted);
          }
          const kind =
            traceSpan.kind === "llm" || traceSpan.kind === "mcp" || traceSpan.kind === "tool"
              ? SPAN_KIND_CLIENT
              : SPAN_KIND_INTERNAL;
          spans.push({
            traceId,
            spanId: childSpanId,
            parentSpanId,
            name: scrubText(traceSpan.name),
            kind,
            startTimeUnixNano: childStartNs,
            endTimeUnixNano: childEndNs,
            attributes: sortAttrs(childAttrs),
            events: [],
            status: { code: traceSpan.status === "ok" ? STATUS_CODE_OK : STATUS_CODE_ERROR },
          });
        }
      }
    }
  }

  return {
    resourceSpans: [
      {
        resource: { attributes: buildResourceAttrs(serviceName, language, version) },
        scopeSpans: [{ scope: { name: "evalvcr", version }, spans }],
      },
    ],
  };
}
