// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/reporters/otlp.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | zero-dependency offline OTLP/JSON trace exporter

import { createHash } from "node:crypto";
import { scrubText, scrubValue } from "../scrub.js";
import type {
  CassetteInteractionV1,
  CassetteV1,
  ReportTrialV1,
  ReportV1,
  SecurityFindingV1,
} from "../types.js";
import { EVALVCR_VERSION } from "../version.js";

export interface OtlpAnyValue {
  stringValue?: string;
  intValue?: string;
  doubleValue?: number;
  boolValue?: boolean;
  arrayValue?: {
    values: OtlpAnyValue[];
  };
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
    resource: {
      attributes: OtlpKeyValue[];
    };
    scopeSpans: Array<{
      scope: {
        name: string;
        version: string;
      };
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

function sha256Hex(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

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
  if (baseMs === null) {
    return { startNs: "0", endNs: "0" };
  }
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
    value: {
      arrayValue: {
        values: vals.map((v) => ({ stringValue: scrubText(v) })),
      },
    },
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

function isPlainRecord(val: unknown): val is Record<string, unknown> {
  return val !== null && typeof val === "object" && !Array.isArray(val);
}

function extractRequestModel(interaction: CassetteInteractionV1): string | undefined {
  if (interaction.request.sdk?.model) return interaction.request.sdk.model;
  if (isPlainRecord(interaction.request.body) && typeof interaction.request.body.model === "string") {
    return interaction.request.body.model;
  }
  return undefined;
}

function extractToolName(interaction: CassetteInteractionV1): string | undefined {
  const params = interaction.request.mcp?.params;
  if (isPlainRecord(params) && typeof params.name === "string") {
    return params.name;
  }
  return undefined;
}

function interactionSpanName(interaction: CassetteInteractionV1): string {
  if (interaction.kind === "mcp.stdio" || interaction.kind === "mcp.http") {
    const method = interaction.request.mcp?.method ?? interaction.kind;
    const tool = extractToolName(interaction);
    return scrubText(tool ? `mcp ${method} ${tool}` : `mcp ${method}`);
  }
  if (interaction.kind === "http.fetch") {
    const method = interaction.request.method ?? "GET";
    return scrubText(`HTTP ${method} ${interaction.request.target}`);
  }
  const model = extractRequestModel(interaction);
  return scrubText(model ? `${interaction.kind} ${model}` : interaction.kind);
}

function interactionToSpan(
  rootId: string,
  traceId: string,
  parentSpanId: string,
  interaction: CassetteInteractionV1,
  includeContent: boolean
): OtlpSpan {
  const spanId = makeSpanId(rootId, `interaction:${interaction.seq}`);
  const { startNs, endNs } = timeRangeNanos(interaction.timestamp, interaction.durationMs);
  const attrs: OtlpKeyValue[] = [
    intAttr("evalvcr.interaction.seq", interaction.seq),
    strAttr("evalvcr.interaction.fingerprint", interaction.fingerprint),
  ];

  if (
    interaction.kind === "llm.chat" ||
    interaction.kind === "llm.responses" ||
    interaction.kind === "agent.turn"
  ) {
    attrs.push(
      strAttr("gen_ai.operation.name", interaction.kind === "agent.turn" ? "invoke_agent" : "chat")
    );
    attrs.push(strAttr("gen_ai.provider.name", interaction.provider));
    const model = extractRequestModel(interaction);
    if (model) attrs.push(strAttr("gen_ai.request.model", model));
    if (interaction.response.sdk?.finishReason) {
      attrs.push(strArrayAttr("gen_ai.response.finish_reasons", [interaction.response.sdk.finishReason]));
    }
    if (interaction.usage?.inputTokens !== undefined) {
      attrs.push(intAttr("gen_ai.usage.input_tokens", interaction.usage.inputTokens));
    }
    if (interaction.usage?.outputTokens !== undefined) {
      attrs.push(intAttr("gen_ai.usage.output_tokens", interaction.usage.outputTokens));
    }
    if (interaction.usage?.costUsd !== undefined) {
      attrs.push(dblAttr("evalvcr.usage.cost_usd", interaction.usage.costUsd));
    }
  } else if (interaction.kind === "mcp.stdio" || interaction.kind === "mcp.http") {
    attrs.push(strAttr("rpc.system", "jsonrpc"));
    if (interaction.request.mcp?.method) {
      attrs.push(strAttr("rpc.method", interaction.request.mcp.method));
    }
    if (interaction.request.mcp?.transport) {
      attrs.push(strAttr("mcp.transport", interaction.request.mcp.transport));
    }
    if (interaction.request.mcp?.method === "tools/call") {
      attrs.push(strAttr("gen_ai.operation.name", "execute_tool"));
      const toolName = extractToolName(interaction);
      if (toolName) attrs.push(strAttr("gen_ai.tool.name", toolName));
    }
  } else if (interaction.kind === "http.fetch") {
    if (interaction.request.method) {
      attrs.push(strAttr("http.request.method", interaction.request.method));
    }
    attrs.push(strAttr("url.full", interaction.request.target));
    if (interaction.response.status !== undefined) {
      attrs.push(intAttr("http.response.status_code", interaction.response.status));
    }
  }

  if (includeContent) {
    if (interaction.request.body !== undefined) {
      attrs.push(
        strAttr(
          "evalvcr.request.body",
          JSON.stringify(scrubValue(interaction.request.body))
        )
      );
    }
    if (interaction.response.body !== undefined) {
      attrs.push(
        strAttr(
          "evalvcr.response.body",
          JSON.stringify(scrubValue(interaction.response.body))
        )
      );
    } else if (interaction.response.sdk?.text !== undefined) {
      attrs.push(strAttr("evalvcr.response.text", interaction.response.sdk.text));
    }
  }

  let statusCode = STATUS_CODE_OK;
  let statusMessage: string | undefined;
  if (interaction.response.error) {
    statusCode = STATUS_CODE_ERROR;
    statusMessage = scrubText(interaction.response.error.message);
  } else if (interaction.response.mcp?.error) {
    statusCode = STATUS_CODE_ERROR;
    statusMessage = scrubText(interaction.response.mcp.error.message);
  } else if (interaction.response.status !== undefined && interaction.response.status >= 400) {
    statusCode = STATUS_CODE_ERROR;
    statusMessage = `HTTP ${interaction.response.status}`;
  }

  return {
    traceId,
    spanId,
    parentSpanId,
    name: interactionSpanName(interaction),
    kind: SPAN_KIND_CLIENT,
    startTimeUnixNano: startNs,
    endTimeUnixNano: endNs,
    attributes: sortAttrs(attrs),
    events: [],
    status: statusMessage ? { code: statusCode, message: statusMessage } : { code: statusCode },
  };
}

export function cassetteToOtlp(
  cassette: CassetteV1,
  options?: OtlpExportOptions
): OtlpTraceExport {
  const serviceName = options?.serviceName ?? "evalvcr";
  const version = options?.version ?? cassette.runtime?.sdkVersion ?? EVALVCR_VERSION;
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
    ...interactions.map((item) => interactionToSpan(rootId, traceId, rootSpanId, item, includeContent)),
  ];

  return {
    resourceSpans: [
      {
        resource: {
          attributes: buildResourceAttrs(serviceName, language, version),
        },
        scopeSpans: [
          {
            scope: {
              name: "evalvcr",
              version,
            },
            spans,
          },
        ],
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
  if (finding.evidence) {
    attrs.push(strAttr("evalvcr.finding.evidence", finding.evidence));
  }
  return {
    timeUnixNano,
    name: "evalvcr.finding",
    attributes: sortAttrs(attrs),
  };
}

function traceSpanKind(kind: string): number {
  if (kind === "llm" || kind === "mcp" || kind === "tool") return SPAN_KIND_CLIENT;
  return SPAN_KIND_INTERNAL;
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
  const version = options?.version ?? report.runtime?.version ?? EVALVCR_VERSION;
  const language = report.runtime?.language ?? "typescript";
  const includeContent = options?.includeContent === true;

  const rootId = report.runId || "report";
  const traceId = makeTraceId(rootId);
  const runSpanId = makeSpanId(rootId, "run");
  const { startNs: runStartNs, endNs: runEndNs } = timeRangeNanos(report.createdAt, report.durationMs);
  const runBaseMs = parseIsoMs(report.createdAt);

  const runEvents = (report.findings ?? []).map((f) => findingToEvent(runStartNs, f));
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
      events: runEvents,
      status: { code: report.status === "passed" ? STATUS_CODE_OK : STATUS_CODE_ERROR },
    },
  ];

  for (const suite of report.suites ?? []) {
    const suiteSpanId = makeSpanId(rootId, `suite:${suite.id}`);
    const { startNs: suiteStartNs, endNs: suiteEndNs } = timeRangeNanos(
      report.createdAt,
      suite.durationMs
    );
    spans.push({
      traceId,
      spanId: suiteSpanId,
      parentSpanId: runSpanId,
      name: scrubText(suite.name),
      kind: SPAN_KIND_INTERNAL,
      startTimeUnixNano: suiteStartNs,
      endTimeUnixNano: suiteEndNs,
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
      const { startNs: caseStartNs, endNs: caseEndNs } = timeRangeNanos(
        report.createdAt,
        c.durationMs
      );
      const caseAttrs: OtlpKeyValue[] = [
        dblAttr("evalvcr.average_score", c.averageScore),
        strAttr("evalvcr.case.id", c.id),
        boolAttr("evalvcr.passed", c.passed),
      ];
      if (c.cassettePath) caseAttrs.push(strAttr("evalvcr.cassette_path", c.cassettePath));
      if (includeContent && c.input !== undefined) {
        caseAttrs.push(
          strAttr("evalvcr.case.input", JSON.stringify(scrubValue(c.input)))
        );
      }
      spans.push({
        traceId,
        spanId: caseSpanId,
        parentSpanId: suiteSpanId,
        name: scrubText(c.name),
        kind: SPAN_KIND_INTERNAL,
        startTimeUnixNano: caseStartNs,
        endTimeUnixNano: caseEndNs,
        attributes: sortAttrs(caseAttrs),
        events: [],
        status: { code: c.passed ? STATUS_CODE_OK : STATUS_CODE_ERROR },
      });

      for (const trial of c.trials ?? []) {
        const trialKey = `trial:${suite.id}:${c.id}:${trial.trialIndex}`;
        const trialSpanId = makeSpanId(rootId, trialKey);
        const { startNs: trialStartNs, endNs: trialEndNs } = timeRangeNanos(
          report.createdAt,
          trial.durationMs
        );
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
        if (trial.drift?.cassette) {
          trialAttrs.push(strAttr("evalvcr.drift.cassette", trial.drift.cassette));
        }
        if (trial.drift?.seq !== undefined) {
          trialAttrs.push(intAttr("evalvcr.drift.seq", trial.drift.seq));
        }
        if (trial.drift?.firstDiffPath) {
          trialAttrs.push(strAttr("evalvcr.drift.first_diff_path", trial.drift.firstDiffPath));
        }
        if (includeContent && trial.output !== undefined) {
          trialAttrs.push(
            strAttr(
              "evalvcr.trial.output",
              JSON.stringify(scrubValue(trial.output))
            )
          );
        }

        spans.push({
          traceId,
          spanId: trialSpanId,
          parentSpanId: caseSpanId,
          name: scrubText(`${c.name} [trial ${trial.trialIndex}]`),
          kind: SPAN_KIND_INTERNAL,
          startTimeUnixNano: trialStartNs,
          endTimeUnixNano: trialEndNs,
          attributes: sortAttrs(trialAttrs),
          events: buildTrialEvents(trial, trialStartNs),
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
            const start =
              runBaseMs * 1_000_000n + durationMsToNs(traceSpan.startMs);
            const end = start + durationMsToNs(traceSpan.durationMs);
            childStartNs = start.toString(10);
            childEndNs = end.toString(10);
          }
          const childAttrs: OtlpKeyValue[] = [
            strAttr("evalvcr.trace.kind", traceSpan.kind),
          ];
          const safeTraceAttrs = traceSpan.attributes
            ? (scrubValue(traceSpan.attributes) as Record<string, unknown>)
            : {};
          for (const [k, v] of Object.entries(safeTraceAttrs)) {
            const converted = attrFromUnknown(k, v);
            if (converted) childAttrs.push(converted);
          }
          spans.push({
            traceId,
            spanId: childSpanId,
            parentSpanId,
            name: scrubText(traceSpan.name),
            kind: traceSpanKind(traceSpan.kind),
            startTimeUnixNano: childStartNs,
            endTimeUnixNano: childEndNs,
            attributes: sortAttrs(childAttrs),
            events: [],
            status: {
              code: traceSpan.status === "ok" ? STATUS_CODE_OK : STATUS_CODE_ERROR,
            },
          });
        }
      }
    }
  }

  return {
    resourceSpans: [
      {
        resource: {
          attributes: buildResourceAttrs(serviceName, language, version),
        },
        scopeSpans: [
          {
            scope: {
              name: "evalvcr",
              version,
            },
            spans,
          },
        ],
      },
    ],
  };
}
