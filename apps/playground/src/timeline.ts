// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/src/timeline.ts
// language: TypeScript | runtime: Browser SPA (ES2022) | timeline builders for TraceSpanV1 & CassetteV1

import {
  resolveTraversalBudget,
  type TraversalBudget,
} from "./complexity";
import type {
  CassetteInteractionV1,
  CassetteV1,
  ReportV1,
  TimelineEntry,
  TraceSpanV1,
} from "./types";

function mapInteractionKind(
  kind: CassetteInteractionV1["kind"]
): TimelineEntry["kind"] {
  if (kind === "mcp.stdio" || kind === "mcp.http") {
    return "mcp";
  }
  if (kind === "llm.chat" || kind === "llm.responses") {
    return "llm";
  }
  if (kind === "agent.turn") {
    return "tool";
  }
  return "http";
}

function orderSpansHierarchy(
  spans: TraceSpanV1[],
  budget?: TraversalBudget
): Array<{
  span: TraceSpanV1;
  depth: number;
}> {
  const resolved = resolveTraversalBudget(budget);
  const byId = new Map<string, TraceSpanV1>();
  for (const span of spans) {
    byId.set(span.spanId, span);
  }

  const childrenByParent = new Map<string, TraceSpanV1[]>();
  const roots: TraceSpanV1[] = [];

  const sortedByTime = [...spans].sort((a, b) => a.startMs - b.startMs);
  for (const span of sortedByTime) {
    const parentId = span.parentSpanId;
    if (!parentId || parentId === span.spanId || !byId.has(parentId)) {
      roots.push(span);
    } else {
      const list = childrenByParent.get(parentId) ?? [];
      list.push(span);
      childrenByParent.set(parentId, list);
    }
  }

  const ordered: Array<{ span: TraceSpanV1; depth: number }> = [];
  const visited = new Set<string>();

  const traverseFrom = (startSpan: TraceSpanV1): void => {
    const stack: Array<{ span: TraceSpanV1; depth: number }> = [
      { span: startSpan, depth: 0 },
    ];
    while (stack.length > 0 && ordered.length < resolved.maxNodes) {
      const current = stack.pop()!;
      if (visited.has(current.span.spanId)) {
        continue;
      }
      visited.add(current.span.spanId);
      ordered.push({
        span: current.span,
        depth: Math.min(8, current.depth),
      });
      const children = childrenByParent.get(current.span.spanId);
      if (children) {
        for (let i = children.length - 1; i >= 0; i -= 1) {
          const child = children[i]!;
          if (!visited.has(child.spanId)) {
            stack.push({ span: child, depth: current.depth + 1 });
          }
        }
      }
    }
  };

  for (const root of roots) {
    if (ordered.length >= resolved.maxNodes) break;
    if (!visited.has(root.spanId)) {
      traverseFrom(root);
    }
  }
  // Handle any disconnected cyclic spans gracefully
  for (const span of sortedByTime) {
    if (ordered.length >= resolved.maxNodes) break;
    if (!visited.has(span.spanId)) {
      traverseFrom(span);
    }
  }
  return ordered;
}

export function buildTimelineFromReport(
  report: ReportV1,
  budget?: TraversalBudget
): {
  entries: TimelineEntry[];
  totalDurationMs: number;
  totalTokens: number;
  totalCostUsd: number;
} {
  const resolved = resolveTraversalBudget(budget);
  const entries: TimelineEntry[] = [];
  let offsetCursor = 0;

  for (const suite of report.suites ?? []) {
    for (const c of suite.cases ?? []) {
      for (const trial of c.trials ?? []) {
        const traces = Array.isArray(trial.traces) ? trial.traces : [];
        const orderedSpans = orderSpansHierarchy(traces, resolved);
        if (orderedSpans.length === 0) {
          entries.push({
            id: `${c.id}-t${trial.trialIndex}`,
            label: `${c.name} (trial #${trial.trialIndex + 1})`,
            sublabel: suite.name,
            kind: "eval",
            depth: 0,
            startMs: offsetCursor,
            durationMs: trial.durationMs,
            status: trial.passed && !trial.error ? "ok" : "error",
            tokens: trial.usage?.totalTokens,
            costUsd: trial.usage?.costUsd,
            detail: {
              suite: suite.name,
              caseName: c.name,
              input: c.input,
              expected: c.expected,
              output: trial.output,
              score: trial.score,
              passed: trial.passed,
              scores: trial.scores,
              error: trial.error,
              cassettePath: c.cassettePath,
            },
          });
          offsetCursor += Math.max(1, trial.durationMs);
          continue;
        }

        let minStart = Number.POSITIVE_INFINITY;
        for (const { span } of orderedSpans) {
          if (span.startMs < minStart) {
            minStart = span.startMs;
          }
        }
        let maxEnd = 0;
        for (const { span } of orderedSpans) {
          const end = Math.max(0, span.startMs - minStart) + span.durationMs;
          if (end > maxEnd) {
            maxEnd = end;
          }
        }

        for (const { span, depth } of orderedSpans) {
          const attrs = span.attributes ?? {};
          const tokens =
            typeof attrs.totalTokens === "number"
              ? attrs.totalTokens
              : typeof attrs.tokens === "number"
                ? attrs.tokens
                : undefined;
          const costUsd =
            typeof attrs.costUsd === "number" ? attrs.costUsd : undefined;
          entries.push({
            id: `${c.id}-t${trial.trialIndex}-${span.spanId}`,
            label: span.name,
            sublabel: `${suite.name} / ${c.name} (trial #${trial.trialIndex + 1})`,
            kind: span.kind,
            depth,
            startMs: offsetCursor + Math.max(0, span.startMs - minStart),
            durationMs: span.durationMs,
            status: span.status,
            tokens,
            costUsd,
            detail: {
              spanId: span.spanId,
              parentSpanId: span.parentSpanId,
              caseName: c.name,
              attributes: span.attributes ?? {},
            },
          });
        }
        offsetCursor += Math.max(1, maxEnd, trial.durationMs);
      }
    }
  }

  return {
    entries,
    totalDurationMs: Math.max(offsetCursor, report.summary.totalDurationMs, 1),
    totalTokens: report.summary.totalTokens,
    totalCostUsd: report.summary.totalCostUsd,
  };
}

export function buildTimelineFromCassette(cassette: CassetteV1): {
  entries: TimelineEntry[];
  totalDurationMs: number;
  totalTokens: number;
  totalCostUsd: number;
} {
  const entries: TimelineEntry[] = [];
  let cursor = 0;
  let totalTokens = 0;
  let totalCostUsd = 0;
  let sawLlmTurn = false;

  for (const interaction of cassette.interactions ?? []) {
    const usage = interaction.usage;
    const inputTokens = typeof usage?.inputTokens === "number" ? usage.inputTokens : 0;
    const outputTokens = typeof usage?.outputTokens === "number" ? usage.outputTokens : 0;
    const tokens =
      typeof usage?.totalTokens === "number"
        ? usage.totalTokens
        : usage
          ? inputTokens + outputTokens || undefined
          : undefined;
    if (typeof tokens === "number") {
      totalTokens += tokens;
    }
    if (typeof interaction.usage?.costUsd === "number") {
      totalCostUsd += interaction.usage.costUsd;
    }

    const hasError = Boolean(
      interaction.response.error || interaction.response.mcp?.error
    );
    const labelParts = [
      `#${interaction.seq}`,
      interaction.request.mcp?.method ??
        interaction.request.sdk?.operation ??
        interaction.request.target,
    ];
    const sdkToolCalls = interaction.response?.sdk?.toolCalls;
    const bodyObj =
      interaction.response?.body &&
      typeof interaction.response.body === "object" &&
      !Array.isArray(interaction.response.body)
        ? (interaction.response.body as Record<string, unknown>)
        : null;
    const bodyToolCalls = Array.isArray(bodyObj?.tool_calls)
      ? bodyObj.tool_calls
      : Array.isArray(bodyObj?.toolCalls)
        ? bodyObj.toolCalls
        : undefined;
    const toolCalls = Array.isArray(sdkToolCalls) ? sdkToolCalls : bodyToolCalls;
    const toolCallNames = Array.isArray(toolCalls)
      ? toolCalls
          .map((tc) =>
            tc && typeof tc === "object" && "name" in tc
              ? (tc as { name?: unknown }).name
              : undefined
          )
          .filter((name): name is string => typeof name === "string" && name.length > 0)
      : undefined;
    const model = interaction.request.sdk?.model;
    const chunkCount = interaction.response.sdk?.chunks?.length;
    const sessionId =
      interaction.request.headers?.["Mcp-Session-Id"] ??
      interaction.request.headers?.["mcp-session-id"] ??
      interaction.response.headers?.["Mcp-Session-Id"] ??
      interaction.response.headers?.["mcp-session-id"];
    const lastEventId =
      interaction.request.headers?.["Last-Event-ID"] ??
      interaction.request.headers?.["last-event-id"];
    const sublabelParts = [`${interaction.provider} · ${interaction.kind}`];
    if (model) {
      sublabelParts.push(model);
    }
    if (sessionId) {
      sublabelParts.push(`session=${sessionId}`);
    }
    if (lastEventId) {
      sublabelParts.push(`Last-Event-ID=${lastEventId}`);
    }
    if (typeof chunkCount === "number") {
      sublabelParts.push(`${chunkCount} chunks`);
    }
    if (toolCallNames?.length) {
      sublabelParts.push(`toolCalls: ${toolCallNames.join(", ")}`);
    }
    const sublabel = sublabelParts.join(" · ");

    const isMcp =
      interaction.kind === "mcp.stdio" || interaction.kind === "mcp.http";
    const isLlmOrAgent =
      interaction.kind === "llm.chat" ||
      interaction.kind === "llm.responses" ||
      interaction.kind === "agent.turn";

    // Only indent an MCP tool call when it follows an LLM or agent turn; never emit an orphan guide on seq #0.
    const depth = isMcp && sawLlmTurn ? 1 : 0;
    if (isLlmOrAgent) {
      sawLlmTurn = true;
    }

    entries.push({
      id: `seq-${interaction.seq}-${String(interaction.fingerprint ?? "").slice(0, 8)}`,
      label: labelParts.join(" "),
      sublabel,
      kind: mapInteractionKind(interaction.kind),
      depth,
      startMs: cursor,
      durationMs: interaction.durationMs,
      status: hasError ? "error" : "ok",
      tokens,
      costUsd: interaction.usage?.costUsd,
      scrubbedCount: interaction.scrubbedFields?.length ?? 0,
      detail: interaction,
    });
    cursor += Math.max(1, interaction.durationMs);
  }

  return {
    entries,
    totalDurationMs: Math.max(cursor, 1),
    totalTokens,
    totalCostUsd: Math.round(totalCostUsd * 1_000_000) / 1_000_000,
  };
}
