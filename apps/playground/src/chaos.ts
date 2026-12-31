// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/src/chaos.ts
// language: TypeScript | runtime: Browser SPA (ES2022) | deterministic fault-injection & chaos replay simulator

import { scrubText, scrubValue } from "./scrub";
import type {
  CassetteInteractionRequestV1,
  CassetteInteractionV1,
  CassetteV1,
  InteractionKind,
} from "./types";

export const DEFAULT_FAULT_SEED = 0x6d2b79f5;
export const MAX_FAULT_DELAY_MS = 60_000;
export const DEFAULT_MAX_TOTAL_DELAY_MS = 120_000;

export type FaultActionType =
  | "http_status"
  | "timeout"
  | "truncated_stream"
  | "mcp_error"
  | "malformed_json";

export interface FaultMatcher {
  seq?: number | readonly number[];
  kind?: InteractionKind | readonly InteractionKind[];
  provider?: string;
  httpMethod?: string;
  targetIncludes?: string;
  mcpMethod?: string;
  mcpToolName?: string;
  occurrence?: number | readonly number[];
  probability?: number;
}

export interface HttpStatusFaultAction {
  type: "http_status";
  status: number;
  headers?: Record<string, string>;
  body?: unknown;
}

export interface TimeoutFaultAction {
  type: "timeout";
  message?: string;
  delayMs?: number;
}

export interface TruncatedStreamFaultAction {
  type: "truncated_stream";
  keepChunks: number;
  errorMessage?: string;
}

export interface McpErrorFaultAction {
  type: "mcp_error";
  code: number;
  message: string;
  data?: unknown;
}

export interface MalformedJsonFaultAction {
  type: "malformed_json";
  rawBody?: string;
}

export type FaultAction =
  | HttpStatusFaultAction
  | TimeoutFaultAction
  | TruncatedStreamFaultAction
  | McpErrorFaultAction
  | MalformedJsonFaultAction;

export interface FaultRule {
  id?: string;
  match: FaultMatcher;
  action: FaultAction;
  consumeInteraction?: boolean;
  seed?: number;
}

export interface FaultEvent {
  attempt: number;
  ruleId: string;
  faultType: FaultActionType;
  kind: InteractionKind;
  provider: string;
  target: string;
  consumedInteraction: boolean;
}

export interface ChaosInteractionOutcome {
  seq: number;
  kind: InteractionKind;
  provider: string;
  target: string;
  injected: boolean;
  event?: FaultEvent;
  detail: string;
  simulatedDelayMs: number;
}

export interface ChaosSimulationResult {
  seed: number;
  maxTotalDelayMs: number;
  totalSimulatedDelayMs: number;
  budgetExceeded: boolean;
  totalInteractions: number;
  injectedCount: number;
  events: FaultEvent[];
  outcomes: ChaosInteractionOutcome[];
}

export function createSeededRng(seed: number = DEFAULT_FAULT_SEED): () => number {
  if (typeof seed !== "number" || !Number.isSafeInteger(seed)) {
    throw new Error(`Invalid fault seed: expected safe integer, got ${String(seed)}`);
  }
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state) >>> 0;
    t = (((t + Math.imul(t ^ (t >>> 7), 61 | t)) >>> 0) ^ t) >>> 0;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function toSet<T>(val: T | readonly T[] | undefined): Set<T> | undefined {
  if (val === undefined) return undefined;
  return new Set(Array.isArray(val) ? (val as readonly T[]) : [val as T]);
}

function extractMcpToolName(req: CassetteInteractionRequestV1): string | undefined {
  const params = req.mcp?.params;
  if (typeof params === "object" && params !== null && !Array.isArray(params)) {
    const name = (params as Record<string, unknown>).name;
    if (typeof name === "string") return name;
  }
  return undefined;
}

function matchesStatic(
  matcher: FaultMatcher,
  ix: CassetteInteractionV1,
  slotIndex: number,
  scrubbedTarget: string
): boolean {
  const seqSet = toSet(matcher.seq);
  if (seqSet !== undefined && !seqSet.has(slotIndex)) return false;

  const kindSet = toSet(matcher.kind);
  if (kindSet !== undefined && !kindSet.has(ix.kind)) return false;

  if (matcher.provider !== undefined && ix.provider !== matcher.provider) {
    return false;
  }
  if (matcher.httpMethod !== undefined) {
    const method = (ix.request.method ?? "POST").toUpperCase();
    if (method !== matcher.httpMethod.toUpperCase()) return false;
  }
  if (matcher.targetIncludes !== undefined && !scrubbedTarget.includes(matcher.targetIncludes)) {
    return false;
  }
  if (matcher.mcpMethod !== undefined && ix.request.mcp?.method !== matcher.mcpMethod) {
    return false;
  }
  if (matcher.mcpToolName !== undefined && extractMcpToolName(ix.request) !== matcher.mcpToolName) {
    return false;
  }
  return true;
}

function describeAction(action: FaultAction): string {
  switch (action.type) {
    case "http_status":
      return `HTTP ${action.status} injected`;
    case "timeout":
      return `Timeout${action.delayMs ? ` (${action.delayMs}ms)` : ""}: ${action.message ?? "ETIMEDOUT"}`;
    case "truncated_stream":
      return `Truncated SSE stream after ${action.keepChunks} chunk(s)`;
    case "mcp_error":
      return `MCP error ${action.code}: ${action.message}`;
    case "malformed_json":
      return `Malformed JSON (${action.rawBody ?? "{truncated"})`;
  }
}

export function simulateChaosReplay(
  cassette: CassetteV1,
  rules: readonly FaultRule[],
  seed: number = DEFAULT_FAULT_SEED,
  maxTotalDelayMs: number = DEFAULT_MAX_TOTAL_DELAY_MS
): ChaosSimulationResult {
  const globalRng = createSeededRng(seed);
  const compiled = rules.map((rule, idx) => ({
    id: scrubText(rule.id && rule.id.trim() ? rule.id.trim() : `fault-${idx}`),
    match: rule.match,
    action: scrubValue(rule.action),
    consumeInteraction: rule.consumeInteraction === true,
    occurrenceSet:
      rule.match.occurrence !== undefined
        ? toSet(rule.match.occurrence)
        : rule.match.probability === undefined
          ? new Set([1])
          : undefined,
    rng: rule.seed !== undefined ? createSeededRng(rule.seed) : globalRng,
    matchCount: 0,
  }));

  let totalSimulatedDelayMs = 0;
  let budgetExceeded = false;
  const events: FaultEvent[] = [];
  const outcomes: ChaosInteractionOutcome[] = [];
  const interactions = cassette.interactions ?? [];

  for (let i = 0; i < interactions.length; i += 1) {
    const ix = interactions[i]!;
    const scrubbedTarget = scrubText(ix.request.target);
    let appliedRule: (typeof compiled)[number] | null = null;

    for (const rule of compiled) {
      if (!matchesStatic(rule.match, ix, i, scrubbedTarget)) continue;
      rule.matchCount += 1;
      if (rule.occurrenceSet !== undefined && !rule.occurrenceSet.has(rule.matchCount)) {
        continue;
      }
      if (rule.match.probability !== undefined) {
        const roll = rule.rng();
        if (roll >= rule.match.probability) continue;
      }
      appliedRule = rule;
      break;
    }

    if (!appliedRule) {
      outcomes.push({
        seq: ix.seq,
        kind: ix.kind,
        provider: ix.provider,
        target: scrubbedTarget,
        injected: false,
        detail: "Replayed normally (no fault matched)",
        simulatedDelayMs: 0,
      });
      continue;
    }

    let stepDelay = 0;
    if (appliedRule.action.type === "timeout" && appliedRule.action.delayMs !== undefined) {
      const requested = Math.min(MAX_FAULT_DELAY_MS, Math.max(0, appliedRule.action.delayMs));
      if (totalSimulatedDelayMs + requested > maxTotalDelayMs) {
        budgetExceeded = true;
        stepDelay = Math.max(0, maxTotalDelayMs - totalSimulatedDelayMs);
      } else {
        stepDelay = requested;
      }
      totalSimulatedDelayMs += stepDelay;
    }

    const event: FaultEvent = {
      attempt: events.length + 1,
      ruleId: appliedRule.id,
      faultType: appliedRule.action.type,
      kind: ix.kind,
      provider: ix.provider,
      target: scrubbedTarget,
      consumedInteraction: appliedRule.consumeInteraction,
    };
    events.push(event);
    outcomes.push({
      seq: ix.seq,
      kind: ix.kind,
      provider: ix.provider,
      target: scrubbedTarget,
      injected: true,
      event,
      detail: describeAction(appliedRule.action),
      simulatedDelayMs: stepDelay,
    });
  }

  return {
    seed,
    maxTotalDelayMs,
    totalSimulatedDelayMs,
    budgetExceeded,
    totalInteractions: interactions.length,
    injectedCount: events.length,
    events,
    outcomes,
  };
}

export interface ChaosPresetControls {
  enableRateLimit429: boolean;
  enableServiceUnavailable503: boolean;
  enableTimeout: boolean;
  enableTruncatedStream: boolean;
  enableMcpError: boolean;
  enableMalformedJson: boolean;
  probability?: number;
  seed: number;
}

export function buildChaosRulesFromControls(controls: ChaosPresetControls): FaultRule[] {
  const rules: FaultRule[] = [];
  const prob =
    typeof controls.probability === "number" &&
    Number.isFinite(controls.probability) &&
    controls.probability >= 0 &&
    controls.probability <= 1
      ? controls.probability
      : undefined;

  if (controls.enableRateLimit429) {
    rules.push({
      id: "rate-limit-429",
      match: {
        kind: ["llm.chat", "llm.responses", "http.fetch"],
        ...(prob !== undefined ? { probability: prob } : { occurrence: 1 }),
      },
      action: {
        type: "http_status",
        status: 429,
        headers: { "retry-after": "1" },
        body: { error: { message: "Rate limit exceeded (chaos)", type: "rate_limit_error" } },
      },
    });
  }
  if (controls.enableServiceUnavailable503) {
    rules.push({
      id: "upstream-503",
      match: {
        kind: ["http.fetch", "llm.chat"],
        ...(prob !== undefined ? { probability: prob } : { occurrence: 1 }),
      },
      action: {
        type: "http_status",
        status: 503,
        body: { error: { message: "Upstream service temporarily unavailable" } },
      },
    });
  }
  if (controls.enableTimeout) {
    rules.push({
      id: "timeout-etimedout",
      match: {
        kind: ["llm.chat", "http.fetch", "mcp.http"],
        ...(prob !== undefined ? { probability: prob } : { occurrence: 1 }),
      },
      action: {
        type: "timeout",
        delayMs: 250,
        message: "Simulated upstream timeout",
      },
    });
  }
  if (controls.enableTruncatedStream) {
    rules.push({
      id: "truncated-sse",
      match: {
        kind: ["llm.chat", "llm.responses"],
        ...(prob !== undefined ? { probability: prob } : { occurrence: 1 }),
      },
      action: {
        type: "truncated_stream",
        keepChunks: 1,
        errorMessage: "Simulated mid-stream SSE disconnect",
      },
    });
  }
  if (controls.enableMcpError) {
    rules.push({
      id: "mcp-tool-error",
      match: {
        kind: ["mcp.stdio", "mcp.http"],
        mcpMethod: "tools/call",
        ...(prob !== undefined ? { probability: prob } : { occurrence: 1 }),
      },
      action: {
        type: "mcp_error",
        code: -32001,
        message: "Simulated MCP tool timeout/failure",
      },
    });
  }
  if (controls.enableMalformedJson) {
    rules.push({
      id: "malformed-json",
      match: {
        kind: ["llm.chat", "http.fetch"],
        ...(prob !== undefined ? { probability: prob } : { occurrence: 1 }),
      },
      action: {
        type: "malformed_json",
        rawBody: "{\"choices\":[",
      },
    });
  }
  return rules;
}

export function renderChaosTsSnippet(
  rules: readonly FaultRule[],
  seed: number = DEFAULT_FAULT_SEED
): string {
  return [
    `import { FaultEngine } from "evalvcr";`,
    ``,
    `const faultEngine = new FaultEngine(`,
    `  ${JSON.stringify(rules, null, 2)},`,
    `  ${seed},`,
    `  ${DEFAULT_MAX_TOTAL_DELAY_MS}`,
    `);`,
  ].join("\n");
}

export function renderChaosPySnippet(
  rules: readonly FaultRule[],
  seed: number = DEFAULT_FAULT_SEED
): string {
  return [
    `from evalvcr.faults import FaultEngine`,
    ``,
    `fault_engine = FaultEngine.from_rules(`,
    `    ${JSON.stringify(rules, null, 4)},`,
    `    seed=${seed},`,
    `    max_total_delay_ms=${DEFAULT_MAX_TOTAL_DELAY_MS},`,
    `)`,
  ].join("\n");
}
