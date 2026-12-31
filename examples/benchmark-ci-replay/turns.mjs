// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// examples/benchmark-ci-replay/turns.mjs
// language: JavaScript (ESM) | runtime: Node >= 20 | 25-turn synthetic agent+MCP workflow definition

import { performance } from "node:perf_hooks";

export const BENCHMARK_SUITE_NAME = "ci-replay-benchmark";
export const BENCHMARK_CASE_NAME = "25-turn-agent-mcp-workflow";
export const BENCHMARK_MODEL = "claude-sonnet-4-20250514";
export const BENCHMARK_ENDPOINT = "https://api.anthropic.com/v1/messages";
export const BENCHMARK_ANTHROPIC_VERSION = "2023-06-01";

/**
 * Transparent reference assumptions for the simulated live-API comparison column.
 * No live network calls or artificial sleeps are executed during the benchmark.
 */
export const SIMULATED_LIVE_BASELINE = Object.freeze({
  simulated: true,
  disclosure:
    "Simulated live-API reference derived from explicit latency and published token-pricing assumptions; zero live network calls are made.",
  modelReference: "Frontier-class chat model (e.g. Claude Sonnet / GPT-4.1 tier)",
  pricingPerMillionTokensUsd: Object.freeze({
    input: 3.0,
    output: 15.0,
  }),
  latencyModelMs: Object.freeze({
    llmRoundTripP50Ms: 850,
    llmRoundTripP95Ms: 1850,
    mcpToolCallP50Ms: 120,
    mcpToolCallP95Ms: 320,
    turnP50Ms: 970,
    turnP95Ms: 2170,
  }),
  networkCallsPerTurn: 2,
  ciRunsPerMonthReference: 300,
});

const SCENARIOS = [
  {
    orderId: "ORD-10401",
    sku: "SKU-LAPTOP-14",
    region: "us-west",
    carrier: "FastShip",
    category: "electronics",
  },
  {
    orderId: "ORD-10402",
    sku: "SKU-HEADSET-PRO",
    region: "eu-central",
    carrier: "EuroParcel",
    category: "audio",
  },
  {
    orderId: "ORD-10403",
    sku: "SKU-DOCK-USB4",
    region: "ap-southeast",
    carrier: "AsiaExpress",
    category: "accessories",
  },
  {
    orderId: "ORD-10404",
    sku: "SKU-MONITOR-27",
    region: "us-east",
    carrier: "FastShip",
    category: "displays",
  },
  {
    orderId: "ORD-10405",
    sku: "SKU-KEYBD-MECH",
    region: "eu-west",
    carrier: "EuroParcel",
    category: "peripherals",
  },
];

function buildTurns() {
  const turns = [];
  for (let s = 0; s < SCENARIOS.length; s += 1) {
    const sc = SCENARIOS[s];
    const base = s * 5;
    turns.push(
      {
        turn: base + 1,
        tool: "lookup_order",
        args: { orderId: sc.orderId },
        prompt: `Turn ${base + 1}: Inspect order ${sc.orderId} status and confirm refund/replacement window.`,
        syntheticToolResult: {
          orderId: sc.orderId,
          sku: sc.sku,
          status: "delivered",
          daysSinceDelivery: 6 + s,
          amountUsd: 120 + s * 45,
        },
        syntheticReply: `Order ${sc.orderId} (${sc.sku}) was delivered ${6 + s} days ago and is within the 30-day support window.`,
      },
      {
        turn: base + 2,
        tool: "check_inventory",
        args: { sku: sc.sku, region: sc.region },
        prompt: `Turn ${base + 2}: Verify replacement stock for ${sc.sku} in ${sc.region}.`,
        syntheticToolResult: {
          sku: sc.sku,
          region: sc.region,
          inStock: true,
          availableUnits: 14 + s * 3,
        },
        syntheticReply: `Inventory confirmed: ${14 + s * 3} units of ${sc.sku} are available in ${sc.region}.`,
      },
      {
        turn: base + 3,
        tool: "verify_policy",
        args: { category: sc.category, daysSinceDelivery: 6 + s },
        prompt: `Turn ${base + 3}: Confirm return and replacement policy for ${sc.category} (${6 + s} days post-delivery).`,
        syntheticToolResult: {
          category: sc.category,
          eligibleForRefund: true,
          eligibleForReplacement: true,
          restockingFeeUsd: 0,
        },
        syntheticReply: `Policy check passed for ${sc.category}: full refund and zero-fee replacement are approved.`,
      },
      {
        turn: base + 4,
        tool: "query_shipment",
        args: { orderId: sc.orderId, carrier: sc.carrier },
        prompt: `Turn ${base + 4}: Retrieve ${sc.carrier} delivery proof and return-label readiness for ${sc.orderId}.`,
        syntheticToolResult: {
          orderId: sc.orderId,
          carrier: sc.carrier,
          trackingStatus: "signed",
          returnLabelReady: true,
        },
        syntheticReply: `${sc.carrier} confirms signed delivery for ${sc.orderId}; prepaid return label is ready.`,
      },
      {
        turn: base + 5,
        tool: "create_support_ticket",
        args: { orderId: sc.orderId, resolution: "prepaid_replacement", priority: "normal" },
        prompt: `Turn ${base + 5}: Log the approved prepaid replacement ticket for ${sc.orderId}.`,
        syntheticToolResult: {
          ticketId: `TKT-${9001 + s}`,
          orderId: sc.orderId,
          resolution: "prepaid_replacement",
          state: "open",
        },
        syntheticReply: `Created support ticket TKT-${9001 + s} for ${sc.orderId} with prepaid replacement approved.`,
      }
    );
  }
  return Object.freeze(turns);
}

export const BENCHMARK_TURNS = buildTurns();

export const EXPECTED_TOOL_CALLS = Object.freeze(
  BENCHMARK_TURNS.map((t) => ({ name: t.tool, args: t.args }))
);

function createSyntheticLiveMCPClient(counters, live) {
  const byKey = new Map(
    BENCHMARK_TURNS.map((t) => [`${t.tool}:${JSON.stringify(t.args)}`, t.syntheticToolResult])
  );
  return {
    async callTool({ name, arguments: args }) {
      if (!live) {
        counters.liveMcpAttempts += 1;
        throw new Error(`Live MCP call forbidden during strict replay: ${name}`);
      }
      const key = `${name}:${JSON.stringify(args ?? {})}`;
      const result = byKey.get(key);
      if (!result) {
        throw new Error(`Unexpected synthetic MCP call: ${key}`);
      }
      return result;
    },
  };
}

function createSyntheticBaseFetch(counters, live) {
  return async (url, init) => {
    if (!live) {
      counters.liveNetworkAttempts += 1;
      throw new Error(`Live network call forbidden during strict replay: ${String(url)}`);
    }
    const parsed = JSON.parse(String(init?.body ?? "{}"));
    const turnNumber = Number(parsed?.metadata?.turn ?? 0);
    const turn = BENCHMARK_TURNS[turnNumber - 1];
    if (!turn) {
      throw new Error(`Unexpected synthetic LLM turn: ${turnNumber}`);
    }
    const inputTokens = 480 + (turnNumber - 1) * 24;
    const outputTokens = 92 + ((turnNumber - 1) % 5) * 12;
    return new Response(
      JSON.stringify({
        id: `msg_bench_turn_${String(turnNumber).padStart(2, "0")}`,
        type: "message",
        role: "assistant",
        model: BENCHMARK_MODEL,
        content: [{ type: "text", text: turn.syntheticReply }],
        stop_reason: "end_turn",
        stop_sequence: null,
        usage: {
          input_tokens: inputTokens,
          output_tokens: outputTokens,
        },
      }),
      {
        status: 200,
        headers: { "content-type": "application/json" },
      }
    );
  };
}

export async function executeBenchmarkWorkflow(
  ctx,
  {
    createVCRFetch,
    wrapMCPClient,
    live = false,
    apiKey = "",
    counters = { liveNetworkAttempts: 0, liveMcpAttempts: 0 },
    onTurnMeasured,
  }
) {
  const mcp = wrapMCPClient(createSyntheticLiveMCPClient(counters, live), ctx.vcr, {
    provider: "ops-mcp",
    transport: "stdio",
  });
  const vcrFetch = createVCRFetch(ctx.vcr, createSyntheticBaseFetch(counters, live));

  const toolCalls = [];
  const replies = [];
  let totalInputTokens = 0;
  let totalOutputTokens = 0;

  for (const turn of BENCHMARK_TURNS) {
    const t0 = performance.now();

    const toolResult = await mcp.callTool({
      name: turn.tool,
      arguments: turn.args,
    });
    toolCalls.push({ name: turn.tool, args: turn.args });

    const response = await vcrFetch(BENCHMARK_ENDPOINT, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-api-key": apiKey,
        "anthropic-version": BENCHMARK_ANTHROPIC_VERSION,
      },
      body: JSON.stringify({
        model: BENCHMARK_MODEL,
        max_tokens: 256,
        temperature: 0,
        metadata: { turn: turn.turn },
        messages: [
          {
            role: "user",
            content: `${turn.prompt}\nTool ${turn.tool} result: ${JSON.stringify(toolResult)}`,
          },
        ],
      }),
    });
    if (!response.ok) {
      throw new Error(`Synthetic LLM endpoint returned HTTP ${response.status} on turn ${turn.turn}`);
    }
    const body = await response.json();
    const text = Array.isArray(body?.content)
      ? body.content
          .filter((block) => block?.type === "text" && typeof block.text === "string")
          .map((block) => block.text)
          .join("")
      : "";
    replies.push(text);
    totalInputTokens += Number(body?.usage?.input_tokens ?? 0);
    totalOutputTokens += Number(body?.usage?.output_tokens ?? 0);

    const elapsedMs = performance.now() - t0;
    onTurnMeasured?.(turn.turn, elapsedMs);
  }

  return {
    text: replies.join("\n"),
    toolCalls,
    turnsCompleted: BENCHMARK_TURNS.length,
    interactionsCompleted: BENCHMARK_TURNS.length * 2,
    totalInputTokens,
    totalOutputTokens,
  };
}
