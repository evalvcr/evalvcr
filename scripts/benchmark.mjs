#!/usr/bin/env node
// scripts/benchmark.mjs
// language: JavaScript (ESM) | runtime: Node >= 20 | reproducible offline strict VCR replay benchmark

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import {
  withVCR,
  wrapAnthropic,
  wrapMCPClient,
  wrapOpenAI,
} from "../packages/core/dist/index.js";

function parseArgs(argv) {
  let runs = 200;
  let simulatedTurnMs = 450;
  let jsonOutput = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--json") {
      jsonOutput = true;
    } else if (arg === "--runs" && argv[i + 1]) {
      runs = Math.max(10, Math.min(5000, Number(argv[i + 1]) || 200));
      i += 1;
    } else if (arg === "--simulated-turn-ms" && argv[i + 1]) {
      simulatedTurnMs = Math.max(1, Number(argv[i + 1]) || 450);
      i += 1;
    }
  }
  return { runs, simulatedTurnMs, jsonOutput };
}

function percentile(sorted, p) {
  const idx = Math.min(
    sorted.length - 1,
    Math.max(0, Math.ceil((p / 100) * sorted.length) - 1)
  );
  return sorted[idx];
}

async function runAgentTrace(vcr, live) {
  const mcp = wrapMCPClient(
    {
      async listTools() {
        if (!live) throw new Error("live call forbidden");
        return { tools: [{ name: "get_order" }, { name: "issue_refund" }] };
      },
      async callTool(params) {
        if (!live) throw new Error("live call forbidden");
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify({ orderId: params.arguments?.orderId, refundable: true, amountUsd: 49 }),
            },
          ],
        };
      },
    },
    vcr,
    { provider: "mcp-support" }
  );

  const anthropic = wrapAnthropic(
    {
      messages: {
        async create() {
          if (!live) throw new Error("live call forbidden");
          return {
            id: "msg_bench",
            role: "assistant",
            model: "claude-sonnet-4-5",
            content: [{ type: "text", text: "Order ORD-8821 is eligible for a $49 refund." }],
            stop_reason: "end_turn",
            usage: { input_tokens: 420, output_tokens: 28 },
          };
        },
      },
    },
    vcr
  );

  const openai = wrapOpenAI(
    {
      chat: {
        completions: {
          async create() {
            if (!live) throw new Error("live call forbidden");
            return {
              id: "chatcmpl_bench",
              choices: [
                {
                  message: { role: "assistant", content: "Approved refund summary for customer@example.com." },
                  finish_reason: "stop",
                },
              ],
              usage: { prompt_tokens: 310, completion_tokens: 18, total_tokens: 328 },
            };
          },
        },
      },
    },
    vcr
  );

  await mcp.listTools();
  await mcp.callTool({ name: "get_order", arguments: { orderId: "ORD-8821" } });
  await anthropic.messages.create({
    model: "claude-sonnet-4-5",
    messages: [{ role: "user", content: "Check refund eligibility for ORD-8821 (user@example.com)" }],
  });
  await openai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "user", content: "Summarize refund approval for ORD-8821" }],
  });
}

async function main() {
  const { runs, simulatedTurnMs, jsonOutput } = parseArgs(process.argv.slice(2));
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-bench-"));
  try {
    // 1. Record 4-interaction cassette (2 MCP calls + Anthropic + OpenAI with PII scrubbing)
    await withVCR({ name: "bench-agent", cassetteDir: dir, mode: "record" }, (vcr) =>
      runAgentTrace(vcr, true)
    );

    // 2. Warm up V8 JIT
    for (let i = 0; i < 10; i += 1) {
      await withVCR({ name: "bench-agent", cassetteDir: dir, mode: "strict" }, (vcr) =>
        runAgentTrace(vcr, false)
      );
    }

    // 3. Measure strict replay (disk load + 7-step scrub + JCS SHA-256 fingerprint + 4 strict assertions)
    const durationsMs = [];
    const totalStart = performance.now();
    for (let i = 0; i < runs; i += 1) {
      const t0 = performance.now();
      await withVCR({ name: "bench-agent", cassetteDir: dir, mode: "strict" }, (vcr) =>
        runAgentTrace(vcr, false)
      );
      durationsMs.push(performance.now() - t0);
    }
    const totalMs = performance.now() - totalStart;
    const sorted = [...durationsMs].sort((a, b) => a - b);
    const meanMs = durationsMs.reduce((acc, v) => acc + v, 0) / durationsMs.length;
    const p50Ms = percentile(sorted, 50);
    const p95Ms = percentile(sorted, 95);
    const p99Ms = percentile(sorted, 99);
    const tracesPerSec = (runs / totalMs) * 1000;
    const simulatedLiveTraceMs = simulatedTurnMs * 2; // 2 LLM turns per 4-interaction trace
    const speedupVsSimulatedLive = simulatedLiveTraceMs / meanMs;

    const summary = {
      nodeVersion: process.version,
      platform: `${process.platform}-${process.arch}`,
      runs,
      interactionsPerTrace: 4,
      totalMs: Number(totalMs.toFixed(2)),
      meanMs: Number(meanMs.toFixed(3)),
      p50Ms: Number(p50Ms.toFixed(3)),
      p95Ms: Number(p95Ms.toFixed(3)),
      p99Ms: Number(p99Ms.toFixed(3)),
      tracesPerSec: Number(tracesPerSec.toFixed(1)),
      simulatedLiveTraceMs,
      speedupVsSimulatedLive: Number(speedupVsSimulatedLive.toFixed(0)),
      liveNetworkCalls: 0,
    };

    if (jsonOutput) {
      process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
      return;
    }

    process.stdout.write(
      [
        `evalvcr strict VCR benchmark (${summary.runs} traces x ${summary.interactionsPerTrace} interactions, ${summary.nodeVersion}, ${summary.platform})`,
        `  Strict replay mean:   ${summary.meanMs} ms/trace (${summary.tracesPerSec} traces/sec, 0 network calls)`,
        `  Percentiles (p50/95/99): ${summary.p50Ms} ms / ${summary.p95Ms} ms / ${summary.p99Ms} ms`,
        `  Total wall time:      ${summary.totalMs} ms for ${summary.runs} full traces`,
        `  vs. ${summary.simulatedLiveTraceMs}ms live baseline: ~${summary.speedupVsSimulatedLive}x faster (deterministic offline CI)`,
      ].join("\n") + "\n"
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

await main();
