#!/usr/bin/env node
// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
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

const HELP = `evalvcr benchmark — offline strict VCR replay, zero live network calls

Usage:
  node scripts/benchmark.mjs [--runs <1..5000>] [--json]
  node scripts/benchmark.mjs --help

Prints honest wall-clock numbers for a 4-interaction trace and a 20-interaction trace.
`;

function fail(message) {
  process.stderr.write(`evalvcr benchmark: ${message}\n`);
  process.exit(2);
}

function parseArgs(argv) {
  let runs = 200;
  let jsonOutput = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") {
      process.stdout.write(HELP);
      process.exit(0);
    }
    if (arg === "--json") {
      jsonOutput = true;
      continue;
    }
    if (arg === "--runs") {
      const raw = argv[i + 1];
      if (raw === undefined) fail("missing value for --runs");
      if (!/^[1-9]\d*$/.test(raw)) fail(`invalid --runs "${raw}" (expected integer 1..5000)`);
      const value = Number(raw);
      if (value < 1 || value > 5000) fail(`invalid --runs "${raw}" (expected integer 1..5000)`);
      runs = value;
      i += 1;
      continue;
    }
    fail(`unknown flag "${arg}"`);
  }
  return { runs, jsonOutput };
}

function percentile(sorted, p) {
  const idx = Math.min(
    sorted.length - 1,
    Math.max(0, Math.ceil((p / 100) * sorted.length) - 1)
  );
  return sorted[idx];
}

function makeClients(vcr, live, cycle) {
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
              text: JSON.stringify({
                orderId: params.arguments?.orderId,
                cycle,
                refundable: true,
                amountUsd: 49,
              }),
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
            id: `msg_bench_${cycle}`,
            role: "assistant",
            model: "claude-sonnet-4-5",
            content: [{ type: "text", text: `Order ORD-8821 cycle ${cycle} is eligible for a $49 refund.` }],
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
              id: `chatcmpl_bench_${cycle}`,
              choices: [
                {
                  message: { role: "assistant", content: `Approved refund summary ${cycle} for customer@example.com.` },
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
  return { mcp, anthropic, openai };
}

async function runAgentTrace(vcr, live) {
  const { mcp, anthropic, openai } = makeClients(vcr, live, 0);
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

async function runRealisticTrace(vcr, live) {
  for (let cycle = 0; cycle < 5; cycle += 1) {
    const { mcp, anthropic, openai } = makeClients(vcr, live, cycle);
    await mcp.listTools();
    await mcp.callTool({ name: "get_order", arguments: { orderId: `ORD-8821-${cycle}` } });
    await anthropic.messages.create({
      model: "claude-sonnet-4-5",
      messages: [{ role: "user", content: `Check refund eligibility cycle ${cycle} for ORD-8821 (user@example.com)` }],
    });
    await openai.chat.completions.create({
      model: "gpt-4o-mini",
      messages: [{ role: "user", content: `Summarize refund approval cycle ${cycle} for ORD-8821` }],
    });
  }
}

async function measure(name, runs, trace) {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-bench-"));
  try {
    await withVCR({ name, cassetteDir: dir, mode: "record" }, (vcr) => trace(vcr, true));
    for (let i = 0; i < 3; i += 1) {
      await withVCR({ name, cassetteDir: dir, mode: "strict" }, (vcr) => trace(vcr, false));
    }
    const durationsMs = [];
    const totalStart = performance.now();
    for (let i = 0; i < runs; i += 1) {
      const t0 = performance.now();
      await withVCR({ name, cassetteDir: dir, mode: "strict" }, (vcr) => trace(vcr, false));
      durationsMs.push(performance.now() - t0);
    }
    const totalMs = performance.now() - totalStart;
    const sorted = [...durationsMs].sort((a, b) => a - b);
    const meanMs = durationsMs.reduce((acc, v) => acc + v, 0) / durationsMs.length;
    return {
      runs,
      totalMs: Number(totalMs.toFixed(2)),
      meanMs: Number(meanMs.toFixed(3)),
      p50Ms: Number(percentile(sorted, 50).toFixed(3)),
      p95Ms: Number(percentile(sorted, 95).toFixed(3)),
      p99Ms: Number(percentile(sorted, 99).toFixed(3)),
      tracesPerSec: Number(((runs / Math.max(totalMs, 0.001)) * 1000).toFixed(1)),
      liveNetworkCalls: 0,
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

async function main() {
  const { runs, jsonOutput } = parseArgs(process.argv.slice(2));
  const primary = await measure("bench-agent", runs, runAgentTrace);
  const realistic = await measure("bench-realistic", runs, runRealisticTrace);
  const summary = {
    nodeVersion: process.version,
    platform: `${process.platform}-${process.arch}`,
    runs: primary.runs,
    interactionsPerTrace: 4,
    totalMs: primary.totalMs,
    meanMs: primary.meanMs,
    p50Ms: primary.p50Ms,
    p95Ms: primary.p95Ms,
    p99Ms: primary.p99Ms,
    tracesPerSec: primary.tracesPerSec,
    liveNetworkCalls: 0,
    realisticTrace: {
      runs: realistic.runs,
      interactionsPerTrace: 20,
      totalMs: realistic.totalMs,
      meanMs: realistic.meanMs,
      p50Ms: realistic.p50Ms,
      p95Ms: realistic.p95Ms,
      p99Ms: realistic.p99Ms,
      tracesPerSec: realistic.tracesPerSec,
      liveNetworkCalls: 0,
    },
  };

  if (jsonOutput) {
    process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
    return;
  }

  const line = (label, stats, interactions) =>
    `  ${label}: mean ${stats.meanMs} ms/trace, p50/p95/p99 ${stats.p50Ms}/${stats.p95Ms}/${stats.p99Ms} ms, ${stats.tracesPerSec} traces/sec, ${stats.totalMs} ms total (${interactions} interactions, 0 network calls)`;
  process.stdout.write(
    [
      `evalvcr strict VCR benchmark (${summary.runs} traces, ${summary.nodeVersion}, ${summary.platform})`,
      line("4-interaction ", summary, 4),
      line("20-interaction", summary.realisticTrace, 20),
    ].join("\n") + "\n"
  );
}

await main();
