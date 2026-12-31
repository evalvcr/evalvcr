#!/usr/bin/env node
// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// examples/benchmark-ci-replay/run-benchmark.mjs
// language: JavaScript (ESM) | runtime: Node >= 20 | zero-dep Offline CI Speed & Determinism Benchmark

import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import {
  canonicalJson,
  createVCRFetch,
  runEvals,
  wrapMCPClient,
} from "../../packages/core/dist/index.js";
import {
  latencyBudget,
  piiLeakGuard,
  secretLeakGuard,
  toolCallAccuracy,
  toolCallOrder,
} from "../../packages/scorers/dist/index.js";
import {
  BENCHMARK_CASE_NAME,
  BENCHMARK_SUITE_NAME,
  BENCHMARK_TURNS,
  EXPECTED_TOOL_CALLS,
  SIMULATED_LIVE_BASELINE,
  executeBenchmarkWorkflow,
} from "./turns.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const cassetteDir = join(here, "cassettes");
const cassetteFile = join(
  cassetteDir,
  `${BENCHMARK_SUITE_NAME}--${BENCHMARK_CASE_NAME}.evalvcr.json`
);

const HELP = `evalvcr CI replay benchmark — 25-turn offline agent+MCP strict replay vs simulated live baseline

Usage:
  node examples/benchmark-ci-replay/run-benchmark.mjs [--runs <1..50>] [--json]
  node examples/benchmark-ci-replay/run-benchmark.mjs --help

Options:
  --runs <n>   Consecutive strict-replay runs to verify speed & determinism (default: 3)
  --json       Emit machine-readable JSON (evalvcr.ci-benchmark.v1)
  -h, --help   Show this help message

Note:
  Replay numbers are real wall-clock measurements against the checked-in scrubbed cassette
  with network access blocked. Live-API baseline figures are an explicitly simulated
  reference model (no live API calls are made).
`;

function fail(message) {
  process.stderr.write(`evalvcr benchmark-ci-replay: ${message}\n`);
  process.exit(2);
}

function parseArgs(argv) {
  let runs = 3;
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
      if (!/^[1-9]\d*$/.test(raw)) {
        fail(`invalid --runs "${raw}" (expected integer 1..50)`);
      }
      const value = Number(raw);
      if (value < 1 || value > 50) {
        fail(`invalid --runs "${raw}" (expected integer 1..50)`);
      }
      runs = value;
      i += 1;
      continue;
    }
    fail(`unknown flag "${arg}"`);
  }
  return { runs, jsonOutput };
}

function round(value, digits = 3) {
  const factor = 10 ** digits;
  return Math.round(value * factor) / factor;
}

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(
    sorted.length - 1,
    Math.max(0, Math.ceil((p / 100) * sorted.length) - 1)
  );
  return sorted[idx];
}

function formatMs(ms) {
  if (ms >= 1000) return `${(ms / 1000).toFixed(2)} s (${Math.round(ms).toLocaleString("en-US")} ms)`;
  if (ms >= 10) return `${ms.toFixed(2)} ms`;
  return `${ms.toFixed(3)} ms`;
}

function formatUsd(usd) {
  return `$${usd.toFixed(4)}`;
}

function buildMarkdownReport(result) {
  const { replay, simulatedLiveBaseline, comparison, determinism, config, runtime } = result;
  const runList = replay.runTotalsMs.map((ms, idx) => `Run ${idx + 1}: ${ms.toFixed(2)} ms`).join(", ");
  const lines = [
    `### evalvcr Offline CI Replay Benchmark (${config.turns} turns / ${config.interactionsPerRun} interactions × ${config.runs} runs)`,
    "",
    `> **Environment:** Node \`${runtime.nodeVersion}\` on \`${runtime.platform}\` · **Mode:** \`--mode strict --no-persist\` · **Cassette:** \`examples/benchmark-ci-replay/cassettes/${BENCHMARK_SUITE_NAME}--${BENCHMARK_CASE_NAME}.evalvcr.json\``,
    "",
    "| Metric | `evalvcr` Strict Replay (Measured) | Live API Reference (Simulated)* | Impact |",
    "| --- | ---: | ---: | ---: |",
    `| Per-turn latency (p50) | **${formatMs(replay.turnLatencyMs.p50)}** | ${formatMs(simulatedLiveBaseline.turnLatencyMs.p50)} | **${comparison.turnP50SpeedupX.toLocaleString("en-US")}x faster** |`,
    `| Per-turn latency (p95) | **${formatMs(replay.turnLatencyMs.p95)}** | ${formatMs(simulatedLiveBaseline.turnLatencyMs.p95)} | **${comparison.turnP95SpeedupX.toLocaleString("en-US")}x faster** |`,
    `| 25-turn suite total (mean / run) | **${formatMs(replay.suiteTotalMs.mean)}** | ${formatMs(simulatedLiveBaseline.suiteTotalMsPerRun)} | **${comparison.suiteSpeedupX.toLocaleString("en-US")}x faster** |`,
    `| ${config.runs}-run cumulative total | **${formatMs(replay.suiteTotalMs.cumulative)}** | ${formatMs(simulatedLiveBaseline.cumulativeTotalMs)} | **${comparison.cumulativeSpeedupX.toLocaleString("en-US")}x faster** |`,
    `| Live network calls (${config.runs} runs) | **${replay.liveNetworkCalls}** | ${simulatedLiveBaseline.totalNetworkCalls} (${simulatedLiveBaseline.networkCallsPerRun}/run) | **100% offline** |`,
    `| API spend (per run / ${config.runs} runs) | **$0.0000 / $0.0000** | ${formatUsd(simulatedLiveBaseline.apiSpendPerRunUsd)} / ${formatUsd(simulatedLiveBaseline.totalApiSpendUsd)} | **100% cost saved** |`,
    `| Projected CI spend (${simulatedLiveBaseline.ciRunsPerMonthReference} PR runs/mo) | **$0.00** | $${simulatedLiveBaseline.projectedMonthlyCiSpendUsd.toFixed(2)} | **$${simulatedLiveBaseline.projectedMonthlyCiSpendUsd.toFixed(2)}/mo saved** |`,
    `| Consecutive run pass rate | **${determinism.passedRuns}/${determinism.totalRuns} (${(determinism.passRate * 100).toFixed(1)}%)** | Variable (sampling / rate limits) | **Deterministic** |`,
    `| Output & score digest stability | **${determinism.identicalAcrossAllRuns ? "100% identical" : "MISMATCH"}** (\`${determinism.digest.slice(0, 12)}...\`) | Non-deterministic | **Byte-stable** |`,
    "",
    `- **Per-run measured totals:** ${runList}`,
    `- **Scorers verified on every run:** \`toolCallAccuracy\`, \`toolCallOrder\`, \`secretLeakGuard\`, \`piiLeakGuard\`, \`latencyBudget\` (avg score \`${(replay.averageScore * 100).toFixed(1)}%\`)`,
    `- **\\*Simulated Live-API Reference Disclosure:** Live-API baseline columns are an explicit analytical model — **zero live API calls or synthetic sleeps were executed**. Assumptions: ${simulatedLiveBaseline.latencyModelMs.llmRoundTripP50Ms.toLocaleString("en-US")} ms p50 / ${simulatedLiveBaseline.latencyModelMs.llmRoundTripP95Ms.toLocaleString("en-US")} ms p95 per LLM call + ${simulatedLiveBaseline.latencyModelMs.mcpToolCallP50Ms.toLocaleString("en-US")} ms p50 / ${simulatedLiveBaseline.latencyModelMs.mcpToolCallP95Ms.toLocaleString("en-US")} ms p95 per MCP call (${simulatedLiveBaseline.latencyModelMs.turnP50Ms.toLocaleString("en-US")} ms p50 / ${simulatedLiveBaseline.latencyModelMs.turnP95Ms.toLocaleString("en-US")} ms p95 per turn), and $${simulatedLiveBaseline.pricingPerMillionTokensUsd.input.toFixed(2)}/1M input + $${simulatedLiveBaseline.pricingPerMillionTokensUsd.output.toFixed(2)}/1M output tokens applied to the cassette's ${simulatedLiveBaseline.tokensPerRun.input.toLocaleString("en-US")} input + ${simulatedLiveBaseline.tokensPerRun.output.toLocaleString("en-US")} output tokens/run.`,
  ];
  return `${lines.join("\n")}\n`;
}

async function main() {
  const { runs, jsonOutput } = parseArgs(process.argv.slice(2));

  if (!existsSync(cassetteFile)) {
    fail(`checked-in cassette not found at "${cassetteFile}"`);
  }

  const counters = {
    liveNetworkAttempts: 0,
    liveMcpAttempts: 0,
    globalFetchAttempts: 0,
  };

  // Fail closed on globalThis.fetch as an extra runtime guarantee that zero network calls occur.
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (input) => {
    counters.globalFetchAttempts += 1;
    throw new Error(`Unexpected globalThis.fetch during offline benchmark: ${String(input)}`);
  };

  const allTurnLatenciesMs = [];
  const runTotalsMs = [];
  const digests = [];
  let passedRuns = 0;
  let scoreSum = 0;
  let tokensPerRun = { input: 0, output: 0, total: 0 };

  try {
    for (let runIndex = 0; runIndex < runs; runIndex += 1) {
      const turnLatenciesThisRun = [];
      const suite = {
        id: `${BENCHMARK_SUITE_NAME}-1`,
        name: BENCHMARK_SUITE_NAME,
        file: resolve(here, "agent.eval.mjs"),
        options: {
          scoreThreshold: 1,
          data: [
            {
              name: BENCHMARK_CASE_NAME,
              input: {
                turns: BENCHMARK_TURNS.length,
                workflow: "5-order support ops (25 turns / 50 interactions)",
              },
              expected: {
                toolCalls: [...EXPECTED_TOOL_CALLS],
              },
            },
          ],
          async task(_input, ctx) {
            return executeBenchmarkWorkflow(ctx, {
              createVCRFetch,
              wrapMCPClient,
              live: false,
              apiKey: "",
              counters,
              onTurnMeasured(_turn, elapsedMs) {
                turnLatenciesThisRun.push(elapsedMs);
              },
            });
          },
          scorers: [
            toolCallAccuracy(),
            toolCallOrder(),
            secretLeakGuard(),
            piiLeakGuard(),
            latencyBudget({ maxMs: 5000 }),
          ],
        },
      };

      const runStart = performance.now();
      const report = await runEvals({
        suites: [suite],
        mode: "strict",
        cassetteDir,
        noPersist: true,
      });
      const runElapsedMs = performance.now() - runStart;

      runTotalsMs.push(round(runElapsedMs, 3));
      allTurnLatenciesMs.push(...turnLatenciesThisRun);

      const caseResult = report.suites[0]?.cases[0];
      const trial = caseResult?.trials[0];
      const output = trial?.output;

      if (report.status === "passed" && report.exitCode === 0 && report.summary.averageScore === 1) {
        passedRuns += 1;
      }
      scoreSum += report.summary.averageScore;

      if (output && typeof output === "object") {
        const inputTok = Number(output.totalInputTokens ?? 0);
        const outputTok = Number(output.totalOutputTokens ?? 0);
        tokensPerRun = {
          input: inputTok,
          output: outputTok,
          total: inputTok + outputTok,
        };
      }

      const deterministicPayload = {
        status: report.status,
        averageScore: report.summary.averageScore,
        passRate: report.summary.passRate,
        findingsCount: report.summary.findingsCount,
        output,
        scores: (trial?.scores ?? []).map((s) => ({
          name: s.name,
          score: s.score,
          passed: s.passed,
        })),
      };
      const digest = createHash("sha256")
        .update(canonicalJson(deterministicPayload), "utf8")
        .digest("hex");
      digests.push(digest);
    }
  } finally {
    globalThis.fetch = originalFetch;
  }

  const totalLiveCalls =
    counters.liveNetworkAttempts + counters.liveMcpAttempts + counters.globalFetchAttempts;
  if (totalLiveCalls !== 0) {
    throw new Error(`Offline invariant violated: recorded ${totalLiveCalls} live call attempt(s)`);
  }

  const sortedTurns = [...allTurnLatenciesMs].sort((a, b) => a - b);
  const sortedRuns = [...runTotalsMs].sort((a, b) => a - b);
  const turnMean =
    allTurnLatenciesMs.reduce((acc, v) => acc + v, 0) / Math.max(allTurnLatenciesMs.length, 1);
  const cumulativeTotalMs = runTotalsMs.reduce((acc, v) => acc + v, 0);
  const meanRunTotalMs = cumulativeTotalMs / Math.max(runTotalsMs.length, 1);

  const uniqueDigests = new Set(digests);
  const identicalAcrossAllRuns = uniqueDigests.size === 1 && digests.length === runs;
  const passRate = passedRuns / runs;
  const averageScore = scoreSum / runs;

  const simulatedSuiteTotalPerRunMs =
    SIMULATED_LIVE_BASELINE.latencyModelMs.turnP50Ms * BENCHMARK_TURNS.length;
  const simulatedCumulativeTotalMs = simulatedSuiteTotalPerRunMs * runs;
  const simulatedNetworkCallsPerRun =
    SIMULATED_LIVE_BASELINE.networkCallsPerTurn * BENCHMARK_TURNS.length;
  const simulatedTotalNetworkCalls = simulatedNetworkCallsPerRun * runs;
  const simulatedApiSpendPerRunUsd =
    (tokensPerRun.input / 1_000_000) * SIMULATED_LIVE_BASELINE.pricingPerMillionTokensUsd.input +
    (tokensPerRun.output / 1_000_000) * SIMULATED_LIVE_BASELINE.pricingPerMillionTokensUsd.output;
  const simulatedTotalApiSpendUsd = simulatedApiSpendPerRunUsd * runs;
  const projectedMonthlyCiSpendUsd =
    simulatedApiSpendPerRunUsd * SIMULATED_LIVE_BASELINE.ciRunsPerMonthReference;

  const turnP50 = Math.max(percentile(sortedTurns, 50), 0.001);
  const turnP95 = Math.max(percentile(sortedTurns, 95), 0.001);

  const result = {
    schemaVersion: "evalvcr.ci-benchmark.v1",
    runtime: {
      nodeVersion: process.version,
      platform: `${process.platform}-${process.arch}`,
    },
    config: {
      suite: BENCHMARK_SUITE_NAME,
      caseName: BENCHMARK_CASE_NAME,
      turns: BENCHMARK_TURNS.length,
      interactionsPerRun: BENCHMARK_TURNS.length * 2,
      runs,
      mode: "strict",
      cassettePath: `examples/benchmark-ci-replay/cassettes/${BENCHMARK_SUITE_NAME}--${BENCHMARK_CASE_NAME}.evalvcr.json`,
    },
    replay: {
      measured: true,
      turnSamples: allTurnLatenciesMs.length,
      turnLatencyMs: {
        min: round(sortedTurns[0] ?? 0, 3),
        mean: round(turnMean, 3),
        p50: round(percentile(sortedTurns, 50), 3),
        p95: round(percentile(sortedTurns, 95), 3),
        max: round(sortedTurns[sortedTurns.length - 1] ?? 0, 3),
      },
      suiteTotalMs: {
        mean: round(meanRunTotalMs, 3),
        p50: round(percentile(sortedRuns, 50), 3),
        p95: round(percentile(sortedRuns, 95), 3),
        cumulative: round(cumulativeTotalMs, 3),
      },
      runTotalsMs,
      liveNetworkCalls: totalLiveCalls,
      apiSpendUsd: 0,
      averageScore: round(averageScore, 4),
    },
    determinism: {
      passedRuns,
      totalRuns: runs,
      passRate: round(passRate, 4),
      identicalAcrossAllRuns,
      deterministic: passedRuns === runs && identicalAcrossAllRuns,
      digest: digests[0] ?? "",
    },
    simulatedLiveBaseline: {
      simulated: true,
      disclosure: SIMULATED_LIVE_BASELINE.disclosure,
      modelReference: SIMULATED_LIVE_BASELINE.modelReference,
      latencyModelMs: SIMULATED_LIVE_BASELINE.latencyModelMs,
      pricingPerMillionTokensUsd: SIMULATED_LIVE_BASELINE.pricingPerMillionTokensUsd,
      tokensPerRun,
      turnLatencyMs: {
        p50: SIMULATED_LIVE_BASELINE.latencyModelMs.turnP50Ms,
        p95: SIMULATED_LIVE_BASELINE.latencyModelMs.turnP95Ms,
      },
      suiteTotalMsPerRun: simulatedSuiteTotalPerRunMs,
      cumulativeTotalMs: simulatedCumulativeTotalMs,
      networkCallsPerRun: simulatedNetworkCallsPerRun,
      totalNetworkCalls: simulatedTotalNetworkCalls,
      apiSpendPerRunUsd: round(simulatedApiSpendPerRunUsd, 6),
      totalApiSpendUsd: round(simulatedTotalApiSpendUsd, 6),
      ciRunsPerMonthReference: SIMULATED_LIVE_BASELINE.ciRunsPerMonthReference,
      projectedMonthlyCiSpendUsd: round(projectedMonthlyCiSpendUsd, 2),
    },
    comparison: {
      turnP50SpeedupX: Math.round(SIMULATED_LIVE_BASELINE.latencyModelMs.turnP50Ms / turnP50),
      turnP95SpeedupX: Math.round(SIMULATED_LIVE_BASELINE.latencyModelMs.turnP95Ms / turnP95),
      suiteSpeedupX: Math.round(simulatedSuiteTotalPerRunMs / Math.max(meanRunTotalMs, 0.001)),
      cumulativeSpeedupX: Math.round(
        simulatedCumulativeTotalMs / Math.max(cumulativeTotalMs, 0.001)
      ),
    },
  };

  if (jsonOutput) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } else {
    process.stdout.write(buildMarkdownReport(result));
  }

  if (!result.determinism.deterministic) {
    process.exit(1);
  }
}

await main();
