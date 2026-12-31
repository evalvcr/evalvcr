// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// examples/benchmark-ci-replay/agent.eval.mjs
// language: JavaScript (ESM) | runtime: Node >= 20 | 25-turn offline CI replay benchmark eval suite

import { createVCRFetch, defineEval, wrapMCPClient } from "evalvcr";
import {
  latencyBudget,
  piiLeakGuard,
  secretLeakGuard,
  toolCallAccuracy,
  toolCallOrder,
} from "@evalvcr/scorers";
import {
  BENCHMARK_CASE_NAME,
  BENCHMARK_SUITE_NAME,
  BENCHMARK_TURNS,
  EXPECTED_TOOL_CALLS,
  executeBenchmarkWorkflow,
} from "./turns.mjs";

defineEval(BENCHMARK_SUITE_NAME, {
  scoreThreshold: 1,
  data: [
    {
      name: BENCHMARK_CASE_NAME,
      input: {
        turns: BENCHMARK_TURNS.length,
        workflow: "5-order support ops (lookup_order -> check_inventory -> verify_policy -> query_shipment -> create_support_ticket)",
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
      live: ctx.vcr.mode === "record",
      apiKey: process.env.BENCHMARK_API_KEY ?? "",
    });
  },
  scorers: [
    toolCallAccuracy(),
    toolCallOrder(),
    secretLeakGuard(),
    piiLeakGuard(),
    latencyBudget({ maxMs: 5000 }),
  ],
});
