// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// examples/ts-agent-eval/agent.eval.mjs
// language: JavaScript (ESM) | runtime: Node >= 20 | runnable offline MCP + LLM VCR eval demo

import {
  defineEval,
  wrapAISDKModel,
  wrapMCPClient,
} from "evalvcr";
import {
  latencyBudget,
  piiLeakGuard,
  secretLeakGuard,
  toolCallAccuracy,
  toolCallOrder,
} from "@evalvcr/scorers";

// Deterministic mock transports used only during `--mode record`.
// During `--mode strict` (CI / `pnpm demo`), evalvcr replays straight from
// `examples/ts-agent-eval/cassettes/*.evalvcr.json` without invoking these transports.
function createDemoMCPClient() {
  return {
    async callTool({ name, arguments: args }) {
      if (name === "lookup_order") {
        return {
          orderId: args?.orderId,
          status: "delivered",
          amountUsd: 49,
          eligibleForRefund: true,
        };
      }
      throw new Error(`Unexpected MCP tool: ${name}`);
    },
  };
}

function createDemoModel() {
  return {
    provider: "openai",
    modelId: "gpt-4o-mini",
    async doGenerate({ prompt }) {
      const text = String(prompt).includes("ORD-94821")
        ? "Order ORD-94821 ($49) is delivered and eligible for a full refund within 30 days."
        : "Refunds are supported within 30 days of delivery for unused items.";
      return {
        text,
        usage: { promptTokens: 84, completionTokens: 21, totalTokens: 105 },
        finishReason: "stop",
      };
    },
  };
}

defineEval("support-agent-mcp", {
  scoreThreshold: 0.9,
  data: [
    {
      name: "refund-lookup-and-reply",
      input: {
        orderId: "ORD-94821",
        question: "Can I get a refund on order ORD-94821?",
      },
      expected: {
        toolCalls: [{ name: "lookup_order", args: { orderId: "ORD-94821" } }],
      },
    },
    {
      name: "general-policy-reply",
      input: {
        orderId: null,
        question: "What is your refund window?",
      },
      expected: {
        toolCalls: [],
      },
    },
  ],
  async task(input, ctx) {
    const mcp = wrapMCPClient(createDemoMCPClient(), ctx.vcr, {
      provider: "orders-mcp",
      transport: "stdio",
    });
    const model = wrapAISDKModel(createDemoModel(), ctx.vcr);

    const toolCalls = [];
    let orderSummary = "none";

    if (input.orderId) {
      const order = await mcp.callTool({
        name: "lookup_order",
        arguments: { orderId: input.orderId },
      });
      toolCalls.push({ name: "lookup_order", args: { orderId: input.orderId } });
      orderSummary = JSON.stringify(order);
    }

    const reply = await model.doGenerate({
      prompt: `Customer question: ${input.question}\nOrder context: ${orderSummary}`,
    });

    return {
      reply: reply.text,
      toolCalls,
    };
  },
  scorers: [
    toolCallAccuracy(),
    toolCallOrder(),
    secretLeakGuard(),
    piiLeakGuard(),
    latencyBudget({ maxMs: 5000 }),
  ],
});
