// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// examples/anthropic-messages/agent.eval.mjs
// language: JavaScript (ESM) | runtime: Node >= 20 | runnable offline Anthropic Messages VCR eval demo

import { createVCRFetch, defineEval } from "evalvcr";
import {
  piiLeakGuard,
  secretLeakGuard,
  toolCallAccuracy,
} from "@evalvcr/scorers";

let baseUrl = process.env.ANTHROPIC_BASE_URL ?? "https://api.anthropic.com";
while (baseUrl.endsWith("/")) baseUrl = baseUrl.slice(0, -1);

const model = process.env.ANTHROPIC_MODEL ?? "claude-sonnet-4-20250514";
const anthropicVersion = process.env.ANTHROPIC_VERSION ?? "2023-06-01";
// Only `--mode record` talks to Anthropic. Strict replay never sends this header.
const apiKey = process.env.ANTHROPIC_API_KEY ?? "";

const rawTemp = process.env.ANTHROPIC_TEMPERATURE ?? "0";
const temperature = Number(rawTemp);
if (!Number.isFinite(temperature)) {
  throw new Error(`Invalid ANTHROPIC_TEMPERATURE: ${rawTemp}`);
}

const rawMaxTokens = process.env.ANTHROPIC_MAX_TOKENS ?? "256";
const maxTokens = Number(rawMaxTokens);
if (!Number.isInteger(maxTokens) || maxTokens <= 0) {
  throw new Error(`Invalid ANTHROPIC_MAX_TOKENS: ${rawMaxTokens}`);
}

const tools = [{
  name: "get_weather",
  description: "Get the weather for a city",
  input_schema: {
    type: "object",
    properties: { city: { type: "string" } },
    required: ["city"],
  },
}];

defineEval("anthropic-messages", {
  scoreThreshold: 1,
  data: [{
    name: "weather-tool-turn",
    input: { prompt: "Use get_weather to find the weather in Hanoi." },
    expected: { toolCalls: [{ name: "get_weather", args: { city: "Hanoi" } }] },
  }],
  async task({ prompt }, ctx) {
    const vcrFetch = createVCRFetch(ctx.vcr);
    const url = `${baseUrl}/v1/messages`;
    const response = await vcrFetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-api-key": apiKey,
        "anthropic-version": anthropicVersion,
      },
      body: JSON.stringify({
        model,
        max_tokens: maxTokens,
        temperature,
        messages: [{ role: "user", content: prompt }],
        tools,
      }),
    });
    if (!response.ok) throw new Error(`Anthropic Messages returned HTTP ${response.status}`);
    const body = await response.json();
    const content = Array.isArray(body?.content) ? body.content : [];
    const text = content
      .filter((block) => block?.type === "text" && typeof block.text === "string")
      .map((block) => block.text)
      .join("");
    const toolCalls = content
      .filter((block) => block?.type === "tool_use" && typeof block.name === "string")
      .map((block) => ({
        name: block.name,
        args: block.input && typeof block.input === "object" ? block.input : {},
      }));
    return {
      text,
      toolCalls,
    };
  },
  scorers: [
    toolCallAccuracy(),
    secretLeakGuard(),
    piiLeakGuard(),
  ],
});
