// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// examples/google-gemini/agent.eval.mjs
// language: JavaScript (ESM) | runtime: Node >= 20 | runnable offline Google Gemini generateContent VCR eval demo

import { createVCRFetch, defineEval } from "evalvcr";
import {
  piiLeakGuard,
  secretLeakGuard,
  toolCallAccuracy,
} from "@evalvcr/scorers";

let baseUrl = process.env.GEMINI_BASE_URL ?? "https://generativelanguage.googleapis.com";
while (baseUrl.endsWith("/")) baseUrl = baseUrl.slice(0, -1);

const rawModel = (process.env.GEMINI_MODEL ?? "gemini-2.5-flash").trim();
const model = rawModel.startsWith("models/") ? rawModel.slice("models/".length).trim() : rawModel;
if (!model) {
  throw new Error(`Invalid GEMINI_MODEL: ${process.env.GEMINI_MODEL ?? ""}`);
}

// Only `--mode record` talks to Google Gemini. Strict replay never sends this header.
const apiKey = process.env.GEMINI_API_KEY ?? "";

const rawTemp = process.env.GEMINI_TEMPERATURE ?? "0";
const temperature = Number(rawTemp);
if (!Number.isFinite(temperature)) {
  throw new Error(`Invalid GEMINI_TEMPERATURE: ${rawTemp}`);
}

const rawMaxOutputTokens = process.env.GEMINI_MAX_OUTPUT_TOKENS ?? "256";
const maxOutputTokens = Number(rawMaxOutputTokens);
if (!Number.isInteger(maxOutputTokens) || maxOutputTokens <= 0) {
  throw new Error(`Invalid GEMINI_MAX_OUTPUT_TOKENS: ${rawMaxOutputTokens}`);
}

const tools = [{
  functionDeclarations: [{
    name: "get_weather",
    description: "Get the weather for a city",
    parameters: {
      type: "OBJECT",
      properties: { city: { type: "STRING" } },
      required: ["city"],
    },
  }],
}];

defineEval("google-gemini", {
  scoreThreshold: 1,
  data: [{
    name: "weather-tool-turn",
    input: { prompt: "Use get_weather to find the weather in Hanoi." },
    expected: { toolCalls: [{ name: "get_weather", args: { city: "Hanoi" } }] },
  }],
  async task({ prompt }, ctx) {
    const vcrFetch = createVCRFetch(ctx.vcr);
    const url = `${baseUrl}/v1beta/models/${encodeURIComponent(model)}:generateContent`;
    const response = await vcrFetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-goog-api-key": apiKey,
      },
      body: JSON.stringify({
        contents: [{ role: "user", parts: [{ text: prompt }] }],
        tools,
        generationConfig: {
          temperature,
          maxOutputTokens,
        },
      }),
    });
    if (!response.ok) throw new Error(`Google Gemini generateContent returned HTTP ${response.status}`);
    const body = await response.json();
    const parts = Array.isArray(body?.candidates?.[0]?.content?.parts)
      ? body.candidates[0].content.parts
      : [];
    const text = parts
      .filter((part) => typeof part?.text === "string" && part.thought !== true)
      .map((part) => part.text)
      .join("");
    const toolCalls = parts
      .filter((part) => part?.functionCall && typeof part.functionCall.name === "string")
      .map((part) => ({
        name: part.functionCall.name,
        args:
          part.functionCall.args &&
          typeof part.functionCall.args === "object" &&
          !Array.isArray(part.functionCall.args)
            ? part.functionCall.args
            : {},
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
