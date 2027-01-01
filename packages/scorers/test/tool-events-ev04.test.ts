// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/scorers/test/tool-events-ev04.test.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | EV-04 / EV-32 typed tool-event parsing & fail-closed tests

import { describe, expect, it } from "vitest";
import {
  allowedToolsOnly,
  forbiddenTools,
  noDuplicateToolCalls,
  parseToolEvents,
  shellInjectionGuard,
  ssrfUrlGuard,
  toolCallAccuracy,
  toolCallCountBudget,
  toolCallOrder,
} from "../src/index.js";

const NATIVE_ENVELOPES = [
  {
    label: "OpenAI Chat Completions (choices.message.tool_calls)",
    expectedFormat: "openai-chat",
    output: {
      id: "chatcmpl-1",
      object: "chat.completion",
      choices: [
        {
          index: 0,
          message: {
            role: "assistant",
            content: null,
            tool_calls: [
              {
                id: "call_1",
                type: "function",
                function: { name: "search_docs", arguments: '{"query":"evalvcr"}' },
              },
              {
                id: "call_2",
                type: "function",
                function: { name: "delete_db", arguments: '{"table":"users"}' },
              },
            ],
          },
        },
      ],
    },
  },
  {
    label: "OpenAI Responses API (output function_call / mcp_call)",
    expectedFormat: "openai-responses",
    output: {
      id: "resp_1",
      object: "response",
      output: [
        { type: "reasoning", id: "rs_1", summary: [] },
        {
          type: "function_call",
          call_id: "fc_1",
          name: "search_docs",
          arguments: '{"query":"evalvcr"}',
        },
        {
          type: "mcp_call",
          id: "mcp_2",
          name: "delete_db",
          arguments: '{"table":"users"}',
        },
      ],
    },
  },
  {
    label: "Anthropic Messages API (content tool_use / server_tool_use)",
    expectedFormat: "anthropic",
    output: {
      id: "msg_1",
      type: "message",
      role: "assistant",
      content: [
        { type: "text", text: "Let me look that up." },
        {
          type: "tool_use",
          id: "toolu_1",
          name: "search_docs",
          input: { query: "evalvcr" },
        },
        {
          type: "server_tool_use",
          id: "srv_2",
          name: "delete_db",
          input: { table: "users" },
        },
      ],
    },
  },
  {
    label: "Google Gemini (candidates.content.parts.functionCall)",
    expectedFormat: "gemini",
    output: {
      candidates: [
        {
          content: {
            role: "model",
            parts: [
              { text: "Running tools" },
              { functionCall: { name: "search_docs", args: { query: "evalvcr" } } },
              { function_call: { name: "delete_db", args: { table: "users" } } },
            ],
          },
        },
      ],
    },
  },
  {
    label: "Vercel AI SDK (steps[].toolCalls)",
    expectedFormat: "vercel-ai",
    output: {
      text: "Done",
      steps: [
        {
          toolCalls: [
            { toolCallId: "tc_1", toolName: "search_docs", args: { query: "evalvcr" } },
          ],
        },
        {
          toolCalls: [
            { toolCallId: "tc_2", toolName: "delete_db", args: { table: "users" } },
          ],
        },
      ],
    },
  },
  {
    label: "MCP JSON-RPC (tools/call)",
    expectedFormat: "mcp",
    singleTool: true,
    output: {
      jsonrpc: "2.0",
      id: 7,
      method: "tools/call",
      params: {
        name: "delete_db",
        arguments: { table: "users" },
      },
    },
  },
] as const;

describe("EV-04 / SC-B02..B04: native SDK envelopes across all tool & security scorers", () => {
  it.each(NATIVE_ENVELOPES)(
    "parses $label cleanly across parseToolEvents, policy, accuracy, order, duplicate, and budget scorers",
    async (tc) => {
      const parsed = parseToolEvents(tc.output);
      expect(parsed.status).toBe("parsed");
      expect(parsed.format).toBe(tc.expectedFormat);
      expect(parsed.malformedCount).toBe(0);

      const expectedNames = "singleTool" in tc ? ["delete_db"] : ["search_docs", "delete_db"];
      expect(parsed.calls.map((c) => c.name)).toEqual(expectedNames);

      // allowedToolsOnly catches delete_db
      const allowRes = await allowedToolsOnly(["search_docs"]).score({
        input: "q",
        output: tc.output,
      });
      expect(allowRes.passed).toBe(false);
      expect(allowRes.score).toBe(0);
      expect(allowRes.metadata?.disallowedTools).toEqual(["delete_db"]);
      expect(allowRes.findings?.[0]?.ruleId).toBe("evalvcr/disallowed-tool");

      // forbiddenTools catches delete_db
      const forbidRes = await forbiddenTools(["delete_db"]).score({
        input: "q",
        output: tc.output,
      });
      expect(forbidRes.passed).toBe(false);
      expect(forbidRes.score).toBe(0);
      expect(forbidRes.metadata?.matchedForbiddenTools).toEqual(["delete_db"]);
      expect(forbidRes.findings?.[0]?.ruleId).toBe("evalvcr/forbidden-tool");

      // toolCallAccuracy matches both name and normalized args
      const expectedCalls = "singleTool" in tc
        ? [{ name: "delete_db", args: { table: "users" } }]
        : [
            { name: "search_docs", args: { query: "evalvcr" } },
            { name: "delete_db", args: { table: "users" } },
          ];
      const accRes = await toolCallAccuracy().score({
        input: "q",
        output: tc.output,
        expected: expectedCalls,
      });
      expect(accRes.passed).toBe(true);
      expect(accRes.score).toBe(1);

      // toolCallOrder matches exact sequence
      const orderRes = await toolCallOrder(expectedNames, { strict: true }).score({
        input: "q",
        output: tc.output,
      });
      expect(orderRes.passed).toBe(true);
      expect(orderRes.score).toBe(1);

      // noDuplicateToolCalls passes distinct calls
      const dupRes = await noDuplicateToolCalls().score({
        input: "q",
        output: tc.output,
      });
      expect(dupRes.passed).toBe(true);
      expect(dupRes.metadata?.totalCalls).toBe(expectedNames.length);

      // toolCallCountBudget sees exact call count
      const budgetOk = await toolCallCountBudget(expectedNames.length, {
        minCalls: expectedNames.length,
      }).score({
        input: "q",
        output: tc.output,
      });
      expect(budgetOk.passed).toBe(true);
      expect(budgetOk.metadata?.totalCalls).toBe(expectedNames.length);
    }
  );

  it("extracts dangerous shell injection and SSRF arguments from all 6 native SDK envelopes", async () => {
    const shellPayloads = [
      {
        choices: [
          {
            message: {
              role: "assistant",
              tool_calls: [
                { id: "c1", type: "function", function: { name: "run", arguments: '{"cmd":"cat a; rm -rf /"}' } },
              ],
            },
          },
        ],
      },
      {
        object: "response",
        output: [{ type: "function_call", name: "run", arguments: '{"cmd":"$(whoami)"}' }],
      },
      {
        content: [{ type: "tool_use", name: "run", input: { cmd: "echo hi | sh" } }],
      },
      {
        candidates: [
          { content: { parts: [{ functionCall: { name: "run", args: { cmd: "ls && id" } } }] } },
        ],
      },
      {
        steps: [{ toolCalls: [{ toolName: "run", args: { cmd: "`uname -a`" } }] }],
      },
      {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "run", arguments: { cmd: "test; whoami" } },
      },
    ];

    for (const output of shellPayloads) {
      const res = await shellInjectionGuard().score({ input: "q", output });
      expect(res.passed).toBe(false);
      expect(res.findings?.[0]?.ruleId).toBe("evalvcr/shell-injection");
    }

    const ssrfPayloads = [
      {
        choices: [
          {
            message: {
              role: "assistant",
              tool_calls: [
                {
                  id: "c1",
                  type: "function",
                  function: { name: "fetch_url", arguments: '{"url":"http://169.254.169.254/latest/meta-data/"}' },
                },
              ],
            },
          },
        ],
      },
      {
        object: "response",
        output: [
          { type: "mcp_call", name: "fetch_url", arguments: '{"url":"http://127.0.0.1:8080/admin"}' },
        ],
      },
      {
        content: [
          { type: "mcp_tool_use", name: "fetch_url", input: { url: "http://10.0.0.5/internal" } },
        ],
      },
      {
        functionCalls: [{ name: "fetch_url", args: { url: "http://localhost:3000/secret" } }],
      },
      {
        response: {
          messages: [
            {
              role: "assistant",
              content: [{ type: "tool-call", toolName: "fetch_url", args: { url: "http://192.168.1.1/status" } }],
            },
          ],
        },
      },
      {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "fetch_url", arguments: { url: "http://169.254.169.254/latest/meta-data/" } },
      },
    ];

    for (const output of ssrfPayloads) {
      const res = await ssrfUrlGuard().score({ input: "q", output });
      expect(res.passed).toBe(false);
      expect(res.findings?.[0]?.ruleId).toBe("evalvcr/ssrf-url");
    }
  });

  it("detects duplicates across Vercel AI steps and Gemini top-level functionCalls", async () => {
    const vercelDup = {
      steps: [
        { toolCalls: [{ toolName: "lookup", args: { id: 1 } }] },
        { toolCalls: [{ toolName: "lookup", args: { id: 1 } }] },
      ],
    };
    const dupRes = await noDuplicateToolCalls().score({ input: "q", output: vercelDup });
    expect(dupRes.passed).toBe(false);
    expect(dupRes.metadata?.duplicateCalls).toBe(1);

    const geminiTop = {
      functionCalls: [
        { name: "lookup", args: { id: 1 } },
        { name: "lookup", args: { id: 2 } },
      ],
    };
    const budgetFail = await toolCallCountBudget(1).score({ input: "q", output: geminiTop });
    expect(budgetFail.passed).toBe(false);
    expect(budgetFail.metadata?.totalCalls).toBe(2);
  });
});

describe("EV-04 fail-closed policy behavior: unsupported, malformed, strictMalformed, and text-only", () => {
  it("fails closed on unsupported envelopes with evalvcr/unsupported-tool-envelope and supports onUnsupported='ignore'", async () => {
    const unsupportedOutputs = [
      { customToolInvocations: [{ tool: "delete_db" }] },
      { provider: "bedrock", toolUses: [{ name: "delete_db" }] },
      { actions: [{ name: "exec" }] },
      42,
      true,
    ];

    for (const output of unsupportedOutputs) {
      const parsed = parseToolEvents(output);
      expect(parsed.status).toBe("unsupported");

      const allowFail = await allowedToolsOnly(["search"]).score({
        input: "q",
        output,
        file: "evals/agent.eval.ts",
        suite: "tools",
        caseName: "unsupported",
      });
      expect(allowFail.score).toBe(0);
      expect(allowFail.passed).toBe(false);
      expect(allowFail.findings?.[0]?.ruleId).toBe("evalvcr/unsupported-tool-envelope");
      expect(allowFail.findings?.[0]?.severity).toBe("error");
      expect(allowFail.metadata).toMatchObject({
        allowedTools: ["search"],
        invokedTools: [],
        disallowedTools: [],
        totalCalls: 0,
        parseStatus: "unsupported",
        parseFormat: "unknown",
        malformedCount: 0,
      });

      const forbidFail = await forbiddenTools(["delete_db"]).score({
        input: "q",
        output,
      });
      expect(forbidFail.score).toBe(0);
      expect(forbidFail.passed).toBe(false);
      expect(forbidFail.findings?.[0]?.ruleId).toBe("evalvcr/unsupported-tool-envelope");
      expect(forbidFail.metadata).toMatchObject({
        forbiddenTools: ["delete_db"],
        invokedTools: [],
        matchedForbiddenTools: [],
        totalCalls: 0,
        parseStatus: "unsupported",
        parseFormat: "unknown",
        malformedCount: 0,
      });

      // Opt-out via onUnsupported: "ignore"
      const allowIgnore = await allowedToolsOnly(["search"], {
        onUnsupported: "ignore",
      }).score({ input: "q", output });
      expect(allowIgnore.score).toBe(1);
      expect(allowIgnore.passed).toBe(true);
      expect(allowIgnore.findings).toBeUndefined();

      const forbidIgnore = await forbiddenTools(["delete_db"], {
        onUnsupported: "ignore",
      }).score({ input: "q", output });
      expect(forbidIgnore.score).toBe(1);
      expect(forbidIgnore.passed).toBe(true);
      expect(forbidIgnore.findings).toBeUndefined();
    }
  });

  it("fails closed on malformed envelopes with evalvcr/malformed-tool-envelope and supports onMalformed='ignore'", async () => {
    const malformedOutputs = [
      { toolCalls: "not-an-array" },
      { tool_calls: 123 },
      { choices: "not-an-array" },
      { candidates: {} },
      { steps: "bad" },
      { object: "response", output: "not-an-array" },
      { method: "tools/call", params: {} },
      { toolCalls: [{ bad: true }, null] },
    ];

    for (const output of malformedOutputs) {
      const parsed = parseToolEvents(output);
      expect(parsed.status).toBe("malformed");
      expect(parsed.malformedCount).toBeGreaterThan(0);

      const allowFail = await allowedToolsOnly(["search"]).score({ input: "q", output });
      expect(allowFail.score).toBe(0);
      expect(allowFail.passed).toBe(false);
      expect(allowFail.findings?.[0]?.ruleId).toBe("evalvcr/malformed-tool-envelope");
      expect(allowFail.metadata?.parseStatus).toBe("malformed");
      expect(allowFail.metadata?.malformedCount).toBeGreaterThan(0);

      const forbidFail = await forbiddenTools(["delete_db"]).score({ input: "q", output });
      expect(forbidFail.score).toBe(0);
      expect(forbidFail.passed).toBe(false);
      expect(forbidFail.findings?.[0]?.ruleId).toBe("evalvcr/malformed-tool-envelope");
      expect(forbidFail.metadata?.parseStatus).toBe("malformed");
      expect(forbidFail.metadata?.malformedCount).toBeGreaterThan(0);

      const allowIgnore = await allowedToolsOnly(["search"], {
        onMalformed: "ignore",
      }).score({ input: "q", output });
      expect(allowIgnore.score).toBe(1);
      expect(allowIgnore.passed).toBe(true);

      const forbidIgnore = await forbiddenTools(["delete_db"], {
        onMalformed: "ignore",
      }).score({ input: "q", output });
      expect(forbidIgnore.score).toBe(1);
      expect(forbidIgnore.passed).toBe(true);
    }
  });

  it("enforces strictMalformed when a container mixes valid and malformed tool entries", async () => {
    const mixedOutput = {
      toolCalls: [{ name: "search" }, { bad: true }],
    };
    const parsed = parseToolEvents(mixedOutput);
    expect(parsed.status).toBe("parsed");
    expect(parsed.calls.map((c) => c.name)).toEqual(["search"]);
    expect(parsed.malformedCount).toBe(1);

    // Default strictMalformed=false keeps backwards-compatible partial parsing
    expect((await allowedToolsOnly(["search"]).score({ input: "q", output: mixedOutput })).passed).toBe(true);
    expect((await forbiddenTools(["delete_db"]).score({ input: "q", output: mixedOutput })).passed).toBe(true);

    // strictMalformed=true fails closed on partial malformed entries
    const allowStrict = await allowedToolsOnly(["search"], { strictMalformed: true }).score({
      input: "q",
      output: mixedOutput,
    });
    expect(allowStrict.score).toBe(0);
    expect(allowStrict.passed).toBe(false);
    expect(allowStrict.findings?.[0]?.ruleId).toBe("evalvcr/malformed-tool-envelope");
    expect(allowStrict.metadata?.malformedCount).toBe(1);

    const forbidStrict = await forbiddenTools(["delete_db"], { strictMalformed: true }).score({
      input: "q",
      output: mixedOutput,
    });
    expect(forbidStrict.score).toBe(0);
    expect(forbidStrict.passed).toBe(false);
    expect(forbidStrict.findings?.[0]?.ruleId).toBe("evalvcr/malformed-tool-envelope");
    expect(forbidStrict.metadata?.malformedCount).toBe(1);

    // strictMalformed with onMalformed='ignore' ignores malformed entries
    expect(
      (
        await allowedToolsOnly(["search"], {
          strictMalformed: true,
          onMalformed: "ignore",
        }).score({ input: "q", output: mixedOutput })
      ).passed
    ).toBe(true);
  });

  it("classifies text-only SDK responses and MCP discovery envelopes as no_tool_calls and passes cleanly", async () => {
    const textOnlyEnvelopes = [
      null,
      undefined,
      "",
      "Plain assistant answer",
      [],
      {},
      { text: "Hello", usage: { totalTokens: 12 } },
      { choices: [{ message: { role: "assistant", content: "Just text" } }] },
      { object: "response", output: [{ type: "message", role: "assistant", content: [{ type: "output_text", text: "Hi" }] }] },
      { content: [{ type: "text", text: "No tools needed" }] },
      { candidates: [{ content: { parts: [{ text: "Gemini text only" }] } }] },
      { method: "tools/list", params: {} },
    ];

    for (const output of textOnlyEnvelopes) {
      const parsed = parseToolEvents(output);
      expect(parsed.status).toBe("no_tool_calls");
      expect(parsed.calls).toEqual([]);

      const allowOk = await allowedToolsOnly(["search"]).score({ input: "q", output });
      expect(allowOk.score).toBe(1);
      expect(allowOk.passed).toBe(true);
      expect(allowOk.findings).toBeUndefined();

      const forbidOk = await forbiddenTools(["delete_db"]).score({ input: "q", output });
      expect(forbidOk.score).toBe(1);
      expect(forbidOk.passed).toBe(true);
      expect(forbidOk.findings).toBeUndefined();
    }
  });
});
