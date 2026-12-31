// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/interceptors.test.ts
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { withVCR } from "../src/cassette.js";
import {
  createMCPServerProxy,
  createStdioJSONRPCHandler,
  createStreamableHTTPHandler,
  createVCRFetch,
  wrapAISDKModel,
  wrapAnthropic,
  wrapClaudeAgent,
  wrapMCPClient,
  wrapOpenAI,
} from "../src/interceptors/index.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-interceptors-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("interceptors", () => {
  it("records and replays MCP client, server proxy, stdio JSON-RPC, and Streamable HTTP", async () => {
    const dir = makeTempDir();
    let liveCount = 0;

    await withVCR({ name: "mcp-all", cassetteDir: dir, mode: "record" }, async (vcr) => {
      const rawClient = {
        async callTool(params: { name: string; arguments?: Record<string, unknown> }) {
          liveCount += 1;
          return { content: [{ type: "text", text: `ok:${params.name}` }] };
        },
        async listTools() {
          liveCount += 1;
          return { tools: [{ name: "echo" }] };
        },
      };
      const client = wrapMCPClient(rawClient, vcr, { provider: "demo-mcp" });
      expect(await client.listTools()).toEqual({ tools: [{ name: "echo" }] });
      expect(await client.callTool({ name: "echo", arguments: { q: "hi" } })).toEqual({
        content: [{ type: "text", text: "ok:echo" }],
      });

      const stdio = createStdioJSONRPCHandler({
        vcr,
        forward: async (req) => {
          liveCount += 1;
          return { jsonrpc: "2.0", id: req.id ?? null, result: { pong: req.method } };
        },
      });
      const stdioResp = await stdio.handleLine(
        JSON.stringify({ jsonrpc: "2.0", id: 42, method: "ping", params: {} })
      );
      expect(JSON.parse(stdioResp!)).toEqual({
        jsonrpc: "2.0",
        id: 42,
        result: { pong: "ping" },
      });

      const httpHandler = createStreamableHTTPHandler({
        vcr,
        forward: async (req) => {
          liveCount += 1;
          return { jsonrpc: "2.0", id: req.id ?? null, result: { ok: true } };
        },
      });
      const httpResp = await httpHandler(
        new Request("https://mcp.local/rpc", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 7, method: "tools/list" }),
        })
      );
      expect(httpResp.status).toBe(200);
      expect(await httpResp.json()).toEqual({
        jsonrpc: "2.0",
        id: 7,
        result: { ok: true },
      });
    });

    expect(liveCount).toBe(4);

    // Strict replay with throwing upstreams proves zero live calls
    await withVCR({ name: "mcp-all", cassetteDir: dir, mode: "strict" }, async (vcr) => {
      const deadClient = wrapMCPClient(
        {
          async callTool() {
            throw new Error("live call forbidden");
          },
          async listTools() {
            throw new Error("live call forbidden");
          },
        },
        vcr,
        { provider: "demo-mcp" }
      );
      expect(await deadClient.listTools()).toEqual({ tools: [{ name: "echo" }] });
      expect(
        await deadClient.callTool({ name: "echo", arguments: { q: "hi" } })
      ).toEqual({
        content: [{ type: "text", text: "ok:echo" }],
      });

      const proxy = createMCPServerProxy({
        vcr,
        provider: "mcp-stdio",
        target: "stdio://mcp",
        transport: "stdio",
        forward: async () => {
          throw new Error("live call forbidden");
        },
      });
      expect(
        await proxy.handleRequest({
          jsonrpc: "2.0",
          id: 99,
          method: "ping",
          params: {},
        })
      ).toEqual({
        jsonrpc: "2.0",
        id: 99,
        result: { pong: "ping" },
      });

      const deadHttp = createStreamableHTTPHandler({
        vcr,
        forward: async () => {
          throw new Error("live call forbidden");
        },
      });
      const replayedHttp = await deadHttp(
        new Request("https://mcp.local/rpc", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 88, method: "tools/list" }),
        })
      );
      expect(await replayedHttp.json()).toEqual({
        jsonrpc: "2.0",
        id: 88,
        result: { ok: true },
      });
    });
  });

  it("records and replays Vercel AI SDK doGenerate and deterministic doStream", async () => {
    const dir = makeTempDir();
    let live = 0;

    const fakeModel = {
      provider: "openai",
      modelId: "gpt-4o-mini",
      async doGenerate(opts: Record<string, unknown>) {
        live += 1;
        return {
          text: `echo:${String(opts.prompt)}`,
          finishReason: "stop",
          usage: { inputTokens: 10, outputTokens: 5, totalTokens: 15 },
        };
      },
      async doStream() {
        live += 1;
        const stream = new ReadableStream({
          start(controller) {
            controller.enqueue({ type: "text-delta", textDelta: "hel" });
            controller.enqueue({ type: "text-delta", textDelta: "lo" });
            controller.enqueue({
              type: "finish",
              finishReason: "stop",
              usage: { inputTokens: 4, outputTokens: 2, totalTokens: 6 },
            });
            controller.close();
          },
        });
        return { stream, rawCall: { rawPrompt: "x" } };
      },
    };

    await withVCR({ name: "aisdk", cassetteDir: dir, mode: "record" }, async (vcr) => {
      const model = wrapAISDKModel(fakeModel, vcr);
      const gen = await model.doGenerate({ prompt: "hi" });
      expect(gen.text).toBe("echo:hi");

      const streamed = await model.doStream!({ prompt: "stream" });
      const reader = streamed.stream.getReader();
      const chunks: unknown[] = [];
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        chunks.push(value);
      }
      expect(chunks).toHaveLength(3);
    });
    expect(live).toBe(2);

    await withVCR({ name: "aisdk", cassetteDir: dir, mode: "strict" }, async (vcr) => {
      const deadModel = wrapAISDKModel(
        {
          provider: "openai",
          modelId: "gpt-4o-mini",
          async doGenerate() {
            throw new Error("no live");
          },
          async doStream() {
            throw new Error("no live");
          },
        },
        vcr
      );
      const gen = await deadModel.doGenerate({ prompt: "hi" });
      expect(gen.text).toBe("echo:hi");
      const streamed = await deadModel.doStream!({ prompt: "stream" });
      const reader = streamed.stream.getReader();
      const chunks: unknown[] = [];
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        chunks.push(value);
      }
      expect(chunks).toEqual([
        { type: "text-delta", textDelta: "hel" },
        { type: "text-delta", textDelta: "lo" },
        {
          type: "finish",
          finishReason: "stop",
          usage: { inputTokens: 4, outputTokens: 2, totalTokens: 6 },
        },
      ]);
    });
  });

  it("records and replays Anthropic, Claude Agent SDK, OpenAI, and createVCRFetch", async () => {
    const dir = makeTempDir();

    await withVCR({ name: "sdks", cassetteDir: dir, mode: "record" }, async (vcr) => {
      const anthropic = wrapAnthropic(
        {
          messages: {
            async create(params) {
              return {
                id: "msg_1",
                role: "assistant",
                model: params.model,
                content: [{ type: "text", text: "claude-ok" }],
                stop_reason: "end_turn",
                usage: { input_tokens: 3, output_tokens: 2 },
              };
            },
          },
        },
        vcr
      );
      const msg = await anthropic.messages.create({
        model: "claude-sonnet-4-5",
        messages: [{ role: "user", content: "hi" }],
      });
      expect((msg.content as Array<{ text: string }>)[0].text).toBe("claude-ok");

      const agent = wrapClaudeAgent(
        {
          async *query() {
            yield { type: "text", text: "step1" };
            yield { type: "result", result: "done" };
          },
        },
        vcr
      );
      const events: unknown[] = [];
      for await (const ev of agent.query({ prompt: "go" })) {
        events.push(ev);
      }
      expect(events).toHaveLength(2);

      const openai = wrapOpenAI(
        {
          chat: {
            completions: {
              async create() {
                return {
                  id: "cmpl_1",
                  choices: [{ message: { role: "assistant", content: "gpt-ok" }, finish_reason: "stop" }],
                  usage: { prompt_tokens: 5, completion_tokens: 3, total_tokens: 8 },
                };
              },
            },
          },
          responses: {
            async create() {
              return { id: "resp_1", output_text: "resp-ok", status: "completed" };
            },
          },
        },
        vcr
      );
      const chatRes = await openai.chat!.completions.create({ model: "gpt-4o", messages: [] });
      expect((chatRes.choices as Array<{ message: { content: string } }>)[0].message.content).toBe("gpt-ok");
      const respRes = await openai.responses!.create({ model: "gpt-4o", input: "hi" });
      expect(respRes.output_text).toBe("resp-ok");

      const vcrFetch = createVCRFetch(vcr, async () => {
        return new Response(JSON.stringify({ hello: "world" }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      });
      const fetched = await vcrFetch("https://api.example.com/data", {
        method: "POST",
        headers: { authorization: "Bearer secret_bearer_token_12345" },
        body: JSON.stringify({ q: "test" }),
      });
      expect(await fetched.json()).toEqual({ hello: "world" });
    });

    // Strict replay with failing live implementations
    await withVCR({ name: "sdks", cassetteDir: dir, mode: "strict" }, async (vcr) => {
      const anthropic = wrapAnthropic(
        {
          messages: {
            async create() {
              throw new Error("no live");
            },
          },
        },
        vcr
      );
      const msg = await anthropic.messages.create({
        model: "claude-sonnet-4-5",
        messages: [{ role: "user", content: "hi" }],
      });
      expect((msg.content as Array<{ text: string }>)[0].text).toBe("claude-ok");

      const agent = wrapClaudeAgent(
        {
          async *query() {
            throw new Error("no live");
          },
        },
        vcr
      );
      const events: unknown[] = [];
      for await (const ev of agent.query({ prompt: "go" })) {
        events.push(ev);
      }
      expect(events).toEqual([
        { type: "text", text: "step1" },
        { type: "result", result: "done" },
      ]);

      const openai = wrapOpenAI(
        {
          chat: {
            completions: {
              async create() {
                throw new Error("no live");
              },
            },
          },
          responses: {
            async create() {
              throw new Error("no live");
            },
          },
        },
        vcr
      );
      expect(await openai.chat!.completions.create({ model: "gpt-4o", messages: [] })).toMatchObject({
        id: "cmpl_1",
      });
      expect(await openai.responses!.create({ model: "gpt-4o", input: "hi" })).toMatchObject({
        output_text: "resp-ok",
      });

      const vcrFetch = createVCRFetch(vcr, async () => {
        throw new Error("no live");
      });
      const fetched = await vcrFetch("https://api.example.com/data", {
        method: "POST",
        headers: { authorization: "Bearer different_secret_token_99999" },
        body: JSON.stringify({ q: "test" }),
      });
      expect(await fetched.json()).toEqual({ hello: "world" });
    });
  });
});
