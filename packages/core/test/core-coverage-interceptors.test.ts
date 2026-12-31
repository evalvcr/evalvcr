// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/core-coverage-interceptors.test.ts
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  VCREngine,
  createMCPServerProxy,
  createStdioJSONRPCHandler,
  createStreamableHTTPHandler,
  createVCRFetch,
  wrapAISDKModel,
  wrapAnthropic,
  wrapClaudeAgent,
  wrapGoogleGenAI,
  wrapMCPClient,
} from "../src/index.js";
import {
  cloneReplayValue,
  collectAsyncChunks,
  getInterceptedOrFailClosed,
  getRecordedStreamChunks,
  isAsyncIterable,
  parseToolArgsJson,
  rejectUninterceptedMethod,
  wrapUninterceptedNamespace,
} from "../src/interceptors/stream-utils.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-cov-int-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe("MCP interceptors, server proxy, stdio, and Streamable HTTP handlers", () => {
  it("records and replays all wrapMCPClient methods, errors, and passthrough properties", async () => {
    const dir = makeTempDir();
    let liveCount = 0;
    const rawClient = {
      tag: "orders-client",
      helper(x: string) {
        return `${this.tag}:${x}`;
      },
      async request(req: { method: string; params?: unknown }) {
        liveCount += 1;
        return { echoed: req.method, params: req.params };
      },
      async callTool(params: { name: string; arguments?: Record<string, unknown> }) {
        liveCount += 1;
        if (params.name === "fail-coded") {
          throw { code: -32001, message: "Denied", data: { reason: "acl" } };
        }
        if (params.name === "fail-error") {
          throw new Error("Boom");
        }
        if (params.name === "fail-string") {
          throw "plain-failure";
        }
        return { ok: true, name: params.name };
      },
      async listTools() {
        liveCount += 1;
        return { tools: [{ name: "ping" }] };
      },
      async readResource(params: { uri: string }) {
        liveCount += 1;
        return { contents: [{ uri: params.uri, text: "hello" }] };
      },
      async listResources() {
        liveCount += 1;
        return { resources: [{ uri: "file:///a" }] };
      },
      async getPrompt(params: { name: string }) {
        liveCount += 1;
        return { messages: [{ role: "user", content: params.name }] };
      },
      async listPrompts() {
        liveCount += 1;
        return { prompts: [{ name: "welcome" }] };
      },
    };

    const rec = new VCREngine({ name: "mcp-all", cassetteDir: dir, mode: "record" });
    const mcpRec = wrapMCPClient(rawClient, rec, {
      provider: "orders",
      transport: "streamable-http",
    });

    expect(mcpRec.tag).toBe("orders-client");
    expect(mcpRec.helper("ok")).toBe("orders-client:ok");
    expect(await mcpRec.request({ method: "custom/ping", params: { n: 1 } })).toEqual({
      echoed: "custom/ping",
      params: { n: 1 },
    });
    expect(await mcpRec.callTool({ name: "ping", arguments: { a: 1 } })).toEqual({
      ok: true,
      name: "ping",
    });
    await expect(mcpRec.callTool({ name: "fail-coded" })).rejects.toMatchObject({
      message: "Denied",
      code: -32001,
      data: { reason: "acl" },
    });
    await expect(mcpRec.callTool({ name: "fail-error" })).rejects.toMatchObject({
      message: "Boom",
      code: -32603,
    });
    await expect(mcpRec.callTool({ name: "fail-string" })).rejects.toMatchObject({
      message: "plain-failure",
      code: -32603,
    });
    expect(await mcpRec.listTools()).toEqual({ tools: [{ name: "ping" }] });
    expect(await mcpRec.readResource({ uri: "file:///a" })).toEqual({
      contents: [{ uri: "file:///a", text: "hello" }],
    });
    expect(await mcpRec.listResources()).toEqual({ resources: [{ uri: "file:///a" }] });
    expect(await mcpRec.getPrompt({ name: "welcome" })).toEqual({
      messages: [{ role: "user", content: "welcome" }],
    });
    expect(await mcpRec.listPrompts()).toEqual({ prompts: [{ name: "welcome" }] });
    await rec.save();
    expect(liveCount).toBe(10);

    // Strict replay with throwing transport must replay every result and error cleanly
    const deadClient = {
      request: async () => { throw new Error("live forbidden"); },
      callTool: async () => { throw new Error("live forbidden"); },
      listTools: async () => { throw new Error("live forbidden"); },
      readResource: async () => { throw new Error("live forbidden"); },
      listResources: async () => { throw new Error("live forbidden"); },
      getPrompt: async () => { throw new Error("live forbidden"); },
      listPrompts: async () => { throw new Error("live forbidden"); },
    };
    const rep = new VCREngine({ name: "mcp-all", cassetteDir: dir, mode: "strict" });
    const mcpRep = wrapMCPClient(deadClient, rep, {
      provider: "orders",
      transport: "streamable-http",
    });

    expect(await mcpRep.request({ method: "custom/ping", params: { n: 1 } })).toEqual({
      echoed: "custom/ping",
      params: { n: 1 },
    });
    expect(await mcpRep.callTool({ name: "ping", arguments: { a: 1 } })).toEqual({
      ok: true,
      name: "ping",
    });
    await expect(mcpRep.callTool({ name: "fail-coded" })).rejects.toMatchObject({
      code: -32001,
      message: "Denied",
    });
    await expect(mcpRep.callTool({ name: "fail-error" })).rejects.toThrow("Boom");
    await expect(mcpRep.callTool({ name: "fail-string" })).rejects.toThrow("plain-failure");
    expect(await mcpRep.listTools()).toEqual({ tools: [{ name: "ping" }] });
    expect(await mcpRep.readResource({ uri: "file:///a" })).toEqual({
      contents: [{ uri: "file:///a", text: "hello" }],
    });
    expect(await mcpRep.listResources()).toEqual({ resources: [{ uri: "file:///a" }] });
    expect(await mcpRep.getPrompt({ name: "welcome" })).toEqual({
      messages: [{ role: "user", content: "welcome" }],
    });
    expect(await mcpRep.listPrompts()).toEqual({ prompts: [{ name: "welcome" }] });
    rep.verifyComplete();
  });

  it("handles createMCPServerProxy, createStdioJSONRPCHandler, and createStreamableHTTPHandler", async () => {
    const dir = makeTempDir();
    const rec = new VCREngine({ name: "mcp-stdio-srv", cassetteDir: dir, mode: "record" });

    // Default forwarder (no forward supplied) returns -32601
    const noForward = createStdioJSONRPCHandler({ vcr: rec });
    expect(await noForward.handleLine("   ")).toBeNull();
    expect(JSON.parse((await noForward.handleLine("{bad-json"))!)).toMatchObject({
      error: { code: -32700 },
    });
    expect(JSON.parse((await noForward.handleLine(JSON.stringify({ foo: 1 })))!)).toMatchObject({
      error: { code: -32600 },
    });
    const missingFwd = JSON.parse(
      (await noForward.handleLine(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" })))!
    );
    expect(missingFwd.error.code).toBe(-32601);

    // Custom forwarder with notifications + multi-line chunks
    const withFwd = createStdioJSONRPCHandler({
      vcr: rec,
      provider: "custom-stdio",
      forward: async (req) => ({
        jsonrpc: "2.0",
        id: req.id ?? null,
        result: { handled: req.method },
      }),
    });
    const batchOut = await withFwd.handleLines(
      [
        "",
        JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
        JSON.stringify({ jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: "ok" } }),
      ].join("\n")
    );
    expect(batchOut).toHaveLength(1);
    expect(JSON.parse(batchOut[0]!)).toEqual({
      jsonrpc: "2.0",
      id: 7,
      result: { handled: "tools/call" },
    });
    await rec.save();

    // Streamable HTTP handler: 405, 400 parse, 400 invalid RPC, default no-forwarder, 202 notification, 200 ok
    const httpRec = new VCREngine({ name: "mcp-http-srv", cassetteDir: dir, mode: "record" });
    const defaultHttp = createStreamableHTTPHandler({ vcr: httpRec });

    const r405 = await defaultHttp(new Request("https://mcp.test/rpc", { method: "GET" }));
    expect(r405.status).toBe(405);

    const r400Parse = await defaultHttp(
      new Request("https://mcp.test/rpc", { method: "POST", body: "{not-json" })
    );
    expect(r400Parse.status).toBe(400);

    const r400Invalid = await defaultHttp(
      new Request("https://mcp.test/rpc", { method: "POST", body: JSON.stringify({ jsonrpc: "1.0" }) })
    );
    expect(r400Invalid.status).toBe(400);

    const rNoFwd = await defaultHttp(
      new Request("https://mcp.test/rpc", {
        method: "POST",
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      })
    );
    expect(rNoFwd.status).toBe(200);
    expect((await rNoFwd.json()).error.code).toBe(-32601);

    const liveHttp = createStreamableHTTPHandler({
      vcr: httpRec,
      provider: "orders-http",
      forward: async (rpcReq) => ({
        jsonrpc: "2.0",
        id: rpcReq.id ?? null,
        result: { ok: rpcReq.method },
      }),
    });

    const r202 = await liveHttp(
      new Request("https://mcp.test/rpc", {
        method: "POST",
        body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/progress" }),
      })
    );
    expect(r202.status).toBe(202);
    expect(r202.headers.get("x-evalvcr-transport")).toBe("streamable-http");

    const r200 = await liveHttp(
      new Request("https://mcp.test/rpc", {
        method: "POST",
        body: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "tools/call", params: { name: "go" } }),
      })
    );
    expect(r200.status).toBe(200);
    expect(await r200.json()).toEqual({ jsonrpc: "2.0", id: 9, result: { ok: "tools/call" } });

    // Server proxy fallback when cassette response lacks mcp object
    const fakeVcr = {
      name: "fallback",
      mode: "replay" as const,
      cassettePath: join(dir, "x.json"),
      interact: async () => ({
        seq: 0,
        kind: "mcp.stdio" as const,
        provider: "p",
        fingerprint: "0".repeat(64),
        timestamp: new Date().toISOString(),
        durationMs: 1,
        request: { target: "mcp://p" },
        response: { body: { fromBody: true } },
      }),
      verifyComplete() {},
      save: async () => {},
      close: async () => {},
    };
    const fallbackProxy = createMCPServerProxy({
      vcr: fakeVcr,
      forward: async () => ({ jsonrpc: "2.0", id: 1, result: null }),
    });
    expect(await fallbackProxy.handleRequest({ jsonrpc: "2.0", id: 4, method: "ping" })).toEqual({
      jsonrpc: "2.0",
      id: 4,
      result: { fromBody: true },
    });
  });
});

describe("createVCRFetch body types, headers, status codes, and error paths", () => {
  it("handles Headers, tuple headers, Request, URL, FormData, ArrayBuffer, TypedArray, Blob, 204, and JSON string bodies", async () => {
    const dir = makeTempDir();
    const rec = new VCREngine({ name: "fetch-matrix", cassetteDir: dir, mode: "record" });

    let callIdx = 0;
    const fakeFetch: typeof fetch = async () => {
      callIdx += 1;
      if (callIdx === 1) {
        return new Response(null, { status: 204, headers: { "x-empty": "1" } });
      }
      if (callIdx === 2) {
        return new Response(JSON.stringify("plain-json-string"), {
          status: 200,
          headers: { "content-type": "application/json", "transfer-encoding": "chunked" },
        });
      }
      if (callIdx === 3) {
        return new Response("raw text response", {
          status: 200,
          headers: { "content-type": "text/plain" },
        });
      }
      return new Response(JSON.stringify({ idx: callIdx }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    };

    const vcrFetch = createVCRFetch(rec, fakeFetch);

    // 1. URL object + Headers instance + URLSearchParams -> 204 null body
    const r1 = await vcrFetch(new URL("https://api.example.test/v1/form"), {
      method: "POST",
      headers: new Headers({ "x-test": "one" }),
      body: new URLSearchParams({ a: "1", b: "2" }),
    });
    expect(r1.status).toBe(204);

    // 2. Tuple headers + FormData (string + Blob/File) -> JSON string payload
    const fd = new FormData();
    fd.append("field", "val");
    fd.append("upload", new Blob(["abc"], { type: "text/plain" }), "note.txt");
    const r2 = await vcrFetch("https://api.example.test/v1/upload", {
      method: "POST",
      headers: [["x-tuple", "yes"]],
      body: fd,
    });
    expect(await r2.json()).toBe("plain-json-string");
    expect(r2.headers.get("transfer-encoding")).toBeNull();

    // 3. ArrayBuffer body -> raw text response
    const ab = new TextEncoder().encode('{"k":"ab"}').buffer;
    const r3 = await vcrFetch("https://api.example.test/v1/ab", {
      method: "POST",
      headers: {},
      body: ab,
    });
    expect(await r3.text()).toBe("raw text response");

    // 4. Uint8Array (ArrayBufferView) body
    const r4 = await vcrFetch("https://api.example.test/v1/u8", {
      method: "POST",
      body: new TextEncoder().encode("not-json-bytes"),
    });
    expect(await r4.json()).toEqual({ idx: 4 });

    // 5. Blob body
    const r5 = await vcrFetch("https://api.example.test/v1/blob", {
      method: "POST",
      body: new Blob(['{"blob":true}']),
    });
    expect(await r5.json()).toEqual({ idx: 5 });

    // 6. Request object with POST body & headers
    const reqObj = new Request("https://api.example.test/v1/req", {
      method: "POST",
      headers: { "x-req": "true" },
      body: JSON.stringify({ fromReq: 1 }),
    });
    const r6 = await vcrFetch(reqObj);
    expect(await r6.json()).toEqual({ idx: 6 });

    // 7. Relative/invalid URL fallback -> provider "http", empty body string
    const r7 = await vcrFetch("/relative/path", { method: "POST", body: "" });
    expect(await r7.json()).toEqual({ idx: 7 });

    await rec.save();

    // Replay strictly without invoking baseFetch
    const rep = new VCREngine({ name: "fetch-matrix", cassetteDir: dir, mode: "strict" });
    const repFetch = createVCRFetch(rep, undefined as unknown as typeof fetch);

    expect((await repFetch(new URL("https://api.example.test/v1/form"), {
      method: "POST",
      headers: new Headers({ "x-test": "one" }),
      body: new URLSearchParams({ a: "1", b: "2" }),
    })).status).toBe(204);
    expect(await (await repFetch("https://api.example.test/v1/upload", {
      method: "POST",
      headers: [["x-tuple", "yes"]],
      body: fd,
    })).json()).toBe("plain-json-string");
    expect(await (await repFetch("https://api.example.test/v1/ab", {
      method: "POST",
      body: ab,
    })).text()).toBe("raw text response");
    expect(await (await repFetch("https://api.example.test/v1/u8", {
      method: "POST",
      body: new TextEncoder().encode("not-json-bytes"),
    })).json()).toEqual({ idx: 4 });
    expect(await (await repFetch("https://api.example.test/v1/blob", {
      method: "POST",
      body: new Blob(['{"blob":true}']),
    })).json()).toEqual({ idx: 5 });
    expect(await (await repFetch(new Request("https://api.example.test/v1/req", {
      method: "POST",
      body: JSON.stringify({ fromReq: 1 }),
    }))).json()).toEqual({ idx: 6 });
    expect(await (await repFetch("/relative/path", { method: "POST", body: "" })).json()).toEqual({ idx: 7 });
    rep.verifyComplete();

    // Missing baseFetch in record mode throws clear error
    const badRec = new VCREngine({ name: "fetch-missing", cassetteDir: dir, mode: "record" });
    const badFetch = createVCRFetch(badRec, null as unknown as typeof fetch);
    await expect(badFetch("https://api.example.test/ping")).rejects.toThrow("No base fetch");
  });
});

describe("stream-utils, AI SDK, Anthropic/Claude Agent, and Gemini edge cases", () => {
  it("exercises stream-utils helpers and fail-closed namespace proxies", async () => {
    expect(isAsyncIterable(null)).toBe(false);
    expect(isAsyncIterable({ [Symbol.asyncIterator]: 123 })).toBe(false);

    const fn = () => 1;
    expect(cloneReplayValue(fn)).toBe(fn);
    expect(await collectAsyncChunks([1, 2, 3])).toEqual([1, 2, 3]);
    await expect(collectAsyncChunks(42)).rejects.toThrow(TypeError);

    expect(getRecordedStreamChunks({ response: { body: ["b1"] } })).toEqual(["b1"]);
    expect(getRecordedStreamChunks({ response: {} })).toEqual([]);

    expect(parseToolArgsJson(undefined)).toEqual({});
    expect(parseToolArgsJson("   ")).toEqual({});
    expect(parseToolArgsJson('{"x":1}')).toEqual({ x: 1 });
    expect(parseToolArgsJson("{broken")).toBe("{broken");

    expect(() => rejectUninterceptedMethod("wrapX", "strict", "foo")()).toThrow("not intercepted in strict mode.");
    expect(() => rejectUninterceptedMethod("wrapX", "replay", "foo", "bar()")()).toThrow("Use bar() instead.");

    const raw = { nested: { call: () => "live" }, prop: 5, toJSON: () => ({ ok: true }) };
    expect(wrapUninterceptedNamespace(raw, "record", "wrapX", "ns")).toBe(raw);

    const wrapped = wrapUninterceptedNamespace(raw, "strict", "wrapX", "ns", "safe()");
    expect(wrapped.prop).toBe(5);
    expect(wrapped.toJSON()).toEqual({ ok: true });
    expect(() => wrapped.nested.call()).toThrow("ns.nested.call is not intercepted in strict mode. Use safe() instead.");
    expect(getInterceptedOrFailClosed(raw, "prop", raw, "strict", "wrapX", "")).toBe(5);
  });

  it("covers AI SDK nested token totals, content tool-calls, stream deltas, and replay fallbacks", async () => {
    const dir = makeTempDir();
    const rec = new VCREngine({ name: "aisdk-edges", cassetteDir: dir, mode: "record" });
    const rawModel = {
      tag: "ai-tag",
      getTag() {
        return this.tag;
      },
      async doGenerate(opts: Record<string, unknown>) {
        if (opts.kind === "v3") {
          return {
            content: [
              { type: "text", text: "Hello " },
              { type: "text", text: "world" },
              { type: "tool-call", toolCallId: "tc-1", toolName: "lookup", args: '{"id":1}' },
            ],
            finishReason: { unified: "tool-calls" },
            usage: { inputTokens: { total: 10 }, outputTokens: { total: 5 } },
          };
        }
        return {
          text: "Plain",
          toolCalls: [{ id: "tc-2", name: "ping", input: { ok: true } }],
          finishReason: { raw: "stop" },
          usage: { promptTokens: 4, completionTokens: 6 },
        };
      },
      async doStream() {
        const stream = new ReadableStream({
          start(controller) {
            controller.enqueue({ type: "text-delta", textDelta: "A" });
            controller.enqueue({ type: "text-delta", delta: "B" });
            controller.enqueue({ type: "tool-call", toolCallId: "s-1", name: "run", input: '{"k":2}' });
            controller.enqueue({
              type: "finish",
              finishReason: { unified: "stop" },
              usage: { inputTokens: 2, outputTokens: 3 },
            });
            controller.close();
          },
        });
        return { stream, rawCall: { rawPrompt: "hi" } };
      },
    };

    const model = wrapAISDKModel(rawModel, rec);
    expect(model.getTag()).toBe("ai-tag");
    const g1 = await model.doGenerate({ kind: "v3", abortSignal: new AbortController().signal });
    expect(g1.finishReason).toEqual({ unified: "tool-calls" });
    const g2 = await model.doGenerate({ kind: "v1" });
    expect(g2.text).toBe("Plain");

    const s1 = await model.doStream!({ prompt: "stream-it" });
    const reader = s1.stream.getReader();
    const collected: unknown[] = [];
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      collected.push(value);
    }
    expect(collected).toHaveLength(4);
    await rec.save();

    // Replay fallback when cassette has sdk-only response without response.body
    const sdkOnlyVcr = {
      name: "sdk-only",
      mode: "strict" as const,
      cassettePath: join(dir, "sdk.json"),
      interact: async () => ({
        seq: 0,
        kind: "llm.chat" as const,
        provider: "vercel-ai",
        fingerprint: "0".repeat(64),
        timestamp: new Date().toISOString(),
        durationMs: 1,
        request: { target: "ai-sdk://vercel-ai/unknown-model" },
        response: {
          sdk: {
            text: "from-sdk",
            finishReason: "length",
            toolCalls: [{ name: "t", args: {} }],
          },
        },
        usage: { inputTokens: 1, outputTokens: 2, totalTokens: 3 },
      }),
      verifyComplete() {},
      save: async () => {},
      close: async () => {},
    };
    const fallbackModel = wrapAISDKModel({ doGenerate: async () => ({}) }, sdkOnlyVcr);
    expect(await fallbackModel.doGenerate({ prompt: "x" })).toMatchObject({
      text: "from-sdk",
      finishReason: "length",
      usage: { totalTokens: 3 },
    });
  });

  it("covers Anthropic stream finalMessage/finalText, tool_use deltas, fail-closed, and Claude Agent", async () => {
    const dir = makeTempDir();
    const rec = new VCREngine({ name: "anth-edges", cassetteDir: dir, mode: "record" });
    const rawAnthropic = {
      batches: { list: () => "live-batches" },
      messages: {
        countTokens: () => 99,
        async create(params: Record<string, unknown>) {
          if (params.stream) {
            return (async function* () {
              yield { type: "message_start", message: { usage: { input_tokens: 12 } } };
              yield {
                type: "content_block_start",
                index: 0,
                content_block: { type: "tool_use", id: "tu-1", name: "lookup", input: {} },
              };
              yield {
                type: "content_block_delta",
                index: 0,
                delta: { type: "input_json_delta", partial_json: '{"id":' },
              };
              yield {
                type: "content_block_delta",
                index: 0,
                delta: { type: "input_json_delta", partial_json: '"ORD-1"}' },
              };
              yield { type: "content_block_delta", index: 1, delta: { text: "Done." } };
              yield { type: "message_delta", delta: { stop_reason: "tool_use" }, usage: { output_tokens: 8 } };
            })();
          }
          return {
            id: "msg-1",
            type: "message",
            role: "assistant",
            content: [
              { type: "text", text: "Hi" },
              { type: "tool_use", id: "tu-2", name: "ping", input: { a: 1 } },
            ],
            stop_reason: "tool_use",
            usage: { input_tokens: 3, output_tokens: 4 },
          };
        },
        stream() {
          return (async function* () {
            yield { type: "message_start", message: { usage: { input_tokens: 5 } } };
            yield { type: "content_block_delta", index: 0, delta: { text: "Streamed!" } };
            yield {
              type: "content_block_start",
              index: 1,
              content_block: { type: "tool_use", id: "tu-3", name: "check", input: { ok: true } },
            };
            yield { type: "message_delta", delta: { stop_reason: "end_turn" }, usage: { output_tokens: 6 } };
          })();
        },
      },
    };

    const anth = wrapAnthropic(rawAnthropic, rec);
    const nonStream = await anth.messages.create({ model: "claude-sonnet-4-5", messages: [{ role: "user", content: "hi" }] });
    expect((nonStream as { id: string }).id).toBe("msg-1");

    const streamIter = (await anth.messages.create({
      model: "claude-sonnet-4-5",
      stream: true,
      messages: [{ role: "user", content: "tool" }],
    })) as AsyncIterable<Record<string, unknown>>;
    const streamEvents: unknown[] = [];
    for await (const ev of streamIter) streamEvents.push(ev);
    expect(streamEvents).toHaveLength(6);

    const streamHelper = anth.messages.stream!({
      model: "claude-sonnet-4-5",
      stream: false,
      messages: [{ role: "user", content: "helper" }],
    }) as unknown as AsyncIterable<Record<string, unknown>> & {
      finalText: () => Promise<string>;
      finalMessage: () => Promise<Record<string, unknown>>;
    };
    expect(await streamHelper.finalText()).toBe("Streamed!");
    const finalMsg = await streamHelper.finalMessage();
    expect(finalMsg.stop_reason).toBe("end_turn");
    expect((finalMsg.content as unknown[]).length).toBe(2);
    await rec.save();

    // Fail-closed in strict mode on unintercepted methods
    const rep = new VCREngine({ name: "anth-edges", cassetteDir: dir, mode: "strict" });
    const anthRep = wrapAnthropic(rawAnthropic, rep);
    expect(() => (anthRep.messages as { countTokens: () => number }).countTokens()).toThrow("not intercepted in strict mode");
    expect(() => (anthRep.batches as { list: () => string }).list()).toThrow("not intercepted in strict mode");

    // Claude Agent query record + replay + fail-closed
    const agentRec = new VCREngine({ name: "claude-agent", cassetteDir: dir, mode: "record" });
    const rawAgent = {
      cancel: () => "cancelled",
      async *query() {
        yield { type: "text", text: "Part 1 " };
        yield { type: "result", result: "Final answer" };
      },
    };
    const agent = wrapClaudeAgent(rawAgent, agentRec);
    const evs: unknown[] = [];
    for await (const e of agent.query({ prompt: "go" })) evs.push(e);
    expect(evs).toHaveLength(2);
    await agentRec.save();

    const agentRep = new VCREngine({ name: "claude-agent", cassetteDir: dir, mode: "strict" });
    const wrappedAgentRep = wrapClaudeAgent(rawAgent, agentRep);
    expect(() => (wrappedAgentRep as { cancel: () => string }).cancel()).toThrow("not intercepted in strict mode");
    const repEvs: unknown[] = [];
    for await (const e of wrappedAgentRep.query({ prompt: "go" })) repEvs.push(e);
    expect(repEvs).toHaveLength(2);
    agentRep.verifyComplete();
  });

  it("covers Gemini getter/thought/circular/__proto__/fallback paths and fail-closed", async () => {
    const dir = makeTempDir();
    const rec = new VCREngine({ name: "gemini-edges", cassetteDir: dir, mode: "record" });

    const circularResp: Record<string, unknown> = {
      candidates: [
        {
          finishReason: "STOP",
          content: {
            parts: [
              { text: "secret-thought", thought: true },
              { text: "Visible answer" },
              { functionCall: { id: "fc-1", name: "weather", args: { city: "Hanoi" } } },
            ],
          },
        },
      ],
      usageMetadata: { promptTokenCount: 10, candidatesTokenCount: 5 },
    };
    Object.defineProperty(circularResp, "functionCalls", {
      enumerable: false,
      get() {
        throw new Error("getter failed");
      },
    });
    circularResp.self = circularResp;

    const rawGemini = {
      files: { list: () => "live-files" },
      models: {
        countTokens: () => 12,
        async generateContent() {
          return circularResp;
        },
        async generateContentStream() {
          return (async function* () {
            yield {
              candidates: [{ content: { parts: [{ text: "Chunk 1" }] } }],
            };
            yield {
              candidates: [{ finishReason: "STOP", content: { parts: [{ text: " Chunk 2" }] } }],
              usageMetadata: { promptTokenCount: 2, candidatesTokenCount: 3, totalTokenCount: 5 },
            };
          })();
        },
      },
    };

    const gRec = wrapGoogleGenAI(rawGemini, rec);
    const res1 = await gRec.models.generateContent({ model: "models/gemini-2.5-flash", contents: "hi" });
    expect(res1.text).toBe("Visible answer");

    const stream = await gRec.models.generateContentStream!({ model: "models/", contents: "stream" });
    const chunks: unknown[] = [];
    for await (const ch of stream) chunks.push(ch);
    expect(chunks).toHaveLength(2);
    await rec.save();

    // Replay fallback when cassette has sdk-only response without body
    const sdkVcr = {
      name: "g-fallback",
      mode: "strict" as const,
      cassettePath: join(dir, "gf.json"),
      interact: async () => ({
        seq: 0,
        kind: "llm.chat" as const,
        provider: "google-genai",
        fingerprint: "0".repeat(64),
        timestamp: new Date().toISOString(),
        durationMs: 1,
        request: { target: "https://generativelanguage.googleapis.com/v1beta/models/gemini:generateContent" },
        response: {
          sdk: {
            text: "Fallback text",
            finishReason: "STOP",
            toolCalls: [{ id: "tc-g", name: "lookup", args: { q: "x" } }],
          },
        },
      }),
      verifyComplete() {},
      save: async () => {},
      close: async () => {},
    };
    const gFallback = wrapGoogleGenAI(rawGemini, sdkVcr);
    const fb = await gFallback.models.generateContent({ model: "", contents: "x" });
    expect(fb.text).toBe("Fallback text");
    expect(Array.isArray(fb.functionCalls)).toBe(true);
    expect(() => (gFallback.models as { countTokens: () => number }).countTokens()).toThrow("not intercepted in strict mode");
    expect(() => (gFallback.files as { list: () => string }).list()).toThrow("not intercepted in strict mode");
  });
});
