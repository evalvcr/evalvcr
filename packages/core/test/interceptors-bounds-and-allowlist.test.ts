// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/interceptors-bounds-and-allowlist.test.ts
// language: TypeScript | runtime: Vitest | EV-09 AI SDK stream-through, EV-12 fail-closed allowlists, EV-14/EV-27 fetch bounds & binary policy

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  createVCRFetch,
  DEFAULT_MAX_CAPTURE_BYTES,
  DEFAULT_MAX_FETCH_RESPONSE_BYTES,
  DEFAULT_MAX_STREAM_CHUNKS,
  doctorCassette,
  doctorSummaryToSarif,
  VCREngine,
  wrapAISDKModel,
  wrapMCPClient,
} from "../src/index.js";
import type { CassetteV1, VCRController } from "../src/types.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-prf-bounds-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("RUN-D02 (EV-12): wrapAISDKModel metadata allowlist and fail-closed wrappers", () => {
  it("allows safe non-function AI SDK metadata and blocks unwrapped methods in replay, strict, and auto-replay", async () => {
    const dir = makeTempDir();
    const supportedUrls = { "image/*": [/^https:\/\/assets\.example\.test\//] };
    const rawModel = {
      specificationVersion: "v2",
      provider: "custom-ai",
      modelId: "model-x",
      defaultObjectGenerationMode: "json",
      supportedUrls,
      supportsStructuredOutputs: true,
      supportsImageUrls: false,
      extraHelper() {
        return "live-escape";
      },
      nested: {
        rawFetch() {
          return "nested-live-escape";
        },
      },
      async doGenerate() {
        return { text: "ok", finishReason: "stop" };
      },
    };

    const rec = new VCREngine({ name: "ai-allowlist", cassetteDir: dir, mode: "record" });
    const recModel = wrapAISDKModel(rawModel, rec);
    expect(recModel.extraHelper()).toBe("live-escape");
    expect(await recModel.doGenerate({ prompt: "hi" })).toMatchObject({ text: "ok" });
    await rec.save();

    for (const mode of ["replay", "strict", "auto"] as const) {
      const vcr = new VCREngine({ name: "ai-allowlist", cassetteDir: dir, mode });
      const wrapped = wrapAISDKModel(rawModel, vcr);
      expect(wrapped.specificationVersion).toBe("v2");
      expect(wrapped.provider).toBe("custom-ai");
      expect(wrapped.modelId).toBe("model-x");
      expect(wrapped.defaultObjectGenerationMode).toBe("json");
      expect(wrapped.supportedUrls).toBe(supportedUrls);
      expect(wrapped.supportsStructuredOutputs).toBe(true);
      expect(wrapped.supportsImageUrls).toBe(false);

      expect(() => wrapped.extraHelper()).toThrow(/wrapAISDKModel: model\.extraHelper is not intercepted/);
      expect(() => wrapped.nested.rawFetch()).toThrow(/wrapAISDKModel: model\.nested\.rawFetch is not intercepted/);
    }

    // Even an allowlisted name must fail closed if implemented as a function
    const fnMetaModel = {
      provider: "p",
      modelId: "m",
      supportedUrls() {
        return {};
      },
      async doGenerate() {
        return { text: "ok" };
      },
    };
    const strictVcr = new VCREngine({ name: "ai-allowlist", cassetteDir: dir, mode: "strict" });
    const wrappedFnMeta = wrapAISDKModel(
      fnMetaModel as unknown as Parameters<typeof wrapAISDKModel>[0] & {
        supportedUrls(): Record<string, unknown>;
      },
      strictVcr
    );
    expect(() => wrappedFnMeta.supportedUrls()).toThrow(
      /wrapAISDKModel: model\.supportedUrls is not intercepted in strict mode/
    );

    // Allowlisted getter accessing internal `this.config.supportedUrls()` must work in replay/strict/auto-replay
    // while direct access to `wrapped.config.supportedUrls()` stays fail-closed
    const getterModel = {
      provider: "getter-ai",
      modelId: "getter-model",
      config: {
        supportedUrls() {
          return supportedUrls;
        },
      },
      get supportedUrls() {
        return this.config.supportedUrls();
      },
      async doGenerate() {
        return { text: "ok" };
      },
    };
    for (const mode of ["replay", "strict", "auto"] as const) {
      const vcr = new VCREngine({ name: "ai-allowlist", cassetteDir: dir, mode });
      const wrappedGetter = wrapAISDKModel(getterModel, vcr);
      expect(wrappedGetter.supportedUrls).toBe(supportedUrls);
      expect(() => wrappedGetter.config.supportedUrls()).toThrow(
        /wrapAISDKModel: model\.config\.supportedUrls is not intercepted/
      );
    }
  });

  it("blocks unwrapped methods and nested transports on wrapMCPClient in replay, strict, and auto-replay", async () => {
    const dir = makeTempDir();
    const rawClient = {
      tag: "orders-mcp",
      connect() {
        return "connected-live";
      },
      transport: {
        send() {
          return "sent-live";
        },
      },
      async callTool(params: { name: string }) {
        return { ok: true, tool: params.name };
      },
    };

    const rec = new VCREngine({ name: "mcp-fail-closed", cassetteDir: dir, mode: "record" });
    const recClient = wrapMCPClient(rawClient, rec);
    expect(recClient.connect()).toBe("connected-live");
    expect(await recClient.callTool({ name: "search" })).toEqual({ ok: true, tool: "search" });
    await rec.save();

    for (const mode of ["replay", "strict", "auto"] as const) {
      const vcr = new VCREngine({ name: "mcp-fail-closed", cassetteDir: dir, mode });
      const wrapped = wrapMCPClient(rawClient, vcr);
      expect(wrapped.tag).toBe("orders-mcp");
      expect(() => wrapped.connect()).toThrow(/wrapMCPClient: client\.connect is not intercepted/);
      expect(() => wrapped.transport.send()).toThrow(
        /wrapMCPClient: client\.transport\.send is not intercepted/
      );
    }
  });
});

describe("RUN-D03 (EV-09): wrapAISDKModel doStream real-time stream-through, cancel, and capture bounds", () => {
  it("delivers chunk 1 before chunk 2 is emitted and replays bit-for-bit in strict mode", async () => {
    const dir = makeTempDir();
    const events: string[] = [];
    let releaseChunk2!: () => void;
    const gateChunk2 = new Promise<void>((resolve) => {
      releaseChunk2 = resolve;
    });

    const rawModel = {
      provider: "vercel-ai",
      modelId: "stream-model",
      async doGenerate() {
        return { text: "unused" };
      },
      async doStream() {
        let step = 0;
        const stream = new ReadableStream<Record<string, unknown>>(
          {
            async pull(controller) {
              step += 1;
              if (step === 1) {
                events.push("emit-1");
                controller.enqueue({ type: "text-delta", textDelta: "Hello " });
                return;
              }
              if (step === 2) {
                await gateChunk2;
                events.push("emit-2");
                controller.enqueue({ type: "text-delta", delta: "world!" });
                return;
              }
              if (step === 3) {
                controller.enqueue({
                  type: "finish",
                  finishReason: "stop",
                  usage: { inputTokens: 3, outputTokens: 2 },
                });
                controller.close();
              }
            },
          },
          { highWaterMark: 0 }
        );
        return { stream, rawCall: { rawPrompt: "greet" } };
      },
    };

    const rec = new VCREngine({ name: "aisdk-stream-through", cassetteDir: dir, mode: "record" });
    const model = wrapAISDKModel(rawModel, rec);
    const res = await model.doStream!({ prompt: "greet" });
    expect((res as { rawCall?: unknown }).rawCall).toEqual({ rawPrompt: "greet" });

    const reader = res.stream.getReader();
    const first = await reader.read();
    expect(first.done).toBe(false);
    expect(first.value).toEqual({ type: "text-delta", textDelta: "Hello " });
    events.push("recv-1");
    expect(events).toEqual(["emit-1", "recv-1"]);

    releaseChunk2();
    const second = await reader.read();
    expect(second.done).toBe(false);
    expect(second.value).toEqual({ type: "text-delta", delta: "world!" });
    events.push("recv-2");

    const third = await reader.read();
    expect(third.value).toMatchObject({ type: "finish", finishReason: "stop" });
    const end = await reader.read();
    expect(end.done).toBe(true);
    expect(events).toEqual(["emit-1", "recv-1", "emit-2", "recv-2"]);

    await rec.save();
    const saved = rec.getCassette();
    expect(saved.interactions).toHaveLength(1);
    expect(saved.interactions[0]?.response.sdk?.text).toBe("Hello world!");
    expect(saved.interactions[0]?.usage).toEqual({
      inputTokens: 3,
      outputTokens: 2,
      totalTokens: 5,
    });

    // Strict replay without live upstream
    const rep = new VCREngine({ name: "aisdk-stream-through", cassetteDir: dir, mode: "strict" });
    const repModel = wrapAISDKModel(
      {
        provider: "vercel-ai",
        modelId: "stream-model",
        doGenerate: async () => {
          throw new Error("live forbidden");
        },
        doStream: async () => {
          throw new Error("live forbidden");
        },
      },
      rep
    );
    const repRes = await repModel.doStream!({ prompt: "greet" });
    expect((repRes as { rawCall?: unknown }).rawCall).toEqual({ rawPrompt: "greet" });
    const repReader = repRes.stream.getReader();
    const replayed: unknown[] = [];
    while (true) {
      const { done, value } = await repReader.read();
      if (done) break;
      replayed.push(value);
    }
    expect(replayed).toEqual([
      { type: "text-delta", textDelta: "Hello " },
      { type: "text-delta", delta: "world!" },
      { type: "finish", finishReason: "stop", usage: { inputTokens: 3, outputTokens: 2 } },
    ]);
    rep.verifyComplete();
  });

  it("cancels upstream and aborts recording on reader.cancel(), orig error, invalid stream, and capture bounds", async () => {
    const dir = makeTempDir();
    expect(DEFAULT_MAX_STREAM_CHUNKS).toBe(10_000);
    expect(DEFAULT_MAX_CAPTURE_BYTES).toBe(10 * 1024 * 1024);

    // Invalid bounds rejected eagerly
    const vcrInvalid = new VCREngine({ name: "aisdk-invalid-opt", cassetteDir: dir, mode: "record" });
    expect(() =>
      wrapAISDKModel({ doGenerate: async () => ({}) }, vcrInvalid, { maxStreamChunks: 0 })
    ).toThrow(RangeError);

    // 1. reader.cancel() aborts recording and cancels upstream, leaving subsequent recordings intact
    let cancelCalled = false;
    let callNum = 0;
    const rec = new VCREngine({ name: "aisdk-cancel", cassetteDir: dir, mode: "record" });
    const model = wrapAISDKModel(
      {
        provider: "vercel-ai",
        modelId: "cancel-model",
        async doGenerate() {
          return { text: "ok" };
        },
        async doStream() {
          callNum += 1;
          if (callNum === 1) {
            let i = 0;
            return {
              stream: new ReadableStream(
                {
                  pull(controller) {
                    i += 1;
                    controller.enqueue({ type: "text-delta", textDelta: `c${i}` });
                  },
                  cancel() {
                    cancelCalled = true;
                  },
                },
                { highWaterMark: 0 }
              ),
            };
          }
          if (callNum === 2) {
            throw new Error("upstream doStream failed");
          }
          if (callNum === 3) {
            return { stream: null as unknown as ReadableStream<unknown> };
          }
          return {
            stream: new ReadableStream(
              {
                start(controller) {
                  controller.enqueue({ type: "text-delta", textDelta: "good" });
                  controller.close();
                },
              },
              { highWaterMark: 0 }
            ),
          };
        },
      },
      rec
    );

    const s1 = await model.doStream!({ prompt: "cancel-me" });
    const r1 = s1.stream.getReader();
    expect((await r1.read()).value).toEqual({ type: "text-delta", textDelta: "c1" });
    await r1.cancel("consumer stopped");
    expect(cancelCalled).toBe(true);
    expect(rec.getCassette().interactions).toHaveLength(0);

    await expect(model.doStream!({ prompt: "throw-me" })).rejects.toThrow("upstream doStream failed");
    await expect(model.doStream!({ prompt: "bad-stream" })).rejects.toThrow(TypeError);
    expect(rec.getCassette().interactions).toHaveLength(0);

    const s4 = await model.doStream!({ prompt: "succeed-me" });
    const r4 = s4.stream.getReader();
    expect((await r4.read()).value).toEqual({ type: "text-delta", textDelta: "good" });
    expect((await r4.read()).done).toBe(true);
    expect(rec.getCassette().interactions).toHaveLength(1);

    // 2. maxStreamChunks enforcement
    let chunksCancelled = false;
    const recChunks = new VCREngine({ name: "aisdk-max-chunks", cassetteDir: dir, mode: "record" });
    const chunkBounded = wrapAISDKModel(
      {
        provider: "vercel-ai",
        modelId: "chunk-bound",
        async doGenerate() {
          return {};
        },
        async doStream() {
          let n = 0;
          return {
            stream: new ReadableStream(
              {
                pull(controller) {
                  n += 1;
                  controller.enqueue({ type: "text-delta", textDelta: `x${n}` });
                },
                cancel() {
                  chunksCancelled = true;
                },
              },
              { highWaterMark: 0 }
            ),
          };
        },
      },
      recChunks,
      { maxStreamChunks: 2 }
    );
    const sc = await chunkBounded.doStream!({ prompt: "many" });
    const rc = sc.stream.getReader();
    expect((await rc.read()).done).toBe(false);
    expect((await rc.read()).done).toBe(false);
    await expect(rc.read()).rejects.toThrow(/maxStreamChunks \(2\)/);
    expect(chunksCancelled).toBe(true);
    expect(recChunks.getCassette().interactions).toHaveLength(0);

    // 3. maxCaptureBytes enforcement
    let bytesCancelled = false;
    const recBytes = new VCREngine({ name: "aisdk-max-bytes", cassetteDir: dir, mode: "record" });
    const byteBounded = wrapAISDKModel(
      {
        provider: "vercel-ai",
        modelId: "byte-bound",
        async doGenerate() {
          return {};
        },
        async doStream() {
          return {
            stream: new ReadableStream(
              {
                pull(controller) {
                  controller.enqueue({ type: "text-delta", textDelta: "A".repeat(100) });
                },
                cancel() {
                  bytesCancelled = true;
                },
              },
              { highWaterMark: 0 }
            ),
          };
        },
      },
      recBytes,
      { maxCaptureBytes: 64 }
    );
    const sb = await byteBounded.doStream!({ prompt: "big" });
    const rb = sb.stream.getReader();
    await expect(rb.read()).rejects.toThrow(/maxCaptureBytes \(64\)/);
    expect(bytesCancelled).toBe(true);
    expect(recBytes.getCassette().interactions).toHaveLength(0);

    // 4. Fallback via vcr.interact when VCRController omits beginRecordInteraction
    const minimalVcr: VCRController = {
      name: "minimal-vcr",
      mode: "record",
      cassettePath: join(dir, "minimal.evalvcr.json"),
      async interact(input) {
        const res = await input.execute();
        return {
          seq: 0,
          kind: input.kind,
          provider: input.provider,
          fingerprint: "a".repeat(64),
          timestamp: new Date().toISOString(),
          durationMs: 1,
          request: input.request,
          response: res.response,
          ...(res.usage ? { usage: res.usage } : {}),
        };
      },
      verifyComplete() {},
      async save() {},
      async close() {},
    };
    const fallbackModel = wrapAISDKModel(
      {
        async doGenerate() {
          return {};
        },
        async doStream() {
          return {
            stream: new ReadableStream({
              start(controller) {
                controller.enqueue({ type: "text-delta", textDelta: "fallback" });
                controller.close();
              },
            }),
          };
        },
      },
      minimalVcr
    );
    const sf = await fallbackModel.doStream!({ prompt: "fb" });
    const rf = sf.stream.getReader();
    expect((await rf.read()).value).toEqual({ type: "text-delta", textDelta: "fallback" });
    expect((await rf.read()).done).toBe(true);

    // 4b. Buffered fallback enforces maxStreamChunks & maxCaptureBytes and cancels upstream reader
    let fbChunkCancelled = false;
    const fbChunkModel = wrapAISDKModel(
      {
        async doGenerate() {
          return {};
        },
        async doStream() {
          let i = 0;
          return {
            stream: new ReadableStream(
              {
                pull(controller) {
                  i += 1;
                  controller.enqueue({ type: "text-delta", textDelta: `fb-${i}` });
                },
                cancel() {
                  fbChunkCancelled = true;
                },
              },
              { highWaterMark: 0 }
            ),
          };
        },
      },
      minimalVcr,
      { maxStreamChunks: 1 }
    );
    await expect(fbChunkModel.doStream!({ prompt: "fb-chunks" })).rejects.toThrow(
      /maxStreamChunks \(1\)/
    );
    expect(fbChunkCancelled).toBe(true);

    let fbByteCancelled = false;
    const fbByteModel = wrapAISDKModel(
      {
        async doGenerate() {
          return {};
        },
        async doStream() {
          return {
            stream: new ReadableStream(
              {
                pull(controller) {
                  controller.enqueue({ type: "text-delta", textDelta: "too-big" });
                },
                cancel() {
                  fbByteCancelled = true;
                },
              },
              { highWaterMark: 0 }
            ),
          };
        },
      },
      minimalVcr,
      { maxCaptureBytes: 1 }
    );
    await expect(fbByteModel.doStream!({ prompt: "fb-bytes" })).rejects.toThrow(
      /maxCaptureBytes \(1\)/
    );
    expect(fbByteCancelled).toBe(true);

    // 4c. Buffered fallback overflow on a ReadableStream.tee() branch with an idle sibling rejects promptly
    let idleTeeSibling: ReadableStream<unknown> | undefined;
    const fbTeeModel = wrapAISDKModel(
      {
        async doGenerate() {
          return {};
        },
        async doStream() {
          const source = new ReadableStream(
            {
              start(controller) {
                controller.enqueue({ type: "text-delta", textDelta: "one" });
                controller.enqueue({ type: "text-delta", textDelta: "two" });
                controller.close();
              },
            },
            { highWaterMark: 0 }
          );
          const [branchA, branchB] = source.tee();
          idleTeeSibling = branchB;
          return { stream: branchA };
        },
      },
      minimalVcr,
      { maxStreamChunks: 1 }
    );
    await expect(fbTeeModel.doStream!({ prompt: "fb-tee" })).rejects.toThrow(
      /maxStreamChunks \(1\)/
    );
    expect(idleTeeSibling).toBeDefined();
    await idleTeeSibling!.cancel();
  });
});

describe("RUN-D06 (EV-27) & EV-14: createVCRFetch maxResponseBytes, binary policy, and doctor", () => {
  it("validates maxResponseBytes, rejects oversized Content-Length before reading, and cancels chunked streams early", async () => {
    const dir = makeTempDir();
    expect(DEFAULT_MAX_FETCH_RESPONSE_BYTES).toBe(10 * 1024 * 1024);

    const vcr = new VCREngine({ name: "fetch-bounds", cassetteDir: dir, mode: "record" });
    for (const bad of [0, -10, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() =>
        createVCRFetch(vcr, globalThis.fetch, { maxResponseBytes: bad })
      ).toThrow(RangeError);
    }

    // 1. Oversized Content-Length rejects without pulling body and cancels stream
    let clPulled = false;
    let clCancelled = false;
    const clFetch = createVCRFetch(
      vcr,
      async () =>
        new Response(
          new ReadableStream<Uint8Array>(
            {
              pull(controller) {
                clPulled = true;
                controller.enqueue(new Uint8Array(64));
                controller.close();
              },
              cancel() {
                clCancelled = true;
              },
            },
            { highWaterMark: 0 }
          ),
          {
            status: 200,
            headers: {
              "content-type": "text/plain",
              "content-length": "1024",
            },
          }
        ),
      { maxResponseBytes: 100 }
    );
    await expect(clFetch("https://example.test/oversized-cl")).rejects.toThrow(
      /Content-Length \(1024 bytes\) exceeds maxResponseBytes \(100\)/
    );
    expect(clPulled).toBe(false);
    expect(clCancelled).toBe(true);
    expect(vcr.getCassette().interactions).toHaveLength(0);

    // 1b. Non-numeric Content-Length falls through to incremental reader and upstream read errors cancel cleanly
    let errCancelled = false;
    const errFetch = createVCRFetch(
      vcr,
      async () =>
        new Response(
          new ReadableStream<Uint8Array>(
            {
              pull() {
                throw new Error("socket reset");
              },
              cancel() {
                errCancelled = true;
              },
            },
            { highWaterMark: 0 }
          ),
          {
            status: 200,
            headers: { "content-type": "text/plain", "content-length": "not-a-number" },
          }
        ),
      { maxResponseBytes: 100 }
    );
    await expect(errFetch("https://example.test/stream-err")).rejects.toThrow("socket reset");
    expect(errCancelled).toBe(false);
    expect(vcr.getCassette().interactions).toHaveLength(0);

    // 2. Chunked stream (no Content-Length) cancels early once totalBytes > maxResponseBytes
    let pullCount = 0;
    let chunkedCancelled = false;
    const chunkedFetch = createVCRFetch(
      vcr,
      async () =>
        new Response(
          new ReadableStream<Uint8Array>(
            {
              pull(controller) {
                pullCount += 1;
                controller.enqueue(new Uint8Array(40).fill(0x61));
              },
              cancel() {
                chunkedCancelled = true;
              },
            },
            { highWaterMark: 0 }
          ),
          { status: 200, headers: { "content-type": "text/plain" } }
        ),
      { maxResponseBytes: 50 }
    );
    await expect(chunkedFetch("https://example.test/chunked-overflow")).rejects.toThrow(
      /exceeded maxResponseBytes \(50 bytes\)/
    );
    expect(pullCount).toBe(2);
    expect(chunkedCancelled).toBe(true);
    expect(vcr.getCassette().interactions).toHaveLength(0);

    // 3. resp.body === null fallback enforces maxResponseBytes
    const nullBodyFetch = createVCRFetch(
      vcr,
      async () =>
        ({
          status: 200,
          headers: new Headers({ "content-type": "text/plain" }),
          body: null,
          async arrayBuffer() {
            return new Uint8Array(60).fill(0x62).buffer;
          },
        }) as unknown as Response,
      { maxResponseBytes: 50 }
    );
    await expect(nullBodyFetch("https://example.test/null-body-overflow")).rejects.toThrow(
      /exceeds maxResponseBytes \(50\)/
    );

    // 4. Exact boundary succeeds cleanly
    const okFetch = createVCRFetch(
      vcr,
      async () =>
        new Response("a".repeat(50), {
          status: 200,
          headers: { "content-type": "text/plain", "content-length": "50" },
        }),
      { maxResponseBytes: 50 }
    );
    const okResp = await okFetch("https://example.test/exact-50");
    expect(await okResp.text()).toBe("a".repeat(50));
    expect(vcr.getCassette().interactions).toHaveLength(1);

    // 5. Bodyless HEAD and 304 responses skip declared Content-Length pre-check
    const bodylessVcr = new VCREngine({
      name: "fetch-bodyless-cl",
      cassetteDir: dir,
      mode: "record",
    });
    const bodylessFetch = createVCRFetch(
      bodylessVcr,
      async (input, init) => {
        const reqMethod = (init?.method ?? "GET").toUpperCase();
        if (reqMethod === "HEAD") {
          return new Response(null, {
            status: 200,
            headers: { "content-type": "text/plain", "content-length": "100" },
          });
        }
        return new Response(null, {
          status: 304,
          headers: { etag: '"v1"', "content-length": "100" },
        });
      },
      { maxResponseBytes: 10 }
    );
    const headResp = await bodylessFetch("https://example.test/resource", { method: "HEAD" });
    expect(headResp.status).toBe(200);
    expect(await headResp.text()).toBe("");
    const notModResp = await bodylessFetch("https://example.test/resource", {
      headers: { "if-none-match": '"v1"' },
    });
    expect(notModResp.status).toBe(304);
    await bodylessVcr.save();

    const bodylessRepVcr = new VCREngine({
      name: "fetch-bodyless-cl",
      cassetteDir: dir,
      mode: "strict",
    });
    const bodylessRepFetch = createVCRFetch(
      bodylessRepVcr,
      async () => {
        throw new Error("live fetch forbidden");
      },
      { maxResponseBytes: 10 }
    );
    expect((await bodylessRepFetch("https://example.test/resource", { method: "HEAD" })).status).toBe(200);
    expect(
      (
        await bodylessRepFetch("https://example.test/resource", {
          headers: { "if-none-match": '"v1"' },
        })
      ).status
    ).toBe(304);
    bodylessRepVcr.verifyComplete();

    // 6. Cloned Response (teed body) with an unconsumed sibling rejects promptly on Content-Length & streaming overflow
    const clonedClOrig = new Response("x".repeat(200), {
      status: 200,
      headers: { "content-type": "text/plain", "content-length": "200" },
    });
    const clonedClSibling = clonedClOrig.clone();
    const clonedClFetch = createVCRFetch(vcr, async () => clonedClOrig, {
      maxResponseBytes: 50,
    });
    await expect(clonedClFetch("https://example.test/cloned-cl")).rejects.toThrow(
      /Content-Length \(200 bytes\) exceeds maxResponseBytes \(50\)/
    );
    await clonedClSibling.body?.cancel();

    const clonedStreamOrig = new Response(
      new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new Uint8Array(40).fill(0x63));
          controller.enqueue(new Uint8Array(40).fill(0x64));
          controller.close();
        },
      }),
      { status: 200, headers: { "content-type": "text/plain" } }
    );
    const clonedStreamSibling = clonedStreamOrig.clone();
    const clonedStreamFetch = createVCRFetch(vcr, async () => clonedStreamOrig, {
      maxResponseBytes: 50,
    });
    await expect(clonedStreamFetch("https://example.test/cloned-stream")).rejects.toThrow(
      /exceeded maxResponseBytes \(50 bytes\)/
    );
    await clonedStreamSibling.body?.cancel();
  });

  it("blocks binary capture in strict profile or allowBinaryCapture=false, allows when enabled with opaqueBinary marker, and emits doctor info finding", async () => {
    const dir = makeTempDir();
    const pngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0xff, 0x00]);
    const pdfBytes = new TextEncoder().encode("%PDF-1.7\nhello");

    const binaryUpstream: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.endsWith("/doc.pdf")) {
        return new Response(pdfBytes, {
          status: 200,
          headers: { "content-type": "application/pdf" },
        });
      }
      return new Response(pngBytes, {
        status: 200,
        headers: { "content-type": "image/png" },
      });
    };

    // 1. strict profile rejects binary by default
    const strictVcr = new VCREngine({
      name: "fetch-binary-strict-deny",
      cassetteDir: dir,
      mode: "record",
      profile: "strict",
    });
    const strictFetch = createVCRFetch(strictVcr, binaryUpstream);
    await expect(strictFetch("https://example.test/logo.png")).rejects.toThrow(
      /allowBinaryCapture=false/
    );
    await expect(strictFetch("https://example.test/doc.pdf")).rejects.toThrow(
      /allowBinaryCapture=false/
    );
    const rawNoCtFetch = createVCRFetch(
      strictVcr,
      async () => new Response(pngBytes, { status: 200 })
    );
    await expect(rawNoCtFetch("https://example.test/raw-bytes")).rejects.toThrow(
      /allowBinaryCapture=false/
    );
    expect(strictVcr.getCassette().interactions).toHaveLength(0);

    // 2. standard profile with explicit allowBinaryCapture: false rejects binary
    const stdDenyVcr = new VCREngine({
      name: "fetch-binary-std-deny",
      cassetteDir: dir,
      mode: "record",
      profile: "standard",
    });
    const stdDenyFetch = createVCRFetch(stdDenyVcr, binaryUpstream, {
      allowBinaryCapture: false,
    });
    await expect(stdDenyFetch("https://example.test/logo.png")).rejects.toThrow(
      /allowBinaryCapture=false/
    );

    // 3. strict profile with explicit allowBinaryCapture: true captures opaqueBinary metadata and replays cleanly
    const strictAllowVcr = new VCREngine({
      name: "fetch-binary-strict-allow",
      cassetteDir: dir,
      mode: "record",
      profile: "strict",
    });
    const strictAllowFetch = createVCRFetch(strictAllowVcr, binaryUpstream, {
      allowBinaryCapture: true,
    });
    const resp = await strictAllowFetch("https://example.test/logo.png");
    expect(new Uint8Array(await resp.arrayBuffer())).toEqual(pngBytes);
    await strictAllowVcr.save();

    const cassette = strictAllowVcr.getCassette();
    const chunk = cassette.interactions[0]?.response.sdk?.chunks?.[0] as Record<string, unknown>;
    expect(chunk).toMatchObject({
      encoding: "base64",
      opaqueBinary: true,
      byteLength: pngBytes.length,
      contentType: "image/png",
    });

    // Strict offline replay reproduces identical binary bytes
    const repVcr = new VCREngine({
      name: "fetch-binary-strict-allow",
      cassetteDir: dir,
      mode: "strict",
      profile: "strict",
    });
    const repFetch = createVCRFetch(repVcr, async () => {
      throw new Error("live fetch forbidden");
    });
    const repResp = await repFetch("https://example.test/logo.png");
    expect(new Uint8Array(await repResp.arrayBuffer())).toEqual(pngBytes);
    repVcr.verifyComplete();

    // 4. doctorCassette emits info-level evalvcr/doctor-opaque-binary-payload (does not fail default failOn=error)
    const doctorSummary = doctorCassette(cassette, "binary.evalvcr.json");
    expect(doctorSummary.ok).toBe(true);
    expect(doctorSummary.counts.error).toBe(0);
    expect(doctorSummary.counts.info).toBe(1);
    const finding = doctorSummary.findings.find(
      (f) => f.ruleId === "evalvcr/doctor-opaque-binary-payload"
    );
    expect(finding).toMatchObject({
      ruleId: "evalvcr/doctor-opaque-binary-payload",
      severity: "info",
      interactionSeq: 0,
      path: "interactions[0].response.sdk.chunks",
    });

    const sarif = doctorSummaryToSarif(doctorSummary);
    expect(sarif.runs[0]?.tool.driver.rules[0]?.id).toBe(
      "evalvcr/doctor-opaque-binary-payload"
    );
    expect(sarif.runs[0]?.results[0]?.level).toBe("note");

    // Also detects legacy base64 chunks without opaqueBinary flag
    const legacyCassette: CassetteV1 = structuredClone(cassette);
    legacyCassette.interactions[0]!.response.sdk = {
      chunks: [{ encoding: "base64", data: Buffer.from(pngBytes).toString("base64") }],
    };
    delete (legacyCassette as { integrity?: unknown }).integrity;
    const legacyDoctor = doctorCassette(legacyCassette, "legacy-binary.evalvcr.json");
    expect(
      legacyDoctor.findings.some((f) => f.ruleId === "evalvcr/doctor-opaque-binary-payload")
    ).toBe(true);
  });
});
