// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/interceptors-stream-through.test.ts
// Regression tests for EV-09 (real-time stream-through recording, early abort,
// mid-stream errors, bounded capture) and auto-mode fail-closed mode resolution.

import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { VCREngine, withVCR } from "../src/cassette.js";
import {
  wrapAnthropic,
  wrapClaudeAgent,
} from "../src/interceptors/anthropic.js";
import { wrapGoogleGenAI } from "../src/interceptors/gemini.js";
import { wrapOpenAI } from "../src/interceptors/openai.js";
import {
  createRecordingAsyncStream,
  createRecordingReadableStream,
  DEFAULT_MAX_CAPTURE_BYTES,
  DEFAULT_MAX_STREAM_CHUNKS,
  estimateChunkBytes,
  resolveEffectiveInterceptorMode,
  resolveStreamCaptureBounds,
} from "../src/interceptors/stream-utils.js";
import { clearRegisteredSuites, defineEval, runEvals } from "../src/runner.js";
import type { CassetteV1, VCRController } from "../src/types.js";

function createDeferred<T = void>(): {
  promise: Promise<T>;
  resolve: (value: T | PromiseLike<T>) => void;
  reject: (reason?: unknown) => void;
} {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

describe("Interceptors real-time stream-through and bounded capture (EV-09)", () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "evalvcr-stream-through-"));
  });

  afterEach(() => {
    rmSync(tmpDir, { recursive: true, force: true });
  });

  describe("VCREngine record handle & stream-utils primitives", () => {
    it("enforces beginRecordInteraction lifecycle and auto-mode effective mode resolution", async () => {
      const cassettePath = join(tmpDir, "handle-lifecycle.evalvcr.json");
      const rec = new VCREngine({
        name: "handle-lifecycle",
        cassettePath,
        mode: "auto",
      });
      expect(rec.isRecordingMode()).toBe(true);
      expect(resolveEffectiveInterceptorMode(rec)).toBe("auto");

      const h1 = rec.beginRecordInteraction({
        kind: "http.fetch",
        provider: "demo",
        request: { method: "GET", target: "https://api.example.test/1" },
      });
      const ix = h1.commit({ response: { status: 200, body: { ok: 1 } } });
      expect(ix.seq).toBe(0);
      // Double commit throws; abort after commit is a no-op.
      expect(() => h1.commit({ response: { status: 200 } })).toThrow(
        /already been settled/
      );
      expect(() => h1.abort()).not.toThrow();

      const h2 = rec.beginRecordInteraction({
        kind: "http.fetch",
        provider: "demo",
        request: { method: "GET", target: "https://api.example.test/2" },
      });
      h2.abort();
      expect(() => h2.commit({ response: { status: 200 } })).toThrow(
        /already been settled/
      );

      await rec.save();
      // After saving in auto mode, cassette now exists on disk so effective mode switches to replay.
      expect(rec.isRecordingMode()).toBe(false);
      expect(resolveEffectiveInterceptorMode(rec)).toBe("replay");
      expect(() =>
        rec.beginRecordInteraction({
          kind: "http.fetch",
          provider: "demo",
          request: { method: "GET", target: "https://api.example.test/3" },
        })
      ).toThrow(/only available in recording mode/);

      const saved = JSON.parse(readFileSync(cassettePath, "utf8")) as CassetteV1;
      expect(saved.interactions).toHaveLength(1);
    });

    it("validates capture bounds and estimates chunk bytes across types", () => {
      expect(resolveStreamCaptureBounds()).toEqual({
        maxStreamChunks: DEFAULT_MAX_STREAM_CHUNKS,
        maxCaptureBytes: DEFAULT_MAX_CAPTURE_BYTES,
      });
      expect(
        resolveStreamCaptureBounds({ maxStreamChunks: 5, maxCaptureBytes: 128 })
      ).toEqual({ maxStreamChunks: 5, maxCaptureBytes: 128 });

      for (const bad of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
        expect(() =>
          resolveStreamCaptureBounds({ maxStreamChunks: bad })
        ).toThrow(RangeError);
        expect(() =>
          resolveStreamCaptureBounds({ maxCaptureBytes: bad })
        ).toThrow(RangeError);
      }

      expect(estimateChunkBytes("hello")).toBe(5);
      expect(estimateChunkBytes(new Uint8Array([1, 2, 3, 4]))).toBe(4);
      expect(estimateChunkBytes(new ArrayBuffer(6))).toBe(6);
      expect(estimateChunkBytes({ a: 1 })).toBe(7);
      const cyclic: Record<string, unknown> = {};
      cyclic.self = cyclic;
      expect(estimateChunkBytes(cyclic)).toBeGreaterThan(0);
    });

    it("streams ReadableStream chunks in real time, propagates cancel, and enforces bounds", async () => {
      const gate = createDeferred<void>();
      const rec = new VCREngine({
        name: "readable-rt",
        cassetteDir: tmpDir,
        mode: "record",
      });
      const handle = rec.beginRecordInteraction({
        kind: "llm.chat",
        provider: "demo",
        request: { target: "demo://stream" },
      });
      let emitted = 0;
      const upstream = new ReadableStream<{ text: string }>({
        async pull(controller) {
          emitted += 1;
          if (emitted === 1) {
            controller.enqueue({ text: "first" });
            return;
          }
          if (emitted === 2) {
            await gate.promise;
            controller.enqueue({ text: "second" });
            return;
          }
          controller.close();
        },
      });
      const wrapped = createRecordingReadableStream({
        upstream,
        handle,
        finalize: (chunks) => ({
          response: { body: chunks, sdk: { chunks } },
        }),
      });
      const reader = wrapped.getReader();
      const first = await reader.read();
      expect(first).toEqual({ done: false, value: { text: "first" } });
      // Release chunk #2 only after consumer received chunk #1.
      gate.resolve();
      const second = await reader.read();
      expect(second).toEqual({ done: false, value: { text: "second" } });
      const end = await reader.read();
      expect(end.done).toBe(true);
      reader.releaseLock();
      expect(rec.getCassette().interactions).toHaveLength(1);

      // Cancel before pull propagates to upstream and aborts recording.
      let upstreamCancelled = false;
      const cancelHandle = rec.beginRecordInteraction({
        kind: "llm.chat",
        provider: "demo",
        request: { target: "demo://cancel" },
      });
      const cancellable = createRecordingReadableStream({
        upstream: new ReadableStream({
          cancel() {
            upstreamCancelled = true;
          },
        }),
        handle: cancelHandle,
        finalize: (chunks) => ({ response: { body: chunks } }),
      });
      await cancellable.cancel("stop-early");
      expect(upstreamCancelled).toBe(true);
      expect(rec.getCassette().interactions).toHaveLength(1);

      // Exceeding maxStreamChunks errors stream, cancels upstream, and aborts.
      let capCancelled = false;
      const capHandle = rec.beginRecordInteraction({
        kind: "llm.chat",
        provider: "demo",
        request: { target: "demo://cap" },
      });
      let n = 0;
      const capped = createRecordingReadableStream({
        upstream: new ReadableStream({
          pull(controller) {
            n += 1;
            controller.enqueue({ n });
          },
          cancel() {
            capCancelled = true;
          },
        }),
        handle: capHandle,
        finalize: (chunks) => ({ response: { body: chunks } }),
        options: { maxStreamChunks: 1 },
      });
      const capReader = capped.getReader();
      expect((await capReader.read()).value).toEqual({ n: 1 });
      await expect(capReader.read()).rejects.toThrow(/maxStreamChunks/);
      expect(capCancelled).toBe(true);
      expect(rec.getCassette().interactions).toHaveLength(1);
    });
  });

  describe("RUN-D03: real-time chunk ordering across all streaming interceptors", () => {
    it("streams OpenAI chat.completions & responses chunks in real time and replays strictly bit-for-bit", async () => {
      const cassettePath = join(tmpDir, "openai-rt.evalvcr.json");
      const chatGate = createDeferred<void>();
      const respGate = createDeferred<void>();
      const timeline: string[] = [];

      await withVCR(
        { name: "openai-rt", cassettePath, mode: "record" },
        async (vcr) => {
          const client = wrapOpenAI(
            {
              chat: {
                completions: {
                  async create() {
                    async function* gen() {
                      timeline.push("chat:emit-1");
                      yield {
                        id: "chatcmpl_rt",
                        choices: [{ index: 0, delta: { content: "Hel" } }],
                      };
                      await chatGate.promise;
                      timeline.push("chat:emit-2");
                      yield {
                        id: "chatcmpl_rt",
                        choices: [
                          {
                            index: 0,
                            delta: { content: "lo" },
                            finish_reason: "stop",
                          },
                        ],
                      };
                    }
                    return gen();
                  },
                },
              },
              responses: {
                async create() {
                  async function* gen() {
                    timeline.push("resp:emit-1");
                    yield { type: "response.output_text.delta", delta: "A" };
                    await respGate.promise;
                    timeline.push("resp:emit-2");
                    yield { type: "response.output_text.delta", delta: "B" };
                    yield { type: "response.completed", status: "completed" };
                  }
                  return gen();
                },
              },
            },
            vcr
          );

          const chatStream = (await client.chat!.completions.create({
            model: "gpt-4o-mini",
            stream: true,
            messages: [{ role: "user", content: "Hi" }],
          })) as AsyncIterable<Record<string, unknown>>;
          const chatChunks: Array<Record<string, unknown>> = [];
          for await (const chunk of chatStream) {
            chatChunks.push(chunk);
            if (chatChunks.length === 1) {
              timeline.push("chat:recv-1");
              chatGate.resolve();
            }
          }
          expect(chatChunks).toHaveLength(2);

          const respStream = (await client.responses!.create({
            model: "gpt-4o-mini",
            stream: true,
            input: "Ping",
          })) as AsyncIterable<Record<string, unknown>>;
          const respChunks: Array<Record<string, unknown>> = [];
          for await (const chunk of respStream) {
            respChunks.push(chunk);
            if (respChunks.length === 1) {
              timeline.push("resp:recv-1");
              respGate.resolve();
            }
          }
          expect(respChunks).toHaveLength(3);
        }
      );

      expect(timeline).toEqual([
        "chat:emit-1",
        "chat:recv-1",
        "chat:emit-2",
        "resp:emit-1",
        "resp:recv-1",
        "resp:emit-2",
      ]);

      // Strict replay matches recorded chunks bit-for-bit.
      await withVCR(
        { name: "openai-rt", cassettePath, mode: "strict", profile: "strict" },
        async (vcr) => {
          const dead = wrapOpenAI(
            {
              chat: {
                completions: {
                  async create() {
                    throw new Error("live forbidden");
                  },
                },
              },
              responses: {
                async create() {
                  throw new Error("live forbidden");
                },
              },
            },
            vcr
          );

          const replayedChat: unknown[] = [];
          for await (const chunk of (await dead.chat!.completions.create({
            model: "gpt-4o-mini",
            stream: true,
            messages: [{ role: "user", content: "Hi" }],
          })) as AsyncIterable<unknown>) {
            replayedChat.push(chunk);
          }
          expect(replayedChat).toEqual([
            {
              id: "chatcmpl_rt",
              choices: [{ index: 0, delta: { content: "Hel" } }],
            },
            {
              id: "chatcmpl_rt",
              choices: [
                { index: 0, delta: { content: "lo" }, finish_reason: "stop" },
              ],
            },
          ]);

          const replayedResp: unknown[] = [];
          for await (const chunk of (await dead.responses!.create({
            model: "gpt-4o-mini",
            stream: true,
            input: "Ping",
          })) as AsyncIterable<unknown>) {
            replayedResp.push(chunk);
          }
          expect(replayedResp).toEqual([
            { type: "response.output_text.delta", delta: "A" },
            { type: "response.output_text.delta", delta: "B" },
            { type: "response.completed", status: "completed" },
          ]);
        }
      );
    });

    it("streams Anthropic messages.create, messages.stream (with & without iterating), Claude Agent, and Gemini in real time", async () => {
      const cassettePath = join(tmpDir, "multi-sdk-rt.evalvcr.json");
      const createGate = createDeferred<void>();
      const streamGate = createDeferred<void>();
      const agentGate = createDeferred<void>();
      const geminiGate = createDeferred<void>();
      const timeline: string[] = [];

      await withVCR(
        { name: "multi-sdk-rt", cassettePath, mode: "record" },
        async (vcr) => {
          const anthropic = wrapAnthropic(
            {
              messages: {
                async create() {
                  async function* gen() {
                    timeline.push("anth-create:emit-1");
                    yield {
                      type: "content_block_delta",
                      delta: { type: "text_delta", text: "One " },
                    };
                    await createGate.promise;
                    timeline.push("anth-create:emit-2");
                    yield {
                      type: "content_block_delta",
                      delta: { type: "text_delta", text: "Two" },
                    };
                    yield {
                      type: "message_delta",
                      delta: { stop_reason: "end_turn" },
                      usage: { output_tokens: 4 },
                    };
                  }
                  return gen();
                },
                stream(params: Record<string, unknown>) {
                  const tag = String(params.metadata ?? "iter");
                  async function* gen() {
                    if (tag === "iter") {
                      timeline.push("anth-stream:emit-1");
                      yield {
                        type: "message_start",
                        message: { id: "msg_rt", usage: { input_tokens: 5 } },
                      };
                      yield {
                        type: "content_block_delta",
                        delta: { type: "text_delta", text: "Live " },
                      };
                      await streamGate.promise;
                      timeline.push("anth-stream:emit-2");
                      yield {
                        type: "content_block_delta",
                        delta: { type: "text_delta", text: "Stream" },
                      };
                      yield {
                        type: "message_delta",
                        delta: { stop_reason: "end_turn" },
                        usage: { output_tokens: 3 },
                      };
                      return;
                    }
                    yield {
                      type: "content_block_delta",
                      delta: { type: "text_delta", text: "Drained " },
                    };
                    yield {
                      type: "content_block_delta",
                      delta: { type: "text_delta", text: "Text" },
                    };
                    yield {
                      type: "message_delta",
                      delta: { stop_reason: "end_turn" },
                    };
                  }
                  return gen();
                },
              },
            },
            vcr
          );

          const agent = wrapClaudeAgent(
            {
              async *query() {
                timeline.push("agent:emit-1");
                yield { type: "text", text: "Step1 " };
                await agentGate.promise;
                timeline.push("agent:emit-2");
                yield { type: "text", text: "Step2" };
              },
            },
            vcr
          );

          const gemini = wrapGoogleGenAI(
            {
              models: {
                async generateContent() {
                  throw new Error("unused");
                },
                async generateContentStream() {
                  async function* gen() {
                    timeline.push("gemini:emit-1");
                    yield {
                      candidates: [
                        { content: { role: "model", parts: [{ text: "G1 " }] } },
                      ],
                    };
                    await geminiGate.promise;
                    timeline.push("gemini:emit-2");
                    yield {
                      candidates: [
                        {
                          content: { role: "model", parts: [{ text: "G2" }] },
                          finishReason: "STOP",
                        },
                      ],
                    };
                  }
                  return gen();
                },
              },
            },
            vcr
          );

          // 1. Anthropic messages.create({ stream: true })
          let count = 0;
          for await (const _ev of (await anthropic.messages.create({
            model: "claude-sonnet-4-5",
            stream: true,
            messages: [{ role: "user", content: "Create stream" }],
          })) as AsyncIterable<Record<string, unknown>>) {
            count += 1;
            if (count === 1) {
              timeline.push("anth-create:recv-1");
              createGate.resolve();
            }
          }
          expect(count).toBe(3);

          // 2. Anthropic messages.stream() iterated + finalText()/finalMessage()
          const s1 = anthropic.messages.stream!({
            model: "claude-sonnet-4-5",
            metadata: "iter",
            messages: [{ role: "user", content: "Iter stream" }],
          }) as AsyncIterable<Record<string, unknown>> & {
            finalText: () => Promise<string>;
            finalMessage: () => Promise<Record<string, unknown>>;
          };
          let s1Count = 0;
          for await (const _ev of s1) {
            s1Count += 1;
            if (s1Count === 2) {
              timeline.push("anth-stream:recv-2");
              streamGate.resolve();
            }
          }
          expect(s1Count).toBe(4);
          expect(await s1.finalText()).toBe("Live Stream");
          expect(await s1.finalMessage()).toMatchObject({
            type: "message",
            role: "assistant",
            content: [{ type: "text", text: "Live Stream" }],
            usage: { input_tokens: 5, output_tokens: 3 },
          });

          // 3. Anthropic messages.stream() finalText()/finalMessage() called WITHOUT iterating
          const s2 = anthropic.messages.stream!({
            model: "claude-sonnet-4-5",
            metadata: "drain",
            messages: [{ role: "user", content: "Drain stream" }],
          }) as AsyncIterable<Record<string, unknown>> & {
            finalText: () => Promise<string>;
            finalMessage: () => Promise<Record<string, unknown>>;
          };
          expect(await s2.finalText()).toBe("Drained Text");
          expect(await s2.finalMessage()).toMatchObject({
            content: [{ type: "text", text: "Drained Text" }],
          });

          // 4. Claude Agent query()
          let aCount = 0;
          for await (const _ev of agent.query({ prompt: "Run" })) {
            aCount += 1;
            if (aCount === 1) {
              timeline.push("agent:recv-1");
              agentGate.resolve();
            }
          }
          expect(aCount).toBe(2);

          // 5. Gemini generateContentStream()
          let gCount = 0;
          const gStream = await gemini.models.generateContentStream!({
            model: "gemini-2.5-flash",
            contents: "Stream",
          });
          for await (const _chunk of gStream) {
            gCount += 1;
            if (gCount === 1) {
              timeline.push("gemini:recv-1");
              geminiGate.resolve();
            }
          }
          expect(gCount).toBe(2);
        }
      );

      expect(timeline).toEqual([
        "anth-create:emit-1",
        "anth-create:recv-1",
        "anth-create:emit-2",
        "anth-stream:emit-1",
        "anth-stream:recv-2",
        "anth-stream:emit-2",
        "agent:emit-1",
        "agent:recv-1",
        "agent:emit-2",
        "gemini:emit-1",
        "gemini:recv-1",
        "gemini:emit-2",
      ]);

      // Strict offline replay of all 5 recorded interactions.
      await withVCR(
        {
          name: "multi-sdk-rt",
          cassettePath,
          mode: "strict",
          profile: "strict",
        },
        async (vcr) => {
          const deadAnth = wrapAnthropic(
            {
              messages: {
                async create() {
                  throw new Error("live forbidden");
                },
                stream() {
                  throw new Error("live forbidden");
                },
              },
            },
            vcr
          );
          const deadAgent = wrapClaudeAgent(
            {
              async *query() {
                throw new Error("live forbidden");
              },
            },
            vcr
          );
          const deadGemini = wrapGoogleGenAI(
            {
              models: {
                async generateContent() {
                  throw new Error("live forbidden");
                },
                async generateContentStream() {
                  throw new Error("live forbidden");
                },
              },
            },
            vcr
          );

          const c1: unknown[] = [];
          for await (const ev of (await deadAnth.messages.create({
            model: "claude-sonnet-4-5",
            stream: true,
            messages: [{ role: "user", content: "Create stream" }],
          })) as AsyncIterable<unknown>) {
            c1.push(ev);
          }
          expect(c1).toHaveLength(3);

          const rs1 = deadAnth.messages.stream!({
            model: "claude-sonnet-4-5",
            metadata: "iter",
            messages: [{ role: "user", content: "Iter stream" }],
          }) as AsyncIterable<unknown> & {
            finalText: () => Promise<string>;
            finalMessage: () => Promise<Record<string, unknown>>;
          };
          const rs1Chunks: unknown[] = [];
          for await (const ev of rs1) rs1Chunks.push(ev);
          expect(rs1Chunks).toHaveLength(4);
          expect(await rs1.finalText()).toBe("Live Stream");
          expect(await rs1.finalMessage()).toMatchObject({
            content: [{ type: "text", text: "Live Stream" }],
          });

          const rs2 = deadAnth.messages.stream!({
            model: "claude-sonnet-4-5",
            metadata: "drain",
            messages: [{ role: "user", content: "Drain stream" }],
          }) as AsyncIterable<unknown> & {
            finalText: () => Promise<string>;
          };
          expect(await rs2.finalText()).toBe("Drained Text");

          const ra: unknown[] = [];
          for await (const ev of deadAgent.query({ prompt: "Run" })) ra.push(ev);
          expect(ra).toEqual([
            { type: "text", text: "Step1 " },
            { type: "text", text: "Step2" },
          ]);

          const rg: Array<Record<string, unknown>> = [];
          for await (const ch of await deadGemini.models.generateContentStream!({
            model: "gemini-2.5-flash",
            contents: "Stream",
          })) {
            rg.push(ch);
          }
          expect(rg.map((c) => c.text)).toEqual(["G1 ", "G2"]);
        }
      );
    });
  });

  describe("Early abort, mid-stream errors, and bounded capture", () => {
    it("executes upstream finally, aborts recording on early break, and keeps subsequent recordings intact", async () => {
      const cassettePath = join(tmpDir, "early-break.evalvcr.json");
      let openaiFinally = false;
      let anthropicFinally = false;
      let geminiFinally = false;

      await withVCR(
        { name: "early-break", cassettePath, mode: "record" },
        async (vcr) => {
          const openai = wrapOpenAI(
            {
              chat: {
                completions: {
                  async create(params: Record<string, unknown>) {
                    const isComplete = params.tag === "complete";
                    async function* gen() {
                      try {
                        yield { choices: [{ delta: { content: "A" } }] };
                        yield { choices: [{ delta: { content: "B" } }] };
                      } finally {
                        if (!isComplete) openaiFinally = true;
                      }
                    }
                    return gen();
                  },
                },
              },
            },
            vcr
          );

          const anthropic = wrapAnthropic(
            {
              messages: {
                async create() {
                  throw new Error("unused");
                },
                stream() {
                  async function* gen() {
                    try {
                      yield {
                        type: "content_block_delta",
                        delta: { type: "text_delta", text: "X" },
                      };
                      yield {
                        type: "content_block_delta",
                        delta: { type: "text_delta", text: "Y" },
                      };
                    } finally {
                      anthropicFinally = true;
                    }
                  }
                  return gen();
                },
              },
            },
            vcr
          );

          const gemini = wrapGoogleGenAI(
            {
              models: {
                async generateContent() {
                  throw new Error("unused");
                },
                async generateContentStream() {
                  async function* gen() {
                    try {
                      yield { text: "G1" };
                      yield { text: "G2" };
                    } finally {
                      geminiFinally = true;
                    }
                  }
                  return gen();
                },
              },
            },
            vcr
          );

          // Break early on OpenAI stream
          for await (const _c of (await openai.chat!.completions.create({
            model: "gpt-4o-mini",
            stream: true,
            tag: "abort",
          })) as AsyncIterable<unknown>) {
            break;
          }

          // Break early on Anthropic messages.stream()
          for await (const _c of anthropic.messages.stream!({
            model: "claude-sonnet-4-5",
          })) {
            break;
          }

          // Break early on Gemini stream
          for await (const _c of await gemini.models.generateContentStream!({
            model: "gemini-2.5-flash",
          })) {
            break;
          }

          // Subsequent completed recording succeeds cleanly at seq=0.
          const completed: unknown[] = [];
          for await (const c of (await openai.chat!.completions.create({
            model: "gpt-4o-mini",
            stream: true,
            tag: "complete",
          })) as AsyncIterable<unknown>) {
            completed.push(c);
          }
          expect(completed).toHaveLength(2);
        }
      );

      expect(openaiFinally).toBe(true);
      expect(anthropicFinally).toBe(true);
      expect(geminiFinally).toBe(true);

      const saved = JSON.parse(readFileSync(cassettePath, "utf8")) as CassetteV1;
      expect(saved.interactions).toHaveLength(1);
      expect(saved.interactions[0]!.seq).toBe(0);
      expect(saved.interactions[0]!.response.sdk?.text).toBe("AB");
    });

    it("propagates mid-stream and pre-stream errors cleanly while aborting recording", async () => {
      const cassettePath = join(tmpDir, "mid-error.evalvcr.json");
      let upstreamClosed = false;

      const rec = new VCREngine({
        name: "mid-error",
        cassettePath,
        mode: "record",
      });

      const openai = wrapOpenAI(
        {
          chat: {
            completions: {
              async create(params: Record<string, unknown>) {
                if (params.failBefore) {
                  throw new Error("upstream 503 before stream");
                }
                if (params.badReturn) {
                  return { notAStream: true };
                }
                async function* gen() {
                  try {
                    yield { choices: [{ delta: { content: "ok" } }] };
                    throw new Error("mid-stream socket reset");
                  } finally {
                    upstreamClosed = true;
                  }
                }
                return gen();
              },
            },
          },
        },
        rec
      );

      await expect(
        openai.chat!.completions.create({
          model: "gpt-4o-mini",
          stream: true,
          failBefore: true,
        })
      ).rejects.toThrow("upstream 503 before stream");

      await expect(
        openai.chat!.completions.create({
          model: "gpt-4o-mini",
          stream: true,
          badReturn: true,
        })
      ).rejects.toThrow(TypeError);

      const stream = (await openai.chat!.completions.create({
        model: "gpt-4o-mini",
        stream: true,
      })) as AsyncIterable<unknown>;
      await expect(async () => {
        for await (const _chunk of stream) {
          // consume until mid-stream error
        }
      }).rejects.toThrow("mid-stream socket reset");

      expect(upstreamClosed).toBe(true);
      expect(rec.getCassette().interactions).toHaveLength(0);
    });

    it("enforces maxStreamChunks and maxCaptureBytes, closes upstream, throws clear error, and commits 0 interactions", async () => {
      const rec = new VCREngine({
        name: "bounds-check",
        cassetteDir: tmpDir,
        mode: "record",
      });
      let chunksClosed = false;
      let bytesClosed = false;
      let drainClosed = false;

      const chunkCappedOpenAI = wrapOpenAI(
        {
          chat: {
            completions: {
              async create() {
                async function* gen() {
                  try {
                    yield { choices: [{ delta: { content: "1" } }] };
                    yield { choices: [{ delta: { content: "2" } }] };
                    yield { choices: [{ delta: { content: "3" } }] };
                  } finally {
                    chunksClosed = true;
                  }
                }
                return gen();
              },
            },
          },
        },
        rec,
        { maxStreamChunks: 2 }
      );

      const receivedBeforeCap: unknown[] = [];
      await expect(async () => {
        for await (const ch of (await chunkCappedOpenAI.chat!.completions.create({
          model: "gpt-4o-mini",
          stream: true,
        })) as AsyncIterable<unknown>) {
          receivedBeforeCap.push(ch);
        }
      }).rejects.toThrow(/maxStreamChunks \(2\)/);
      expect(receivedBeforeCap).toHaveLength(2);
      expect(chunksClosed).toBe(true);
      expect(rec.getCassette().interactions).toHaveLength(0);

      const byteCappedGemini = wrapGoogleGenAI(
        {
          models: {
            async generateContent() {
              throw new Error("unused");
            },
            async generateContentStream() {
              async function* gen() {
                try {
                  yield { text: "x".repeat(120) };
                } finally {
                  bytesClosed = true;
                }
              }
              return gen();
            },
          },
        },
        rec,
        { maxCaptureBytes: 64 }
      );

      await expect(async () => {
        for await (const _ch of await byteCappedGemini.models.generateContentStream!(
          { model: "gemini-2.5-flash" }
        )) {
          // should fail before yielding oversized chunk
        }
      }).rejects.toThrow(/maxCaptureBytes \(64\)/);
      expect(bytesClosed).toBe(true);
      expect(rec.getCassette().interactions).toHaveLength(0);

      // Anthropic messages.stream() finalText() drain enforces bounds too.
      const cappedAnthropic = wrapAnthropic(
        {
          messages: {
            async create() {
              throw new Error("unused");
            },
            stream() {
              async function* gen() {
                try {
                  yield {
                    type: "content_block_delta",
                    delta: { type: "text_delta", text: "1" },
                  };
                  yield {
                    type: "content_block_delta",
                    delta: { type: "text_delta", text: "2" },
                  };
                } finally {
                  drainClosed = true;
                }
              }
              return gen();
            },
          },
        },
        rec,
        { maxStreamChunks: 1 }
      );

      const s = cappedAnthropic.messages.stream!({
        model: "claude-sonnet-4-5",
      }) as AsyncIterable<unknown> & { finalText: () => Promise<string> };
      await expect(s.finalText()).rejects.toThrow(/maxStreamChunks \(1\)/);
      expect(drainClosed).toBe(true);
      expect(rec.getCassette().interactions).toHaveLength(0);
    });

    it("fails closed on unintercepted methods in auto-replay mode and supports fallback VCR without beginRecordInteraction", async () => {
      const cassettePath = join(tmpDir, "auto-replay-closed.evalvcr.json");
      await withVCR(
        { name: "auto-replay-closed", cassettePath, mode: "record" },
        async (vcr) => {
          await vcr.interact({
            kind: "http.fetch",
            provider: "demo",
            request: { target: "https://api.example.test/seed" },
            execute: () => ({ response: { status: 200, body: { ok: true } } }),
          });
        }
      );

      const autoReplayVcr = new VCREngine({
        name: "auto-replay-closed",
        cassettePath,
        mode: "auto",
      });
      expect(autoReplayVcr.isRecordingMode()).toBe(false);

      const openai = wrapOpenAI(
        {
          chat: {
            completions: {
              async create() {
                return {};
              },
              stream() {
                throw new Error("should not reach live stream()");
              },
            },
          },
          responses: {
            async create() {
              return {};
            },
            parse() {
              throw new Error("should not reach live parse()");
            },
          },
        } as unknown as {
          chat: {
            completions: {
              create: (params: unknown) => Promise<unknown>;
              stream: () => unknown;
            };
          };
          responses: {
            create: (params: unknown) => Promise<unknown>;
            parse: () => unknown;
          };
        },
        autoReplayVcr
      );
      expect(() => openai.chat.completions.stream()).toThrow(
        /not intercepted in replay mode/
      );
      expect(() => openai.responses.parse()).toThrow(
        /not intercepted in replay mode/
      );

      // Custom minimal VCRController without beginRecordInteraction falls back to vcr.interact.
      let interactCalls = 0;
      const minimalVcr: VCRController = {
        name: "minimal",
        mode: "record",
        cassettePath: join(tmpDir, "minimal.evalvcr.json"),
        async interact(input) {
          interactCalls += 1;
          const res = await input.execute();
          return {
            seq: 0,
            kind: input.kind,
            provider: input.provider,
            fingerprint: "0".repeat(64),
            timestamp: new Date().toISOString(),
            durationMs: 1,
            request: input.request,
            response: res.response,
          };
        },
        verifyComplete() {},
        save: async () => join(tmpDir, "minimal.evalvcr.json"),
        close: async () => {},
      };

      const fallbackOpenAI = wrapOpenAI(
        {
          chat: {
            completions: {
              async create() {
                async function* gen() {
                  yield { choices: [{ delta: { content: "fb" } }] };
                }
                return gen();
              },
            },
          },
        },
        minimalVcr,
        { maxStreamChunks: 5 }
      );
      const fbChunks: unknown[] = [];
      for await (const c of (await fallbackOpenAI.chat!.completions.create({
        model: "gpt-4o-mini",
        stream: true,
      })) as AsyncIterable<unknown>) {
        fbChunks.push(c);
      }
      expect(interactCalls).toBe(1);
      expect(fbChunks).toHaveLength(1);
    });
  });

  describe("CodeRabbit regression fixes (#2, #4, #5, #6, #7)", () => {
    it("#7: forwards stream-through, usage, traces, and auto-replay fail-closed through runner wrapVcrWithUsage", async () => {
      const gate = createDeferred<void>();
      const timeline: string[] = [];
      const cassetteDir = join(tmpDir, "runner-cassettes");

      const suite = defineEval("stream-through-runner", {
        data: [{ input: "hello", cassette: "runner-stream-case" }],
        cassetteDir,
        async task(_input, ctx) {
          expect(ctx.vcr.getProfile?.()).toBe("standard");
          const client = wrapOpenAI(
            {
              chat: {
                completions: {
                  async create() {
                    async function* gen() {
                      timeline.push("emit-1");
                      yield {
                        id: "chatcmpl_runner",
                        choices: [{ index: 0, delta: { content: "Hi " } }],
                      };
                      await gate.promise;
                      timeline.push("emit-2");
                      yield {
                        id: "chatcmpl_runner",
                        choices: [
                          {
                            index: 0,
                            delta: { content: "there" },
                            finish_reason: "stop",
                          },
                        ],
                        usage: {
                          prompt_tokens: 10,
                          completion_tokens: 5,
                          total_tokens: 15,
                        },
                      };
                    }
                    return gen();
                  },
                  stream() {
                    throw new Error("should not reach live stream()");
                  },
                },
              },
            } as unknown as {
              chat: {
                completions: {
                  create: (params: unknown) => Promise<unknown>;
                  stream: () => unknown;
                };
              };
            },
            ctx.vcr
          );

          if (ctx.vcr.mode === "auto" && ctx.vcr.isRecordingMode?.() === false) {
            expect(() => client.chat.completions.stream()).toThrow(
              /not intercepted in replay mode/
            );
          }

          let text = "";
          let count = 0;
          for await (const chunk of (await client.chat.completions.create({
            model: "gpt-4o-mini",
            stream: true,
            messages: [{ role: "user", content: "hello" }],
          })) as AsyncIterable<{
            choices?: Array<{ delta?: { content?: string } }>;
          }>) {
            count += 1;
            text += chunk.choices?.[0]?.delta?.content ?? "";
            if (count === 1 && ctx.vcr.isRecordingMode?.()) {
              timeline.push("recv-1");
              gate.resolve();
            }
          }
          return text;
        },
      });

      try {
        const recordReport = await runEvals({
          suites: [suite],
          mode: "auto",
          cassetteDir,
          noPersist: true,
        });
        expect(recordReport.status).toBe("passed");
        expect(timeline).toEqual(["emit-1", "recv-1", "emit-2"]);
        const recTrial = recordReport.suites[0]!.cases[0]!.trials[0]!;
        expect(recTrial.output).toBe("Hi there");
        expect(recTrial.usage).toMatchObject({
          inputTokens: 10,
          outputTokens: 5,
          totalTokens: 15,
        });
        expect(recTrial.traces).toHaveLength(1);
        expect(recTrial.traces[0]!.name).toBe("llm.chat openai");
        expect(recTrial.traces[0]!.attributes?.streamChunkCount).toBe(2);

        // Second run in mode="auto" hits existing cassette -> auto-replay fails closed on stream().
        const replayReport = await runEvals({
          suites: [suite],
          mode: "auto",
          cassetteDir,
          noPersist: true,
        });
        expect(replayReport.status).toBe("passed");
        expect(replayReport.suites[0]!.cases[0]!.trials[0]!.output).toBe(
          "Hi there"
        );
      } finally {
        clearRegisteredSuites();
      }
    });

    it("#5: explicit AsyncIterator handles return() before first next(), return() during pending next(), and throw()", async () => {
      const rec = new VCREngine({
        name: "explicit-async-iter",
        cassetteDir: tmpDir,
        mode: "record",
      });

      // (a) return() before first next() runs upstream return() cleanup and aborts handle.
      let returnBeforeNextClosed = false;
      const h1 = rec.beginRecordInteraction({
        kind: "llm.chat",
        provider: "demo",
        request: { target: "demo://before-next" },
      });
      const stream1 = createRecordingAsyncStream<string>({
        upstream: {
          [Symbol.asyncIterator]() {
            return {
              async next() {
                return { value: "never", done: false };
              },
              async return() {
                returnBeforeNextClosed = true;
                return { value: undefined, done: true };
              },
            };
          },
        },
        handle: h1,
        finalize: (chunks) => ({ response: { body: chunks } }),
      });
      const it1 = stream1[Symbol.asyncIterator]();
      const ret1 = await it1.return!();
      expect(ret1.done).toBe(true);
      expect(returnBeforeNextClosed).toBe(true);
      expect(() => h1.commit({ response: { body: [] } })).toThrow(
        /already been settled/
      );

      // (b) return() while next() is pending resolves promptly, aborts, closes upstream, and never commits.
      const blockedStep = createDeferred<IteratorResult<string>>();
      let pendingUpstreamClosed = false;
      const h2 = rec.beginRecordInteraction({
        kind: "llm.chat",
        provider: "demo",
        request: { target: "demo://pending-next" },
      });
      const stream2 = createRecordingAsyncStream<string>({
        upstream: {
          [Symbol.asyncIterator]() {
            return {
              next() {
                return blockedStep.promise;
              },
              async return() {
                pendingUpstreamClosed = true;
                return { value: undefined, done: true };
              },
            };
          },
        },
        handle: h2,
        finalize: (chunks) => ({ response: { body: chunks } }),
      });
      const it2 = stream2[Symbol.asyncIterator]();
      const pendingNext = it2.next();
      const ret2 = await it2.return!();
      expect(ret2.done).toBe(true);
      expect(pendingUpstreamClosed).toBe(true);
      // Even if the blocked upstream later resolves with done:true, it must NOT commit.
      blockedStep.resolve({ value: undefined, done: true });
      expect((await pendingNext).done).toBe(true);

      // (c) throw() aborts handle, closes upstream, and propagates error.
      let throwClosed = false;
      const h3 = rec.beginRecordInteraction({
        kind: "llm.chat",
        provider: "demo",
        request: { target: "demo://throw" },
      });
      const stream3 = createRecordingAsyncStream<string>({
        upstream: {
          [Symbol.asyncIterator]() {
            return {
              async next() {
                return { value: "x", done: false };
              },
              async return() {
                throwClosed = true;
                return { value: undefined, done: true };
              },
            };
          },
        },
        handle: h3,
        finalize: (chunks) => ({ response: { body: chunks } }),
      });
      const it3 = stream3[Symbol.asyncIterator]();
      await expect(it3.throw!(new Error("consumer-abort"))).rejects.toThrow(
        "consumer-abort"
      );
      expect(throwClosed).toBe(true);
      expect(rec.getCassette().interactions).toHaveLength(0);
    });

    it("#6: createRecordingReadableStream cancel() during pending read aborts and commits 0 interactions", async () => {
      const rec = new VCREngine({
        name: "readable-cancel-race",
        cassetteDir: tmpDir,
        mode: "record",
      });
      const handle = rec.beginRecordInteraction({
        kind: "llm.chat",
        provider: "demo",
        request: { target: "demo://cancel-race" },
      });
      const blockChunk2 = createDeferred<void>();
      let pulls = 0;
      let upstreamCancelled = false;
      const wrapped = createRecordingReadableStream<{ n: number }>({
        upstream: new ReadableStream<{ n: number }>({
          async pull(controller) {
            pulls += 1;
            if (pulls === 1) {
              controller.enqueue({ n: 1 });
              return;
            }
            await blockChunk2.promise;
            controller.enqueue({ n: 2 });
          },
          cancel() {
            upstreamCancelled = true;
          },
        }),
        handle,
        finalize: (chunks) => ({ response: { body: chunks, sdk: { chunks } } }),
      });

      const reader = wrapped.getReader();
      expect(await reader.read()).toEqual({ done: false, value: { n: 1 } });
      const pendingRead = reader.read();
      await reader.cancel("abort-while-reading");
      expect((await pendingRead).done).toBe(true);
      expect(upstreamCancelled).toBe(true);
      expect(() => handle.commit({ response: { body: [] } })).toThrow(
        /already been settled/
      );
      expect(rec.getCassette().interactions).toHaveLength(0);
    });

    it("#2: anthropic.messages.stream() drains remaining events when finalText()/finalMessage() is called after partial iteration", async () => {
      const cassettePath = join(tmpDir, "anth-partial-drain.evalvcr.json");
      await withVCR(
        { name: "anth-partial-drain", cassettePath, mode: "record" },
        async (vcr) => {
          const anthropic = wrapAnthropic(
            {
              messages: {
                async create() {
                  throw new Error("unused");
                },
                stream() {
                  async function* gen() {
                    yield {
                      type: "message_start",
                      message: { id: "msg_partial", usage: { input_tokens: 7 } },
                    };
                    yield {
                      type: "content_block_delta",
                      delta: { type: "text_delta", text: "Hello " },
                    };
                    yield {
                      type: "content_block_delta",
                      delta: { type: "text_delta", text: "World" },
                    };
                    yield {
                      type: "message_delta",
                      delta: { stop_reason: "end_turn" },
                      usage: { output_tokens: 4 },
                    };
                  }
                  return gen();
                },
              },
            },
            vcr
          );

          const stream = anthropic.messages.stream!({
            model: "claude-sonnet-4-5",
            messages: [{ role: "user", content: "hi" }],
          }) as AsyncIterable<Record<string, unknown>> & {
            finalText: () => Promise<string>;
            finalMessage: () => Promise<Record<string, unknown>>;
          };

          const it = stream[Symbol.asyncIterator]();
          const first = await it.next();
          expect(first.done).toBe(false);
          expect(first.value).toMatchObject({ type: "message_start" });

          // Calling finalText()/finalMessage() after consuming only 1 chunk drains the rest and commits cleanly.
          expect(await stream.finalText()).toBe("Hello World");
          expect(await stream.finalMessage()).toMatchObject({
            type: "message",
            role: "assistant",
            content: [{ type: "text", text: "Hello World" }],
            usage: { input_tokens: 7, output_tokens: 4 },
          });
        }
      );

      const saved = JSON.parse(readFileSync(cassettePath, "utf8")) as CassetteV1;
      expect(saved.interactions).toHaveLength(1);
      expect(saved.interactions[0]!.response.sdk?.text).toBe("Hello World");
      expect(saved.interactions[0]!.response.sdk?.chunks).toHaveLength(4);
    });

    it("#4: Gemini fallback path serializes mutable reused chunk objects during iteration and enforces bounds", async () => {
      const minimalVcr: VCRController = {
        name: "gemini-fallback-mutable",
        mode: "record",
        cassettePath: join(tmpDir, "gemini-fallback-mutable.evalvcr.json"),
        async interact(input) {
          const res = await input.execute();
          return {
            seq: 0,
            kind: input.kind,
            provider: input.provider,
            fingerprint: "0".repeat(64),
            timestamp: new Date().toISOString(),
            durationMs: 1,
            request: input.request,
            response: res.response,
          };
        },
        verifyComplete() {},
        save: async () => join(tmpDir, "gemini-fallback-mutable.evalvcr.json"),
        close: async () => {},
      };

      const gemini = wrapGoogleGenAI(
        {
          models: {
            async generateContent() {
              throw new Error("unused");
            },
            async generateContentStream() {
              async function* gen() {
                const reused: Record<string, unknown> = { text: "first" };
                yield reused;
                reused.text = "second";
                yield reused;
              }
              return gen();
            },
          },
        },
        minimalVcr
      );

      const chunks: Array<Record<string, unknown>> = [];
      for await (const chunk of await gemini.models.generateContentStream!({
        model: "gemini-2.5-flash",
        contents: "hi",
      })) {
        chunks.push(chunk);
      }
      expect(chunks.map((c) => c.text)).toEqual(["first", "second"]);

      // Also verify maxCaptureBytes is enforced on serialized chunks in the fallback path.
      const cappedGemini = wrapGoogleGenAI(
        {
          models: {
            async generateContent() {
              throw new Error("unused");
            },
            async generateContentStream() {
              async function* gen() {
                yield {
                  get text() {
                    return "x".repeat(120);
                  },
                };
              }
              return gen();
            },
          },
        },
        minimalVcr,
        { maxCaptureBytes: 64 }
      );
      await expect(
        cappedGemini.models.generateContentStream!({
          model: "gemini-2.5-flash",
          contents: "big",
        })
      ).rejects.toThrow(/maxCaptureBytes \(64\)/);
    });

    it("Round-2 #3/#4/#5: serializes overlapping next(), aborts on throwing transformChunk, and avoids tee() overflow deadlock", async () => {
      const rec = new VCREngine({
        name: "round2-stream-utils",
        cassetteDir: tmpDir,
        mode: "record",
      });

      // NEW #3: overlapping next() calls on an out-of-order custom iterator are serialized cleanly.
      const firstGate = createDeferred<void>();
      let upstreamInFlight = 0;
      let maxConcurrentUpstream = 0;
      let nextCalls = 0;
      const hOverlap = rec.beginRecordInteraction({
        kind: "llm.chat",
        provider: "demo",
        request: { target: "demo://overlap" },
      });
      const overlapStream = createRecordingAsyncStream<string>({
        upstream: {
          [Symbol.asyncIterator]() {
            return {
              async next() {
                nextCalls += 1;
                upstreamInFlight += 1;
                maxConcurrentUpstream = Math.max(
                  maxConcurrentUpstream,
                  upstreamInFlight
                );
                try {
                  if (nextCalls === 1) {
                    await firstGate.promise;
                    return { value: "first", done: false };
                  }
                  if (nextCalls === 2) {
                    return { value: "second", done: false };
                  }
                  return { value: undefined, done: true };
                } finally {
                  upstreamInFlight -= 1;
                }
              },
            };
          },
        },
        handle: hOverlap,
        finalize: (chunks) => ({ response: { body: chunks, sdk: { chunks } } }),
      });
      const itOverlap = overlapStream[Symbol.asyncIterator]();
      const p1 = itOverlap.next();
      const p2 = itOverlap.next();
      const p3 = itOverlap.next();
      firstGate.resolve();
      const [r1, r2, r3] = await Promise.all([p1, p2, p3]);
      expect([r1.value, r2.value, r3.done]).toEqual(["first", "second", true]);
      expect(maxConcurrentUpstream).toBe(1);
      expect(rec.getCassette().interactions[0]!.response.sdk?.chunks).toEqual([
        "first",
        "second",
      ]);

      // NEW #4: throwing transformChunk marks cancelled, aborts handle, closes upstream, and rethrows.
      let transformClosed = false;
      const hTransform = rec.beginRecordInteraction({
        kind: "llm.chat",
        provider: "demo",
        request: { target: "demo://transform-throw" },
      });
      const badTransformStream = createRecordingAsyncStream<{ v: number }>({
        upstream: {
          [Symbol.asyncIterator]() {
            return {
              async next() {
                return { value: { v: 1 }, done: false };
              },
              async return() {
                transformClosed = true;
                return { value: undefined, done: true };
              },
            };
          },
        },
        handle: hTransform,
        finalize: (chunks) => ({ response: { body: chunks } }),
        transformChunk: () => {
          throw new Error("transform-boom");
        },
      });
      const itBad = badTransformStream[Symbol.asyncIterator]();
      await expect(itBad.next()).rejects.toThrow("transform-boom");
      expect(transformClosed).toBe(true);
      expect(() => hTransform.commit({ response: { body: [] } })).toThrow(
        /already been settled/
      );
      expect(rec.getCassette().interactions).toHaveLength(1);

      // NEW #5: tee() branch overflow rejects promptly without waiting for unconsumed sibling branch.
      const source = new ReadableStream<{ n: number }>({
        start(controller) {
          controller.enqueue({ n: 1 });
          controller.enqueue({ n: 2 });
          controller.close();
        },
      });
      const [branchA, _idleSibling] = source.tee();
      const hTee = rec.beginRecordInteraction({
        kind: "llm.chat",
        provider: "demo",
        request: { target: "demo://tee-overflow" },
      });
      const teeWrapped = createRecordingReadableStream<{ n: number }>({
        upstream: branchA,
        handle: hTee,
        finalize: (chunks) => ({ response: { body: chunks } }),
        options: { maxStreamChunks: 1 },
      });
      const teeReader = teeWrapped.getReader();
      expect(await teeReader.read()).toEqual({ done: false, value: { n: 1 } });
      await expect(teeReader.read()).rejects.toThrow(/maxStreamChunks \(1\)/);
      expect(() => hTee.commit({ response: { body: [] } })).toThrow(
        /already been settled/
      );
      expect(rec.getCassette().interactions).toHaveLength(1);
    });
  });
});
