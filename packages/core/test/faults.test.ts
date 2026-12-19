// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/faults.test.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | deterministic fault-injection & chaos replay tests

import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { VCREngine, withVCR } from "../src/cassette.js";
import {
  createSeededRng,
  DEFAULT_FAULT_SEED,
  EvalVCRFaultError,
  FaultEngine,
  malformedJsonFault,
  MAX_FAULT_DELAY_MS,
  mcpToolErrorFault,
  rateLimitFault,
  serviceUnavailableFault,
  timeoutFault,
  truncatedStreamFault,
  validateFaultRules,
  type FaultRule,
} from "../src/faults.js";
import {
  createMCPServerProxy,
  createStdioJSONRPCHandler,
  createStreamableHTTPHandler,
  createVCRFetch,
  wrapAISDKModel,
  wrapAnthropic,
  wrapClaudeAgent,
  wrapGoogleGenAI,
  wrapMCPClient,
  wrapOpenAI,
} from "../src/interceptors/index.js";
import { clearRegisteredSuites, defineEval, runEvals } from "../src/runner.js";
import { REDACTED_SECRET } from "../src/scrub.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-faults-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  clearRegisteredSuites();
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

async function recordSampleCassette(cassettePath: string): Promise<void> {
  await withVCR({ name: "chaos", cassettePath, mode: "record" }, async (vcr) => {
    await vcr.interact({
      kind: "http.fetch",
      provider: "api.example.test",
      request: { method: "GET", target: "https://api.example.test/v1/items" },
      execute: () => ({
        response: {
          status: 200,
          headers: { "content-type": "application/json" },
          body: { items: ["a", "b"] },
        },
      }),
    });
  });
}

describe("deterministic fault-injection engine", () => {
  it("produces reproducible Mulberry32 PRNG outputs and rejects non-integer seeds", () => {
    const a = createSeededRng(42);
    const b = createSeededRng(42);
    const seqA = Array.from({ length: 10 }, () => a());
    const seqB = Array.from({ length: 10 }, () => b());
    expect(seqA).toEqual(seqB);
    expect(seqA.every((v) => v >= 0 && v < 1)).toBe(true);

    const negA = createSeededRng(-1);
    const maxU32 = createSeededRng(0xffffffff);
    expect(negA()).toBe(maxU32());

    expect(() => createSeededRng(1.5)).toThrow(/seed/i);
    expect(() => createSeededRng(Number.NaN)).toThrow(/seed/i);
    expect(() => createSeededRng(true as unknown as number)).toThrow(/seed/i);
    expect(DEFAULT_FAULT_SEED).toBe(0x6d2b79f5);
  });

  it("eagerly validates invalid rules, matchers, actions, and rejects prototype pollution keys", () => {
    const badRules: unknown[] = [
      "not-an-object",
      { match: {}, action: { type: "timeout" } },
      { match: { provider: "x" }, action: { type: "http_status", status: 99 } },
      { match: { provider: "x" }, action: { type: "http_status", status: 600 } },
      { match: { provider: "x" }, action: { type: "http_status", status: 500.5 } },
      { match: { provider: "x" }, action: { type: "http_status", status: 500, headers: { bad: 123 } } },
      {
        match: { provider: "x" },
        action: { type: "http_status", status: 500, headers: JSON.parse('{"__proto__":"evil"}') },
      },
      { match: { provider: "x" }, action: { type: "timeout", delayMs: -1 } },
      { match: { provider: "x" }, action: { type: "timeout", delayMs: Number.POSITIVE_INFINITY } },
      { match: { provider: "x" }, action: { type: "truncated_stream", keepChunks: -1 } },
      { match: { provider: "x" }, action: { type: "truncated_stream", keepChunks: 1.2 } },
      { match: { provider: "x" }, action: { type: "mcp_error", code: 1.5, message: "bad" } },
      { match: { provider: "x" }, action: { type: "mcp_error", code: -32000, message: 12 } },
      { match: { provider: "x" }, action: { type: "malformed_json", rawBody: 42 } },
      { match: { provider: "x" }, action: { type: "unknown_action" } },
      { match: { probability: -0.1 }, action: { type: "timeout" } },
      { match: { probability: 1.1 }, action: { type: "timeout" } },
      { match: { probability: Number.NaN }, action: { type: "timeout" } },
      { match: { seq: -1 }, action: { type: "timeout" } },
      { match: { seq: [] }, action: { type: "timeout" } },
      { match: { occurrence: 0 }, action: { type: "timeout" } },
      { match: { kind: "not.a.kind" }, action: { type: "timeout" } },
      { match: { bogusKey: "x" }, action: { type: "timeout" } },
      { match: Object.create({ provider: "inherited-only" }), action: { type: "timeout" } },
      { match: JSON.parse('{"__proto__":{"provider":"x"}}'), action: { type: "timeout" } },
      { match: { provider: "x" }, action: { type: "timeout" }, consumeInteraction: "yes" },
      { match: { provider: "x" }, action: { type: "timeout" }, seed: 1.1 },
    ];
    for (const rule of badRules) {
      expect(() => validateFaultRules([rule as FaultRule])).toThrow(/Invalid/i);
    }
    expect(() => validateFaultRules("nope" as unknown as FaultRule[])).toThrow(/Invalid/i);
  });

  it("ignores inherited properties on request/mcp payloads during prototype-safe matching", () => {
    const engine = new FaultEngine([
      mcpToolErrorFault({ mcpMethod: "tools/call", mcpToolName: "lookup" }, "boom"),
    ]);
    const inheritedMcp = Object.create({ method: "tools/call", params: { name: "lookup" } });
    const dummyRecorded = {
      seq: 0,
      kind: "mcp.stdio" as const,
      provider: "mcp",
      fingerprint: "0".repeat(64),
      timestamp: "2026-12-20T00:00:00.000Z",
      durationMs: 1,
      request: { target: "stdio://mcp" },
      response: {},
    };
    const res = engine.evaluate({
      slotIndex: 0,
      kind: "mcp.stdio",
      provider: "mcp",
      request: { target: "stdio://mcp", mcp: inheritedMcp },
      recorded: dummyRecorded,
    });
    expect(res).toBeNull();
  });

  it("handles probability=0 (never fires), probability=1 (always fires), and seeded partial probability", () => {
    const dummyRecorded = {
      seq: 0,
      kind: "http.fetch" as const,
      provider: "api.example.test",
      fingerprint: "0".repeat(64),
      timestamp: "2026-12-20T00:00:00.000Z",
      durationMs: 1,
      request: { target: "https://api.example.test/v1/items" },
      response: { status: 200, body: { ok: true } },
    };
    const never = new FaultEngine([
      rateLimitFault({ provider: "api.example.test", probability: 0 }),
    ]);
    for (let i = 0; i < 10; i += 1) {
      expect(
        never.evaluate({
          slotIndex: 0,
          kind: "http.fetch",
          provider: "api.example.test",
          request: dummyRecorded.request,
          recorded: dummyRecorded,
        })
      ).toBeNull();
    }
    expect(never.getHistory()).toEqual([]);

    const always = new FaultEngine([
      rateLimitFault({ provider: "api.example.test", probability: 1 }),
    ]);
    for (let i = 0; i < 5; i += 1) {
      expect(
        always.evaluate({
          slotIndex: 0,
          kind: "http.fetch",
          provider: "api.example.test",
          request: dummyRecorded.request,
          recorded: dummyRecorded,
        })
      ).not.toBeNull();
    }
    expect(always.getHistory()).toHaveLength(5);

    const runWithSeed = (seed: number) => {
      const eng = new FaultEngine(
        [rateLimitFault({ provider: "api.example.test", probability: 0.5 }, { id: "prob-50" })],
        seed
      );
      return Array.from({ length: 20 }, () =>
        eng.evaluate({
          slotIndex: 0,
          kind: "http.fetch",
          provider: "api.example.test",
          request: dummyRecorded.request,
          recorded: dummyRecorded,
        }) !== null
      );
    };
    const first = runWithSeed(1337);
    expect(runWithSeed(1337)).toEqual(first);
    expect(first.some(Boolean)).toBe(true);
    expect(first.some((v) => !v)).toBe(true);
  });

  it("applies first matching rule in array order and never fires in record mode or auto missing cassette", async () => {
    const dir = makeTempDir();
    const recPath = join(dir, "rec.evalvcr.json");
    let liveCalls = 0;
    await withVCR(
      {
        name: "rec",
        cassettePath: recPath,
        mode: "record",
        faults: [timeoutFault({ provider: "api.example.test" })],
      },
      async (vcr) => {
        const res = await vcr.interact({
          kind: "http.fetch",
          provider: "api.example.test",
          request: { method: "GET", target: "https://api.example.test/v1/items" },
          execute: () => {
            liveCalls += 1;
            return { response: { status: 200, body: { ok: true } } };
          },
        });
        expect(res.response.status).toBe(200);
        expect(vcr.getFaultHistory()).toEqual([]);
      }
    );
    expect(liveCalls).toBe(1);

    const autoMissingPath = join(dir, "auto-new.evalvcr.json");
    await withVCR(
      {
        name: "auto-new",
        cassettePath: autoMissingPath,
        mode: "auto",
        faults: [rateLimitFault({ provider: "api.example.test" })],
      },
      async (vcr) => {
        const res = await vcr.interact({
          kind: "http.fetch",
          provider: "api.example.test",
          request: { method: "GET", target: "https://api.example.test/v1/items" },
          execute: () => ({ response: { status: 200, body: { fresh: true } } }),
        });
        expect(res.response.status).toBe(200);
        expect(vcr.getFaultHistory()).toEqual([]);
      }
    );

    // First matching rule wins
    const beforeBytes = readFileSync(recPath);
    await withVCR(
      {
        name: "order",
        cassettePath: recPath,
        mode: "strict",
        faults: [
          rateLimitFault({ provider: "api.example.test" }, { id: "first-rule" }),
          serviceUnavailableFault({ provider: "api.example.test" }, { id: "second-rule" }),
        ],
      },
      async (vcr) => {
        const faulted = await vcr.interact({
          kind: "http.fetch",
          provider: "api.example.test",
          request: { method: "GET", target: "https://api.example.test/v1/items" },
          execute: () => {
            throw new Error("no live");
          },
        });
        expect(faulted.response.status).toBe(429);
        const recovered = await vcr.interact({
          kind: "http.fetch",
          provider: "api.example.test",
          request: { method: "GET", target: "https://api.example.test/v1/items" },
          execute: () => {
            throw new Error("no live");
          },
        });
        expect(recovered.response.status).toBe(503);
        const ok = await vcr.interact({
          kind: "http.fetch",
          provider: "api.example.test",
          request: { method: "GET", target: "https://api.example.test/v1/items" },
          execute: () => {
            throw new Error("no live");
          },
        });
        expect(ok.response.status).toBe(200);
        expect(vcr.getFaultHistory().map((e) => e.ruleId)).toEqual([
          "first-rule",
          "second-rule",
        ]);
      }
    );
    expect(readFileSync(recPath).equals(beforeBytes)).toBe(true);
  });

  it("supports strict retry recovery, auto-existing replay, consumeInteraction=true, and cassette immutability", async () => {
    const dir = makeTempDir();
    const cassettePath = join(dir, "retry.evalvcr.json");
    await recordSampleCassette(cassettePath);
    const originalBytes = readFileSync(cassettePath);

    await withVCR(
      {
        name: "retry-auto",
        cassettePath,
        mode: "auto",
        faults: [
          rateLimitFault(
            { seq: 0, httpMethod: "get", targetIncludes: "/v1/items", occurrence: [1, 2] },
            { id: "rl-twice" }
          ),
        ],
      },
      async (vcr) => {
        const fetchFn = createVCRFetch(vcr);
        const r1 = await fetchFn("https://api.example.test/v1/items");
        expect(r1.status).toBe(429);
        expect(r1.headers.get("retry-after")).toBe("1");
        const r2 = await fetchFn("https://api.example.test/v1/items");
        expect(r2.status).toBe(429);
        const r3 = await fetchFn("https://api.example.test/v1/items");
        expect(r3.status).toBe(200);
        expect(await r3.json()).toEqual({ items: ["a", "b"] });

        const history = vcr.getFaultHistory();
        expect(history).toHaveLength(2);
        expect(history[0]).toEqual({
          attempt: 0,
          ruleId: "rl-twice",
          faultType: "http_status",
          kind: "http.fetch",
          provider: "api.example.test",
          target: "https://api.example.test/v1/items",
          consumedInteraction: false,
        });
        // Defensive clone check
        history[0]!.ruleId = "mutated";
        expect(vcr.getFaultHistory()[0]!.ruleId).toBe("rl-twice");
      }
    );

    // consumeInteraction: true consumes the slot and satisfies strict verifyComplete()
    await withVCR(
      {
        name: "consume-true",
        cassettePath,
        mode: "strict",
        faults: [
          serviceUnavailableFault(
            { seq: 0 },
            { id: "drop-slot", consumeInteraction: true }
          ),
        ],
      },
      async (vcr) => {
        const fetchFn = createVCRFetch(vcr);
        const resp = await fetchFn("https://api.example.test/v1/items");
        expect(resp.status).toBe(503);
        expect(vcr.getFaultHistory()[0]?.consumedInteraction).toBe(true);
      }
    );

    expect(readFileSync(cassettePath).equals(originalBytes)).toBe(true);
  });

  it("scrubs secrets from fault rule IDs, messages, headers, bodies, and EvalVCRFaultError", async () => {
    const dir = makeTempDir();
    const cassettePath = join(dir, "scrub.evalvcr.json");
    await recordSampleCassette(cassettePath);
    const fakeSecret = ["sk-", "live_1234567890abcdef1234567890"].join("");

    await withVCR(
      {
        name: "scrub-faults",
        cassettePath,
        mode: "strict",
        faults: [
          rateLimitFault(
            { provider: "api.example.test" },
            {
              id: `rule-${fakeSecret}`,
              message: `Upstream failed with ${fakeSecret}`,
              headers: { authorization: `Bearer ${fakeSecret}`, "retry-after": "2" },
            }
          ),
        ],
      },
      async (vcr) => {
        const resp = await createVCRFetch(vcr)("https://api.example.test/v1/items");
        expect(resp.status).toBe(429);
        expect(resp.headers.get("authorization")).toBe(REDACTED_SECRET);
        expect(resp.headers.get("retry-after")).toBe("2");
        const bodyText = await resp.text();
        expect(bodyText).not.toContain(fakeSecret);
        expect(bodyText).toContain(REDACTED_SECRET);
        expect(vcr.getFaultHistory()[0]?.ruleId).not.toContain(fakeSecret);
        // Recovery
        const ok = await createVCRFetch(vcr)("https://api.example.test/v1/items");
        expect(ok.status).toBe(200);
      }
    );

    await withVCR(
      {
        name: "scrub-timeout",
        cassettePath,
        mode: "strict",
        faults: [
          timeoutFault(
            { provider: "api.example.test" },
            { id: `t-${fakeSecret}`, message: `Timed out with ${fakeSecret}`, delayMs: 1 }
          ),
        ],
      },
      async (vcr) => {
        let caught: unknown;
        try {
          await createVCRFetch(vcr)("https://api.example.test/v1/items");
        } catch (err) {
          caught = err;
        }
        expect(caught).toBeInstanceOf(EvalVCRFaultError);
        const ferr = caught as EvalVCRFaultError;
        expect(ferr.name).toBe("TimeoutError");
        expect(ferr.faultType).toBe("timeout");
        expect(ferr.message).not.toContain(fakeSecret);
        expect(ferr.faultId).not.toContain(fakeSecret);
        // Recovery after timeout
        const ok = await createVCRFetch(vcr)("https://api.example.test/v1/items");
        expect(ok.status).toBe(200);
      }
    );
  });

  it("delivers raw malformed_json bytes through createVCRFetch so JSON parsing fails", async () => {
    const dir = makeTempDir();
    const cassettePath = join(dir, "malformed.evalvcr.json");
    await recordSampleCassette(cassettePath);

    await withVCR(
      {
        name: "malformed",
        cassettePath,
        mode: "strict",
        faults: [malformedJsonFault({ seq: 0 }, { id: "bad-json" })],
      },
      async (vcr) => {
        const fetchFn = createVCRFetch(vcr);
        const bad = await fetchFn("https://api.example.test/v1/items");
        expect(bad.headers.get("content-type")).toBe("application/json");
        await expect(bad.json()).rejects.toThrow(SyntaxError);
        const ok = await fetchFn("https://api.example.test/v1/items");
        expect(await ok.json()).toEqual({ items: ["a", "b"] });
      }
    );
  });

  it("truncates streams across OpenAI, Anthropic, Claude Agent, AI SDK, Gemini, and fetch (keepChunks=0, mid, >=len)", async () => {
    const dir = makeTempDir();

    // OpenAI streaming
    const openaiPath = join(dir, "openai.evalvcr.json");
    await withVCR({ name: "openai", cassettePath: openaiPath, mode: "record" }, async (vcr) => {
      const client = wrapOpenAI(
        {
          chat: {
            completions: {
              create: async () =>
                (async function* () {
                  yield { choices: [{ delta: { content: "one" } }] };
                  yield { choices: [{ delta: { content: "two" } }] };
                  yield { choices: [{ delta: { content: "three" } }] };
                })(),
            },
          },
        },
        vcr
      );
      const stream = (await client.chat!.completions.create({
        model: "gpt-4o-mini",
        stream: true,
        messages: [{ role: "user", content: "count" }],
      })) as AsyncIterable<unknown>;
      for await (const _ of stream) {
        // consume
      }
    });

    for (const keepChunks of [0, 1, 5]) {
      await withVCR(
        {
          name: `openai-k${keepChunks}`,
          cassettePath: openaiPath,
          mode: "strict",
          faults: [truncatedStreamFault({ provider: "openai" }, keepChunks)],
        },
        async (vcr) => {
          const client = wrapOpenAI(
            {
              chat: {
                completions: {
                  create: async () => {
                    throw new Error("no live");
                  },
                },
              },
            },
            vcr
          );
          const got: unknown[] = [];
          await expect(
            (async () => {
              const stream = (await client.chat!.completions.create({
                model: "gpt-4o-mini",
                stream: true,
                messages: [{ role: "user", content: "count" }],
              })) as AsyncIterable<unknown>;
              for await (const ch of stream) {
                got.push(ch);
              }
            })()
          ).rejects.toBeInstanceOf(EvalVCRFaultError);
          expect(got).toHaveLength(Math.min(keepChunks, 3));

          // Retry succeeds completely
          const okChunks: unknown[] = [];
          const okStream = (await client.chat!.completions.create({
            model: "gpt-4o-mini",
            stream: true,
            messages: [{ role: "user", content: "count" }],
          })) as AsyncIterable<unknown>;
          for await (const ch of okStream) {
            okChunks.push(ch);
          }
          expect(okChunks).toHaveLength(3);
        }
      );
    }

    // OpenAI http_status fault raises EvalVCRFaultError
    await withVCR(
      {
        name: "openai-429",
        cassettePath: openaiPath,
        mode: "strict",
        faults: [rateLimitFault({ provider: "openai" })],
      },
      async (vcr) => {
        const client = wrapOpenAI(
          {
            chat: {
              completions: {
                create: async () => {
                  throw new Error("no live");
                },
              },
            },
          },
          vcr
        );
        await expect(
          client.chat!.completions.create({
            model: "gpt-4o-mini",
            stream: true,
            messages: [{ role: "user", content: "count" }],
          })
        ).rejects.toMatchObject({ name: "EvalVCRFaultError", status: 429 });
        const okChunks: unknown[] = [];
        for await (const ch of (await client.chat!.completions.create({
          model: "gpt-4o-mini",
          stream: true,
          messages: [{ role: "user", content: "count" }],
        })) as AsyncIterable<unknown>) {
          okChunks.push(ch);
        }
        expect(okChunks).toHaveLength(3);
      }
    );

    // Anthropic messages.stream + Claude Agent query
    const anthropicPath = join(dir, "anthropic.evalvcr.json");
    await withVCR({ name: "ant", cassettePath: anthropicPath, mode: "record" }, async (vcr) => {
      const client = wrapAnthropic(
        {
          messages: {
            create: async () => ({ content: [{ type: "text", text: "unused" }] }),
            stream: () =>
              (async function* () {
                yield { type: "content_block_delta", delta: { text: "a" } };
                yield { type: "content_block_delta", delta: { text: "b" } };
              })(),
          },
        },
        vcr
      );
      for await (const _ of client.messages.stream!({ model: "claude" }) as AsyncIterable<unknown>) {
        // consume
      }
    });
    await withVCR(
      {
        name: "ant-replay",
        cassettePath: anthropicPath,
        mode: "strict",
        faults: [truncatedStreamFault({ provider: "anthropic" }, 1)],
      },
      async (vcr) => {
        const client = wrapAnthropic(
          {
            messages: {
              create: async () => {
                throw new Error("no live");
              },
              stream: () => {
                throw new Error("no live");
              },
            },
          },
          vcr
        );
        const got: unknown[] = [];
        await expect(
          (async () => {
            for await (const ch of client.messages.stream!({
              model: "claude",
            }) as AsyncIterable<unknown>) {
              got.push(ch);
            }
          })()
        ).rejects.toBeInstanceOf(EvalVCRFaultError);
        expect(got).toHaveLength(1);
        const recovered: unknown[] = [];
        for await (const ch of client.messages.stream!({
          model: "claude",
        }) as AsyncIterable<unknown>) {
          recovered.push(ch);
        }
        expect(recovered).toHaveLength(2);
      }
    );

    const agentPath = join(dir, "agent.evalvcr.json");
    await withVCR({ name: "agent", cassettePath: agentPath, mode: "record" }, async (vcr) => {
      const runner = wrapClaudeAgent(
        {
          async *query() {
            yield { type: "text", text: "step1" };
            yield { type: "text", text: "step2" };
          },
        },
        vcr
      );
      for await (const _ of runner.query({ prompt: "go" })) {
        // consume
      }
    });
    await withVCR(
      {
        name: "agent-replay",
        cassettePath: agentPath,
        mode: "strict",
        faults: [truncatedStreamFault({ kind: "agent.turn" }, 1)],
      },
      async (vcr) => {
        const runner = wrapClaudeAgent(
          {
            async *query() {
              throw new Error("no live");
            },
          },
          vcr
        );
        const got: unknown[] = [];
        await expect(
          (async () => {
            for await (const ev of runner.query({ prompt: "go" })) {
              got.push(ev);
            }
          })()
        ).rejects.toBeInstanceOf(EvalVCRFaultError);
        expect(got).toHaveLength(1);
        const ok: unknown[] = [];
        for await (const ev of runner.query({ prompt: "go" })) {
          ok.push(ev);
        }
        expect(ok).toHaveLength(2);
      }
    );

    // AI SDK doStream (ReadableStream pull-based truncation delivers kept chunks before erroring)
    const aiPath = join(dir, "ai.evalvcr.json");
    await withVCR({ name: "ai", cassettePath: aiPath, mode: "record" }, async (vcr) => {
      const model = wrapAISDKModel(
        {
          provider: "vercel-ai",
          modelId: "test-model",
          doGenerate: async () => ({ text: "hi" }),
          doStream: async () => ({
            stream: new ReadableStream({
              start(controller) {
                controller.enqueue({ type: "text-delta", textDelta: "x" });
                controller.enqueue({ type: "text-delta", textDelta: "y" });
                controller.close();
              },
            }),
          }),
        },
        vcr
      );
      const res = await model.doStream!({ prompt: "hi" });
      const reader = res.stream.getReader();
      while (!(await reader.read()).done) {
        // consume
      }
    });
    await withVCR(
      {
        name: "ai-replay",
        cassettePath: aiPath,
        mode: "strict",
        faults: [truncatedStreamFault({ provider: "vercel-ai" }, 1)],
      },
      async (vcr) => {
        const model = wrapAISDKModel(
          {
            provider: "vercel-ai",
            modelId: "test-model",
            doGenerate: async () => {
              throw new Error("no live");
            },
            doStream: async () => {
              throw new Error("no live");
            },
          },
          vcr
        );
        const res = await model.doStream!({ prompt: "hi" });
        const reader = res.stream.getReader();
        const first = await reader.read();
        expect(first.done).toBe(false);
        expect(first.value).toEqual({ type: "text-delta", textDelta: "x" });
        await expect(reader.read()).rejects.toBeInstanceOf(EvalVCRFaultError);

        const okRes = await model.doStream!({ prompt: "hi" });
        const okReader = okRes.stream.getReader();
        const okChunks: unknown[] = [];
        while (true) {
          const item = await okReader.read();
          if (item.done) break;
          okChunks.push(item.value);
        }
        expect(okChunks).toHaveLength(2);
      }
    );

    // Gemini generateContentStream
    const gemPath = join(dir, "gemini.evalvcr.json");
    await withVCR({ name: "gem", cassettePath: gemPath, mode: "record" }, async (vcr) => {
      const client = wrapGoogleGenAI(
        {
          models: {
            generateContent: async () => ({ text: "unused" }),
            generateContentStream: async () =>
              (async function* () {
                yield { text: "g1" };
                yield { text: "g2" };
              })(),
          },
        },
        vcr
      );
      for await (const _ of await client.models.generateContentStream!({ model: "gemini-2.5-flash" })) {
        // consume
      }
    });
    await withVCR(
      {
        name: "gem-replay",
        cassettePath: gemPath,
        mode: "strict",
        faults: [truncatedStreamFault({ provider: "google" }, 1)],
      },
      async (vcr) => {
        const client = wrapGoogleGenAI(
          {
            models: {
              generateContent: async () => {
                throw new Error("no live");
              },
              generateContentStream: async () => {
                throw new Error("no live");
              },
            },
          },
          vcr
        );
        const got: unknown[] = [];
        await expect(
          (async () => {
            for await (const ch of await client.models.generateContentStream!({
              model: "gemini-2.5-flash",
            })) {
              got.push(ch);
            }
          })()
        ).rejects.toBeInstanceOf(EvalVCRFaultError);
        expect(got).toHaveLength(1);
        const ok: unknown[] = [];
        for await (const ch of await client.models.generateContentStream!({
          model: "gemini-2.5-flash",
        })) {
          ok.push(ch);
        }
        expect(ok).toHaveLength(2);
      }
    );

    // Fetch SSE truncated_stream
    const ssePath = join(dir, "sse.evalvcr.json");
    await withVCR({ name: "sse", cassettePath: ssePath, mode: "record" }, async (vcr) => {
      await vcr.interact({
        kind: "http.fetch",
        provider: "sse.example.test",
        request: { method: "GET", target: "https://sse.example.test/stream" },
        execute: () => ({
          response: {
            status: 200,
            headers: { "content-type": "text/event-stream" },
            body: "data: 1\n\ndata: 2\n\n",
            sdk: { chunks: ["data: 1\n\n", "data: 2\n\n"] },
          },
        }),
      });
    });
    await withVCR(
      {
        name: "sse-replay",
        cassettePath: ssePath,
        mode: "strict",
        faults: [truncatedStreamFault({ kind: "http.fetch" }, 1)],
      },
      async (vcr) => {
        const resp = await createVCRFetch(vcr)("https://sse.example.test/stream");
        const reader = resp.body!.getReader();
        const first = await reader.read();
        expect(new TextDecoder().decode(first.value)).toBe("data: 1\n\n");
        await expect(reader.read()).rejects.toBeInstanceOf(EvalVCRFaultError);

        const okResp = await createVCRFetch(vcr)("https://sse.example.test/stream");
        expect(await okResp.text()).toBe("data: 1\n\ndata: 2\n\n");
      }
    );
  });

  it("injects MCP JSON-RPC error responses across client, server proxy, stdio, and streamable HTTP", async () => {
    const dir = makeTempDir();
    const cassettePath = join(dir, "mcp.evalvcr.json");
    await withVCR({ name: "mcp", cassettePath, mode: "record" }, async (vcr) => {
      const client = wrapMCPClient(
        {
          callTool: async () => ({ content: [{ type: "text", text: "ok" }] }),
        },
        vcr,
        { provider: "tools-mcp", target: "stdio://tools-mcp", transport: "stdio" }
      );
      await client.callTool!({ name: "search", arguments: { q: "hi" } });
    });

    await withVCR(
      {
        name: "mcp-client-fault",
        cassettePath,
        mode: "strict",
        faults: [
          mcpToolErrorFault(
            { mcpMethod: "tools/call", mcpToolName: "search" },
            "Tool temporarily offline",
            { code: -32001, data: { retryable: true } }
          ),
        ],
      },
      async (vcr) => {
        const client = wrapMCPClient(
          {
            callTool: async () => {
              throw new Error("no live");
            },
          },
          vcr,
          { provider: "tools-mcp", target: "stdio://tools-mcp", transport: "stdio" }
        );
        await expect(
          client.callTool!({ name: "search", arguments: { q: "hi" } })
        ).rejects.toMatchObject({
          name: "EvalVCRFaultError",
          faultType: "mcp_error",
          code: -32001,
          message: "Tool temporarily offline",
          data: { retryable: true },
        });
        const ok = await client.callTool!({ name: "search", arguments: { q: "hi" } });
        expect(ok).toEqual({ content: [{ type: "text", text: "ok" }] });
      }
    );

    await withVCR(
      {
        name: "mcp-proxy-fault",
        cassettePath,
        mode: "strict",
        faults: [mcpToolErrorFault({ mcpToolName: "search" }, "proxy fail", { code: -32002 })],
      },
      async (vcr) => {
        const proxy = createMCPServerProxy({
          vcr,
          provider: "tools-mcp",
          target: "stdio://tools-mcp",
          transport: "stdio",
          forward: async () => {
            throw new Error("no live");
          },
        });
        const errResp = await proxy.handleRequest({
          jsonrpc: "2.0",
          id: 77,
          method: "tools/call",
          params: { name: "search", arguments: { q: "hi" } },
        });
        expect(errResp).toEqual({
          jsonrpc: "2.0",
          id: 77,
          error: { code: -32002, message: "proxy fail" },
        });
        const okResp = await proxy.handleRequest({
          jsonrpc: "2.0",
          id: 78,
          method: "tools/call",
          params: { name: "search", arguments: { q: "hi" } },
        });
        expect(okResp.result).toEqual({ content: [{ type: "text", text: "ok" }] });
      }
    );

    await withVCR(
      {
        name: "mcp-stdio-fault",
        cassettePath,
        mode: "strict",
        faults: [mcpToolErrorFault({ mcpToolName: "search" }, "stdio fail")],
      },
      async (vcr) => {
        const stdio = createStdioJSONRPCHandler({
          vcr,
          provider: "tools-mcp",
          target: "stdio://tools-mcp",
        });
        const line = await stdio.handleLine(
          JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            method: "tools/call",
            params: { name: "search", arguments: { q: "hi" } },
          })
        );
        expect(JSON.parse(line!).error.message).toBe("stdio fail");
        const okLine = await stdio.handleLine(
          JSON.stringify({
            jsonrpc: "2.0",
            id: 2,
            method: "tools/call",
            params: { name: "search", arguments: { q: "hi" } },
          })
        );
        expect(JSON.parse(okLine!).result).toEqual({ content: [{ type: "text", text: "ok" }] });
      }
    );

    const httpCassette = join(dir, "mcp-http.evalvcr.json");
    await withVCR({ name: "mcp-http", cassettePath: httpCassette, mode: "record" }, async (vcr) => {
      const handler = createStreamableHTTPHandler({
        vcr,
        provider: "http-mcp",
        target: "http://localhost/mcp",
        forward: async (req) => ({ jsonrpc: "2.0", id: req.id ?? null, result: { ok: true } }),
      });
      await handler(
        new Request("http://localhost/mcp", {
          method: "POST",
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            method: "tools/call",
            params: { name: "ping" },
          }),
        })
      );
    });
    await withVCR(
      {
        name: "mcp-http-fault",
        cassettePath: httpCassette,
        mode: "strict",
        faults: [mcpToolErrorFault({ kind: "mcp.http", mcpToolName: "ping" }, "http mcp fail")],
      },
      async (vcr) => {
        const handler = createStreamableHTTPHandler({
          vcr,
          provider: "http-mcp",
          target: "http://localhost/mcp",
        });
        const r1 = await handler(
          new Request("http://localhost/mcp", {
            method: "POST",
            body: JSON.stringify({
              jsonrpc: "2.0",
              id: 1,
              method: "tools/call",
              params: { name: "ping" },
            }),
          })
        );
        expect((await r1.json()).error.message).toBe("http mcp fail");
        const r2 = await handler(
          new Request("http://localhost/mcp", {
            method: "POST",
            body: JSON.stringify({
              jsonrpc: "2.0",
              id: 2,
              method: "tools/call",
              params: { name: "ping" },
            }),
          })
        );
        expect((await r2.json()).result).toEqual({ ok: true });
      }
    );
  });

  it("emits trace span fault attributes in defineEval for both synthetic and thrown faults", async () => {
    const dir = makeTempDir();
    const cassettePath = join(dir, "trace-suite--case-1.evalvcr.json");
    await recordSampleCassette(cassettePath);

    defineEval("trace-suite", {
      cassetteDir: dir,
      faults: [
        rateLimitFault({ seq: 0, occurrence: 1 }, { id: "rl-trace" }),
        timeoutFault({ seq: 0, occurrence: 1 }, { id: "to-trace" }),
      ],
      data: [{ name: "case-1", input: "go" }],
      task: async (_inp, ctx) => {
        const fetchFn = createVCRFetch(ctx.vcr);
        const first = await fetchFn("https://api.example.test/v1/items");
        expect(first.status).toBe(429);
        try {
          await fetchFn("https://api.example.test/v1/items");
        } catch (err) {
          expect(err).toBeInstanceOf(EvalVCRFaultError);
        }
        const ok = await fetchFn("https://api.example.test/v1/items");
        return await ok.json();
      },
    });

    const report = await runEvals({ mode: "strict", cassetteDir: dir, noPersist: true });
    expect(report.status).toBe("passed");
    const traces = report.suites[0]!.cases[0]!.trials[0]!.traces;
    expect(traces).toHaveLength(3);
    expect(traces[0]!.status).toBe("error");
    expect(traces[0]!.attributes).toMatchObject({
      "evalvcr.fault.injected": true,
      "evalvcr.fault.type": "http_status",
      "evalvcr.fault.id": "rl-trace",
    });
    expect(traces[1]!.status).toBe("error");
    expect(traces[1]!.attributes).toMatchObject({
      "evalvcr.fault.injected": true,
      "evalvcr.fault.type": "timeout",
      "evalvcr.fault.id": "to-trace",
    });
    expect(traces[2]!.status).toBe("ok");
  });

  it("enforces safe-integer seed bounds, delayMs cap, RFC header validation, and strict rule/action keys", () => {
    // Safe integer bounds match Python 1:1
    for (const validSeed of [0, -1, -2147483648, 0xffffffff, 2 ** 32, Number.MIN_SAFE_INTEGER, Number.MAX_SAFE_INTEGER]) {
      const v = createSeededRng(validSeed)();
      expect(v).toBeGreaterThanOrEqual(0);
      expect(v).toBeLessThan(1);
    }
    for (const badSeed of [2 ** 53, -(2 ** 53), 1e22, 1e25, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      expect(() => createSeededRng(badSeed)).toThrow(/safe integer/i);
    }

    // delayMs cap
    expect(MAX_FAULT_DELAY_MS).toBe(60_000);
    expect(() =>
      validateFaultRules([timeoutFault({ provider: "x" }, { delayMs: MAX_FAULT_DELAY_MS })])
    ).not.toThrow();
    for (const hugeDelay of [MAX_FAULT_DELAY_MS + 1, 2147483648, 1e300]) {
      expect(() =>
        validateFaultRules([timeoutFault({ provider: "x" }, { delayMs: hugeDelay })])
      ).toThrow(/delayMs/i);
    }

    // Strict HTTP header names, CRLF/control/non-Latin-1 values, and factory proto/type checks
    expect(() =>
      validateFaultRules([
        rateLimitFault({ provider: "x" }, { headers: { "X-Custom": "ok\tval" } }),
      ])
    ).not.toThrow();
    for (const badHeaders of [
      { "x-evil\r\nSet-Cookie": "a=1" },
      { "bad header": "val" },
      { "": "val" },
      { "x-ok": "val\r\nSet-Cookie: admin=1" },
      { "x-ok": "val\0null" },
      { "x-ok": "emoji-\u2603" },
    ]) {
      expect(() =>
        validateFaultRules([
          { match: { provider: "x" }, action: { type: "http_status", status: 500, headers: badHeaders } },
        ])
      ).toThrow(/Invalid http_status fault/i);
    }
    expect(() =>
      rateLimitFault({ provider: "x" }, { headers: JSON.parse('{"__proto__":"evil"}') })
    ).toThrow(/forbidden header key/i);
    expect(() =>
      rateLimitFault({ provider: "x" }, { headers: "bad" as unknown as Record<string, string> })
    ).toThrow(/headers must be a plain object/i);
    expect(() =>
      rateLimitFault({ provider: "x" }, { retryAfter: "1\r\nX-Injected: 1" })
    ).toThrow(/disallowed control/i);

    // Forbidden __proto__ and unknown typo keys on rules and actions
    const badSchemaRules: unknown[] = [
      JSON.parse('{"match":{"provider":"x"},"action":{"type":"timeout"},"__proto__":{"p":1}}'),
      JSON.parse('{"match":{"provider":"x"},"action":{"type":"timeout","__proto__":{"p":1}}}'),
      { match: { provider: "x" }, action: { type: "timeout", delay_ms: 50 } },
      { match: { provider: "x" }, action: { type: "truncated_stream", keepChunks: 1, error_message: "x" } },
      { match: { provider: "x" }, action: { type: "timeout" }, consume_interaction: true },
    ];
    for (const rule of badSchemaRules) {
      expect(() => validateFaultRules([rule as FaultRule])).toThrow(/Invalid/i);
    }

    // defineEval eagerly validates faultSeed
    expect(() =>
      defineEval("bad-seed", {
        faultSeed: Number.NaN,
        data: [{ input: "a" }],
        task: async () => "ok",
      })
    ).toThrow(/seed/i);
  });

  it("handles non-streaming SDK truncated_stream, fetch null-body/1xx/empty-array/cancel, MCP error proxy, deep-clone isolation, and concurrent traces", async () => {
    const dir = makeTempDir();

    // Non-streaming OpenAI & Anthropic must throw EvalVCRFaultError on truncated_stream (never return AsyncGenerator)
    const oaiPath = join(dir, "oai-nonstream.evalvcr.json");
    await withVCR({ name: "oai-ns", cassettePath: oaiPath, mode: "record" }, async (vcr) => {
      const client = wrapOpenAI(
        {
          chat: { completions: { create: async () => ({ choices: [{ message: { content: "ok" } }] }) } },
          responses: { create: async () => ({ output_text: "ok-resp" }) },
        },
        vcr
      );
      await client.chat!.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: "hi" }] });
      await client.responses!.create({ model: "gpt-4o", input: "hi" });
    });
    await withVCR(
      {
        name: "oai-ns-replay",
        cassettePath: oaiPath,
        mode: "strict",
        faults: [
          truncatedStreamFault({ seq: 0 }, 1),
          truncatedStreamFault({ seq: 1 }, 1),
        ],
      },
      async (vcr) => {
        const client = wrapOpenAI(
          {
            chat: { completions: { create: async () => { throw new Error("no live"); } } },
            responses: { create: async () => { throw new Error("no live"); } },
          },
          vcr
        );
        await expect(
          client.chat!.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: "hi" }] })
        ).rejects.toBeInstanceOf(EvalVCRFaultError);
        const okChat = (await client.chat!.completions.create({
          model: "gpt-4o",
          messages: [{ role: "user", content: "hi" }],
        })) as { choices: Array<{ message: { content: string } }> };
        expect(okChat.choices[0]?.message.content).toBe("ok");

        await expect(
          client.responses!.create({ model: "gpt-4o", input: "hi" })
        ).rejects.toBeInstanceOf(EvalVCRFaultError);
        const okResp = (await client.responses!.create({ model: "gpt-4o", input: "hi" })) as { output_text: string };
        expect(okResp.output_text).toBe("ok-resp");
      }
    );

    const antPath = join(dir, "ant-nonstream.evalvcr.json");
    await withVCR({ name: "ant-ns", cassettePath: antPath, mode: "record" }, async (vcr) => {
      const client = wrapAnthropic(
        { messages: { create: async () => ({ content: [{ type: "text", text: "ok" }] }) } },
        vcr
      );
      await client.messages.create({ model: "claude", messages: [{ role: "user", content: "hi" }] });
    });
    await withVCR(
      {
        name: "ant-ns-replay",
        cassettePath: antPath,
        mode: "strict",
        faults: [truncatedStreamFault({ provider: "anthropic" }, 1)],
      },
      async (vcr) => {
        const client = wrapAnthropic(
          { messages: { create: async () => { throw new Error("no live"); } } },
          vcr
        );
        await expect(
          client.messages.create({ model: "claude", messages: [{ role: "user", content: "hi" }] })
        ).rejects.toBeInstanceOf(EvalVCRFaultError);
        const ok = (await client.messages.create({
          model: "claude",
          messages: [{ role: "user", content: "hi" }],
        })) as { content: Array<{ text: string }> };
        expect(ok.content[0]?.text).toBe("ok");
      }
    );

    // Fetch null-body 204 + truncated_stream and 1xx http_status raise EvalVCRFaultError (not Undici TypeError/RangeError)
    const f204Path = join(dir, "f204.evalvcr.json");
    await withVCR({ name: "f204", cassettePath: f204Path, mode: "record" }, async (vcr) => {
      await vcr.interact({
        kind: "http.fetch",
        provider: "ex.test",
        request: { method: "DELETE", target: "https://ex.test/item" },
        execute: () => ({ response: { status: 204 } }),
      });
    });
    await withVCR(
      {
        name: "f204-faults",
        cassettePath: f204Path,
        mode: "strict",
        faults: [
          truncatedStreamFault({ seq: 0, occurrence: 1 }, 0),
          { match: { seq: 0, occurrence: 1 }, action: { type: "http_status", status: 101 } },
        ],
      },
      async (vcr) => {
        const fetchFn = createVCRFetch(vcr);
        await expect(fetchFn("https://ex.test/item", { method: "DELETE" })).rejects.toMatchObject({
          name: "EvalVCRFaultError",
          faultType: "truncated_stream",
        });
        await expect(fetchFn("https://ex.test/item", { method: "DELETE" })).rejects.toMatchObject({
          name: "EvalVCRFaultError",
          faultType: "http_status",
          status: 101,
        });
        const ok = await fetchFn("https://ex.test/item", { method: "DELETE" });
        expect(ok.status).toBe(204);
      }
    );

    // Fetch empty chunked array body: [] yields 0 chunks (no bogus "[]"), and reader.cancel() cleans up cleanly
    const fArrPath = join(dir, "farr.evalvcr.json");
    await withVCR({ name: "farr", cassettePath: fArrPath, mode: "record" }, async (vcr) => {
      await vcr.interact({
        kind: "http.fetch",
        provider: "ex.test",
        request: { method: "GET", target: "https://ex.test/arr" },
        execute: () => ({
          response: {
            status: 200,
            headers: { "content-type": "application/json" },
            body: [],
            sdk: { chunks: [] },
          },
        }),
      });
    });
    await withVCR(
      {
        name: "farr-replay",
        cassettePath: fArrPath,
        mode: "strict",
        faults: [truncatedStreamFault({ seq: 0 }, 1)],
      },
      async (vcr) => {
        const fetchFn = createVCRFetch(vcr);
        const resp = await fetchFn("https://ex.test/arr");
        const reader = resp.body!.getReader();
        const got: string[] = [];
        await expect(
          (async () => {
            while (true) {
              const item = await reader.read();
              if (item.done) break;
              got.push(new TextDecoder().decode(item.value));
            }
          })()
        ).rejects.toBeInstanceOf(EvalVCRFaultError);
        expect(got).toEqual([]);
        const ok = await fetchFn("https://ex.test/arr");
        expect(await ok.json()).toEqual([]);
      }
    );

    // Stream cancellation on truncated fetch stream releases cleanly without unhandled errors
    const cancelPath = join(dir, "cancel.evalvcr.json");
    await recordSampleCassette(cancelPath);
    await withVCR(
      {
        name: "cancel-stream",
        cassettePath: cancelPath,
        mode: "strict",
        faults: [truncatedStreamFault({ seq: 0 }, 1)],
      },
      async (vcr) => {
        const fetchFn = createVCRFetch(vcr);
        const resp = await fetchFn("https://api.example.test/v1/items");
        const reader = resp.body!.getReader();
        const first = await reader.read();
        expect(first.done).toBe(false);
        await reader.cancel("abort early");
        const afterCancel = await reader.read();
        expect(afterCancel.done).toBe(true);
        const ok = await fetchFn("https://api.example.test/v1/items");
        expect(await ok.json()).toEqual({ items: ["a", "b"] });
      }
    );

    // createMCPServerProxy must NOT swallow truncated_stream when recorded response had mcp.error
    const mcpErrPath = join(dir, "mcperr.evalvcr.json");
    await withVCR({ name: "mcperr", cassettePath: mcpErrPath, mode: "record" }, async (vcr) => {
      const proxy = createMCPServerProxy({
        vcr,
        provider: "m",
        target: "stdio://m",
        forward: async (req) => ({
          jsonrpc: "2.0",
          id: req.id ?? null,
          error: { code: -32000, message: "recorded upstream err" },
        }),
      });
      await proxy.handleRequest({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "x" } });
    });
    await withVCR(
      {
        name: "mcperr-replay",
        cassettePath: mcpErrPath,
        mode: "strict",
        faults: [truncatedStreamFault({ seq: 0 }, 0)],
      },
      async (vcr) => {
        const proxy = createMCPServerProxy({
          vcr,
          provider: "m",
          target: "stdio://m",
          forward: async () => {
            throw new Error("no live");
          },
        });
        await expect(
          proxy.handleRequest({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "x" } })
        ).rejects.toMatchObject({ faultType: "truncated_stream" });
        const recorded = await proxy.handleRequest({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "x" },
        });
        expect(recorded.error?.message).toBe("recorded upstream err");
      }
    );

    // Deep-clone isolation: mutating syntheticInteraction must NOT corrupt recorded cassette in memory
    const mutPath = join(dir, "mut.evalvcr.json");
    await withVCR({ name: "mut", cassettePath: mutPath, mode: "record" }, async (vcr) => {
      await vcr.interact({
        kind: "http.fetch",
        provider: "m.test",
        request: { method: "POST", target: "https://m.test/s", body: { nested: "orig" } },
        execute: () => ({ response: { status: 200, sdk: { chunks: [{ t: "orig" }] } } }),
      });
    });
    await withVCR(
      {
        name: "mut-replay",
        cassettePath: mutPath,
        mode: "strict",
        faults: [truncatedStreamFault({ seq: 0 }, 1)],
      },
      async (vcr) => {
        const synth = await vcr.interact({
          kind: "http.fetch",
          provider: "m.test",
          request: { method: "POST", target: "https://m.test/s", body: { nested: "orig" } },
          execute: () => {
            throw new Error("no live");
          },
        });
        (synth.request.body as { nested: string }).nested = "CORRUPTED";
        (synth.response.sdk!.chunks![0] as { t: string }).t = "CORRUPTED";

        const retry = await vcr.interact({
          kind: "http.fetch",
          provider: "m.test",
          request: { method: "POST", target: "https://m.test/s", body: { nested: "orig" } },
          execute: () => {
            throw new Error("no live");
          },
        });
        expect((retry.request.body as { nested: string }).nested).toBe("orig");
        expect((retry.response.sdk!.chunks![0] as { t: string }).t).toBe("orig");
      }
    );

    // Concurrent Promise.all timeout + http_status trace span attribution (no swapped/duplicate fault IDs)
    const racePath = join(dir, "race-suite--case-1.evalvcr.json");
    await withVCR({ name: "race-suite--case-1", cassettePath: racePath, mode: "record" }, async (vcr) => {
      await vcr.interact({
        kind: "http.fetch",
        provider: "a.test",
        request: { method: "GET", target: "https://a.test/1" },
        execute: () => ({ response: { status: 200, body: { a: 1 } } }),
      });
      await vcr.interact({
        kind: "http.fetch",
        provider: "b.test",
        request: { method: "GET", target: "https://b.test/2" },
        execute: () => ({ response: { status: 200, body: { b: 2 } } }),
      });
    });
    clearRegisteredSuites();
    defineEval("race-suite", {
      cassetteDir: dir,
      faults: [
        timeoutFault({ provider: "a.test" }, { id: "timeout-A", delayMs: 20 }),
        rateLimitFault({ provider: "b.test" }, { id: "rl-B" }),
      ],
      data: [{ name: "case-1", input: "go" }],
      task: async (_inp, ctx) => {
        const fetchFn = createVCRFetch(ctx.vcr);
        await Promise.all([
          fetchFn("https://a.test/1").catch(() => "caught-a"),
          fetchFn("https://b.test/2"),
        ]);
        return "done";
      },
    });
    const raceReport = await runEvals({ mode: "replay", cassetteDir: dir, noPersist: true });
    expect(raceReport.status).toBe("passed");
    const faultIds = raceReport.suites[0]!.cases[0]!.trials[0]!.traces
      .map((s) => s.attributes?.["evalvcr.fault.id"])
      .sort();
    expect(faultIds).toEqual(["rl-B", "timeout-A"]);
  });
});
