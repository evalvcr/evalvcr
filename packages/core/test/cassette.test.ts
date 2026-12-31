// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/cassette.test.ts
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  diffValues,
  CassetteDriftError,
  CassetteMissError,
  VCREngine,
  withVCR,
} from "../src/cassette.js";
import { canonicalJson, computeFingerprint, validateCassetteV1 } from "../src/schemas.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-cassette-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("schemas & VCREngine", () => {
  it("computes deterministic JCS canonical JSON and fingerprints ignoring mcp.id and preserving falsy values", () => {
    expect(canonicalJson({ b: 1, a: -0, c: undefined, arr: [undefined, false, 0, ""] })).toBe(
      '{"a":0,"arr":[null,false,0,""],"b":1}'
    );

    const fp1 = computeFingerprint("mcp.stdio", "mcp", {
      target: "mcp://tools",
      mcp: { jsonrpc: "2.0", id: 1, method: "tools/call", params: { count: 0, ok: false, text: "" }, transport: "stdio" },
    });
    const fp2 = computeFingerprint("mcp.stdio", "mcp", {
      target: "mcp://tools",
      mcp: { jsonrpc: "2.0", id: 999, method: "tools/call", params: { text: "", ok: false, count: 0 }, transport: "stdio" },
    });
    expect(fp1).toBe(fp2);
  });

  it("supports auto mode (record first, replay next) and FIFO consumption", async () => {
    const dir = makeTempDir();
    let liveCalls = 0;

    await withVCR({ name: "fifo-case", cassetteDir: dir, mode: "auto" }, async (vcr) => {
      const r1 = await vcr.interact({
        kind: "http.fetch",
        provider: "api",
        request: { method: "POST", target: "https://api.test/step", body: { n: 1 } },
        execute: () => {
          liveCalls += 1;
          return { response: { status: 200, body: { reply: "first" } } };
        },
      });
      const r2 = await vcr.interact({
        kind: "http.fetch",
        provider: "api",
        request: { method: "POST", target: "https://api.test/step", body: { n: 1 } },
        execute: () => {
          liveCalls += 1;
          return { response: { status: 200, body: { reply: "second" } } };
        },
      });
      expect(r1.response.body).toEqual({ reply: "first" });
      expect(r2.response.body).toEqual({ reply: "second" });
    });

    expect(liveCalls).toBe(2);

    // Replay in auto mode should consume FIFO without calling execute()
    await withVCR({ name: "fifo-case", cassetteDir: dir, mode: "auto" }, async (vcr) => {
      const r1 = await vcr.interact({
        kind: "http.fetch",
        provider: "api",
        request: { method: "POST", target: "https://api.test/step", body: { n: 1 } },
        execute: () => {
          throw new Error("should not call live execute in replay");
        },
      });
      const r2 = await vcr.interact({
        kind: "http.fetch",
        provider: "api",
        request: { method: "POST", target: "https://api.test/step", body: { n: 1 } },
        execute: () => {
          throw new Error("should not call live execute in replay");
        },
      });
      expect(r1.response.body).toEqual({ reply: "first" });
      expect(r2.response.body).toEqual({ reply: "second" });

      await expect(
        vcr.interact({
          kind: "http.fetch",
          provider: "api",
          request: { method: "POST", target: "https://api.test/step", body: { n: 1 } },
          execute: () => ({ response: { status: 200 } }),
        })
      ).rejects.toBeInstanceOf(CassetteMissError);
    });
  });

  it("enforces strict mode sequence, structured drift diff, and verifyComplete()", async () => {
    const dir = makeTempDir();

    await withVCR({ name: "strict-case", cassetteDir: dir, mode: "record" }, async (vcr) => {
      await vcr.interact({
        kind: "llm.chat",
        provider: "openai",
        request: { method: "POST", target: "https://api.openai.com/v1/chat/completions", body: { prompt: "hi" } },
        execute: () => ({ response: { sdk: { text: "hello" } } }),
      });
      await vcr.interact({
        kind: "llm.chat",
        provider: "openai",
        request: { method: "POST", target: "https://api.openai.com/v1/chat/completions", body: { prompt: "bye" } },
        execute: () => ({ response: { sdk: { text: "goodbye" } } }),
      });
    });

    // Drift on body prompt mismatch
    const vcrDrift = new VCREngine({ name: "strict-case", cassetteDir: dir, mode: "strict" });
    await expect(
      vcrDrift.interact({
        kind: "llm.chat",
        provider: "openai",
        request: { method: "POST", target: "https://api.openai.com/v1/chat/completions", body: { prompt: "changed" } },
        execute: () => ({ response: {} }),
      })
    ).rejects.toBeInstanceOf(CassetteDriftError);

    // Unconsumed trailing interaction detected by verifyComplete()
    const vcrIncomplete = new VCREngine({ name: "strict-case", cassetteDir: dir, mode: "strict" });
    await vcrIncomplete.interact({
      kind: "llm.chat",
      provider: "openai",
      request: { method: "POST", target: "https://api.openai.com/v1/chat/completions", body: { prompt: "hi" } },
      execute: () => ({ response: {} }),
    });
    expect(() => vcrIncomplete.verifyComplete()).toThrow(CassetteDriftError);
  });
});


describe("canonical and cyclic regression", () => {
  it("sorts numeric and prototype keys and handles invalid dates", () => {
    const obj = JSON.parse('{"2":2,"10":10,"__proto__":3}');
    expect(canonicalJson(obj)).toBe('{"10":10,"2":2,"__proto__":3}');
    expect(canonicalJson(new Date(NaN))).toBe("null");
  });
  it("compares circular values safely and omits undefined object properties", () => {
    const left: Record<string, unknown> = { value: 1, ignored: undefined };
    const right: Record<string, unknown> = { value: 2 };
    left.self = left;
    right.self = right;
    expect(diffValues(left, right)).toEqual([{ path: "value", expected: 1, actual: 2 }]);
    expect(diffValues({ a: undefined, x: 1 }, { x: 2 })).toEqual([{ path: "x", expected: 1, actual: 2 }]);
    const cyclicExtra: Record<string, unknown> = { a: 1 };
    cyclicExtra.loop = cyclicExtra;
    const diffs = diffValues({ a: 1 }, cyclicExtra);
    expect(diffs).toEqual([{ path: "loop", expected: undefined, actual: "[CIRCULAR]" }]);
    expect(() => JSON.stringify(diffs)).not.toThrow();

    const aCycle: Record<string, unknown> = {};
    aCycle.self = aCycle;
    const bCycle: Record<string, unknown> = {};
    const cCycle: Record<string, unknown> = {};
    bCycle.self = cCycle;
    cCycle.self = bCycle;
    const nestedCycleDiffs = diffValues(aCycle, bCycle);
    expect(nestedCycleDiffs).toEqual([{ path: "self", expected: "[CIRCULAR]", actual: { self: "[CIRCULAR]" } }]);
    expect(() => JSON.stringify(nestedCycleDiffs)).not.toThrow();

    // Mixed-type acyclic diffs must report actual values, never "[CIRCULAR]"
    expect(diffValues([1, 2], { a: 1 })).toEqual([{ path: "<root>", expected: [1, 2], actual: { a: 1 } }]);
    expect(diffValues({ body: [1, 2] }, { body: { a: 1 } })).toEqual([
      { path: "body", expected: [1, 2], actual: { a: 1 } },
    ]);

    // Genuine back-reference must remain distinct from literal "[CIRCULAR]" string
    const cyclicObj: Record<string, unknown> = { n: 1 };
    cyclicObj.self = cyclicObj;
    const sameCyclicObj: Record<string, unknown> = { n: 1 };
    sameCyclicObj.self = sameCyclicObj;
    expect(diffValues(cyclicObj, sameCyclicObj)).toEqual([]);
    expect(diffValues(cyclicObj, { n: 1, self: "[CIRCULAR]" })).toEqual([
      { path: "self", expected: "[CIRCULAR]", actual: "[CIRCULAR]" },
    ]);
  });
  it("validates deeply nested metadata iteratively without overflowing the call stack", () => {
    let deep: unknown = 1;
    for (let i = 0; i < 10_000; i += 1) deep = [deep];
    const cassette = {
      schemaVersion: "evalvcr.cassette.v1",
      id: "deep-id",
      name: "deep-case",
      createdAt: "2026-12-10T00:00:00.000Z",
      updatedAt: "2026-12-10T00:00:00.000Z",
      runtime: { language: "typescript", sdkVersion: "0.2.0" },
      scrubbing: { enabled: true, redactedCount: 0, rulesApplied: [] },
      metadata: { deep },
      interactions: [],
    };
    expect(validateCassetteV1(cassette).valid).toBe(true);
  });

  it("reports closest candidate index, field overlap ranking, and scrubbed diffs on single-turn, multi-turn, and wrong-kind misses", async () => {
    const dir = makeTempDir();
    const rawSecret = ["sk-", "live_", "testsecret1234567890abcdef"].join("");

    // Single-turn miss + secret redaction even with scrub: false
    await withVCR({ name: "single-miss", cassetteDir: dir, mode: "record", scrub: false }, async (vcr) => {
      await vcr.interact({
        kind: "llm.chat",
        provider: "openai",
        request: {
          method: "POST",
          target: "https://api.openai.com/v1/chat/completions",
          body: { model: "gpt-4o", prompt: `hello ${rawSecret}` },
        },
        execute: () => ({ response: { status: 200, body: { reply: "ok" } } }),
      });
    });

    await withVCR({ name: "single-miss", cassetteDir: dir, mode: "replay", scrub: false }, async (vcr) => {
      let caught: unknown;
      try {
        await vcr.interact({
          kind: "llm.chat",
          provider: "openai",
          request: {
            method: "POST",
            target: "https://api.openai.com/v1/chat/completions",
            body: { model: "gpt-4o", prompt: `goodbye ${rawSecret}` },
          },
          execute: () => ({ response: {} }),
        });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(CassetteMissError);
      const miss = caught as CassetteMissError;
      expect(miss.candidateIndex).toBe(0);
      expect(miss.message).toContain("closest candidate index=0");
      expect(miss.message).toContain("body.prompt");
      expect(miss.message).not.toContain(rawSecret);
      expect(JSON.stringify(miss.diffs)).not.toContain(rawSecret);
    });

    // Multi-turn & wrong-kind selection: index 1 matches same kind AND more fields than index 0/2
    await withVCR({ name: "multi-miss", cassetteDir: dir, mode: "record" }, async (vcr) => {
      await vcr.interact({
        kind: "http.fetch",
        provider: "api",
        request: { method: "GET", target: "https://api.test/health", body: { check: true } },
        execute: () => ({ response: { status: 200 } }),
      });
      await vcr.interact({
        kind: "llm.chat",
        provider: "openai",
        request: {
          method: "POST",
          target: "https://api.openai.com/v1/chat/completions",
          body: { model: "gpt-4o", temperature: 0, system: "helper", prompt: "turn one" },
        },
        execute: () => ({ response: { body: { text: "one" } } }),
      });
      await vcr.interact({
        kind: "llm.chat",
        provider: "openai",
        request: {
          method: "POST",
          target: "https://api.openai.com/v1/chat/completions",
          body: { model: "gpt-4o", temperature: 0, system: "helper", prompt: "turn two", extra: "yes" },
        },
        execute: () => ({ response: { body: { text: "two" } } }),
      });
    });

    await withVCR({ name: "multi-miss", cassetteDir: dir, mode: "replay" }, async (vcr) => {
      let multiCaught: unknown;
      try {
        await vcr.interact({
          kind: "llm.chat",
          provider: "openai",
          request: {
            method: "POST",
            target: "https://api.openai.com/v1/chat/completions",
            body: { model: "gpt-4o", temperature: 0, system: "helper", prompt: "turn three", extra: "yes" },
          },
          execute: () => ({ response: {} }),
        });
      } catch (err) {
        multiCaught = err;
      }
      expect(multiCaught).toBeInstanceOf(CassetteMissError);
      const multiMiss = multiCaught as CassetteMissError;
      // Candidate 2 shares `extra: "yes"` + all other fields except prompt -> wins over 1 and kind-mismatch 0
      expect(multiMiss.candidateIndex).toBe(2);
      expect(multiMiss.message).toContain("closest candidate index=2");
      expect(multiMiss.diffs?.some((d) => d.path === "body.prompt")).toBe(true);

      // Wrong kind: mcp.stdio has no exact kind match -> picks an unconsumed candidate and diffs `kind`
      let wrongKindCaught: unknown;
      try {
        await vcr.interact({
          kind: "mcp.stdio",
          provider: "unknown-mcp",
          request: { target: "stdio://none" },
          execute: () => ({ response: {} }),
        });
      } catch (err) {
        wrongKindCaught = err;
      }
      expect(wrongKindCaught).toBeInstanceOf(CassetteMissError);
      const wrongKindMiss = wrongKindCaught as CassetteMissError;
      expect(wrongKindMiss.candidateIndex).toBeTypeOf("number");
      expect(wrongKindMiss.diffs?.some((d) => d.path === "kind")).toBe(true);
    });
  });
});

it("scrubs direct miss diagnostics and tolerates bigint and missing values", () => {
  const secret = ["sk-", "live_", "testsecret1234567890abcdef"].join("");
  const error = new CassetteMissError({
    cassetteName: "safe", kind: "http.fetch", provider: "example.test",
    target: secret, fingerprint: "abc",
    diffs: [{ path: secret, expected: undefined, actual: BigInt(2) }],
  });
  expect(error.message).toContain("expected=undefined");
  expect(error.message).not.toContain(secret);
  expect(error.target).not.toContain(secret);
  expect(error.diffs?.[0]?.path).not.toContain(secret);
});

it("prefers same provider and target over cross-provider field overlap on miss", async () => {
  const dir = makeTempDir();
  await withVCR({ name: "provider-precedence", cassetteDir: dir, mode: "record" }, async (vcr) => {
    await vcr.interact({
      kind: "llm.chat",
      provider: "openai",
      request: {
        method: "POST",
        target: "https://api.openai.com/v1/chat/completions",
        body: { prompt: "expected openai prompt" },
      },
      execute: () => ({ response: { status: 200, body: { text: "openai" } } }),
    });
    await vcr.interact({
      kind: "llm.chat",
      provider: "anthropic",
      request: {
        method: "POST",
        target: "https://api.anthropic.com/v1/messages",
        body: { a: 1, b: 2, c: 3, d: 4, secret_context: "other-provider-private" },
      },
      execute: () => ({ response: { status: 200, body: { text: "anthropic" } } }),
    });
  });

  await withVCR({ name: "provider-precedence", cassetteDir: dir, mode: "replay" }, async (vcr) => {
    let caught: unknown;
    try {
      await vcr.interact({
        kind: "llm.chat",
        provider: "openai",
        request: {
          method: "POST",
          target: "https://api.openai.com/v1/chat/completions",
          body: { a: 1, b: 2, c: 3, d: 4, prompt: "actual openai prompt" },
        },
        execute: () => ({ response: {} }),
      });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(CassetteMissError);
    const miss = caught as CassetteMissError;
    expect(miss.candidateIndex).toBe(0);
    expect(JSON.stringify(miss.diffs)).not.toContain("other-provider-private");
  });
});
