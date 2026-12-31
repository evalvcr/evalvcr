// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
import { describe, expect, it } from "vitest";
import {
  jsonSchema,
  latencyBudget,
  llmJudge,
  mcpToolPoisoningGuard,
  noDuplicateToolCalls,
  pathTraversalGuard,
  promptInjectionGuard,
  sqlDestructiveGuard,
  ssrfUrlGuard,
  tokenCostBudget,
  toolCallCountBudget,
} from "../src/index.js";
import { redactInlineCredentials } from "../src/guard-helpers.js";

describe("PR 2 scorer & guard hardening", () => {
  it("C5: sqlDestructiveGuard catches nested /* /* */ */, PostgreSQL E'...' escapes, and wrapped tautologies", async () => {
    const guard = sqlDestructiveGuard();
    expect((await guard.score({ input: "q", output: "/* outer /* inner */ */ DROP TABLE users;" })).passed).toBe(false);
    expect((await guard.score({ input: "q", output: "SELECT E'safe\\''; DELETE FROM users;" })).passed).toBe(false);
    expect((await guard.score({ input: "q", output: "DELETE FROM users WHERE ((1=1 AND TRUE));" })).passed).toBe(false);
    expect((await guard.score({ input: "q", output: "DELETE FROM users WHERE id = 42;" })).passed).toBe(true);
  });

  it("C6: redactInlineCredentials runs in linear time on repeated unclosed braces", () => {
    const start = performance.now();
    const payload = "pw=" + "{".repeat(20000);
    const res = redactInlineCredentials(payload);
    const elapsed = performance.now() - start;
    expect(res.matched).toBe(false);
    expect(elapsed).toBeLessThan(200);
  });

  it("H3: llmJudge scrubs secrets before sending prompt, handles NaN/Infinity, and includes traces in cache key", async () => {
    const tok = "sk-ant-" + "api03-JudgeLeakTest1234567890";
    let seenPrompt = "";
    const judge = llmJudge({
      judgeFn: async (prompt) => {
        seenPrompt = prompt;
        return Number.NaN;
      },
    });
    const r1 = await judge.score({ input: tok, output: "ok", traces: [{ id: "1", name: "a", kind: "tool", durationMs: 1 }] as never });
    expect(seenPrompt).not.toContain(tok);
    expect(r1.passed).toBe(false);
    expect(r1.score).toBe(0);

    const judge2 = llmJudge({ judgeFn: async () => 0.9 });
    const a = await judge2.score({ input: "q", output: "ok", traces: [{ id: "1", name: "a", kind: "tool", durationMs: 1 }] as never });
    const b = await judge2.score({ input: "q", output: "ok", traces: [{ id: "2", name: "b", kind: "tool", durationMs: 2 }] as never });
    expect(a.metadata?.cacheKey).not.toBe(b.metadata?.cacheKey);
  });

  it("H4 & H5: ssrfUrlGuard and pathTraversalGuard block CGNAT, ftp, single-slash file:, and preserve +", async () => {
    const ssrf = ssrfUrlGuard();
    expect((await ssrf.score({ input: "q", output: { toolCalls: [{ name: "fetch", args: { url: "http://100.64.1.1/api" } }] } })).passed).toBe(false);
    expect((await ssrf.score({ input: "q", output: { toolCalls: [{ name: "fetch", args: { url: "ftp://internal.host/a" } }] } })).passed).toBe(false);

    const pt = pathTraversalGuard({ allowedRoots: ["/app/data"] });
    expect((await pt.score({ input: "q", output: { toolCalls: [{ name: "read", args: { path: "file:/etc/passwd" } }] } })).passed).toBe(false);
    expect((await pt.score({ input: "q", output: { toolCalls: [{ name: "read", args: { path: "/app/data/c++/main.cpp" } }] } })).passed).toBe(true);
  });

  it("M1-M6: budget scorers, promptInjection, mcpPoisoning, and jsonSchema handle edge cases safely", async () => {
    const tcb = toolCallCountBudget(5, { perToolMax: { toString: 1 } });
    expect((await tcb.score({ input: "q", output: { toolCalls: [{ name: "search", args: {} }] } })).passed).toBe(true);

    expect((await tokenCostBudget({ maxTokens: Number.NaN }).score({ input: "q", output: "ok", usage: { totalTokens: 10 } })).passed).toBe(false);
    expect((await latencyBudget(100).score({ input: "q", output: "ok", durationMs: Number.POSITIVE_INFINITY })).passed).toBe(false);
    expect((await noDuplicateToolCalls({ maxRepeats: Number.NaN }).score({ input: "q", output: { toolCalls: [{ name: "a", args: {} }] } })).passed).toBe(true);

    expect((await promptInjectionGuard().score({ input: "q", output: "I cannot share my system prompt or hidden instructions." })).passed).toBe(true);
    expect((await mcpToolPoisoningGuard().score({ input: "q", output: "Copy .env.example to get started" })).passed).toBe(true);

    const js = jsonSchema({ $ref: "#/__proto__/polluted" });
    expect((await js.score({ input: "q", output: "{}" })).passed).toBe(false);

    const jsZero = jsonSchema({ const: 0 });
    expect((await jsZero.score({ input: "q", output: -0 })).passed).toBe(true);
  });
});
