// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/scorers/test/forbidden-tools.test.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | unit tests for forbiddenTools

import { describe, expect, it } from "vitest";
import { forbiddenTools, type ForbiddenToolsOptions } from "../src/index.js";

describe("forbiddenTools scorer", () => {
  const span = { startMs: 0, durationMs: 1, status: "ok" } as const;

  it("passes with no calls or only permitted calls", async () => {
    const scorer = forbiddenTools(["delete_db"]);
    expect(scorer.name).toBe("forbiddenTools");
    for (const calls of [[], ["search", "read"]]) {
      const result = await scorer.score({ input: "q", output: calls });
      expect(result.score).toBe(1);
      expect(result.passed).toBe(true);
      expect(result.metadata).toEqual({
        forbiddenTools: ["delete_db"],
        invokedTools: calls,
        matchedForbiddenTools: [],
        totalCalls: calls.length,
      });
    }
  });

  it("fails on one blocked OpenAI call without counting its trace twice", async () => {
    const result = await forbiddenTools(["delete_db"]).score({
      input: "q",
      output: { tool_calls: [{ function: { name: "delete_db" } }] },
      traces: [{ ...span, spanId: "1", kind: "tool", name: "delete_db" }],
    });
    expect(result.score).toBe(0);
    expect(result.passed).toBe(false);
    expect(result.metadata).toEqual({
      forbiddenTools: ["delete_db"],
      invokedTools: ["delete_db"],
      matchedForbiddenTools: ["delete_db"],
      violationCount: 1,
      totalCalls: 1,
      reason: "Forbidden tool(s) invoked: delete_db",
    });
  });

  it("counts every violation and lists distinct matches in invocation order", async () => {
    const result = await forbiddenTools(["shell_exec", "delete_db"]).score({
      input: "q",
      output: { toolCalls: ["search", { name: "delete_db" }, { toolName: "shell_exec" }, "delete_db"] },
    });
    expect(result.score).toBe(0);
    expect(result.passed).toBe(false);
    expect(result.metadata).toEqual({
      forbiddenTools: ["shell_exec", "delete_db"],
      invokedTools: ["search", "delete_db", "shell_exec", "delete_db"],
      matchedForbiddenTools: ["delete_db", "shell_exec"],
      violationCount: 3,
      totalCalls: 4,
      reason: "Forbidden tool(s) invoked: delete_db, shell_exec",
    });
  });

  it("matches tool_use blocks case-sensitively by default and preserves the original spelling", async () => {
    const output = {
      content: [{ type: "text", name: "delete_db" }, { type: "tool_use", name: "Delete_DB" }],
    };
    expect((await forbiddenTools(["delete_db"]).score({ input: "q", output })).passed).toBe(true);
    const options: ForbiddenToolsOptions = { name: "safeTools", caseInsensitive: true };
    const result = await forbiddenTools(["DELETE_DB"], options).score({ input: "q", output });
    expect(result.name).toBe("safeTools");
    expect(result.passed).toBe(false);
    expect(result.metadata?.matchedForbiddenTools).toEqual(["Delete_DB"]);
    expect(result.metadata?.invokedTools).toEqual(["Delete_DB"]);
  });

  it("ignores discovery and falls back to tool and MCP call spans", async () => {
    const scorer = forbiddenTools(["delete_db"]);
    const discovery = ["initialize", "tools/list"].map((mcpMethod) => ({
      ...span, spanId: mcpMethod, kind: "mcp" as const, name: "delete_db", attributes: { mcpMethod },
    }));
    const clean = await scorer.score({ input: "q", output: null, traces: discovery });
    expect(clean.passed).toBe(true);
    expect(clean.metadata?.invokedTools).toEqual([]);

    const result = await scorer.score({
      input: "q",
      output: { toolCalls: [] },
      traces: [
        ...discovery,
        { ...span, spanId: "1", kind: "llm", name: "delete_db" },
        { ...span, spanId: "2", kind: "tool", name: "read" },
        { ...span, spanId: "3", kind: "mcp", name: "mcp", attributes: { name: "search" } },
        { ...span, spanId: "4", kind: "mcp", name: "mcp", attributes: { mcpMethod: "tools/call", toolName: "delete_db" } },
      ],
    });
    expect(result.passed).toBe(false);
    expect(result.metadata?.invokedTools).toEqual(["read", "search", "delete_db"]);
    expect(result.metadata?.violationCount).toBe(1);
  });

  it("skips malformed names without hiding valid blocked calls", async () => {
    const blocked = ["", null, 42, "delete_db"] as unknown as string[];
    const output = [null, "", [], {}, 42, { name: 42 }, { function: "bad" }, "delete_db"];
    const result = await forbiddenTools(blocked).score({ input: "q", output });
    expect(result.passed).toBe(false);
    expect(result.metadata?.forbiddenTools).toEqual(["delete_db"]);
    expect(result.metadata?.invokedTools).toEqual(["delete_db"]);

    const empty = forbiddenTools(null as unknown as string[]);
    expect((await empty.score({ input: "q", output })).passed).toBe(true);
  });
});
