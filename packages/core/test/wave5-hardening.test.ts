// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/wave5-hardening.test.ts
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { wrapAISDKModel } from "../src/interceptors/ai-sdk.js";
import { wrapOpenAI } from "../src/interceptors/openai.js";
import { REDACTED_PII, REDACTED_SECRET, scrubText, scrubTextDetailed, scrubValueDetailed } from "../src/scrub.js";
import { withVCR } from "../src/cassette.js";
import type { CassetteV1 } from "../src/types.js";

async function withTempCassettes<T>(run: (dir: string) => Promise<T>): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-w5-"));
  try {
    return await run(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function recordedInteraction(dir: string, name: string): {
  response: { sdk: Record<string, unknown> };
  usage?: Record<string, unknown>;
} {
  const cassette = JSON.parse(readFileSync(join(dir, `${name}.evalvcr.json`), "utf8")) as {
    interactions: Array<{
      response: { sdk: Record<string, unknown> };
      usage?: Record<string, unknown>;
    }>;
  };
  return cassette.interactions[0]!;
}

describe("wave5 hardening", () => {
  it("prefers Responses output[] text over output_text", async () => {
    await withTempCassettes(async (dir) => {
      await withVCR({ name: "w5-out", cassetteDir: dir, mode: "record" }, async (vcr) => {
      const openai = wrapOpenAI(
        {
          responses: {
            async create() {
              return {
                output_text: "stale",
                output: [{ type: "message", content: [{ type: "output_text", text: "fresh" }] }],
              };
            },
          },
        },
        vcr
      );
      const res = await openai.responses!.create({ model: "gpt", input: "x" });
      expect((res as { output_text?: string }).output_text).toBe("stale");
      });
      expect(recordedInteraction(dir, "w5-out").response.sdk.text).toBe("fresh");
    });
  });

  it("rejects chat.completions.stream in strict mode", async () => {
    await withTempCassettes(async (dir) => {
      await withVCR({ name: "w5-stream", cassetteDir: dir, mode: "strict" }, async (vcr) => {
      const openai = wrapOpenAI(
        {
          chat: {
            completions: {
              async create() {
                return {};
              },
              stream: async () => ({}),
            },
          },
        },
        vcr
      );
      const stream = (openai.chat!.completions as { stream: () => Promise<unknown> }).stream;
      expect(() => stream()).toThrow(/create\(\{ stream: true \}\)/);
      });
    });
  });

  it("parses AI SDK JSON args and v6 usage/finishReason", async () => {
    await withTempCassettes(async (dir) => {
      await withVCR({ name: "w5-ai", cassetteDir: dir, mode: "record" }, async (vcr) => {
      const model = wrapAISDKModel(
        {
          async doGenerate() {
            return {
              text: "ok",
              finishReason: { unified: "stop", raw: "STOP" },
              usage: { inputTokens: { total: 3 }, outputTokens: { total: 2 } },
              toolCalls: [{ toolName: "lookup", args: "{\"id\":1}" }],
            };
          },
        },
        vcr
      );
      const res = await model.doGenerate({});
      expect(res).toMatchObject({ text: "ok" });
      });
      const recorded = recordedInteraction(dir, "w5-ai");
      expect(recorded.response.sdk.toolCalls).toEqual([{ name: "lookup", args: { id: 1 } }]);
      expect(recorded.usage).toMatchObject({ inputTokens: 3, outputTokens: 2 });
      expect(recorded.response.sdk.finishReason).toBe("stop");
    });
  });

  it("skips invalid SSNs, git remotes, and short generic query keys", () => {
    expect(scrubText("000-12-3456")).toBe("000-12-3456");
    expect(scrubText("123-45-6789")).toBe(REDACTED_PII);
    expect(scrubText("git@github.com:org/repo.git")).toBe("git@github.com:org/repo.git");
    expect(scrubText("icon@2x.png")).toBe("icon@2x.png");
    expect(scrubText("https://ex.com?key=short")).toContain(REDACTED_SECRET);
    expect(scrubText("https://ex.com?api_key=x")).toContain(REDACTED_SECRET);
    expect(scrubValueDetailed({ awsSessionToken: "tok" }).value.awsSessionToken).toBe(REDACTED_SECRET);
  });

  it("redacts parenthesized query secrets and keeps markdown closers", () => {
    expect(scrubText("https://example.com/?password=(hunter2)")).toBe(
      `https://example.com/?password=${REDACTED_SECRET}`
    );
    expect(scrubText("https://example.com/?password=foo)bar")).toBe(
      `https://example.com/?password=${REDACTED_SECRET}`
    );
    expect(scrubText("[docs](https://example.com/?token=secret123)")).toBe(
      `[docs](https://example.com/?token=${REDACTED_SECRET})`
    );
    const escaped = '\\"https://example.com/?token=secret123\\"';
    expect(scrubText(escaped)).toBe(`\\"https://example.com/?token=${REDACTED_SECRET}\\"`);
    const already = `[docs](https://example.com/?token=${REDACTED_SECRET})`;
    expect(scrubTextDetailed(already).redactedCount).toBe(0);
    expect(scrubText("https://example.com/?password=)")).toBe(
      `https://example.com/?password=${REDACTED_SECRET}`
    );
  });

  it("merges streamed Responses tool-call ids into one call", async () => {
    await withTempCassettes(async (dir) => {
      await withVCR({ name: "w5-stream-tools", cassetteDir: dir, mode: "record" }, async (vcr) => {
        const openai = wrapOpenAI(
          {
            responses: {
              async create() {
                return (async function* () {
                  yield {
                    type: "response.function_call_arguments.done",
                    item_id: "fc_1",
                    arguments: '{"q":"a"}',
                  };
                  yield {
                    type: "response.output_item.done",
                    item: {
                      id: "fc_1",
                      call_id: "call_1",
                      type: "function_call",
                      name: "search",
                      arguments: '{"q":"a"}',
                    },
                  };
                })();
              },
            },
          },
          vcr
        );
        for await (const _chunk of (await openai.responses!.create({
          model: "gpt",
          input: "x",
          stream: true,
        })) as AsyncIterable<unknown>) {
          // consume stream to completion under EV-09 lazy stream-through
        }
      });
      expect(recordedInteraction(dir, "w5-stream-tools").response.sdk.toolCalls).toEqual([
        { id: "call_1", name: "search", args: { q: "a" } },
      ]);
    });
  });

  it("does not write any cassette when a sibling file is malformed", () => {
    const dir = mkdtempSync(join(tmpdir(), "evalvcr-w5-scrub-"));
    const cli = resolve(dirname(fileURLToPath(import.meta.url)), "../dist/cli.js");
    const cassette: CassetteV1 = {
      schemaVersion: "evalvcr.cassette.v1",
      id: "cas-atomic",
      name: "atomic",
      createdAt: "2026-12-08T00:00:00.000Z",
      updatedAt: "2026-12-08T00:00:00.000Z",
      runtime: { language: "typescript", sdkVersion: "0.1.2" },
      scrubbing: { enabled: true, redactedCount: 0, rulesApplied: [] },
      interactions: [{
        seq: 0,
        kind: "http.fetch",
        provider: "example",
        fingerprint: "c".repeat(64),
        timestamp: "2026-12-08T00:00:00.000Z",
        durationMs: 1,
        request: { target: "https://example.com/?password=hunter2" },
        response: { status: 200, body: { ok: true } },
      }],
    };
    const valid = join(dir, "a-valid.evalvcr.json");
    const original = `${JSON.stringify(cassette, null, 2)}\n`;
    try {
      writeFileSync(valid, original, "utf8");
      writeFileSync(join(dir, "bad.evalvcr.json"), "{not json", "utf8");
      const res = spawnSync(process.execPath, [cli, "scrub", dir, "--write"], { encoding: "utf8" });
      expect(res.status).toBe(2);
      expect(readFileSync(valid, "utf8")).toBe(original);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
