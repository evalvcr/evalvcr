// packages/core/test/wave5-hardening.test.ts
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { wrapAISDKModel } from "../src/interceptors/ai-sdk.js";
import { wrapOpenAI } from "../src/interceptors/openai.js";
import { REDACTED_PII, REDACTED_SECRET, scrubText, scrubValueDetailed } from "../src/scrub.js";
import { withVCR } from "../src/cassette.js";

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
});
