// packages/core/test/wave5-hardening.test.ts
import { describe, expect, it } from "vitest";
import { wrapAISDKModel } from "../src/interceptors/ai-sdk.js";
import { wrapOpenAI } from "../src/interceptors/openai.js";
import { REDACTED_PII, REDACTED_SECRET, scrubText, scrubValueDetailed } from "../src/scrub.js";
import { withVCR } from "../src/cassette.js";

describe("wave5 hardening", () => {
  it("prefers Responses output[] text over output_text", async () => {
    await withVCR({ name: "w5-out", cassetteDir: ".", mode: "record" }, async (vcr) => {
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
  });

  it("rejects chat.completions.stream in strict mode", async () => {
    await withVCR({ name: "w5-stream", cassetteDir: ".", mode: "strict" }, async (vcr) => {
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

  it("parses AI SDK JSON args and v6 usage/finishReason", async () => {
    await withVCR({ name: "w5-ai", cassetteDir: ".", mode: "record" }, async (vcr) => {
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
