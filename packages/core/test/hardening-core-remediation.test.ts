// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/hardening-core-remediation.test.ts
// language: TypeScript | runtime: Vitest | regression tests for core, SDK types, HTTP, scrubber, paths, diff, runner, CLI & reporters

import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import {
  CassetteDriftError,
  sanitizeCassetteName,
  VCREngine,
} from "../src/cassette.js";
import { runCli } from "../src/cli.js";
import { diffCassettes } from "../src/diff.js";
import { initProject } from "../src/init.js";
import {
  createVCRFetch,
  wrapAISDKModel,
  wrapAnthropic,
  wrapClaudeAgent,
  wrapGoogleGenAI,
  wrapMCPClient,
  wrapOpenAI,
} from "../src/interceptors/index.js";
import { formatPretty } from "../src/reporters/pretty.js";
import { toMarkdown } from "../src/reporters/markdown.js";
import { normalizeSarifUri } from "../src/reporters/sarif.js";
import {
  clearRegisteredSuites,
  defineEval,
  EvalVCRInputError,
  runEvals,
} from "../src/runner.js";
import { scrubText, scrubValue } from "../src/scrub.js";
import type { CassetteV1, ReportV1 } from "../src/types.js";
import { verifyArtifacts } from "../src/verify.js";

const here = dirname(fileURLToPath(import.meta.url));
const pkgRoot = resolve(here, "..");
const tscBin = resolve(pkgRoot, "node_modules/typescript/bin/tsc");
const tempDirs: string[] = [];

function makeTempDir(prefix = "evalvcr-hardening-core-"): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  clearRegisteredSuites();
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Track 1: VCREngine scrubs cassette name and metadata", () => {
  it("scrubs secrets and emails in name and metadata and folds counts into cassette.scrubbing", async () => {
    const dir = makeTempDir();
    const synthEmail = "victim.user@example-corp.org";
    const synthKey = ["sk", "live", "9f8e7d6c5b4a3210fedcba987654"].join("-");
    const vcr = new VCREngine({
      name: `case-${synthEmail}-${synthKey}`,
      cassetteDir: dir,
      mode: "record",
      scrub: true,
      metadata: {
        owner: synthEmail,
        apiKey: synthKey,
        password: "PlainPassword99",
      },
    });
    await vcr.interact({
      kind: "http.fetch",
      provider: "example",
      request: { target: "https://example.com/ok" },
      execute: async () => ({ response: { status: 200, body: "ok" } }),
    });
    const savedPath = await vcr.save();
    const raw = readFileSync(savedPath, "utf8");
    expect(raw).not.toContain(synthEmail);
    expect(raw).not.toContain(synthKey);
    expect(raw).not.toContain("PlainPassword99");

    const parsed = JSON.parse(raw) as CassetteV1;
    expect(parsed.scrubbing.redactedCount).toBeGreaterThanOrEqual(4);
    expect(parsed.scrubbing.rulesApplied).toContain("email-address");
    expect(parsed.scrubbing.rulesApplied).toContain("bearer-and-api-token");
    expect(parsed.scrubbing.rulesApplied).toContain("sensitive-key");
  });
});

describe("Track 2: Strict TypeScript SDK client wrappers require zero casts", () => {
  it("compiles realistic strict SDK client classes with tsc --strict --noEmit and zero as any casts", () => {
    const dir = makeTempDir("evalvcr-ts-strict-");
    const distIndex = resolve(pkgRoot, "dist/index.js").replace(/\\/g, "/");
    const typeTestFile = join(dir, "strict-sdk-check.ts");

    writeFileSync(
      typeTestFile,
      `import {
  VCREngine,
  wrapAnthropic,
  wrapOpenAI,
  wrapGoogleGenAI,
  wrapAISDKModel,
  wrapMCPClient,
  wrapClaudeAgent,
} from "${distIndex}";

interface AnthropicMessage {
  id: string;
  content: Array<{ type: "text"; text: string }>;
}
interface AnthropicCreateParams {
  model: string;
  max_tokens: number;
  messages: Array<{ role: "user" | "assistant"; content: string }>;
}
class RealisticAnthropic {
  readonly messages = {
    create: async (params: AnthropicCreateParams, _opts?: { timeout?: number }): Promise<AnthropicMessage> => ({
      id: params.model,
      content: [{ type: "text", text: "ok" }],
    }),
  };
}

interface OpenAIChatCompletion {
  id: string;
  choices: Array<{ message: { content: string } }>;
}
interface OpenAIChatParams {
  model: string;
  messages: Array<{ role: "user"; content: string }>;
  stream?: false;
}
interface OpenAIChatStreamParams {
  model: string;
  messages: Array<{ role: "user"; content: string }>;
  stream: true;
}
class RealisticOpenAICompletions {
  create(params: OpenAIChatParams): Promise<OpenAIChatCompletion>;
  create(params: OpenAIChatStreamParams): Promise<AsyncIterable<{ delta: string }>>;
  async create(params: OpenAIChatParams | OpenAIChatStreamParams): Promise<OpenAIChatCompletion | AsyncIterable<{ delta: string }>> {
    if (params.stream) {
      return (async function* () { yield { delta: "hi" }; })();
    }
    return { id: params.model, choices: [{ message: { content: "ok" } }] };
  }
}
class RealisticOpenAI {
  readonly chat = {
    completions: new RealisticOpenAICompletions(),
  };
}

interface GeminiResponse {
  text: string;
}
class RealisticGoogleGenAI {
  readonly models = {
    async generateContent(params: { model: string; contents: string }): Promise<GeminiResponse> {
      return { text: params.model };
    },
    async generateContentStream(params: { model: string; contents: string }): Promise<AsyncIterable<GeminiResponse>> {
      return (async function* () { yield { text: params.model }; })();
    },
  };
}

class RealisticLanguageModelV2 {
  readonly specificationVersion = "v2" as const;
  readonly provider = "openai";
  readonly modelId = "gpt-4o-mini";
  async doGenerate(options: { prompt: ReadonlyArray<{ role: string; content: string }> }): Promise<{ text: string; finishReason: "stop" }> {
    return { text: String(options.prompt.length), finishReason: "stop" };
  }
  async doStream(options: { prompt: ReadonlyArray<{ role: string; content: string }> }): Promise<{ stream: ReadableStream<{ type: "text-delta"; textDelta: string }> }> {
    return {
      stream: new ReadableStream({
        start(c) {
          c.enqueue({ type: "text-delta", textDelta: String(options.prompt.length) });
          c.close();
        },
      }),
    };
  }
}

class RealisticMCPClient {
  private readonly tag = "mcp";
  async request<T>(req: { method: string; params?: Record<string, unknown> }, _schema: { parse: (v: unknown) => T }): Promise<T> {
    return ({ method: req.method, tag: this.tag } as unknown) as T;
  }
  async callTool(params: { name: string; arguments?: Record<string, unknown> }): Promise<{ content: Array<{ type: "text"; text: string }> }> {
    return { content: [{ type: "text", text: params.name }] };
  }
  async listTools(): Promise<{ tools: Array<{ name: string }> }> {
    return { tools: [] };
  }
}

class RealisticClaudeAgentRunner {
  async *query(input: { prompt: string; maxTurns?: number }): AsyncIterable<{ type: "result"; finalText: string }> {
    yield { type: "result", finalText: input.prompt };
  }
  async run(input: { prompt: string; maxTurns?: number }): Promise<{ finalText: string }> {
    return { finalText: input.prompt };
  }
}

export async function verifyStrictWrapping(vcr: VCREngine): Promise<string> {
  const anth = wrapAnthropic(new RealisticAnthropic(), vcr);
  const anthRes: AnthropicMessage = await anth.messages.create({
    model: "claude-sonnet-4-6",
    max_tokens: 64,
    messages: [{ role: "user", content: "hi" }],
  });

  const oai = wrapOpenAI(new RealisticOpenAI(), vcr);
  const oaiRes: OpenAIChatCompletion = await oai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "user", content: "hi" }],
  });

  const gem = wrapGoogleGenAI(new RealisticGoogleGenAI(), vcr);
  const gemRes: GeminiResponse = await gem.models.generateContent({
    model: "gemini-2.5-flash",
    contents: "hi",
  });

  const aiModel = wrapAISDKModel(new RealisticLanguageModelV2(), vcr);
  const aiRes: { text: string; finishReason: "stop" } = await aiModel.doGenerate({
    prompt: [{ role: "user", content: "hi" }],
  });

  const mcp = wrapMCPClient(new RealisticMCPClient(), vcr);
  const mcpRes: { content: Array<{ type: "text"; text: string }> } = await mcp.callTool({
    name: "ping",
    arguments: {},
  });

  const agent = wrapClaudeAgent(new RealisticClaudeAgentRunner(), vcr);
  const agentRunRes: { finalText: string } = await agent.run({ prompt: "hi" });
  let agentQueryText = "";
  for await (const ev of agent.query({ prompt: "hi" })) {
    agentQueryText = ev.finalText;
  }

  return [
    anthRes.id,
    oaiRes.id,
    gemRes.text,
    aiRes.text,
    mcpRes.content[0]?.text ?? "",
    agentRunRes.finalText,
    agentQueryText,
  ].join("|");
}
`,
      "utf8"
    );

    const proc = spawnSync(
      process.execPath,
      [
        tscBin,
        "--ignoreConfig",
        "--noEmit",
        "--strict",
        "--target",
        "ES2022",
        "--module",
        "NodeNext",
        "--moduleResolution",
        "NodeNext",
        "--skipLibCheck",
        typeTestFile,
      ],
      { encoding: "utf8", cwd: dir }
    );
    expect(proc.status, `${proc.stdout}\n${proc.stderr}`).toBe(0);
  });

  it("wraps typed class instances at runtime without casts", async () => {
    const dir = makeTempDir();
    const vcr = new VCREngine({ name: "typed-runtime", cassetteDir: dir, mode: "record" });
    class MinimalRunner {
      async run(input: { prompt: string }): Promise<{ result: string }> {
        return { result: `echo:${input.prompt}` };
      }
    }
    const runner = wrapClaudeAgent(new MinimalRunner(), vcr);
    const out = await runner.run({ prompt: "hello" });
    expect(out.result).toBe("echo:hello");
    expect(wrapAnthropic({ messages: { create: async () => ({ id: "1" }) } }, vcr)).toBeTruthy();
    expect(wrapOpenAI({ chat: { completions: { create: async () => ({ id: "1" }) } } }, vcr)).toBeTruthy();
    expect(wrapGoogleGenAI({ models: { generateContent: async () => ({ text: "ok" }) } }, vcr)).toBeTruthy();
    expect(wrapAISDKModel({ provider: "p", modelId: "m", doGenerate: async () => ({ text: "ok" }) }, vcr)).toBeTruthy();
    expect(wrapMCPClient({ callTool: async () => ({ ok: true }) }, vcr)).toBeTruthy();
  });
});

describe("Track 4: createVCRFetch binary responses and JSON empty string", () => {
  it("preserves exact binary bytes and JSON empty string across record and strict replay", async () => {
    const dir = makeTempDir();
    const pngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0xff, 0xfe, 0x00, 0x80]);

    const fakeFetch: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith("/img.png")) {
        return new Response(pngBytes, {
          status: 200,
          headers: { "content-type": "image/png" },
        });
      }
      if (url.endsWith("/empty-json-str")) {
        return new Response('""', {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("", {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    };

    const recVcr = new VCREngine({ name: "http-binary-json", cassetteDir: dir, mode: "record" });
    const recFetch = createVCRFetch(recVcr, fakeFetch);

    const r1 = await recFetch("https://example.test/img.png");
    expect(new Uint8Array(await r1.arrayBuffer())).toEqual(pngBytes);

    const r2 = await recFetch("https://example.test/empty-json-str");
    expect(await r2.json()).toBe("");

    const r3 = await recFetch("https://example.test/zero-bytes-json");
    expect(await r3.text()).toBe("");
    await recVcr.save();

    const repVcr = new VCREngine({ name: "http-binary-json", cassetteDir: dir, mode: "strict" });
    const repFetch = createVCRFetch(repVcr, async () => {
      throw new Error("live fetch must not be called during strict replay");
    });

    const p1 = await repFetch("https://example.test/img.png");
    expect(new Uint8Array(await p1.arrayBuffer())).toEqual(pngBytes);

    const p2 = await repFetch("https://example.test/empty-json-str");
    expect(await p2.text()).toBe('""');

    const p3 = await repFetch("https://example.test/zero-bytes-json");
    expect(await p3.text()).toBe("");
    repVcr.verifyComplete();
  });
});

describe("Track 6: Scrubber SSE depth/sensitive keys, PEM variants, unicode escapes, URLSearchParams", () => {
  it("handles deep SSE payloads, sensitive SSE keys, PEM variants, unicode escapes, and URLSearchParams", () => {
    const deepOpen = '{"a":'.repeat(200);
    const deepClose = "}".repeat(200);
    const deepSse = `data: ${deepOpen}"hi"${deepClose}\ndata: ${deepOpen}"ok"${deepClose}\n`;
    const scrubbedDeep = scrubValue(deepSse);
    expect(typeof scrubbedDeep).toBe("string");

    const sensitiveSse = 'data: {"password":"myPlainSecretVal","delta":"a"}\n';
    const scrubbedSens = scrubValue(sensitiveSse) as string;
    expect(scrubbedSens).not.toContain("myPlainSecretVal");
    expect(scrubbedSens).toContain("[REDACTED:SECRET]");

    const dashes = "-----";
    const pkUpper = ["PRIVATE", "KEY"].join(" ");
    const pkLower = ["private", "key"].join(" ");
    const lowerPem = `${dashes}begin rsa ${pkLower}${dashes}\nMIIEpAIBAAKCAQEA1111111111111111\n${dashes}end rsa ${pkLower}${dashes}`;
    expect(scrubText(lowerPem)).not.toContain("MIIEpAIBAAKCAQEA");

    const mismatchedEndPem =
      `${dashes}BEGIN RSA ${pkUpper}${dashes}\nMIIEpAIBAAKCAQEA1111\n${dashes}END EC ${pkUpper}${dashes}\n${dashes}END RSA ${pkUpper}${dashes}`;
    expect(scrubText(mismatchedEndPem)).not.toContain("MIIEpAIBAAKCAQEA");

    const jsonEscapedUnclosed = JSON.stringify(`${dashes}BEGIN ${pkUpper}${dashes}\nMIIEpAIBAAKCAQEA2222`);
    expect(scrubText(jsonEscapedUnclosed)).not.toContain("MIIEpAIBAAKCAQEA2222");

    const uniEscaped = `{"k":"${"sk"}-\\u006cive-9f8e7d6c5b4a3210fedcba987654"}`;
    expect(scrubText(uniEscaped)).not.toContain("9f8e7d6c5b4a3210");

    const usp = new URLSearchParams("api_key=rawval123&safe=ok");
    const scrubbedUsp = scrubValue({ params: usp }) as { params: Record<string, string> };
    expect(scrubbedUsp.params.api_key).toBe("[REDACTED:SECRET]");
    expect(scrubbedUsp.params.safe).toBe("ok");
  });
});

describe("Track 7: Windows path hardening, sanitizeCassetteName, BOM & null bytes", () => {
  it("hardens sanitizeCassetteName, rejects null bytes, strips BOM, and blocks trailing-dot overwrite", async () => {
    expect(sanitizeCassetteName("CON")).toMatch(/^cassette-con-[0-9a-f]{8}$/);
    expect(sanitizeCassetteName("NUL")).toMatch(/^cassette-nul-[0-9a-f]{8}$/);
    expect(sanitizeCassetteName("COM1")).toMatch(/^cassette-com1-[0-9a-f]{8}$/);
    expect(sanitizeCassetteName("trailing-dot.")).toBe("trailing-dot");
    expect(sanitizeCassetteName("日本語テスト")).not.toBe(sanitizeCassetteName("中文测试"));
    expect(sanitizeCassetteName("a".repeat(180)).length).toBeLessThanOrEqual(100);

    const dir = makeTempDir();
    expect(() => new VCREngine({ name: "ok", cassettePath: join(dir, "bad\0.json") })).toThrow(/null/i);

    const vcr = new VCREngine({ name: "bom-test", cassetteDir: dir, mode: "record" });
    await vcr.interact({
      kind: "http.fetch",
      provider: "api",
      request: { target: "https://example.test/bom" },
      execute: async () => ({ response: { status: 200, body: { ok: true } } }),
    });
    const saved = await vcr.save();
    const rawContent = readFileSync(saved, "utf8");
    writeFileSync(saved, `\uFEFF${rawContent}`, "utf8");

    const replayVcr = new VCREngine({ name: "bom-test", cassettePath: saved, mode: "strict" });
    const replayed = await replayVcr.interact({
      kind: "http.fetch",
      provider: "api",
      request: { target: "https://example.test/bom" },
      execute: async () => ({ response: { status: 500 } }),
    });
    expect(replayed.response.status).toBe(200);

    const ver = verifyArtifacts([saved]);
    expect(ver.ok).toBe(true);

    if (process.platform === "win32") {
      const code = await runCli(["inspect", saved, "--output", `${saved}.`]);
      expect(code).toBe(2);
      const multiTrailCode = await runCli(["inspect", saved, "--output", `${saved}. . `]);
      expect(multiTrailCode).toBe(2);
      expect(readFileSync(saved, "utf8")).toBe(`\uFEFF${rawContent}`);
    }
  });
});

describe("Track 9: Diff deltaMs, runner collisions, centered drift, reporters & CLI hardening", () => {
  it("ignores deltaMs timing jitter in response.chunks and response.sdk.chunks", () => {
    const base: CassetteV1 = {
      schemaVersion: "evalvcr.cassette.v1",
      id: "c1",
      name: "stream-diff",
      createdAt: "2026-01-01T00:00:00.000Z",
      updatedAt: "2026-01-01T00:00:00.000Z",
      runtime: { language: "typescript", sdkVersion: "0.6.0" },
      scrubbing: { enabled: true, redactedCount: 0, rulesApplied: [] },
      interactions: [
        {
          seq: 0,
          kind: "http.fetch",
          provider: "openai",
          fingerprint: "a".repeat(64),
          timestamp: "2026-01-01T00:00:00.000Z",
          durationMs: 10,
          request: { method: "POST", target: "https://api.openai.com/v1/chat/completions" },
          response: {
            status: 200,
            sdk: { chunks: [{ text: "hello", deltaMs: 12 }, { text: "world", deltaMs: 45 }] },
            chunks: [{ data: "a", deltaMs: 5 }],
          } as CassetteV1["interactions"][number]["response"],
        },
      ],
    };
    const actual = structuredClone(base);
    (actual.interactions[0]!.response.sdk!.chunks![0] as Record<string, unknown>).deltaMs = 999;
    (actual.interactions[0]!.response.sdk!.chunks![1] as Record<string, unknown>).deltaMs = 1;
    ((actual.interactions[0]!.response as Record<string, unknown>).chunks as Array<Record<string, unknown>>)[0]!.deltaMs = 777;

    const diff = diffCassettes(base, actual);
    expect(diff.hasDrift).toBe(false);
    expect(diff.summary.driftedCount).toBe(0);
  });

  it("rejects duplicate and slug-colliding eval case names before overwriting cassettes", async () => {
    const dir = makeTempDir();
    const dupSuite = defineEval("dup-names", {
      data: [
        { name: "same", input: 1 },
        { name: "same", input: 2 },
      ],
      task: (n) => n,
    });
    await expect(
      runEvals({ suites: [dupSuite], cassetteDir: dir, mode: "record", noPersist: true })
    ).rejects.toThrow(EvalVCRInputError);

    const slugSuite = defineEval("slug-collide", {
      data: [
        { name: "foo/bar", input: 1 },
        { name: "foo-bar", input: 2 },
      ],
      task: (n) => n,
    });
    await expect(
      runEvals({ suites: [slugSuite], cassetteDir: dir, mode: "record", noPersist: true })
    ).rejects.toThrow(EvalVCRInputError);
  });

  it("centers long string drift snippets and preserves missing-cassette hints in formatPretty", () => {
    const prefix = "a".repeat(250);
    const err = new CassetteDriftError({
      cassetteName: "long-prompt",
      seq: 0,
      diffs: [
        {
          path: "request.body.prompt",
          expected: `${prefix}EXPECTED_MARKER_END`,
          actual: `${prefix}ACTUAL_MARKER_END`,
        },
      ],
    });
    expect(err.message).toContain("EXPECTED_MARKER_END");
    expect(err.message).toContain("ACTUAL_MARKER_END");

    const longWinPath = `C:\\Users\\developer\\Documents\\very-long-workspace-folder\\nested-project\\sub-package\\.evalvcr\\cassettes\\my-very-long-suite-name--my-very-long-case-name.evalvcr.json`;
    const missingErr = `Cassette file not found on disk: ${longWinPath}. Use --mode auto or --mode record to create it.`;
    const report: ReportV1 = {
      schemaVersion: "evalvcr.report.v1",
      runId: "r-pretty",
      createdAt: "2026-01-01T00:00:00.000Z",
      durationMs: 1,
      mode: "strict",
      runtime: { language: "typescript", version: "v24.0.0" },
      threshold: 0.7,
      status: "failed",
      exitCode: 1,
      summary: {
        suitesTotal: 1,
        suitesPassed: 0,
        casesTotal: 1,
        casesPassed: 0,
        casesFailed: 1,
        trialsTotal: 1,
        averageScore: 0,
        passRate: 0,
        totalDurationMs: 1,
        totalTokens: 0,
        totalCostUsd: 0,
        findingsCount: 0,
        findingsBySeverity: { error: 0, warning: 0, info: 0 },
      },
      suites: [
        {
          id: "s1",
          name: "WinSuite",
          file: "evals/win.eval.ts",
          threshold: 0.7,
          averageScore: 0,
          passed: false,
          durationMs: 1,
          cases: [
            {
              id: "c1",
              name: "c1",
              input: "x",
              averageScore: 0,
              passed: false,
              durationMs: 1,
              trials: [
                {
                  trialIndex: 0,
                  score: 0,
                  passed: false,
                  durationMs: 1,
                  output: undefined,
                  error: missingErr,
                  scores: [],
                  traces: [],
                },
              ],
            },
          ],
        },
      ],
      findings: [],
    };
    const pretty = formatPretty(report, { color: false });
    expect(pretty).toContain("Use --mode auto or --mode record to create it.");
  });

  it("escapes Markdown cells/inline code, encodes SARIF URIs per RFC 3986, quotes init cd paths, and hardens CLI args", async () => {
    const report: ReportV1 = {
      schemaVersion: "evalvcr.report.v1",
      runId: "r-md",
      createdAt: "2026-01-01T00:00:00.000Z",
      durationMs: 2,
      mode: "replay",
      runtime: { language: "typescript", version: "v24.0.0" },
      threshold: 0.7,
      status: "failed",
      exitCode: 1,
      summary: {
        suitesTotal: 1,
        suitesPassed: 0,
        casesTotal: 1,
        casesPassed: 0,
        casesFailed: 1,
        trialsTotal: 1,
        averageScore: 0,
        passRate: 0,
        totalDurationMs: 2,
        totalTokens: 0,
        totalCostUsd: 0,
        findingsCount: 1,
        findingsBySeverity: { error: 1, warning: 0, info: 0 },
      },
      suites: [
        {
          id: "s1",
          name: "A & <script>[link](https://evil.test)",
          file: "evals/a.eval.ts",
          threshold: 0.7,
          averageScore: 0,
          passed: false,
          durationMs: 2,
          cases: [],
        },
      ],
      findings: [
        {
          ruleId: "evalvcr/rule`with|tick",
          severity: "error",
          message: "Use <b>tag</b> & [click](x)",
          remediation: "Escape <all> & [links]",
        },
      ],
    };
    const md = toMarkdown(report);
    expect(md).toContain("A &amp; &lt;script&gt;\\[link\\](https://evil.test)");
    expect(md).toContain("``evalvcr/rule`with\\|tick``");
    expect(md).toContain("Use &lt;b&gt;tag&lt;/b&gt; &amp; \\[click\\](x)");

    expect(normalizeSarifUri("evals/my suite #1/file%20?.eval.ts")).toBe(
      "evals/my%20suite%20%231/file%2520%3F.eval.ts"
    );
    expect(normalizeSarifUri("evals/café.eval.ts")).toBe("evals/caf%C3%A9.eval.ts");
    expect(normalizeSarifUri("evals/bad-\uD800.eval.ts")).toBe("evalvcr.report.json");

    const dir = makeTempDir();
    const spacedDir = join(dir, "my eval project");
    const initRes = initProject({ dir: spacedDir });
    expect(initRes.nextSteps[0]).toBe(`cd ${JSON.stringify(spacedDir)}`);

    expect(await runCli(["inspect", "a.json", "extra.json"])).toBe(2);
    expect(await runCli(["init", "dir1", "dir2"])).toBe(2);
    expect(await runCli(["export", "r.json", "extra.json"])).toBe(2);
    expect(await runCli(["migrate-evalite", "d1", "d2"])).toBe(2);
    expect(await runCli(["run", "--threshold", "-0.5"])).toBe(2);
  });
});
