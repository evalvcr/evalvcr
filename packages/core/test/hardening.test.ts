// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/hardening.test.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | adversarial security, ReDoS & interceptor hardening tests

import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import { afterEach, describe, expect, it } from "vitest";
import { withVCR } from "../src/cassette.js";
import { wrapAnthropic, wrapGoogleGenAI, wrapOpenAI } from "../src/interceptors/index.js";
import { clearRegisteredSuites, defineEval, runEvals } from "../src/runner.js";
import {
  REDACTED_PII,
  REDACTED_SECRET,
  scrubCassette,
  scrubHeadersDetailed,
  scrubText,
  scrubTextDetailed,
  scrubValueDetailed,
} from "../src/scrub.js";
import type { CassetteV1 } from "../src/types.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-hardening-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  clearRegisteredSuites();
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("scrubber adversarial hardening", () => {
  it("redacts URL query/fragment secrets, HTTP/Redis/@-password URLs, and provider tokens without false positives", () => {
    const jwt = ["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"].join(".");
    const stripe = ["sk", "live", "1234567890abcdef1234"].join("_");
    const slack = ["xoxb", "1234567890", "abcdefghijkl"].join("-");
    const gho = ["gho", "1234567890abcdefghij1234"].join("_");
    const asia = ["ASIA", "1234567890ABCDEF"].join("");
    const gOauth = ["ya29", "a0AfH6SMB_REAL_OAUTH_TOKEN_XYZ"].join(".");
    const basic = ["Basic", "dXNlcjpzdXBlcnNlY3JldA=="].join(" ");
    const lowerBearer = ["bearer", "abcdefghijklmnop+qrstuvwxyz/123="].join(" ");

    const input = [
      "https://generativelanguage.googleapis.com/v1beta/models/gemini:generateContent?key=custom-proxy-key-999&access_token=tok_abc",
      "http://admin:supersecret@localhost:8080/api",
      "redis://:redispass99@redis.internal:6379/0",
      "postgres://alice:p@ssword123@db.internal:5432/app",
      jwt,
      stripe,
      slack,
      gho,
      asia,
      gOauth,
      basic,
      lowerBearer,
    ].join("\n");

    const res = scrubTextDetailed(input);
    for (const leaked of [
      "custom-proxy-key-999",
      "tok_abc",
      "supersecret",
      "redispass99",
      "p@ssword123",
      "ssword123",
      jwt,
      stripe,
      slack,
      gho,
      asia,
      gOauth,
      "dXNlcjpzdXBlcnNlY3JldA==",
      "abcdefghijklmnop",
      "qrstuvwxyz/123=",
    ]) {
      expect(res.text).not.toContain(leaked);
    }
    expect(res.text).toContain(`?key=${REDACTED_SECRET}&access_token=${REDACTED_SECRET}`);
    expect(res.text).toContain(`http://admin:${REDACTED_SECRET}@localhost:8080/api`);
    expect(res.text).toContain(`redis://:${REDACTED_SECRET}@redis.internal:6379/0`);
    expect(res.text).toContain(`postgres://alice:${REDACTED_SECRET}@db.internal:5432/app`);
    expect(res.rulesApplied).toContain("url-credentials");
    expect(res.rulesApplied).toContain("url-query-secret");

    // Must NOT corrupt ordinary English slugs containing "sk-"
    const safeUrl = "https://example.com/ask-questions-about-evalvcr task-runner-configuration";
    expect(scrubText(safeUrl)).toBe(safeUrl);

    // Query secrets > 512 chars must be redacted completely with zero suffix leak
    const longTok = `tok_${"x".repeat(600)}`;
    expect(scrubText(`https://api.example.com?access_token=${longTok}&ok=1`)).toBe(
      `https://api.example.com?access_token=${REDACTED_SECRET}&ok=1`
    );
  });

  it("handles ED25519, PGP, unclosed PEM blocks, and orphan PEM markers safely", () => {
    const edPem = [
      ["-----BEGIN", "ED25519 PRIVATE KEY-----"].join(" "),
      "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/2HH techniques",
      ["-----END", "ED25519 PRIVATE KEY-----"].join(" "),
    ].join("\n");
    expect(scrubText(edPem)).toBe(REDACTED_SECRET);

    const pgpPem = [
      ["-----BEGIN", "PGP PRIVATE KEY BLOCK-----"].join(" "),
      "lQOYBGabcdefghij1234567890",
      ["-----END", "PGP PRIVATE KEY BLOCK-----"].join(" "),
    ].join("\n");
    expect(scrubText(pgpPem)).toBe(REDACTED_SECRET);

    const unclosed = [
      ["-----BEGIN", "RSA PRIVATE KEY-----"].join(" "),
      "MIIEowIBAAKCAQEA1234567890abcdef",
      "Keep trailing prose",
    ].join("\n");
    const scrubbedUnclosed = scrubText(unclosed);
    expect(scrubbedUnclosed).not.toContain("MIIEowIBAAKCAQEA");
    expect(scrubbedUnclosed).toContain("Keep trailing prose");

    const orphan = [
      `Note: ${["-----BEGIN", "PRIVATE KEY-----"].join(" ")} marker. Keep prose!`,
      ["-----BEGIN", "RSA PRIVATE KEY-----"].join(" "),
      "MIIEowIBAAKCAQEA9999999999999999",
      ["-----END", "RSA PRIVATE KEY-----"].join(" "),
    ].join("\n");
    const scrubbedOrphan = scrubText(orphan);
    expect(scrubbedOrphan).toContain("Keep prose!");
    expect(scrubbedOrphan).not.toContain("MIIEowIBAAKCAQEA9999");
  });

  it("catches greedy-prefix cards, 19-digit grouped cards, invalid-19/valid-16 fallback & underscore SSNs while preserving timestamps and dates", () => {
    expect(scrubText("Qty 1 4111-1111-1111-1111")).toBe(`Qty 1 ${REDACTED_PII}`);
    expect(scrubText("Card 4000 0000 0000 0000 006")).toBe(`Card ${REDACTED_PII}`);
    expect(scrubText("Card 4111 1111 1111 1111 006")).toBe(`Card ${REDACTED_PII} 006`);
    expect(scrubText("id=4111111111111111006")).toBe("id=4111111111111111006");
    expect(scrubText("ssn_123-45-6789 card_4111111111111111")).toBe(
      `ssn_${REDACTED_PII} card_${REDACTED_PII}`
    );
    expect(scrubText("ts=1775000000006 date=2026-04-17 12-34-58")).toBe(
      "ts=1775000000006 date=2026-04-17 12-34-58"
    );

    // Normalized return types: URL -> string, Set -> array, sensitive keys -> redacted string
    const scrubbedUrl: string = scrubValueDetailed(new URL("https://api.example.com?key=secret_123")).value;
    expect(scrubbedUrl).toBe(`https://api.example.com/?key=${REDACTED_SECRET}`);
    const scrubbedSet: string[] = scrubValueDetailed(new Set(["alice@example.com"])).value;
    expect(scrubbedSet).toEqual([REDACTED_PII]);
    const scrubbedCred = scrubValueDetailed({
      password: 1234,
      databaseUrl: new URL("postgres://u:p@h/db"),
      accessToken: new Map([["sk-1234567890abcdef", true]]),
      x_api_key: 1234,
      "x-api-key": 9999,
    }).value;
    const pwStr: string = scrubbedCred.password;
    const dbStr: string = scrubbedCred.databaseUrl;
    const tokStr: string = scrubbedCred.accessToken;
    const headerStr: string = scrubbedCred["x-api-key"];
    const nonHeaderNum: number = scrubbedCred.x_api_key;
    expect(pwStr).toBe(REDACTED_SECRET);
    expect(dbStr).toBe(REDACTED_SECRET);
    expect(tokStr).toBe(REDACTED_SECRET);
    expect(headerStr).toBe(REDACTED_SECRET);
    expect(nonHeaderNum).toBe(1234);
  });

  it("scrubs sensitive headers/keys, non-plain objects, circular refs, __proto__, and cassette metadata", () => {
    const hdrRes = scrubHeadersDetailed({
      "X-Goog-Api-Key": "custom-gemini-proxy-key",
      "Set-Cookie": ["sid=secret1", "csrf=secret2"],
      "X-Custom": ["contact alice@example.com", "ok"],
    });
    expect(hdrRes.value?.["X-Goog-Api-Key"]).toBe(REDACTED_SECRET);
    expect(hdrRes.value?.["Set-Cookie"]).toEqual([REDACTED_SECRET, REDACTED_SECRET]);
    expect(hdrRes.value?.["X-Custom"]).toEqual([`contact ${REDACTED_PII}`, "ok"]);

    class FakeCandidate {
      text = "Reach alice@example.com";
    }
    const circular: Record<string, unknown> = {
      apiKey: "custom-secret-999",
      password: "hunter2password",
      prompt_tokens: 42,
      headers: [["x-goog-api-key", "tuple-secret"]],
      candidate: new FakeCandidate(),
      url: new URL("https://example.com/v1?key=url-secret-123"),
    };
    circular.self = circular;

    const valRes = scrubValueDetailed(circular);
    expect(valRes.value.apiKey).toBe(REDACTED_SECRET);
    expect(valRes.value.password).toBe(REDACTED_SECRET);
    expect(valRes.value.prompt_tokens).toBe(42);
    expect(valRes.value.headers).toEqual([["x-goog-api-key", REDACTED_SECRET]]);
    expect((valRes.value.candidate as { text: string }).text).toBe(`Reach ${REDACTED_PII}`);
    expect(valRes.value.url).toBe(`https://example.com/v1?key=${REDACTED_SECRET}`);
    expect(valRes.value.self).toBe("[CIRCULAR]");

    // __proto__ stays own property without mutating prototype
    const protoPayload = JSON.parse('{"__proto__":{"authorization":"raw-secret"},"ok":1}') as Record<string, unknown>;
    const protoRes = scrubValueDetailed(protoPayload);
    expect(Object.prototype.hasOwnProperty.call(protoRes.value, "__proto__")).toBe(true);
    expect(Object.getPrototypeOf(protoRes.value)).toBe(Object.prototype);
    expect((Object.getOwnPropertyDescriptor(protoRes.value, "__proto__")?.value as Record<string, string>).authorization).toBe(REDACTED_SECRET);

    // Sensitive subtree at depth limit must be replaced with secret marker (not leaked)
    let deep: Record<string, unknown> = { password: { raw: "deep-secret-val" } };
    for (let i = 0; i < 63; i += 1) deep = { n: deep };
    const deepRes = scrubValueDetailed(deep);
    expect(JSON.stringify(deepRes.value)).not.toContain("deep-secret-val");
    expect(JSON.stringify(deepRes.value)).toContain(REDACTED_SECRET);

    const cassette: CassetteV1 = {
      schemaVersion: "evalvcr.cassette.v1",
      id: "c1",
      name: "demo alice@example.com",
      createdAt: "2026-01-01T00:00:00.000Z",
      updatedAt: "2026-01-01T00:00:00.000Z",
      runtime: { language: "typescript", sdkVersion: "0.1.2" },
      scrubbing: { enabled: true, redactedCount: 0, rulesApplied: [] },
      metadata: { apiKey: "meta-secret", owner: "bob@example.org" },
      interactions: [],
    };
    const scrubbedCas = scrubCassette(cassette);
    expect(scrubbedCas.name).toBe(`demo ${REDACTED_PII}`);
    expect((scrubbedCas.metadata as Record<string, string>).apiKey).toBe(REDACTED_SECRET);
    expect((scrubbedCas.metadata as Record<string, string>).owner).toBe(REDACTED_PII);
  });

  it("stays strictly linear O(N) on adversarial ReDoS payloads", () => {
    const makePayloads = (countScale: number) => ({
      dbAttack: "postgres://a:".repeat(Math.round(8000 * countScale)) + "!",
      emailDots: "a.".repeat(Math.round(8000 * countScale)) + "!",
      emailAt:
        "a.".repeat(Math.round(4000 * countScale)) +
        "@" +
        "a.".repeat(Math.round(4000 * countScale)) +
        "1",
      orphanPems: `${["-----BEGIN", "PRIVATE KEY-----"].join(" ")} `.repeat(
        Math.round(1500 * countScale)
      ),
    });

    const runBatch = (p: ReturnType<typeof makePayloads>): number => {
      const start = performance.now();
      expect(scrubText(p.dbAttack)).toBe(p.dbAttack);
      expect(scrubText(p.emailDots)).toBe(p.emailDots);
      expect(scrubText(p.emailAt)).toBe(p.emailAt);
      expect(scrubText(p.orphanPems)).toBe(p.orphanPems);
      return performance.now() - start;
    };

    const small = makePayloads(1 / 16);
    const full = makePayloads(1);

    // Warm up JIT/regex compilation on both scales before timing
    runBatch(small);
    runBatch(full);

    // Equal-work 16x split: 16 runs of N/16 process the exact same total input bytes as 1 run of N.
    // Linear O(N) yields ratio ~1.0; quadratic O(N^2) yields ratio ~16.0 (decisively > 5).
    const smallSamples: number[] = [];
    const fullSamples: number[] = [];
    for (let round = 0; round < 3; round += 1) {
      const s0 = performance.now();
      for (let i = 0; i < 16; i += 1) {
        runBatch(small);
      }
      smallSamples.push(performance.now() - s0);
      fullSamples.push(runBatch(full));
    }

    const tSmallTotal = Math.min(...smallSamples);
    const tFull = Math.min(...fullSamples);
    expect(tFull).toBeLessThan(2000);
    expect(tFull / Math.max(tSmallTotal, 0.5)).toBeLessThan(5);
  });
});

describe("runner & interceptor hardening", () => {
  it("scrubs secrets from upstream error messages stored in ReportV1", async () => {
    const dir = makeTempDir();
    const leakedKey = ["AIza", "SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGt999"].join("");
    defineEval("err-scrub-suite", {
      data: [{ name: "fail-case", input: "go" }],
      task: async () => {
        throw new Error(`403 https://generativelanguage.googleapis.com/v1beta?key=${leakedKey}`);
      },
    });
    const report = await runEvals({ mode: "auto", cassetteDir: dir, storageDir: join(dir, "store") });
    const trialErr = report.suites[0]!.cases[0]!.trials[0]!.error ?? "";
    expect(trialErr).not.toContain(leakedKey);
    expect(trialErr).toContain(REDACTED_SECRET);
  });

  it("hardens Gemini credential scrubbing, empty models/ prefix, thought parts, and throwing getters", async () => {
    const dir = makeTempDir();
    class ThrowingTextResp {
      candidates = [
        {
          content: {
            parts: [
              { text: "internal chain of thought", thought: true },
              { text: "Final visible answer" },
            ],
          },
          finishReason: "STOP",
        },
      ];
      get text(): string {
        throw new Error("blocked response");
      }
    }

    await withVCR({ name: "gemini-hard", cassetteDir: dir, mode: "record" }, async (vcr) => {
      const ai = wrapGoogleGenAI(
        {
          models: {
            async generateContent() {
              return new ThrowingTextResp() as unknown as Record<string, unknown>;
            },
          },
        },
        vcr
      );
      const res = await ai.models.generateContent({
        model: "models/",
        contents: "hi",
        config: { httpOptions: { headers: { "x-goog-api-key": "custom-gemini-secret" } } },
      });
      expect(res.text).toBe("Final visible answer");
    });

    const rawJson = readFileSync(join(dir, "gemini-hard.evalvcr.json"), "utf8");
    expect(rawJson).not.toContain("custom-gemini-secret");
    expect(rawJson).toContain("models/gemini:generateContent");
    const parsed = JSON.parse(rawJson) as CassetteV1;
    expect(parsed.interactions[0]!.response.sdk?.text).toBe("Final visible answer");
  });

  it("extracts streamed toolCalls, real OpenAI Responses events, and eager Anthropic stream snapshots", async () => {
    const dir = makeTempDir();
    await withVCR({ name: "stream-hard", cassetteDir: dir, mode: "record" }, async (vcr) => {
      const openai = wrapOpenAI(
        {
          chat: {
            completions: {
              async create() {
                return (async function* () {
                  yield {
                    choices: [
                      { delta: { tool_calls: [{ index: 0, id: "tc_1", function: { name: "get_order", arguments: '{"id":' } }] } },
                    ],
                  };
                  yield {
                    choices: [
                      { delta: { tool_calls: [{ index: 0, function: { arguments: '42}' } }] }, finish_reason: "tool_calls" },
                    ],
                  };
                })();
              },
            },
          },
          responses: {
            async create() {
              return (async function* () {
                yield { type: "response.function_call_arguments.delta", delta: '{"order":"ORD-1"}' };
                yield { type: "response.output_text.delta", delta: "Done." };
                yield {
                  type: "response.completed",
                  response: { status: "completed", usage: { input_tokens: 10, output_tokens: 5, total_tokens: 15 } },
                };
              })();
            },
          },
        },
        vcr
      );
      expect(openai.chat!.completions).toBe(openai.chat!.completions);
      for await (const _ of (await openai.chat!.completions.create({ model: "gpt-4o-mini", stream: true })) as AsyncIterable<unknown>) {
        // consume
      }
      for await (const _ of (await openai.responses!.create({ model: "gpt-4o-mini", stream: true })) as AsyncIterable<unknown>) {
        // consume
      }

      let liveSeenMessages: unknown;
      const anthropic = wrapAnthropic(
        {
          messages: {
            async create() {
              return {};
            },
            stream(forwardedParams) {
              return (async function* () {
                liveSeenMessages = forwardedParams.messages;
                yield { type: "content_block_start", index: 0, content_block: { type: "tool_use", id: "tu_1", name: "lookup", input: {} } };
                yield { type: "content_block_delta", index: 0, delta: { type: "input_json_delta", partial_json: '{"k":"v"}' } };
                yield { type: "content_block_delta", index: 1, delta: { type: "text_delta", text: "ok-text" } };
                yield { type: "message_delta", delta: { stop_reason: "tool_use" }, usage: { output_tokens: 4 } };
              })();
            },
          },
        },
        vcr
      );
      const mutableParams = { model: "claude-sonnet-4-5", messages: [{ role: "user", content: "initial" }] };
      const stream = anthropic.messages.stream!(mutableParams) as AsyncIterable<Record<string, unknown>> & {
        finalText: () => Promise<string>;
      };
      mutableParams.messages.push({ role: "user", content: "MUTATED_AFTER_CALL" });
      expect(await stream.finalText()).toBe("ok-text");
      expect(liveSeenMessages).toEqual([{ role: "user", content: "initial" }]);
    });

    const parsed = JSON.parse(readFileSync(join(dir, "stream-hard.evalvcr.json"), "utf8")) as CassetteV1;
    expect(parsed.interactions[0]!.response.sdk?.toolCalls).toEqual([
      { id: "tc_1", name: "get_order", args: { id: 42 } },
    ]);
    expect(parsed.interactions[1]!.response.sdk?.text).toBe("Done.");
    expect(parsed.interactions[1]!.response.sdk?.finishReason).toBe("completed");
    expect(parsed.interactions[1]!.usage).toEqual({ inputTokens: 10, outputTokens: 5, totalTokens: 15 });
    expect(parsed.interactions[2]!.response.sdk?.toolCalls).toEqual([
      { id: "tu_1", name: "lookup", args: { k: "v" } },
    ]);
    expect(JSON.stringify(parsed.interactions[2]!.request.body)).not.toContain("MUTATED_AFTER_CALL");
  });
});
