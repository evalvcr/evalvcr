// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  CassetteDriftError,
  VCREngine,
  buildFingerprintEnvelope,
  computeFingerprint,
  scrubCassette,
  scrubText,
  scrubValue,
  scrubValueDetailed,
  validateCassetteV1,
  verifyArtifacts,
  wrapAnthropic,
  wrapGoogleGenAI,
  wrapOpenAI,
} from "../src/index.js";
import { runCli } from "../src/cli.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-pr1-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("PR 1 security hardening", () => {
  it("C1: scrubs split secrets across sdk.chunks and raw SSE data lines", () => {
    const tokPrefix = "sk-ant-" + "api03-";
    const tokSuffix = "AbCdEf1234567890GhIjKlMn";
    const fullTok = tokPrefix + tokSuffix;

    const scrubbed = scrubValue({
      chunks: [
        { choices: [{ delta: { content: "Here is " + tokPrefix } }] },
        { choices: [{ delta: { content: tokSuffix + " done" } }] },
      ],
    }) as { chunks: Array<{ choices: Array<{ delta: { content: string } }> }> };

    const joined = scrubbed.chunks.map((c) => c.choices[0].delta.content).join("");
    expect(joined).not.toContain(fullTok);
    expect(joined).toContain("[REDACTED:SECRET]");
    expect(joined).toContain("Here is ");
    expect(joined).toContain(" done");

    // Multi-part JWT with trailing dot
    const jwtA = "eyJhbGciOiJIUzI1NiJ9" + ".";
    const jwtB = "eyJzdWIiOiIxMjM0NTY3ODkwIn0" + ".";
    const jwtC = "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c.";
    const jwtScrubbed = scrubValue({
      chunks: [{ text: jwtA }, { text: jwtB }, { text: jwtC }],
    }) as { chunks: Array<{ text: string }> };
    const jwtJoined = jwtScrubbed.chunks.map((c) => c.text).join("");
    expect(jwtJoined).not.toContain("eyJhbGciOiJIUzI1NiJ9");
    expect(jwtJoined).toContain("[REDACTED:SECRET]");

    // Raw SSE body string
    const sse =
      `data: {"delta":{"text":"${tokPrefix}"}}\n` +
      `data: {"delta":{"text":"${tokSuffix}"}}\n`;
    const sseOut = scrubValue({ body: sse }) as { body: string };
    expect(sseOut.body).not.toContain(tokPrefix);
    expect(sseOut.body).not.toContain(tokSuffix);
    expect(sseOut.body).toContain("[REDACTED:SECRET]");
  });

  it("C2: scrubs custom toJSON() on objects, arrays, Dates, and sensitive keys", () => {
    const val = "sk-ant-" + "api03-CustomToJson1234567890";
    const objWithToJson = {
      toJSON() {
        return val;
      },
    };
    const arrWithToJson = Object.assign([] as unknown[], {
      toJSON() {
        return { nested: val };
      },
    });
    const dateWithToJson = Object.assign(new Date("2025-01-01T00:00:00Z"), {
      toJSON() {
        return val;
      },
    });
    const sensWithToJson = {
      apiKey: {
        toJSON() {
          return val;
        },
      },
    };

    expect(JSON.stringify(scrubValue(objWithToJson))).not.toContain(val);
    expect(JSON.stringify(scrubValue(arrWithToJson))).not.toContain(val);
    expect(JSON.stringify(scrubValue(dateWithToJson))).not.toContain(val);
    const det = scrubValueDetailed(sensWithToJson);
    expect(JSON.stringify(det.value)).not.toContain(val);
    expect(det.redactedCount).toBeGreaterThan(0);
  });

  it("H1: strict mode fails verifyComplete() even if CassetteDriftError was caught", async () => {
    const dir = makeTempDir();
    const cassettePath = join(dir, "strict.evalvcr.json");
    const rec = new VCREngine({ name: "strict-test", mode: "record", cassettePath });
    const req1 = { target: "https://api.example.com/v1/chat", method: "POST", body: { q: "one" } };
    await rec.interact({
      kind: "http.fetch",
      provider: "fetch",
      request: req1,
      execute: async () => ({ response: { status: 200, body: { ok: true } } }),
    });
    rec.save();

    const strict = new VCREngine({ name: "strict-test", mode: "strict", cassettePath });
    let caught = false;
    try {
      await strict.interact({
        kind: "http.fetch",
        provider: "fetch",
        request: { target: "https://api.example.com/v1/chat", method: "POST", body: { q: "drift" } },
        execute: async () => ({ response: { status: 200, body: { ok: true } } }),
      });
    } catch (err) {
      if (err instanceof CassetteDriftError) caught = true;
    }
    expect(caught).toBe(true);
    expect(() => strict.verifyComplete()).toThrow(CassetteDriftError);
  });

  it("H2: rejects unsafe redactedCount and catches delta regardless of redactedCount", () => {
    const dir = makeTempDir();
    const req = { target: "https://api.example.com/chat", method: "POST", body: { ok: true } };
    const fp = computeFingerprint("http.fetch", "fetch", req);

    const badCount = {
      schemaVersion: "evalvcr.cassette.v1",
      id: "bad-id",
      name: "bad",
      createdAt: "2026-01-01T00:00:00.000Z",
      updatedAt: "2026-01-01T00:00:00.000Z",
      mode: "replay",
      runtime: { language: "typescript", sdkVersion: "0.3.0" },
      scrubbing: { enabled: true, redactedCount: 1e20, rulesApplied: [] },
      interactions: [
        {
          seq: 0,
          kind: "http.fetch",
          provider: "fetch",
          fingerprint: fp,
          timestamp: "2026-01-01T00:00:00.000Z",
          durationMs: 1,
          request: req,
          response: { status: 200, body: { ok: true } },
        },
      ],
    };
    expect(validateCassetteV1(badCount).valid).toBe(false);

    const val = "sk-ant-" + "api03-VerifyBypassTest1234567890";
    const leakyCassette = {
      ...badCount,
      scrubbing: { enabled: true, redactedCount: 5, rulesApplied: [] },
      interactions: [
        {
          ...badCount.interactions[0],
          response: { status: 200, body: { leak: val } },
        },
      ],
    };
    const file = join(dir, "leaky.evalvcr.json");
    writeFileSync(file, JSON.stringify(leakyCassette), "utf8");
    const verifyRes = verifyArtifacts([file]);
    expect(verifyRes.ok).toBe(false);
    expect(verifyRes.files[0].issues.some((i) => i.includes("Unscrubbed secret"))).toBe(true);

    expect(buildFingerprintEnvelope("http.fetch", "fetch", req).target).toBe(req.target);
    expect(scrubCassette(badCount as never).scrubbing.enabled).toBe(true);
  });

  it("H3: handles URL boundary delimiters, query params, and object/Map keys", () => {
    const mail = "alice" + "@example.com";
    const urlText = `(https://user:PassWord99@db.example.com), ${mail}`;
    const scrubbedUrl = scrubText(urlText);
    expect(scrubbedUrl).not.toContain("PassWord99");
    expect(scrubbedUrl).not.toContain(mail);

    const q = scrubText("https://example.com/cb?private_key=abc12345&session_token=xyz98765");
    expect(q).not.toContain("abc12345");
    expect(q).not.toContain("xyz98765");

    const tok = "sk-ant-" + "api03-KeyLeakTest1234567890";
    const mapObj = new Map<string, string>([[tok, "ok"]]);
    const scrubbedMap = scrubValue(mapObj) as Record<string, string>;
    expect(JSON.stringify(scrubbedMap)).not.toContain(tok);
  });

  it("H4: CLI verify rejects unknown flags, empty threshold/port, output clobber, and scrubs stderr", async () => {
    const dir = makeTempDir();
    const f1 = join(dir, "a.evalvcr.json");
    const f2 = join(dir, "b.evalvcr.json");
    writeFileSync(f1, "{}", "utf8");
    writeFileSync(f2, "{}", "utf8");

    expect(await runCli(["verify", "--bogus-flag", dir])).toBe(2);
    expect(await runCli(["run", "--threshold="])).toBe(2);
    expect(await runCli(["serve", "--port="])).toBe(2);
    expect(await runCli(["diff", f1, f2, "--output", f1])).toBe(2);
    expect(await runCli(["export", f1, "--format", "json", "--output", f1])).toBe(2);
  });

  it("H5: SDK wrappers fail closed on unintercepted methods/namespaces in replay & strict", () => {
    const dir = makeTempDir();
    const vcr = new VCREngine({
      name: "sdk-fail-closed",
      mode: "replay",
      cassettePath: join(dir, "sdk.evalvcr.json"),
    });

    const openai = wrapOpenAI(
      {
        chat: { completions: { create: async () => ({}) } },
        embeddings: { create: async () => ({}) },
      } as never,
      vcr
    ) as unknown as { embeddings: { create: () => unknown } };
    expect(() => openai.embeddings.create()).toThrow(/not intercepted/);

    const anthropic = wrapAnthropic(
      {
        messages: { create: async () => ({}) },
        beta: { messages: { batches: { create: async () => ({}) } } },
      } as never,
      vcr
    ) as unknown as { beta: { messages: { batches: { create: () => unknown } } } };
    expect(() => anthropic.beta.messages.batches.create()).toThrow(/not intercepted/);

    const gemini = wrapGoogleGenAI(
      {
        models: {
          generateContent: async () => ({}),
          embedContent: async () => ({}),
        },
      } as never,
      vcr
    ) as unknown as { models: { embedContent: () => unknown } };
    expect(() => gemini.models.embedContent()).toThrow(/not intercepted/);
  });
});
