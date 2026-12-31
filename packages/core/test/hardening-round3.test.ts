// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/hardening-round3.test.ts
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { CassetteMissError, VCREngine, withVCR } from "../src/cassette.js";
import { createVCRFetch } from "../src/interceptors/fetch.js";
import {
  computeFingerprint,
  computeFingerprintFromScrubbed,
} from "../src/schemas.js";
import { scrubValue } from "../src/scrub.js";
import type { CassetteInteractionRequestV1, CassetteV1 } from "../src/types.js";

const here = dirname(fileURLToPath(import.meta.url));
const cliPath = resolve(here, "../dist/cli.js");
const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-hard3-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("hardening round 3", () => {
  it("does not wipe an existing cassette when withVCR throws in record mode unless saveOnError", async () => {
    const dir = makeTempDir();
    await withVCR({ name: "keep-me", cassetteDir: dir, mode: "record" }, async (vcr) => {
      await vcr.interact({
        kind: "http.fetch",
        provider: "api",
        request: { method: "GET", target: "https://api.test/keep", body: { n: 1 } },
        execute: () => ({ response: { status: 200, body: { kept: true } } }),
      });
    });
    const cassettePath = join(dir, "keep-me.evalvcr.json");
    const before = readFileSync(cassettePath, "utf8");

    await expect(
      withVCR({ name: "keep-me", cassetteDir: dir, mode: "record" }, async (vcr) => {
        await vcr.interact({
          kind: "http.fetch",
          provider: "api",
          request: { method: "GET", target: "https://api.test/keep", body: { n: 2 } },
          execute: () => ({ response: { status: 200, body: { kept: false } } }),
        });
        throw new Error("boom");
      })
    ).rejects.toThrow("boom");
    expect(readFileSync(cassettePath, "utf8")).toBe(before);
    expect(before).toContain('"kept": true');

    await expect(
      withVCR(
        { name: "keep-me", cassetteDir: dir, mode: "record", saveOnError: true },
        async (vcr) => {
          await vcr.interact({
            kind: "http.fetch",
            provider: "api",
            request: { method: "GET", target: "https://api.test/keep", body: { n: 3 } },
            execute: () => ({ response: { status: 200, body: { saved: true } } }),
          });
          throw new Error("still boom");
        }
      )
    ).rejects.toThrow("still boom");
    const after = readFileSync(cassettePath, "utf8");
    expect(after).toContain('"saved": true');
    expect(after).not.toBe(before);
  });

  it("records parallel interact() calls in invocation order and replays that order", async () => {
    const dir = makeTempDir();
    const vcr = new VCREngine({ name: "parallel", cassetteDir: dir, mode: "record" });
    let releaseSecond: () => void = () => undefined;
    const secondGate = new Promise<void>((resolveGate) => {
      releaseSecond = resolveGate;
    });
    const first = vcr.interact({
      kind: "http.fetch",
      provider: "api",
      request: { method: "POST", target: "https://api.test/step", body: { n: 1 } },
      execute: async () => {
        await secondGate;
        return { response: { status: 200, body: { order: "first" } } };
      },
    });
    const second = vcr.interact({
      kind: "http.fetch",
      provider: "api",
      request: { method: "POST", target: "https://api.test/step", body: { n: 2 } },
      execute: async () => {
        releaseSecond();
        return { response: { status: 200, body: { order: "second" } } };
      },
    });
    const [a, b] = await Promise.all([first, second]);
    expect(a.response.body).toEqual({ order: "first" });
    expect(b.response.body).toEqual({ order: "second" });
    await vcr.save();

    const replay = new VCREngine({ name: "parallel", cassetteDir: dir, mode: "replay" });
    const r1 = await replay.interact({
      kind: "http.fetch",
      provider: "api",
      request: { method: "POST", target: "https://api.test/step", body: { n: 1 } },
      execute: () => {
        throw new Error("live forbidden");
      },
    });
    const r2 = await replay.interact({
      kind: "http.fetch",
      provider: "api",
      request: { method: "POST", target: "https://api.test/step", body: { n: 2 } },
      execute: () => {
        throw new Error("live forbidden");
      },
    });
    expect(r1.response.body).toEqual({ order: "first" });
    expect(r2.response.body).toEqual({ order: "second" });
    expect(r1.seq).toBe(0);
    expect(r2.seq).toBe(1);
  });

  it("computeFingerprintFromScrubbed equals computeFingerprint for the same request", () => {
    const request: CassetteInteractionRequestV1 = {
      method: "POST",
      target: "https://api.test/chat",
      headers: { authorization: "Bearer abcdefghijklmnop" },
      body: { prompt: "hello", api_key: "secret-value" },
      sdk: { adapter: "openai", model: "gpt-test", operation: "chat" },
    };
    expect(
      computeFingerprintFromScrubbed("llm.chat", "openai", scrubValue(request))
    ).toBe(computeFingerprint("llm.chat", "openai", request));
  });

  it("replay miss error message contains a field diff", async () => {
    const dir = makeTempDir();
    const vcr = new VCREngine({ name: "miss-diff", cassetteDir: dir, mode: "record" });
    await vcr.interact({
      kind: "llm.chat",
      provider: "openai",
      request: {
        method: "POST",
        target: "https://api.openai.com/v1/chat/completions",
        body: { prompt: "hi" },
      },
      execute: () => ({ response: { sdk: { text: "hello" } } }),
    });
    await vcr.save();

    const replay = new VCREngine({ name: "miss-diff", cassetteDir: dir, mode: "replay" });
    await expect(
      replay.interact({
        kind: "llm.chat",
        provider: "openai",
        request: {
          method: "POST",
          target: "https://api.openai.com/v1/chat/completions",
          body: { prompt: "changed" },
        },
        execute: () => ({ response: {} }),
      })
    ).rejects.toSatisfy((err: unknown) => {
      expect(err).toBeInstanceOf(CassetteMissError);
      expect((err as Error).message).toContain("body.prompt");
      expect((err as Error).message).toContain("expected=");
      expect((err as Error).message).toContain("actual=");
      return true;
    });
  });

  it("createVCRFetch replays status 204 without throwing and strips content-encoding", async () => {
    const dir = makeTempDir();
    const recorded = new VCREngine({ name: "fetch-204", cassetteDir: dir, mode: "record" });
    const liveFetch = (async () =>
      new Response(null, {
        status: 204,
        headers: {
          "content-encoding": "gzip",
          "content-length": "0",
          "x-trace": "1",
        },
      })) as typeof fetch;
    const recordingFetch = createVCRFetch(recorded, liveFetch);
    const liveResp = await recordingFetch("https://api.test/empty", { method: "DELETE" });
    expect(liveResp.status).toBe(204);
    await recorded.save();

    const replay = new VCREngine({ name: "fetch-204", cassetteDir: dir, mode: "replay" });
    const replayFetch = createVCRFetch(replay, (async () => {
      throw new Error("live fetch forbidden");
    }) as typeof fetch);
    const resp = await replayFetch("https://api.test/empty", { method: "DELETE" });
    expect(resp.status).toBe(204);
    expect(resp.headers.get("content-encoding")).toBeNull();
    expect(resp.headers.get("x-trace")).toBe("1");
    await expect(resp.text()).resolves.toBe("");
  });

  it("evalvcr scrub --check exits 1 when a cassette contains an unredacted glpat- token", () => {
    const dir = makeTempDir();
    const token = ["glpat-", "abcdefghijklmnopqrst"].join("");
    const cassette: CassetteV1 = {
      schemaVersion: "evalvcr.cassette.v1",
      id: "cas-glpat",
      name: "glpat-check",
      createdAt: "2026-12-06T00:00:00.000Z",
      updatedAt: "2026-12-06T00:00:00.000Z",
      runtime: { language: "typescript", sdkVersion: "0.1.2" },
      scrubbing: { enabled: true, redactedCount: 0, rulesApplied: [] },
      interactions: [
        {
          seq: 0,
          kind: "http.fetch",
          provider: "gitlab",
          fingerprint: "b".repeat(64),
          timestamp: "2026-12-06T00:00:00.000Z",
          durationMs: 1,
          request: { target: "https://gitlab.example/api", body: { note: token } },
          response: { status: 200, body: { ok: true } },
        },
      ],
    };
    const file = join(dir, "leak.evalvcr.json");
    mkdirSync(dir, { recursive: true });
    writeFileSync(file, `${JSON.stringify(cassette, null, 2)}\n`, "utf8");
    expect(existsSync(file)).toBe(true);

    const res = spawnSync(process.execPath, [cliPath, "scrub", dir, "--check"], {
      encoding: "utf8",
    });
    expect(res.status).toBe(1);
    expect(`${res.stdout}\n${res.stderr}`).toContain("leak.evalvcr.json");
  });

  it("runs init and a custom scorer import from an isolated temp dir with zero install", () => {
    const dir = makeTempDir();
    const init = spawnSync(process.execPath, [cliPath, "init", dir], { encoding: "utf8" });
    expect(init.status, init.stderr).toBe(0);
    const recorded = spawnSync(
      process.execPath,
      [cliPath, "run", "./evals", "--mode", "auto", "--no-persist", "--json"],
      { encoding: "utf8", cwd: dir }
    );
    expect(recorded.status, recorded.stderr).toBe(0);

    const custom = join(dir, "custom.eval.mjs");
    writeFileSync(
      custom,
      [
        'import { defineEval, createScorer } from "evalvcr";',
        'import { createScorer as scorerFactory } from "evalvcr/scorer";',
        'import { exactMatch as packaged } from "@evalvcr/scorers";',
        "const local = createScorer({ name: \"local\", scorer: () => ({ score: 1, passed: true }) });",
        "const viaSubpath = scorerFactory({ name: \"subpath\", scorer: () => ({ score: 1, passed: true }) });",
        'defineEval("zero-install", {',
        '  data: [{ name: "match", input: "ok", expected: "ok" }],',
        "  task: async (input) => input,",
        "  scorers: [local, viaSubpath, packaged()],",
        "});",
        "",
      ].join("\n"),
      "utf8"
    );
    const replay = spawnSync(
      process.execPath,
      [cliPath, "run", custom, "--mode", "replay", "--no-persist", "--json"],
      { encoding: "utf8", cwd: dir }
    );
    expect(replay.status, `${replay.stderr}\n${replay.stdout}`).toBe(0);
    expect(JSON.parse(replay.stdout).status).toBe("passed");
  }, 20_000);

  it("rejects bad benchmark flags and reports an honest 20-interaction trace", () => {
    const bench = resolve(here, "../../../scripts/benchmark.mjs");
    const help = spawnSync(process.execPath, [bench, "--help"], { encoding: "utf8" });
    expect(help.status).toBe(0);
    const bad = spawnSync(process.execPath, [bench, "--runs", "bad"], { encoding: "utf8" });
    expect(bad.status).toBe(2);
    expect(bad.stderr).toContain("evalvcr benchmark:");
    const unknown = spawnSync(process.execPath, [bench, "--unknown"], { encoding: "utf8" });
    expect(unknown.status).toBe(2);
    const json = spawnSync(process.execPath, [bench, "--runs", "5", "--json"], { encoding: "utf8" });
    expect(json.status, json.stderr).toBe(0);
    const parsed = JSON.parse(json.stdout) as {
      realisticTrace: { interactionsPerTrace: number; liveNetworkCalls: number };
    };
    expect(parsed.realisticTrace.interactionsPerTrace).toBe(20);
    expect(parsed.realisticTrace.liveNetworkCalls).toBe(0);
    expect("speedupVsSimulatedLive" in parsed).toBe(false);
  }, 30_000);

  it("keeps the reserved capture slot when execute throws", async () => {
    const dir = makeTempDir();
    const vcr = new VCREngine({ name: "tombstone", cassetteDir: dir, mode: "record" });
    await expect(
      vcr.interact({
        kind: "http.fetch",
        provider: "api",
        request: { method: "GET", target: "https://example.test/fail" },
        execute: async () => {
          throw new Error("boom");
        },
      })
    ).rejects.toThrow("boom");
    expect(vcr.getStats().capturedCount).toBe(0);
  });
});
