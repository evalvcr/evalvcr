// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/normalizers.test.ts
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { findPython } from "./python-bin.js";
import {
  canonicalJson,
  CassetteDriftError,
  clearRegisteredSuites,
  computeFingerprint,
  defineEval,
  fieldNormalizer,
  iso8601Normalizer,
  matchesNormalizerPath,
  patternNormalizer,
  runEvals,
  scrubCassette,
  unixTimestampNormalizer,
  uuidNormalizer,
  volatileFieldsPreset,
  withVCR,
} from "../src/index.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-norm-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  clearRegisteredSuites();
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe("shape-preserving request normalizers", () => {
  it("preserves exact backward-compatible SHA-256 fingerprints when unset", async () => {
    const dir = makeTempDir();
    const cassettePath = join(dir, "baseline.evalvcr.json");
    const req = {
      method: "POST",
      target: "https://api.example.test/v1/turns",
      body: { requestId: "550e8400-e29b-41d4-a716-446655440000", ok: true },
    };

    await withVCR({ name: "baseline", cassettePath, mode: "record" }, async (vcr) => {
      await vcr.interact({
        kind: "http.fetch",
        provider: "example.test",
        request: req,
        execute: () => ({ response: { status: 200, body: { reply: "hi" } } }),
      });
    });

    const saved = JSON.parse(readFileSync(cassettePath, "utf8")) as {
      interactions: Array<{ fingerprint: string }>;
    };
    expect(saved.interactions[0]?.fingerprint).toBe(
      computeFingerprint("http.fetch", "example.test", req)
    );
  });

  it("replays strictly with fresh UUID, ISO-8601, and Unix epoch ms, and rejects malformed shapes", async () => {
    const dir = makeTempDir();
    const cassettePath = join(dir, "multi-turn.evalvcr.json");
    const normalizers = [
      uuidNormalizer({ paths: ["body.requestId"] }),
      iso8601Normalizer({ paths: ["body.sentAt"] }),
      unixTimestampNormalizer({ paths: ["body.tsMs"], unit: "milliseconds" }),
    ];

    await withVCR(
      { name: "multi-turn", cassettePath, mode: "record", requestNormalizers: normalizers },
      async (vcr) => {
        await vcr.interact({
          kind: "http.fetch",
          provider: "example.test",
          request: {
            method: "POST",
            target: "https://api.example.test/v1/chat",
            body: {
              requestId: "11111111-2222-4333-8444-555555555555",
              sentAt: "2026-12-14T10:15:30.123Z",
              tsMs: 1797243330123,
              prompt: "hello",
            },
          },
          execute: () => ({ response: { status: 200, body: { ok: true } } }),
        });
      }
    );

    const saved = JSON.parse(readFileSync(cassettePath, "utf8"));
    expect(saved.interactions[0].request.body).toEqual({
      requestId: "<uuid>",
      sentAt: "<iso8601>",
      tsMs: "<unix-ms>",
      prompt: "hello",
    });

    // scrubCassette stays a no-op with identical fingerprint (matches `evalvcr scrub --check`)
    const rescrubbed = scrubCassette(saved);
    expect(rescrubbed.interactions[0].fingerprint).toBe(saved.interactions[0].fingerprint);

    // Fresh valid values replay strictly
    await withVCR(
      { name: "multi-turn", cassettePath, mode: "strict", requestNormalizers: normalizers },
      async (vcr) => {
        const hit = await vcr.interact({
          kind: "http.fetch",
          provider: "example.test",
          request: {
            method: "POST",
            target: "https://api.example.test/v1/chat",
            body: {
              requestId: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
              sentAt: "2026-12-14T18:59:59+07:00",
              tsMs: 1797274799000,
              prompt: "hello",
            },
          },
          execute: () => {
            throw new Error("must not call live endpoint");
          },
        });
        expect(hit.response.body).toEqual({ ok: true });
      }
    );

    // Malformed UUID, invalid calendar date, boolean, and wrong-scale integer must fail with CassetteDriftError
    for (const badBody of [
      { requestId: "not-a-uuid", sentAt: "2026-12-14T10:15:30Z", tsMs: 1797243330123, prompt: "hello" },
      { requestId: "", sentAt: "2026-12-14T10:15:30Z", tsMs: 1797243330123, prompt: "hello" },
      { requestId: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", sentAt: "2026-02-30T00:00:00Z", tsMs: 1797243330123, prompt: "hello" },
      { requestId: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", sentAt: "2026-99-99T99:99:99Z", tsMs: 1797243330123, prompt: "hello" },
      { requestId: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", sentAt: "2026-12-14T10:15:30Z", tsMs: true, prompt: "hello" },
      { requestId: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", sentAt: "2026-12-14T10:15:30Z", tsMs: 0, prompt: "hello" },
      { requestId: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", sentAt: "2026-12-14T10:15:30Z", tsMs: 123, prompt: "hello" },
    ]) {
      await expect(
        withVCR(
          { name: "multi-turn", cassettePath, mode: "strict", requestNormalizers: normalizers },
          async (vcr) => {
            await vcr.interact({
              kind: "http.fetch",
              provider: "example.test",
              request: {
                method: "POST",
                target: "https://api.example.test/v1/chat",
                body: badBody,
              },
              execute: () => ({ response: { status: 200 } }),
            });
          }
        )
      ).rejects.toBeInstanceOf(CassetteDriftError);
    }

    // Check field-level diff reports expected="<uuid>" actual="not-a-uuid"
    try {
      await withVCR(
        { name: "multi-turn", cassettePath, mode: "strict", requestNormalizers: normalizers },
        async (vcr) => {
          await vcr.interact({
            kind: "http.fetch",
            provider: "example.test",
            request: {
              method: "POST",
              target: "https://api.example.test/v1/chat",
              body: {
                requestId: "not-a-uuid",
                sentAt: "2026-12-14T10:15:30Z",
                tsMs: 1797243330123,
                prompt: "hello",
              },
            },
            execute: () => ({ response: { status: 200 } }),
          });
        }
      );
      expect.unreachable("expected CassetteDriftError");
    } catch (err) {
      expect(err).toBeInstanceOf(CassetteDriftError);
      const drift = err as CassetteDriftError;
      expect(drift.diffs).toEqual([
        { path: "body.requestId", expected: "<uuid>", actual: "not-a-uuid" },
      ]);
    }
  });

  it("supports wildcard paths, inline replacement, patternNormalizer, fieldNormalizer, and pre-existing unnormalized cassettes", async () => {
    const dir = makeTempDir();
    const cassettePath = join(dir, "legacy.evalvcr.json");

    // Record WITHOUT normalizers (pre-existing cassette on disk)
    await withVCR({ name: "legacy", cassettePath, mode: "record" }, async (vcr) => {
      await vcr.interact({
        kind: "http.fetch",
        provider: "example.test",
        request: {
          method: "POST",
          target: "https://api.example.test/runs/11111111-2222-4333-8444-555555555555/events",
          body: {
            messages: [{ id: "nonce_0001", ts: 1797243330 }],
            unscopedUuid: "99999999-8888-4777-8666-555555555555",
          },
        },
        execute: () => ({ response: { status: 200, body: { saved: true } } }),
      });
    });

    const normalizers = [
      uuidNormalizer({ paths: ["target"], inline: true }),
      patternNormalizer({
        pattern: /^nonce_[0-9]+$/,
        placeholder: "<nonce>",
        paths: ["body.messages[*].id"],
      }),
      unixTimestampNormalizer({ paths: ["body.messages[*].ts"], unit: "seconds" }),
    ];

    // Pre-existing unnormalized cassette replays cleanly in both strict and replay modes
    for (const mode of ["strict", "replay"] as const) {
      await withVCR(
        { name: "legacy", cassettePath, mode, requestNormalizers: normalizers },
        async (vcr) => {
          const res = await vcr.interact({
            kind: "http.fetch",
            provider: "example.test",
            request: {
              method: "POST",
              target: "https://api.example.test/runs/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee/events",
              body: {
                messages: [{ id: "nonce_9999", ts: 1797249999 }],
                unscopedUuid: "99999999-8888-4777-8666-555555555555",
              },
            },
            execute: () => {
              throw new Error("live call forbidden");
            },
          });
          expect(res.response.body).toEqual({ saved: true });
        }
      );
    }

    // Unscoped field must still drift if changed
    await expect(
      withVCR(
        { name: "legacy", cassettePath, mode: "strict", requestNormalizers: normalizers },
        async (vcr) => {
          await vcr.interact({
            kind: "http.fetch",
            provider: "example.test",
            request: {
              method: "POST",
              target: "https://api.example.test/runs/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee/events",
              body: {
                messages: [{ id: "nonce_9999", ts: 1797249999 }],
                unscopedUuid: "00000000-0000-4000-8000-000000000000",
              },
            },
            execute: () => ({ response: { status: 200 } }),
          });
        }
      )
    ).rejects.toBeInstanceOf(CassetteDriftError);

    // fieldNormalizer + secret defense-in-depth re-scrubbing
    const secDir = makeTempDir();
    const secPath = join(secDir, "sec.evalvcr.json");
    const secretLikeToken = "sk-proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2";
    await withVCR(
      {
        name: "sec",
        cassettePath: secPath,
        mode: "record",
        requestNormalizers: [fieldNormalizer(["body.note"], () => secretLikeToken)],
      },
      async (vcr) => {
        await vcr.interact({
          kind: "http.fetch",
          provider: "example.test",
          request: { method: "POST", target: "https://api.example.test/x", body: { note: "ok" } },
          execute: () => ({ response: { status: 200 } }),
        });
      }
    );
    const secRaw = readFileSync(secPath, "utf8");
    expect(secRaw).not.toContain(secretLikeToken);
    expect(secRaw).toContain("[REDACTED:SECRET]");
  });

  it("threads requestNormalizers through defineEval and runEvals", async () => {
    const dir = makeTempDir();
    const cassetteDir = join(dir, "cassettes");
    let seqId = "11111111-1111-4111-8111-111111111111";

    defineEval("runner-norm", {
      cassetteDir,
      requestNormalizers: [uuidNormalizer({ paths: ["body.traceId"] })],
      data: [{ name: "turn", input: { prompt: "ping" }, expected: "pong" }],
      async task({ prompt }, ctx) {
        const res = await ctx.vcr.interact({
          kind: "http.fetch",
          provider: "example.test",
          request: {
            method: "POST",
            target: "https://api.example.test/turn",
            body: { prompt, traceId: seqId },
          },
          execute: () => ({ response: { status: 200, body: { text: "pong" } } }),
        });
        return (res.response.body as { text: string }).text;
      },
    });

    const rec = await runEvals({ mode: "record", noPersist: true });
    expect(rec.status).toBe("passed");

    seqId = "22222222-2222-4222-8222-222222222222";
    const rep = await runEvals({ mode: "strict", noPersist: true });
    expect(rep.status).toBe("passed");
  });

  it("handles pathological bracket paths in linear time and matches patternNormalizer alternations", () => {
    const start = performance.now();
    expect(matchesNormalizerPath("[".repeat(5000), ["body.id"])).toBe(false);
    expect(performance.now() - start).toBeLessThan(200);

    const norm = patternNormalizer({
      pattern: /a|ab/,
      placeholder: "<tok>",
      paths: ["body.token"],
    });
    const out = norm(
      { target: "https://api.example.test", body: { token: "ab" } },
      { kind: "http.fetch", provider: "example.test" }
    );
    expect((out.body as { token: string }).token).toBe("<tok>");
  });

  it("volatileFieldsPreset normalizes volatile keys by shape, honors overrides, and matches Python hashes byte-for-byte", () => {
    const req = {
      method: "POST",
      target: "https://api.example.test/v1/chat",
      body: {
        id: "chatcmpl-999",
        created: 1735689600,
        request_id: "11111111-2222-4333-8444-555555555555",
        timestamp: "2026-12-17T10:15:30Z",
        meta: {
          id: 42,
          timestamp: 1735689600123,
          trace_id: "trace-abc",
        },
        prompt: "keep intact",
      },
    };
    const preset = volatileFieldsPreset({ extraKeys: ["trace_id"] });
    const ctx = { kind: "http.fetch" as const, provider: "example.test" };
    const normalized = preset(req, ctx);

    expect(normalized.body).toEqual({
      id: "<string>",
      created: "<unix-s>",
      request_id: "<uuid>",
      timestamp: "<iso8601>",
      meta: {
        id: "<int>",
        timestamp: "<unix-ms>",
        trace_id: "<string>",
      },
      prompt: "keep intact",
    });

    // Opt-in only: default computeFingerprint on raw request stays distinct from modified volatile values.
    const rawOther = {
      ...req,
      body: { ...req.body, id: "chatcmpl-other" },
    };
    expect(computeFingerprint("http.fetch", "example.test", req)).not.toBe(
      computeFingerprint("http.fetch", "example.test", rawOther)
    );
    expect(computeFingerprint("http.fetch", "example.test", normalized)).toBe(
      computeFingerprint("http.fetch", "example.test", preset(rawOther, ctx))
    );

    const pythonBin = findPython();
    if (pythonBin) {
      const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
      const pyScript = [
        "import json, sys",
        "from evalvcr import canonical_json, compute_fingerprint, volatile_fields_preset",
        "req = json.loads(sys.argv[1])",
        "norm = volatile_fields_preset(extra_keys=['trace_id'])(req, {'kind': 'http.fetch', 'provider': 'example.test'})",
        "print(json.dumps({'canon': canonical_json(norm), 'fp': compute_fingerprint('http.fetch', 'example.test', norm)}))",
      ].join("\n");
      const pyOut = spawnSync(pythonBin, ["-c", pyScript, JSON.stringify(req)], {
        cwd: repoRoot,
        env: { ...process.env, PYTHONPATH: resolve(repoRoot, "python/evalvcr/src") },
        encoding: "utf8",
      });
      expect(pyOut.status).toBe(0);
      const parsed = JSON.parse(pyOut.stdout.trim()) as { canon: string; fp: string };
      expect(parsed.canon).toBe(canonicalJson(normalized));
      expect(parsed.fp).toBe(computeFingerprint("http.fetch", "example.test", normalized));
    }
  });
});

it("strictly replays typed volatile placeholders", async () => {
  const cassettePath = join(makeTempDir(), "typed.evalvcr.json");
  for (const mode of ["record", "strict"] as const) {
    await withVCR({ name: "typed", cassettePath, mode, requestNormalizers: [volatileFieldsPreset({ paths: [] })] }, async (vcr) => {
      await vcr.interact({
        kind: "http.fetch",
        provider: "example.test",
        request: { target: "https://example.test", body: { id: mode === "record" ? 42 : 43, created: 1700000000 } },
        execute: () => {
          expect(mode).toBe("record");
          return { response: { status: 200 } };
        },
      });
    });
  }
});
