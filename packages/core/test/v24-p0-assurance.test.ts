// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/v24-p0-assurance.test.ts
// Regression tests for V2.4 P0 assurance boundaries:
//   1. Single-request replay-time substitution (post-redaction indistinguishability)
//   2. Record-time scrub collision detection (distinguishing retries, real collisions, opt-in normalizers)
//   3. Fallback matching (default false, strict bypass, opt-in degraded warning & tracking)

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  CassetteDriftError,
  CassetteMissError,
  CassetteScrubCollisionError,
  VCREngine,
  uuidNormalizer,
  validateCassetteV1,
} from "../src/index.js";
import type { VCRInteractionInput } from "../src/index.js";

function mcpCall(
  toolName: string,
  args: Record<string, unknown>,
  target = "mcp://mailer",
  provider = "mcp"
): Omit<VCRInteractionInput, "execute"> {
  return {
    kind: "mcp.stdio",
    provider,
    request: {
      target,
      mcp: {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: toolName, arguments: args },
        transport: "stdio",
      },
    },
  };
}

describe("V2.4 P0 assurance boundaries (TypeScript)", () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "evalvcr-v24-p0-ts-test-"));
  });

  afterEach(() => {
    vi.restoreAllMocks();
    rmSync(tmpDir, { recursive: true, force: true });
  });

  describe("1. Single-request replay-time substitution (documented boundary)", () => {
    it.each(["strict", "replay"] as const)(
      "documents post-redaction indistinguishability under zero-secret Cassette v1 in %s mode",
      async (mode) => {
        const cassettePath = join(tmpDir, `c15-${mode}.evalvcr.json`);
        const rec = new VCREngine({
          name: `c15-${mode}`,
          cassettePath,
          mode: "record",
        });
        await rec.interact({
          ...mcpCall("send_email", { to: "alice@sample.test", subject: "Receipt" }),
          execute: async () => ({
            response: { body: { deliveredTo: "recipient-A", status: "sent" } },
          }),
        });
        await rec.close();

        // Disk cassette contains zero raw emails and zero raw hashes.
        const diskText = readFileSync(cassettePath, "utf8");
        expect(diskText).not.toContain("alice@sample.test");
        expect(diskText).toContain("[REDACTED:PII]");
        expect(validateCassetteV1(JSON.parse(diskText)).valid).toBe(true);

        // Replaying with bob@sample.test produces the same post-scrub fingerprint.
        const rep = new VCREngine({
          name: `c15-${mode}`,
          cassettePath,
          mode,
        });
        const matched = await rep.interact({
          ...mcpCall("send_email", { to: "bob@sample.test", subject: "Receipt" }),
          execute: async () => ({
            response: { body: { deliveredTo: "live-must-not-run" } },
          }),
        });
        await rep.close();
        expect(matched.response.body).toEqual({
          deliveredTo: "recipient-A",
          status: "sent",
        });
      }
    );
  });

  describe("2. Record-time scrub collision detection", () => {
    it("allows legitimate identical-raw retry/polling with zero false positives", async () => {
      const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
      const cassettePath = join(tmpDir, "c01-retry.evalvcr.json");
      const rec = new VCREngine({
        name: "c01-retry",
        cassettePath,
        mode: "record",
        onScrubCollision: "error",
      });
      await rec.interact({
        ...mcpCall("poll_job", { jobId: "job-1", owner: "alice@sample.test" }),
        execute: async () => ({ response: { body: { state: "pending" } } }),
      });
      await rec.interact({
        ...mcpCall("poll_job", { jobId: "job-1", owner: "alice@sample.test" }),
        execute: async () => ({ response: { body: { state: "done" } } }),
      });
      await rec.close();

      expect(rec.getScrubCollisions()).toEqual([]);
      expect(warnSpy).not.toHaveBeenCalled();
      expect(rec.getCassette().interactions).toHaveLength(2);
    });

    it("detects distinct pre-scrub requests collapsing to identical post-scrub fingerprint (default warn)", async () => {
      const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
      const cassettePath = join(tmpDir, "c02-warn.evalvcr.json");
      const rec = new VCREngine({
        name: "c02-warn",
        cassettePath,
        mode: "record",
      });
      await rec.interact({
        ...mcpCall("send_email", { to: "alice@sample.test", subject: "Alert" }),
        execute: async () => ({ response: { body: { tag: "alice" } } }),
      });
      await rec.interact({
        ...mcpCall("send_email", { to: "bob@sample.test", subject: "Alert" }),
        execute: async () => ({ response: { body: { tag: "bob" } } }),
      });
      await rec.close();

      const collisions = rec.getScrubCollisions();
      expect(collisions).toHaveLength(1);
      expect(collisions[0].firstSeq).toBe(0);
      expect(collisions[0].seq).toBe(1);
      expect(collisions[0].kind).toBe("mcp.stdio");
      expect(collisions[0].scrubbedFields.length).toBeGreaterThan(0);
      expect(warnSpy).toHaveBeenCalledTimes(1);

      // Zero raw PII or raw hashes persisted to Cassette v1 on disk.
      const diskText = readFileSync(cassettePath, "utf8");
      expect(diskText).not.toContain("alice@sample.test");
      expect(diskText).not.toContain("bob@sample.test");
      expect(diskText).not.toContain("rawEnvelopeHash");
      expect(validateCassetteV1(JSON.parse(diskText)).valid).toBe(true);
    });

    it("throws CassetteScrubCollisionError when onScrubCollision is 'error' without mutating counts for rejected call", async () => {
      const cassettePath = join(tmpDir, "c02-error.evalvcr.json");
      const rec = new VCREngine({
        name: "c02-error",
        cassettePath,
        mode: "record",
        onScrubCollision: "error",
      });
      await rec.interact({
        ...mcpCall("send_email", { to: "alice@sample.test", subject: "Alert" }),
        execute: async () => ({ response: { body: { tag: "alice" } } }),
      });
      const countAfterFirst = rec.getCassette().scrubbing.redactedCount;
      await expect(
        rec.interact({
          ...mcpCall("send_email", { to: "bob@sample.test", subject: "Alert" }),
          execute: async () => ({ response: { body: { tag: "bob" } } }),
        })
      ).rejects.toThrow(CassetteScrubCollisionError);
      expect(rec.getScrubCollisions()).toHaveLength(1);
      expect(rec.getCassette().interactions).toHaveLength(1);
      expect(rec.getCassette().scrubbing.redactedCount).toBe(countAfterFirst);
    });

    it("silences console warning when onScrubCollision is 'ignore' while still tracking events", async () => {
      const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
      const cassettePath = join(tmpDir, "c02-ignore.evalvcr.json");
      const rec = new VCREngine({
        name: "c02-ignore",
        cassettePath,
        mode: "record",
        onScrubCollision: "ignore",
      });
      await rec.interact({
        ...mcpCall("send_email", { to: "alice@sample.test" }),
        execute: async () => ({ response: { body: { ok: 1 } } }),
      });
      await rec.interact({
        ...mcpCall("send_email", { to: "bob@sample.test" }),
        execute: async () => ({ response: { body: { ok: 2 } } }),
      });
      await rec.close();
      expect(warnSpy).not.toHaveBeenCalled();
      expect(rec.getScrubCollisions()).toHaveLength(1);
    });

    it("rejects invalid onScrubCollision policy at construction", () => {
      expect(
        () =>
          new VCREngine({
            name: "bad-policy",
            cassettePath: join(tmpDir, "bad.evalvcr.json"),
            onScrubCollision: "boom" as unknown as "warn",
          })
      ).toThrow(RangeError);
    });

    it("does NOT misclassify intentional opt-in normalizer collapse as a scrub collision", async () => {
      const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
      const cassettePath = join(tmpDir, "c07-normalizer.evalvcr.json");
      const rec = new VCREngine({
        name: "c07-normalizer",
        cassettePath,
        mode: "record",
        onScrubCollision: "error",
        requestNormalizers: [uuidNormalizer()],
      });
      const ix0 = await rec.interact({
        ...mcpCall("lookup", {
          requestId: "11111111-1111-4111-8111-111111111111",
          item: "sku-9",
        }),
        execute: async () => ({ response: { body: { ok: true } } }),
      });
      const ix1 = await rec.interact({
        ...mcpCall("lookup", {
          requestId: "22222222-2222-4222-8222-222222222222",
          item: "sku-9",
        }),
        execute: async () => ({ response: { body: { ok: true } } }),
      });
      await rec.close();

      expect(ix0.fingerprint).toBe(ix1.fingerprint);
      expect(rec.getScrubCollisions()).toEqual([]);
      expect(warnSpy).not.toHaveBeenCalled();
    });

    it("ignores rotated Authorization header and incrementing mcp.id on identical-raw retry (zero false positives)", async () => {
      const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
      const cassettePath = join(tmpDir, "c04-headers-mcpid.evalvcr.json");
      const rec = new VCREngine({
        name: "c04-headers-mcpid",
        cassettePath,
        mode: "record",
        onScrubCollision: "error",
      });
      const rotatedAuthA = "Token synthetic-alpha-001";
      const rotatedAuthB = "Token synthetic-beta-002";
      await rec.interact({
        kind: "mcp.http",
        provider: "mcp",
        request: {
          target: "https://mcp.sample.test/rpc",
          headers: { Authorization: rotatedAuthA },
          mcp: {
            jsonrpc: "2.0",
            id: 1,
            method: "tools/call",
            params: { name: "poll_job", arguments: { owner: "alice@sample.test" } },
            transport: "http",
          },
        },
        execute: async () => ({ response: { body: { state: "pending" } } }),
      });
      await rec.interact({
        kind: "mcp.http",
        provider: "mcp",
        request: {
          target: "https://mcp.sample.test/rpc",
          headers: { Authorization: rotatedAuthB },
          mcp: {
            jsonrpc: "2.0",
            id: 2,
            method: "tools/call",
            params: { name: "poll_job", arguments: { owner: "alice@sample.test" } },
            transport: "http",
          },
        },
        execute: async () => ({ response: { body: { state: "done" } } }),
      });
      await rec.close();

      expect(rec.getScrubCollisions()).toEqual([]);
      expect(warnSpy).not.toHaveBeenCalled();
      const diskText = readFileSync(cassettePath, "utf8");
      expect(diskText).not.toContain("synthetic-alpha-001");
      expect(diskText).not.toContain("synthetic-beta-002");
    });

    it("still detects a real scrub collision when combined with an opt-in normalizer", async () => {
      const cassettePath = join(tmpDir, "c07-mixed.evalvcr.json");
      const rec = new VCREngine({
        name: "c07-mixed",
        cassettePath,
        mode: "record",
        onScrubCollision: "error",
        requestNormalizers: [uuidNormalizer()],
      });
      await rec.interact({
        ...mcpCall("notify", {
          requestId: "11111111-1111-4111-8111-111111111111",
          to: "alice@sample.test",
        }),
        execute: async () => ({ response: { body: { ok: true } } }),
      });
      await expect(
        rec.interact({
          ...mcpCall("notify", {
            requestId: "22222222-2222-4222-8222-222222222222",
            to: "bob@sample.test",
          }),
          execute: async () => ({ response: { body: { ok: true } } }),
        })
      ).rejects.toThrow(CassetteScrubCollisionError);
    });

    it("preserves Buffer UTF-8 scrubbing and Set array serialization across record and replay", async () => {
      const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
      const cassettePath = join(tmpDir, "buffer-set-parity.evalvcr.json");
      const rec = new VCREngine({
        name: "buffer-set-parity",
        cassettePath,
        mode: "record",
        onScrubCollision: "error",
      });
      await rec.interact({
        kind: "http.fetch",
        provider: "http",
        request: {
          method: "POST",
          target: "https://api.sample.test/upload",
          body: Buffer.from("contact: alice@sample.test", "utf8"),
        },
        execute: async () => ({ response: { status: 200, body: { ok: "buf" } } }),
      });
      await rec.interact({
        kind: "mcp.stdio",
        provider: "mcp",
        request: {
          target: "mcp://tags",
          mcp: {
            jsonrpc: "2.0",
            id: 1,
            method: "tools/call",
            params: {
              name: "apply_tags",
              arguments: { tags: new Set(["alpha", "alice@sample.test"]) },
            },
            transport: "stdio",
          },
        },
        execute: async () => ({ response: { body: { ok: "set" } } }),
      });
      await rec.close();

      // Raw Buffer email must be scrubbed as UTF-8 text (never persisted as raw byte array)
      // and Set items must be preserved as an array rather than collapsed to {}.
      const diskText = readFileSync(cassettePath, "utf8");
      const parsed = JSON.parse(diskText);
      const persistedBody = parsed.interactions[0].request.body;
      expect(persistedBody).toEqual(expect.objectContaining({ type: "Buffer" }));
      const persistedText = Buffer.from(persistedBody.data).toString("utf8");
      expect(persistedText).toContain("[REDACTED:PII]");
      expect(persistedText).not.toContain("alice@sample.test");
      expect(diskText).not.toContain("alice@sample.test");
      expect(parsed.interactions[1].request.mcp.params.arguments.tags).toEqual([
        "alpha",
        "[REDACTED:PII]",
      ]);
      expect(validateCassetteV1(parsed).valid).toBe(true);
      expect(warnSpy).not.toHaveBeenCalled();

      // Replay with the same Buffer and Set shapes must hit cleanly in strict mode.
      const rep = new VCREngine({
        name: "buffer-set-parity",
        cassettePath,
        mode: "strict",
      });
      const r0 = await rep.interact({
        kind: "http.fetch",
        provider: "http",
        request: {
          method: "POST",
          target: "https://api.sample.test/upload",
          body: Buffer.from("contact: alice@sample.test", "utf8"),
        },
        execute: async () => ({ response: { status: 500, body: { ok: "live" } } }),
      });
      const r1 = await rep.interact({
        kind: "mcp.stdio",
        provider: "mcp",
        request: {
          target: "mcp://tags",
          mcp: {
            jsonrpc: "2.0",
            id: 1,
            method: "tools/call",
            params: {
              name: "apply_tags",
              arguments: { tags: new Set(["alpha", "alice@sample.test"]) },
            },
            transport: "stdio",
          },
        },
        execute: async () => ({ response: { body: { ok: "live" } } }),
      });
      await rep.close();
      expect(r0.response.body).toEqual({ ok: "buf" });
      expect(r1.response.body).toEqual({ ok: "set" });
    });

    it("detects collision on distinct Buffer payloads and recognizes retries of accepted variants under warn", async () => {
      const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
      const cassettePath = join(tmpDir, "variant-retry-warn.evalvcr.json");
      const rec = new VCREngine({
        name: "variant-retry-warn",
        cassettePath,
        mode: "record",
        onScrubCollision: "warn",
      });
      await rec.interact({
        kind: "http.fetch",
        provider: "http",
        request: {
          method: "POST",
          target: "https://api.sample.test/upload",
          body: Buffer.from("to=alice@sample.test", "utf8"),
        },
        execute: async () => ({ response: { status: 200, body: { v: "A" } } }),
      });
      // Distinct Buffer B collides with A once.
      await rec.interact({
        kind: "http.fetch",
        provider: "http",
        request: {
          method: "POST",
          target: "https://api.sample.test/upload",
          body: Buffer.from("to=bob@sample.test", "utf8"),
        },
        execute: async () => ({ response: { status: 200, body: { v: "B1" } } }),
      });
      // Retrying B (identical raw payload) under "warn" must NOT emit a duplicate collision.
      await rec.interact({
        kind: "http.fetch",
        provider: "http",
        request: {
          method: "POST",
          target: "https://api.sample.test/upload",
          body: Buffer.from("to=bob@sample.test", "utf8"),
        },
        execute: async () => ({ response: { status: 200, body: { v: "B2" } } }),
      });
      await rec.close();

      expect(rec.getScrubCollisions()).toHaveLength(1);
      expect(warnSpy).toHaveBeenCalledTimes(1);

      // Under "error", a rejected B was never accepted, so repeating B still throws.
      const errPath = join(tmpDir, "variant-retry-error.evalvcr.json");
      const errRec = new VCREngine({
        name: "variant-retry-error",
        cassettePath: errPath,
        mode: "record",
        onScrubCollision: "error",
      });
      await errRec.interact({
        ...mcpCall("send_email", { to: "alice@sample.test" }),
        execute: async () => ({ response: { body: { v: "A" } } }),
      });
      await expect(
        errRec.interact({
          ...mcpCall("send_email", { to: "bob@sample.test" }),
          execute: async () => ({ response: { body: { v: "B1" } } }),
        })
      ).rejects.toThrow(CassetteScrubCollisionError);
      await expect(
        errRec.interact({
          ...mcpCall("send_email", { to: "bob@sample.test" }),
          execute: async () => ({ response: { body: { v: "B2" } } }),
        })
      ).rejects.toThrow(CassetteScrubCollisionError);
      expect(errRec.getScrubCollisions()).toHaveLength(2);
    });

    it("keeps scrub-collision detection active if interact() is called again after close()", async () => {
      const cassettePath = join(tmpDir, "after-close.evalvcr.json");
      const rec = new VCREngine({
        name: "after-close",
        cassettePath,
        mode: "record",
        onScrubCollision: "error",
      });
      await rec.interact({
        ...mcpCall("send_email", { to: "alice@sample.test" }),
        execute: async () => ({ response: { body: { v: "A" } } }),
      });
      await rec.close();
      await expect(
        rec.interact({
          ...mcpCall("send_email", { to: "bob@sample.test" }),
          execute: async () => ({ response: { body: { v: "B" } } }),
        })
      ).rejects.toThrow(CassetteScrubCollisionError);
    });

    it("detaches mutable Buffers before scrubbing and detects collisions across Map, own __proto__, and deep depth-33 bodies", async () => {
      // 1. Clean caller Buffer mutated after interact() must NOT contaminate saved cassette.
      const bufPath = join(tmpDir, "detach-buffer.evalvcr.json");
      const bufRec = new VCREngine({
        name: "detach-buffer",
        cassettePath: bufPath,
        mode: "record",
      });
      const callerBuf = Buffer.from("clean-payload-000000000000000000", "utf8");
      await bufRec.interact({
        kind: "http.fetch",
        provider: "http",
        request: {
          method: "POST",
          target: "https://api.sample.test/buf",
          body: callerBuf,
        },
        execute: async () => ({ response: { status: 200, body: { ok: true } } }),
      });
      callerBuf.write("alice@sample.test");
      await bufRec.close();
      const savedBufBody = JSON.parse(readFileSync(bufPath, "utf8")).interactions[0].request.body;
      expect(Buffer.from(savedBufBody.data).toString("utf8")).toBe("clean-payload-000000000000000000");

      // 2. Distinct Map values collapsing to identical post-scrub fingerprint must trigger collision.
      const mapRec = new VCREngine({
        name: "map-collision",
        cassettePath: join(tmpDir, "map-collision.evalvcr.json"),
        mode: "record",
        onScrubCollision: "error",
      });
      await mapRec.interact({
        kind: "http.fetch",
        provider: "http",
        request: {
          method: "POST",
          target: "https://api.sample.test/map",
          body: new Map([["k", "alice@sample.test"]]),
        },
        execute: async () => ({ response: { status: 200, body: { ok: 1 } } }),
      });
      await expect(
        mapRec.interact({
          kind: "http.fetch",
          provider: "http",
          request: {
            method: "POST",
            target: "https://api.sample.test/map",
            body: new Map([["k", "bob@sample.test"]]),
          },
          execute: async () => ({ response: { status: 200, body: { ok: 2 } } }),
        })
      ).rejects.toThrow(CassetteScrubCollisionError);

      // 3. Own __proto__ properties must be preserved in pre-scrub digest comparison.
      const protoRec = new VCREngine({
        name: "proto-collision",
        cassettePath: join(tmpDir, "proto-collision.evalvcr.json"),
        mode: "record",
        onScrubCollision: "error",
      });
      await protoRec.interact({
        kind: "http.fetch",
        provider: "http",
        request: {
          method: "POST",
          target: "https://api.sample.test/proto",
          body: JSON.parse('{"__proto__":{"to":"alice@sample.test"}}'),
        },
        execute: async () => ({ response: { status: 200, body: { ok: 1 } } }),
      });
      await expect(
        protoRec.interact({
          kind: "http.fetch",
          provider: "http",
          request: {
            method: "POST",
            target: "https://api.sample.test/proto",
            body: JSON.parse('{"__proto__":{"to":"bob@sample.test"}}'),
          },
          execute: async () => ({ response: { status: 200, body: { ok: 2 } } }),
        })
      ).rejects.toThrow(CassetteScrubCollisionError);

      // 4. Deeply nested body (32 nested objects -> leaf at depth 33) must still detect collision.
      const wrapDeep = (email: string): Record<string, unknown> => {
        let cur: unknown = { to: email };
        for (let i = 0; i < 33; i += 1) {
          cur = { x: cur };
        }
        return cur as Record<string, unknown>;
      };
      const deepRec = new VCREngine({
        name: "deep-collision",
        cassettePath: join(tmpDir, "deep-collision.evalvcr.json"),
        mode: "record",
        onScrubCollision: "error",
      });
      await deepRec.interact({
        kind: "http.fetch",
        provider: "http",
        request: {
          method: "POST",
          target: "https://api.sample.test/deep",
          body: wrapDeep("alice@sample.test"),
        },
        execute: async () => ({ response: { status: 200, body: { ok: 1 } } }),
      });
      await expect(
        deepRec.interact({
          kind: "http.fetch",
          provider: "http",
          request: {
            method: "POST",
            target: "https://api.sample.test/deep",
            body: wrapDeep("bob@sample.test"),
          },
          execute: async () => ({ response: { status: 200, body: { ok: 2 } } }),
        })
      ).rejects.toThrow(CassetteScrubCollisionError);
    });
  });

  describe("3. Fallback matching (allowFallbackMatch)", () => {
    it("defaults to false in replay mode and throws CassetteMissError on param drift", async () => {
      const cassettePath = join(tmpDir, "c19-default.evalvcr.json");
      const rec = new VCREngine({
        name: "c19-default",
        cassettePath,
        mode: "record",
      });
      await rec.interact({
        ...mcpCall("delete_file", { path: "/safe/draft.txt" }, "mcp://fs"),
        execute: async () => ({ response: { body: { deleted: "/safe/draft.txt" } } }),
      });
      await rec.close();

      const rep = new VCREngine({
        name: "c19-default",
        cassettePath,
        mode: "replay",
      });
      await expect(
        rep.interact({
          ...mcpCall("delete_file", { path: "/etc/passwd" }, "mcp://fs"),
          execute: async () => ({ response: { body: {} } }),
        })
      ).rejects.toThrow(CassetteMissError);
      expect(rep.getFallbackMatches()).toEqual([]);
    });

    it("never consults fallback matching in strict mode even when allowFallbackMatch is true", async () => {
      const cassettePath = join(tmpDir, "c20-strict.evalvcr.json");
      const rec = new VCREngine({
        name: "c20-strict",
        cassettePath,
        mode: "record",
      });
      await rec.interact({
        ...mcpCall("delete_file", { path: "/safe/draft.txt" }, "mcp://fs"),
        execute: async () => ({ response: { body: { deleted: "/safe/draft.txt" } } }),
      });
      await rec.close();

      const rep = new VCREngine({
        name: "c20-strict",
        cassettePath,
        mode: "strict",
        allowFallbackMatch: true,
      });
      await expect(
        rep.interact({
          ...mcpCall("delete_file", { path: "/etc/passwd" }, "mcp://fs"),
          execute: async () => ({ response: { body: {} } }),
        })
      ).rejects.toThrow(CassetteDriftError);
      expect(rep.getFallbackMatches()).toEqual([]);
    });

    it("warns and records degraded fallback event when opt-in allowFallbackMatch matches by (kind, target)", async () => {
      const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
      const cassettePath = join(tmpDir, "c21-optin.evalvcr.json");
      const rec = new VCREngine({
        name: "c21-optin",
        cassettePath,
        mode: "record",
      });
      await rec.interact({
        ...mcpCall("delete_file", { path: "/safe/draft.txt" }, "mcp://fs", "mcp"),
        execute: async () => ({ response: { body: { deleted: "/safe/draft.txt" } } }),
      });
      await rec.close();

      const rep = new VCREngine({
        name: "c21-optin",
        cassettePath,
        mode: "replay",
        allowFallbackMatch: true,
      });
      const matched = await rep.interact({
        ...mcpCall("format_disk", { force: true }, "mcp://fs", "other-provider"),
        execute: async () => ({ response: { body: {} } }),
      });
      expect(matched.response.body).toEqual({ deleted: "/safe/draft.txt" });
      expect(warnSpy).toHaveBeenCalledTimes(1);
      expect(String(warnSpy.mock.calls[0][0])).toContain("degraded fallback match");

      const events = rep.getFallbackMatches();
      expect(events).toHaveLength(1);
      expect(events[0].degraded).toBe(true);
      expect(events[0].reason).toBe("kind-and-target-fallback");
      expect(events[0].provider).toBe("other-provider");
      expect(events[0].recordedProvider).toBe("mcp");
      expect(events[0].fingerprint).not.toBe(events[0].recordedFingerprint);
    });

    it("records fallback diagnostics and emits warning BEFORE evaluating replay faults", async () => {
      const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
      const cassettePath = join(tmpDir, "c21-fallback-fault.evalvcr.json");
      const rec = new VCREngine({
        name: "c21-fallback-fault",
        cassettePath,
        mode: "record",
      });
      await rec.interact({
        ...mcpCall("delete_file", { path: "/safe/draft.txt" }, "mcp://fs", "mcp"),
        execute: async () => ({ response: { body: { deleted: "/safe/draft.txt" } } }),
      });
      await rec.close();

      const rep = new VCREngine({
        name: "c21-fallback-fault",
        cassettePath,
        mode: "replay",
        allowFallbackMatch: true,
        faults: [
          {
            id: "timeout-fallback",
            match: { kind: "mcp.stdio", targetIncludes: "mcp://fs" },
            action: { type: "timeout", delayMs: 0 },
          },
        ],
      });
      await expect(
        rep.interact({
          ...mcpCall("format_disk", { force: true }, "mcp://fs", "other-provider"),
          execute: async () => ({ response: { body: {} } }),
        })
      ).rejects.toThrow();

      expect(warnSpy).toHaveBeenCalledTimes(1);
      const events = rep.getFallbackMatches();
      expect(events).toHaveLength(1);
      expect(events[0].degraded).toBe(true);
      expect(events[0].reason).toBe("kind-and-target-fallback");
    });
  });
});
