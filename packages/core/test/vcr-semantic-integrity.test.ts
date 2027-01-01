// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/vcr-semantic-integrity.test.ts
// Regression tests for EV-05 (strict VCR profile), EV-06 (semantic header allowlist),
// and EV-07 (auto-written and load-verified cassette integrity digest).

import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  buildFingerprintEnvelope,
  CassetteDriftError,
  CassetteMissError,
  CassetteScrubCollisionError,
  computeCassetteIntegrityDigest,
  computeFingerprint,
  diffCassettes,
  doctorCassettes,
  InvalidCassetteError,
  normalizeSemanticHeaderAllowlist,
  scrubCassetteDetailed,
  validateCassetteV1,
  VCREngine,
  verifyArtifactFile,
  withVCR,
} from "../src/index.js";
import type { CassetteV1 } from "../src/index.js";

describe("VCR semantic identity and integrity (EV-05, EV-06, EV-07)", () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "evalvcr-vcr-semantic-"));
  });

  afterEach(() => {
    vi.restoreAllMocks();
    rmSync(tmpDir, { recursive: true, force: true });
  });

  describe("EV-05: VCR profile defaults and scrub-collision enforcement", () => {
    it("defaults strict profile onScrubCollision to error while keeping scrubbing enabled", async () => {
      const cassettePath = join(tmpDir, "ev05-strict.evalvcr.json");
      const rec = new VCREngine({
        name: "ev05-strict",
        cassettePath,
        mode: "record",
        profile: "strict",
      });
      expect(rec.getProfile()).toBe("strict");

      await rec.interact({
        kind: "http.fetch",
        provider: "mailer",
        request: {
          method: "POST",
          target: "https://api.example.test/send",
          body: { to: "alice@example.com", subject: "Alert" },
        },
        execute: async () => ({ response: { status: 200, body: { id: "m1" } } }),
      });

      await expect(
        rec.interact({
          kind: "http.fetch",
          provider: "mailer",
          request: {
            method: "POST",
            target: "https://api.example.test/send",
            body: { to: "bob@example.com", subject: "Alert" },
          },
          execute: async () => ({ response: { status: 200, body: { id: "m2" } } }),
        })
      ).rejects.toThrow(CassetteScrubCollisionError);

      await rec.save();
      const raw = readFileSync(cassettePath, "utf8");
      const parsed = JSON.parse(raw) as CassetteV1;
      expect(parsed.scrubbing.enabled).toBe(true);
      expect(raw).not.toContain("alice@example.com");
      expect(raw).not.toContain("bob@example.com");
      expect(parsed.interactions).toHaveLength(1);
    });

    it("keeps standard profile defaulting onScrubCollision to warn and allows explicit override", async () => {
      const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
      const stdPath = join(tmpDir, "ev05-standard.evalvcr.json");
      const stdRec = new VCREngine({
        name: "ev05-standard",
        cassettePath: stdPath,
        mode: "record",
      });
      expect(stdRec.getProfile()).toBe("standard");

      await stdRec.interact({
        kind: "http.fetch",
        provider: "mailer",
        request: {
          method: "POST",
          target: "https://api.example.test/send",
          body: { to: "alice@example.com" },
        },
        execute: async () => ({ response: { status: 200, body: { id: "a" } } }),
      });
      await stdRec.interact({
        kind: "http.fetch",
        provider: "mailer",
        request: {
          method: "POST",
          target: "https://api.example.test/send",
          body: { to: "bob@example.com" },
        },
        execute: async () => ({ response: { status: 200, body: { id: "b" } } }),
      });
      await stdRec.close();
      expect(warnSpy).toHaveBeenCalledTimes(1);
      expect(stdRec.getScrubCollisions()).toHaveLength(1);

      // Strict profile still permits explicit onScrubCollision override.
      const overridePath = join(tmpDir, "ev05-override.evalvcr.json");
      const overrideRec = new VCREngine({
        name: "ev05-override",
        cassettePath: overridePath,
        mode: "record",
        profile: "strict",
        onScrubCollision: "ignore",
      });
      await overrideRec.interact({
        kind: "http.fetch",
        provider: "mailer",
        request: {
          method: "POST",
          target: "https://api.example.test/send",
          body: { to: "alice@example.com" },
        },
        execute: async () => ({ response: { status: 200, body: { id: "a" } } }),
      });
      await overrideRec.interact({
        kind: "http.fetch",
        provider: "mailer",
        request: {
          method: "POST",
          target: "https://api.example.test/send",
          body: { to: "bob@example.com" },
        },
        execute: async () => ({ response: { status: 200, body: { id: "b" } } }),
      });
      await overrideRec.close();
      expect(overrideRec.getScrubCollisions()).toHaveLength(1);
    });

    it("rejects invalid profile and verifyIntegrity values in constructor", () => {
      expect(
        () =>
          new VCREngine({
            name: "bad-profile",
            cassettePath: join(tmpDir, "bad-profile.evalvcr.json"),
            profile: "paranoid" as unknown as "strict",
          })
      ).toThrow(RangeError);

      expect(
        () =>
          new VCREngine({
            name: "bad-verify",
            cassettePath: join(tmpDir, "bad-verify.evalvcr.json"),
            verifyIntegrity: "always" as unknown as "strict",
          })
      ).toThrow(RangeError);
    });
  });

  describe("EV-06: opt-in semanticHeaderAllowlist and Guardrail #2", () => {
    it("normalizes allowlist entries and rejects sensitive headers", () => {
      expect(normalizeSemanticHeaderAllowlist(undefined)).toEqual([]);
      expect(normalizeSemanticHeaderAllowlist([])).toEqual([]);
      expect(
        normalizeSemanticHeaderAllowlist([
          "  X-Tenant-Mode ",
          "Accept-Language",
          "",
          "   ",
          "accept-language",
        ])
      ).toEqual(["accept-language", "x-tenant-mode"]);

      expect(() =>
        normalizeSemanticHeaderAllowlist([123 as unknown as string])
      ).toThrow(TypeError);

      const forbidden = [
        "authorization",
        "  Authorization  ",
        "cookie",
        "set-cookie",
        "x-api-key",
        "proxy-authorization",
        "x-auth-token",
        "password",
        "api_key",
      ];
      for (const header of forbidden) {
        expect(() => normalizeSemanticHeaderAllowlist([header])).toThrow(
          /Sensitive header/
        );
        expect(() =>
          computeFingerprint(
            "http.fetch",
            "api",
            { method: "GET", target: "https://api.example.test/data" },
            { semanticHeaderAllowlist: [header] }
          )
        ).toThrow(/Sensitive header/);
        expect(
          () =>
            new VCREngine({
              name: "reject-sensitive",
              cassettePath: join(tmpDir, "reject.evalvcr.json"),
              mode: "record",
              semanticHeaderAllowlist: [header],
            })
        ).toThrow(/Sensitive header/);
      }
    });

    it("differentiates allowlisted semantic headers while ignoring unallowlisted headers and preserving legacy envelopes", () => {
      const reqEn = {
        method: "POST",
        target: "https://api.example.test/greet",
        headers: {
          "Accept-Language": "en-US",
          "X-Tenant-Mode": "b2b",
          "X-Request-Id": "req-001",
        },
        body: { prompt: "hello" },
      };
      const reqEnDiffReqId = {
        ...reqEn,
        headers: {
          "accept-language": "en-US",
          "x-tenant-mode": "b2b",
          "x-request-id": "req-999",
        },
      };
      const reqVi = {
        ...reqEn,
        headers: {
          "Accept-Language": "vi-VN",
          "X-Tenant-Mode": "b2b",
          "X-Request-Id": "req-001",
        },
      };

      const opts = {
        semanticHeaderAllowlist: ["X-Tenant-Mode", "Accept-Language"],
      };
      const fpEn = computeFingerprint("http.fetch", "api", reqEn, opts);
      const fpEn2 = computeFingerprint("http.fetch", "api", reqEnDiffReqId, opts);
      const fpVi = computeFingerprint("http.fetch", "api", reqVi, opts);

      expect(fpEn).toBe(fpEn2);
      expect(fpEn).not.toBe(fpVi);

      // Without allowlist, headers are omitted from the envelope so fingerprints remain identical.
      const legacyEnv = buildFingerprintEnvelope("http.fetch", "api", reqEn);
      expect("headers" in legacyEnv).toBe(false);
      expect(computeFingerprint("http.fetch", "api", reqEn)).toBe(
        computeFingerprint("http.fetch", "api", reqVi)
      );

      // When allowlist is specified but none of the allowlisted headers exist, headers key is omitted.
      const noMatchEnv = buildFingerprintEnvelope(
        "http.fetch",
        "api",
        {
          method: "GET",
          target: "https://api.example.test/ping",
          headers: { "x-request-id": "abc" },
        },
        opts
      );
      expect("headers" in noMatchEnv).toBe(false);
      expect(
        computeFingerprint(
          "http.fetch",
          "api",
          {
            method: "GET",
            target: "https://api.example.test/ping",
            headers: { "x-request-id": "abc" },
          },
          opts
        )
      ).toBe(
        computeFingerprint("http.fetch", "api", {
          method: "GET",
          target: "https://api.example.test/ping",
        })
      );

      // Headers instance support in envelope extraction.
      const headersInst = new Headers({
        "Accept-Language": "vi-VN",
        "X-Request-Id": "ignored",
      });
      const envFromHeaders = buildFingerprintEnvelope(
        "http.fetch",
        "api",
        {
          method: "GET",
          target: "https://api.example.test/ping",
          headers: headersInst as unknown as Record<string, string>,
        },
        { semanticHeaderAllowlist: ["accept-language"] }
      );
      expect(envFromHeaders.headers).toEqual({ "accept-language": "vi-VN" });
    });

    it("persists matching.semanticHeaderAllowlist, passes verifyArtifactFile, enforces header drift, and diffs header changes", async () => {
      const pathA = join(tmpDir, "locale-a.evalvcr.json");
      const pathB = join(tmpDir, "locale-b.evalvcr.json");

      await withVCR(
        {
          name: "locale-a",
          cassettePath: pathA,
          mode: "record",
          profile: "strict",
          semanticHeaderAllowlist: ["X-Tenant-Mode", "Accept-Language"],
        },
        async (vcr) => {
          await vcr.interact({
            kind: "http.fetch",
            provider: "api",
            request: {
              method: "POST",
              target: "https://api.example.test/greet",
              headers: {
                "Accept-Language": "en-US",
                "X-Tenant-Mode": "pro",
                "X-Request-Id": "req-1",
              },
              body: { q: "hi" },
            },
            execute: async () => ({
              response: { status: 200, body: { text: "Hello" } },
            }),
          });
        }
      );

      const savedA = JSON.parse(readFileSync(pathA, "utf8")) as CassetteV1;
      expect(savedA.matching).toEqual({
        semanticHeaderAllowlist: ["accept-language", "x-tenant-mode"],
      });
      expect(validateCassetteV1(savedA).valid).toBe(true);

      // evalvcr verify must pass cleanly on a cassette with matching.semanticHeaderAllowlist.
      const verifyRes = verifyArtifactFile(pathA, tmpDir);
      expect(verifyRes.ok, verifyRes.issues.join("; ")).toBe(true);

      // Replay with matching semantic headers succeeds even with different X-Request-Id
      // and even when caller omits semanticHeaderAllowlist (adopted from cassette).
      await withVCR(
        { name: "locale-a", cassettePath: pathA, mode: "strict", profile: "strict" },
        async (vcr) => {
          const hit = await vcr.interact({
            kind: "http.fetch",
            provider: "api",
            request: {
              method: "POST",
              target: "https://api.example.test/greet",
              headers: {
                "accept-language": "en-US",
                "x-tenant-mode": "pro",
                "x-request-id": "req-999",
              },
              body: { q: "hi" },
            },
            execute: async () => ({ response: { status: 500 } }),
          });
          expect(hit.response.body).toEqual({ text: "Hello" });
        }
      );

      // Strict replay fails with structured header diff when Accept-Language changes.
      const strictDrift = new VCREngine({
        name: "locale-a",
        cassettePath: pathA,
        mode: "strict",
        profile: "strict",
        semanticHeaderAllowlist: ["accept-language", "x-tenant-mode"],
      });
      let caughtDrift: unknown;
      try {
        await strictDrift.interact({
          kind: "http.fetch",
          provider: "api",
          request: {
            method: "POST",
            target: "https://api.example.test/greet",
            headers: {
              "Accept-Language": "vi-VN",
              "X-Tenant-Mode": "pro",
            },
            body: { q: "hi" },
          },
          execute: async () => ({ response: { status: 500 } }),
        });
      } catch (err) {
        caughtDrift = err;
      }
      expect(caughtDrift).toBeInstanceOf(CassetteDriftError);
      expect((caughtDrift as CassetteDriftError).diffs).toEqual([
        {
          path: "headers.accept-language",
          expected: "en-US",
          actual: "vi-VN",
        },
      ]);

      // Replay mode also misses with headers diff.
      const replayMiss = new VCREngine({
        name: "locale-a",
        cassettePath: pathA,
        mode: "replay",
      });
      await expect(
        replayMiss.interact({
          kind: "http.fetch",
          provider: "api",
          request: {
            method: "POST",
            target: "https://api.example.test/greet",
            headers: {
              "Accept-Language": "vi-VN",
              "X-Tenant-Mode": "pro",
            },
            body: { q: "hi" },
          },
          execute: async () => ({ response: { status: 500 } }),
        })
      ).rejects.toThrow(CassetteMissError);

      // Record second cassette with vi-VN and verify diffCassettes surfaces the header diff.
      await withVCR(
        {
          name: "locale-b",
          cassettePath: pathB,
          mode: "record",
          semanticHeaderAllowlist: ["accept-language", "x-tenant-mode"],
        },
        async (vcr) => {
          await vcr.interact({
            kind: "http.fetch",
            provider: "api",
            request: {
              method: "POST",
              target: "https://api.example.test/greet",
              headers: {
                "Accept-Language": "vi-VN",
                "X-Tenant-Mode": "pro",
              },
              body: { q: "hi" },
            },
            execute: async () => ({
              response: { status: 200, body: { text: "Hello" } },
            }),
          });
        }
      );
      const savedB = JSON.parse(readFileSync(pathB, "utf8")) as CassetteV1;
      const diff = diffCassettes(savedA, savedB);
      expect(diff.hasDrift).toBe(true);
      expect(diff.entries[0]?.diffs).toContainEqual({
        path: "headers.accept-language",
        expected: "en-US",
        actual: "vi-VN",
      });
    });

    it("detects scrub collision on allowlisted non-sensitive header containing PII and rejects tampered matching metadata", async () => {
      const collisionPath = join(tmpDir, "header-collision.evalvcr.json");
      const rec = new VCREngine({
        name: "header-collision",
        cassettePath: collisionPath,
        mode: "record",
        profile: "strict",
        semanticHeaderAllowlist: ["x-user-hint"],
      });
      await rec.interact({
        kind: "http.fetch",
        provider: "api",
        request: {
          method: "GET",
          target: "https://api.example.test/profile",
          headers: { "x-user-hint": "alice@example.com" },
        },
        execute: async () => ({ response: { status: 200, body: { ok: 1 } } }),
      });
      await expect(
        rec.interact({
          kind: "http.fetch",
          provider: "api",
          request: {
            method: "GET",
            target: "https://api.example.test/profile",
            headers: { "x-user-hint": "bob@example.com" },
          },
          execute: async () => ({ response: { status: 200, body: { ok: 2 } } }),
        })
      ).rejects.toThrow(CassetteScrubCollisionError);

      await rec.save();
      const base = JSON.parse(readFileSync(collisionPath, "utf8")) as Record<string, unknown>;

      // validateCassetteV1 rejects invalid matching shapes.
      expect(validateCassetteV1({ ...base, matching: "invalid" }).valid).toBe(false);
      expect(
        validateCassetteV1({ ...base, matching: { semanticHeaderAllowlist: [""] } }).valid
      ).toBe(false);

      // Tampered cassette with sensitive header in matching.semanticHeaderAllowlist fails both verify and loadFromDisk.
      const tamperedPath = join(tmpDir, "tampered-matching.evalvcr.json");
      writeFileSync(
        tamperedPath,
        JSON.stringify({
          ...base,
          matching: { semanticHeaderAllowlist: ["authorization"] },
        }),
        "utf8"
      );
      const verifyBad = verifyArtifactFile(tamperedPath, tmpDir);
      expect(verifyBad.ok).toBe(false);
      expect(
        verifyBad.issues.some((issue) =>
          issue.includes("Invalid matching.semanticHeaderAllowlist")
        )
      ).toBe(true);

      expect(
        () =>
          new VCREngine({
            name: "tampered-matching",
            cassettePath: tamperedPath,
            mode: "replay",
          })
      ).toThrow(InvalidCassetteError);
    });
  });

  describe("EV-07: auto-written and load-verified cassette integrity digest", () => {
    it("auto-writes sha256 integrity on save and rejects response.body or response.sdk.text tampering in standard and strict modes", async () => {
      const cassettePath = join(tmpDir, "ev07-integrity.evalvcr.json");
      await withVCR(
        { name: "ev07-integrity", cassettePath, mode: "record" },
        async (vcr) => {
          await vcr.interact({
            kind: "llm.chat",
            provider: "openai",
            request: {
              method: "POST",
              target: "https://api.openai.com/v1/chat/completions",
              body: { model: "gpt-4o-mini", messages: [{ role: "user", content: "hi" }] },
            },
            execute: async () => ({
              response: {
                status: 200,
                body: { choices: [{ message: { content: "safe answer" } }] },
                sdk: { text: "safe answer" },
              },
            }),
          });
        }
      );

      const saved = JSON.parse(readFileSync(cassettePath, "utf8")) as CassetteV1;
      expect(saved.integrity).toEqual({
        algorithm: "sha256",
        digest: computeCassetteIntegrityDigest(saved),
      });
      expect(saved.integrity?.digest).toMatch(/^[0-9a-f]{64}$/);
      expect(verifyArtifactFile(cassettePath, tmpDir).ok).toBe(true);

      // Tamper response.body
      const tamperedBodyPath = join(tmpDir, "ev07-tampered-body.evalvcr.json");
      const tamperedBody = structuredClone(saved);
      tamperedBody.interactions[0]!.response.body = {
        choices: [{ message: { content: "TAMPERED BODY" } }],
      };
      writeFileSync(tamperedBodyPath, JSON.stringify(tamperedBody, null, 2), "utf8");

      expect(
        () =>
          new VCREngine({
            name: "tampered-body-std",
            cassettePath: tamperedBodyPath,
            mode: "replay",
            profile: "standard",
          })
      ).toThrow(InvalidCassetteError);
      expect(
        () =>
          new VCREngine({
            name: "tampered-body-strict",
            cassettePath: tamperedBodyPath,
            mode: "strict",
            profile: "strict",
          })
      ).toThrow(InvalidCassetteError);

      // Tamper response.sdk.text
      const tamperedSdkPath = join(tmpDir, "ev07-tampered-sdk.evalvcr.json");
      const tamperedSdk = structuredClone(saved);
      tamperedSdk.interactions[0]!.response.sdk = { text: "INJECTED TEXT" };
      writeFileSync(tamperedSdkPath, JSON.stringify(tamperedSdk, null, 2), "utf8");

      expect(
        () =>
          new VCREngine({
            name: "tampered-sdk-std",
            cassettePath: tamperedSdkPath,
            mode: "replay",
          })
      ).toThrow(/integrity digest mismatch/);
      expect(
        () =>
          new VCREngine({
            name: "tampered-sdk-strict",
            cassettePath: tamperedSdkPath,
            mode: "replay",
            profile: "strict",
          })
      ).toThrow(/integrity digest mismatch/);

      // verifyIntegrity: "off" explicitly bypasses digest verification.
      const bypass = new VCREngine({
        name: "tampered-bypass",
        cassettePath: tamperedSdkPath,
        mode: "replay",
        verifyIntegrity: "off",
      });
      expect(bypass.getStats().recordedCount).toBe(1);

      // Malformed integrity object is rejected in standard (if-present) mode.
      const malformedIntPath = join(tmpDir, "ev07-malformed-int.evalvcr.json");
      writeFileSync(
        malformedIntPath,
        JSON.stringify({ ...saved, integrity: { algorithm: "md5", digest: "bad" } }),
        "utf8"
      );
      expect(
        () =>
          new VCREngine({
            name: "malformed-int",
            cassettePath: malformedIntPath,
            mode: "replay",
          })
      ).toThrow(InvalidCassetteError);
    });

    it("rejects missing integrity.digest in strict verification mode while allowing it in standard and off modes", async () => {
      const cassettePath = join(tmpDir, "ev07-legacy.evalvcr.json");
      await withVCR(
        { name: "ev07-legacy", cassettePath, mode: "record" },
        async (vcr) => {
          await vcr.interact({
            kind: "http.fetch",
            provider: "api",
            request: { method: "GET", target: "https://api.example.test/status" },
            execute: async () => ({ response: { status: 200, body: { ok: true } } }),
          });
        }
      );

      const saved = JSON.parse(readFileSync(cassettePath, "utf8")) as Record<string, unknown>;
      delete saved.integrity;
      writeFileSync(cassettePath, JSON.stringify(saved, null, 2), "utf8");

      // Missing integrity fails under verifyIntegrity: "strict" and profile: "strict".
      expect(
        () =>
          new VCREngine({
            name: "ev07-legacy",
            cassettePath,
            mode: "replay",
            verifyIntegrity: "strict",
          })
      ).toThrow(/Cassette missing required integrity\.digest in strict verification mode/);

      expect(
        () =>
          new VCREngine({
            name: "ev07-legacy",
            cassettePath,
            mode: "replay",
            profile: "strict",
          })
      ).toThrow(InvalidCassetteError);

      // Allowed in standard (if-present) mode and explicit verifyIntegrity: "off".
      const std = new VCREngine({
        name: "ev07-legacy",
        cassettePath,
        mode: "replay",
        profile: "standard",
      });
      expect(std.getStats().recordedCount).toBe(1);

      const strictOff = new VCREngine({
        name: "ev07-legacy",
        cassettePath,
        mode: "replay",
        profile: "strict",
        verifyIntegrity: "off",
      });
      expect(strictOff.getStats().recordedCount).toBe(1);

      // Legacy cassettes without integrity do not gain an integrity field on scrubCassetteDetailed.
      const legacyParsed = JSON.parse(readFileSync(cassettePath, "utf8")) as CassetteV1;
      const legacyScrubbed = scrubCassetteDetailed(legacyParsed);
      expect(legacyScrubbed.deltaRedacted).toBe(0);
      expect(legacyScrubbed.cassette.integrity).toBeUndefined();
    });

    it("preserves semantic-header fingerprints and updates integrity.digest during scrubCassetteDetailed and doctor", async () => {
      // A1: Clean cassette with semanticHeaderAllowlist is invariant under scrubCassetteDetailed and passes doctor.
      const cleanPath = join(tmpDir, "scrub-clean-headers.evalvcr.json");
      await withVCR(
        {
          name: "scrub-clean-headers",
          cassettePath: cleanPath,
          mode: "record",
          profile: "strict",
          semanticHeaderAllowlist: ["accept-language", "x-tenant-mode"],
        },
        async (vcr) => {
          await vcr.interact({
            kind: "http.fetch",
            provider: "api",
            request: {
              method: "POST",
              target: "https://api.example.test/greet",
              headers: {
                "Accept-Language": "vi-VN",
                "X-Tenant-Mode": "pro",
                "X-Request-Id": "req-clean-1",
              },
              body: { q: "hello" },
            },
            execute: async () => ({
              response: { status: 200, body: { text: "xin chao" } },
            }),
          });
        }
      );

      const cleanDisk = JSON.parse(readFileSync(cleanPath, "utf8")) as CassetteV1;
      const cleanScrubRes = scrubCassetteDetailed(cleanDisk);
      expect(cleanScrubRes.deltaRedacted).toBe(0);
      expect(JSON.stringify(cleanScrubRes.cassette, null, 2)).toBe(
        JSON.stringify(cleanDisk, null, 2)
      );
      expect(verifyArtifactFile(cleanPath, tmpDir).ok).toBe(true);
      const cleanDoctor = doctorCassettes([cleanPath], { cwd: tmpDir });
      expect(cleanDoctor.ok, JSON.stringify(cleanDoctor.findings)).toBe(true);

      // A2: Dirty cassette (scrub: false, auto-written integrity) + semanticHeaderAllowlist
      // recomputes both fingerprint and integrity.digest on scrubCassetteDetailed so verify, doctor,
      // and strict reload all pass.
      const dirtyPath = join(tmpDir, "scrub-dirty-integrity.evalvcr.json");
      await withVCR(
        {
          name: "scrub-dirty-integrity",
          cassettePath: dirtyPath,
          mode: "record",
          scrub: false,
          semanticHeaderAllowlist: ["accept-language"],
        },
        async (vcr) => {
          await vcr.interact({
            kind: "http.fetch",
            provider: "api",
            request: {
              method: "POST",
              target: "https://api.example.test/notify",
              headers: {
                "Accept-Language": "en-US",
              },
              body: { email: "alice@example.com" },
            },
            execute: async () => ({
              response: {
                status: 200,
                body: { deliveredTo: "alice@example.com" },
              },
            }),
          });
        }
      );

      const dirtyDisk = JSON.parse(readFileSync(dirtyPath, "utf8")) as CassetteV1;
      expect(dirtyDisk.integrity?.digest).toMatch(/^[0-9a-f]{64}$/);
      const scrubbedRes = scrubCassetteDetailed(dirtyDisk);
      expect(scrubbedRes.deltaRedacted).toBeGreaterThan(0);
      expect(JSON.stringify(scrubbedRes.cassette)).not.toContain("alice@example.com");
      expect(scrubbedRes.cassette.integrity).toEqual({
        algorithm: "sha256",
        digest: computeCassetteIntegrityDigest(scrubbedRes.cassette),
      });
      expect(scrubbedRes.cassette.integrity?.digest).not.toBe(
        dirtyDisk.integrity?.digest
      );

      writeFileSync(
        dirtyPath,
        `${JSON.stringify(scrubbedRes.cassette, null, 2)}\n`,
        "utf8"
      );
      const afterVerify = verifyArtifactFile(dirtyPath, tmpDir);
      expect(afterVerify.ok, afterVerify.issues.join("; ")).toBe(true);
      const afterDoctor = doctorCassettes([dirtyPath], { cwd: tmpDir });
      expect(afterDoctor.ok, JSON.stringify(afterDoctor.findings)).toBe(true);

      // Strict reload + strict replay after scrub --write must succeed cleanly.
      await withVCR(
        {
          name: "scrub-dirty-integrity",
          cassettePath: dirtyPath,
          mode: "strict",
          profile: "strict",
        },
        async (vcr) => {
          const hit = await vcr.interact({
            kind: "http.fetch",
            provider: "api",
            request: {
              method: "POST",
              target: "https://api.example.test/notify",
              headers: {
                "Accept-Language": "en-US",
              },
              body: { email: "alice@example.com" },
            },
            execute: async () => ({ response: { status: 500 } }),
          });
          expect(hit.response.body).toEqual({ deliveredTo: "[REDACTED:PII]" });
        }
      );

      // Tampered sensitive allowlist does not crash scrubCassetteDetailed.
      const badAllowlistCassette: CassetteV1 = {
        ...cleanDisk,
        matching: { semanticHeaderAllowlist: ["authorization"] },
      };
      expect(() => scrubCassetteDetailed(badAllowlistCassette)).not.toThrow();
    });
  });
});
