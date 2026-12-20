// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/scorers/test/guard-helpers.test.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | direct unit tests for exported guard-helpers contracts

import { describe, expect, it } from "vitest";
import {
  classifySsrfUrl,
  decodePathCandidate,
  hasScopedTopLevelWhere,
  iterAnnotatedLeafStrings,
  normalizeFilesystemPath,
  normalizeHostToken,
  pathEscapesRoots,
  redactInlineCredentials,
  sliceCenteredEvidence,
} from "../src/guard-helpers.js";

describe("guard-helpers exported utility contracts", () => {
  it("hasScopedTopLevelWhere stops at semicolons and handles tautology vs scoped predicates", () => {
    expect(hasScopedTopLevelWhere("DELETE FROM users WHERE id = 1; DROP TABLE x")).toBe(true);
    expect(hasScopedTopLevelWhere("DELETE FROM users WHERE 1 = 1; SELECT 1 WHERE id = 2")).toBe(false);
    expect(hasScopedTopLevelWhere("DELETE FROM users WHERE (id = 1) )")).toBe(true);
    expect(hasScopedTopLevelWhere("DELETE FROM users ) WHERE id = 1")).toBe(false);
    expect(hasScopedTopLevelWhere("DELETE FROM users WHERE 0.001")).toBe(false);
    expect(hasScopedTopLevelWhere("DELETE FROM users WHERE -00.050")).toBe(false);
    expect(hasScopedTopLevelWhere("DELETE FROM users WHERE +42")).toBe(false);
    expect(hasScopedTopLevelWhere("DELETE FROM users WHERE 0.0")).toBe(true);
    expect(hasScopedTopLevelWhere("DELETE FROM users WHERE 000")).toBe(true);
    const startMs = Date.now();
    expect(hasScopedTopLevelWhere(`DELETE FROM users WHERE 0.${"1".repeat(50_000)}x`)).toBe(true);
    expect(Date.now() - startMs).toBeLessThan(1000);
  });

  it("normalizeFilesystemPath, decodePathCandidate, and pathEscapesRoots handle relative dot-dot, root '/', and invalid encodings", () => {
    expect(normalizeFilesystemPath("../a/./b/../c")).toBe("../a/c");
    expect(normalizeFilesystemPath("../../etc/passwd")).toBe("../../etc/passwd");
    expect(normalizeFilesystemPath("/a/b/../../c")).toBe("/c");
    expect(normalizeFilesystemPath("/../../c")).toBe("/c");

    expect(decodePathCandidate("file://")).toBe("/");
    expect(decodePathCandidate("file://localhost/tmp/a.txt")).toBe("/tmp/a.txt");
    expect(decodePathCandidate("%ZZ/bad")).toBe("%ZZ/bad");

    expect(pathEscapesRoots("/etc/hosts", ["/"])).toBe(false);
    expect(pathEscapesRoots("C:\\Users\\a", ["/"])).toBe(true);
    expect(pathEscapesRoots("https://example.com/a", ["/workspace"])).toBe(false);
    expect(pathEscapesRoots("/workspace/a", [])).toBe(false);
  });

  it("classifySsrfUrl and normalizeHostToken handle empty hosts, invalid URLs, and non-http schemes", () => {
    expect(normalizeHostToken("")).toBe("");
    expect(normalizeHostToken("   ")).toBe("");
    expect(normalizeHostToken("bad host!!")).toBe("bad host!!");
    expect(normalizeHostToken("[::1]")).toBe("::1");
    expect(normalizeHostToken("Example.COM.")).toBe("example.com");

    const empty = new Set<string>();
    expect(classifySsrfUrl("mailto:user@example.com", empty)).toBeNull();
    expect(classifySsrfUrl("ws://127.0.0.1:8080/", empty)).toBe("loopback-host");
    expect(classifySsrfUrl("ws://93.184.216.34:8080/", empty)).toBeNull();
    expect(classifySsrfUrl("http://[invalid", empty)).toBeNull();
    expect(classifySsrfUrl("http://93.184.216.34/", empty)).toBeNull();
    expect(classifySsrfUrl("http://169.254.1.1/", empty)).toBe("private-network");
    expect(classifySsrfUrl("http://[::ffff:10.0.0.1]/", empty)).toBe("private-network");
    expect(classifySsrfUrl("http://[::ffff:93.184.216.34]/", empty)).toBeNull();
  });

  it("iterAnnotatedLeafStrings traverses Map, Headers, Set, Error, URL, and ArrayBufferView with includeKeys/skipSensitiveValues", () => {
    const map = new Map<string, unknown>([
      ["apiKey", "hiddenVal"],
      ["publicKey", "visibleVal"],
    ]);
    const mapLeaves = iterAnnotatedLeafStrings(map, { includeKeys: true, skipSensitiveValues: true });
    expect(mapLeaves.map((l) => l.text)).toContain("publicKey");
    expect(mapLeaves.map((l) => l.text)).toContain("visibleVal");
    expect(mapLeaves.map((l) => l.text)).not.toContain("hiddenVal");

    const hdrs = new Headers([
      ["authorization", "Bearer hidden"],
      ["x-trace", "trace-1"],
    ]);
    const hdrLeaves = iterAnnotatedLeafStrings(hdrs, { includeKeys: false, skipSensitiveValues: true });
    expect(hdrLeaves.map((l) => l.text)).toEqual(["trace-1"]);

    const nestedSensitiveHeaders = iterAnnotatedLeafStrings(
      { secret: { headers: [["X-Note", "val"]] } },
      { skipSensitiveValues: true }
    );
    expect(nestedSensitiveHeaders).toEqual([]);

    const mixed = iterAnnotatedLeafStrings(
      {
        err: new Error("boom"),
        url: new URL("https://example.com/x"),
        set: new Set(["s1"]),
        goodBuf: Buffer.from("hello-utf8", "utf8"),
        badBuf: new Uint8Array([0xff, 0xfe, 0x80]),
      },
      { includeNumbers: true }
    );
    const texts = mixed.map((l) => l.text);
    expect(texts).toContain("boom");
    expect(texts).toContain("https://example.com/x");
    expect(texts).toContain("s1");
    expect(texts).toContain("hello-utf8");
  });

  it("sliceCenteredEvidence and redactInlineCredentials handle boundary lengths and unclosed values", () => {
    const long = `${"a".repeat(200)}MARKER${"b".repeat(200)}`;
    const centered = sliceCenteredEvidence(long, 40, "MARKER");
    expect(centered.length).toBe(40);
    expect(centered).toContain("MARKER");

    const earlyMarker = `MARKER${"a".repeat(200)}`;
    expect(sliceCenteredEvidence(earlyMarker, 40, "MARKER")).toBe(earlyMarker.slice(0, 40));

    const missingMarker = "x".repeat(200);
    expect(sliceCenteredEvidence(missingMarker, 40, "NOPE")).toBe("x".repeat(40));

    expect(redactInlineCredentials("password=")).toEqual({ text: "password=", matched: false });
    expect(redactInlineCredentials("password:\nValue123456")).toEqual({
      text: "password:\nValue123456",
      matched: false,
    });
    expect(redactInlineCredentials('token="abc\ndef"')).toEqual({
      text: 'token="abc\ndef"',
      matched: false,
    });
    expect(redactInlineCredentials('token="unclosed123456')).toEqual({
      text: 'token="unclosed123456',
      matched: false,
    });
  });
});
