// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/scrub-ev13.test.ts
// EV-13: vi-VN preset, custom rules, pwd/matkhau keys, dot-separated cards, Unicode emails, inline creds.

import { describe, expect, it } from "vitest";
import {
  getScrubPresetRules,
  isSensitiveFieldKey,
  REDACTED_PII,
  REDACTED_SECRET,
  scrubCassette,
  scrubHeaders,
  scrubText,
  scrubTextDetailed,
  scrubValue,
} from "../src/scrub.js";
import type { CassetteV1 } from "../src/types.js";

function assertIdempotent(input: string, options?: Parameters<typeof scrubText>[1]): string {
  const once = scrubText(input, options);
  const twice = scrubText(once, options);
  expect(twice).toBe(once);
  return once;
}

describe("scrub EV-13 extensions", () => {
  it("PII-C01: redacts synthetic vi-VN phone numbers and CCCDs only when vi-VN preset is opted in", () => {
    const raw =
      "tel=0912345678 tel2=0912 345 678 intl=+84 987 654 321 intl2=+84-356-789-012 grp=84.777.888.999 cccd=001201001234";

    // Strictly opt-in: default scrubbing preserves Vietnamese phones and CCCDs
    expect(assertIdempotent(raw)).toBe(raw);

    const opts = { presets: ["vi-VN" as const] };
    const res = scrubTextDetailed(raw, opts);
    expect(res.text).toBe(
      `tel=${REDACTED_PII} tel2=${REDACTED_PII} intl=${REDACTED_PII} intl2=${REDACTED_PII} grp=${REDACTED_PII} cccd=${REDACTED_PII}`
    );
    expect(res.rulesApplied).toContain("vi-vn-phone");
    expect(res.rulesApplied).toContain("vi-vn-cccd");
    assertIdempotent(raw, opts);

    // Adjacent alphanumeric boundaries and invalid province code 099 must not match
    const untouched = "id=a0912345678 num=10912345678 badcccd=099201001234";
    expect(assertIdempotent(untouched, opts)).toBe(untouched);

    // getScrubPresetRules returns fresh RegExp clones
    const r1 = getScrubPresetRules("vi-VN");
    const r2 = getScrubPresetRules("vi-VN");
    expect(r1).toHaveLength(2);
    expect(r1[0]!.pattern).not.toBe(r2[0]!.pattern);

    // Forwarded through scrubHeaders, scrubValue, and scrubCassette
    expect(scrubHeaders({ "x-phone": "0912345678" }, opts)["x-phone"]).toBe(REDACTED_PII);
    expect(scrubValue({ cccd: "001201001234" }, opts).cccd).toBe(REDACTED_PII);
    const cassette: CassetteV1 = {
      schemaVersion: "evalvcr.cassette.v1",
      id: "cas-vi",
      name: "demo 0912345678",
      createdAt: "2026-12-31T00:00:00.000Z",
      updatedAt: "2026-12-31T00:00:00.000Z",
      runtime: { language: "typescript", sdkVersion: "0.7.0" },
      scrubbing: { enabled: true, redactedCount: 0, rulesApplied: [] },
      interactions: [
        {
          seq: 0,
          kind: "agent.turn",
          provider: "demo",
          fingerprint: "0".repeat(64),
          timestamp: "2026-12-31T00:00:00.000Z",
          durationMs: 1,
          request: { target: "reply" },
          response: { body: { phone: "+84912345678", cccd: "001201001234" } },
        },
      ],
    };
    const scrubbed = scrubCassette(cassette, opts);
    expect(scrubbed.name).toBe(`demo ${REDACTED_PII}`);
    expect((scrubbed.interactions[0]!.response.body as { phone: string; cccd: string })).toEqual({
      phone: REDACTED_PII,
      cccd: REDACTED_PII,
    });
  });

  it("PII-C02: treats pwd and matkhau variants as sensitive field keys", () => {
    for (const key of ["pwd", "PWD", "mat_khau", "mat-khau", "matKhau", "MAT_KHAU"]) {
      expect(isSensitiveFieldKey(key)).toBe(true);
    }
    const out = scrubValue({
      pwd: "raw-password-1",
      mat_khau: "raw-password-2",
      "mat-khau": "raw-password-3",
      matKhau: "raw-password-4",
      safe: "visible",
    });
    expect(out).toEqual({
      pwd: REDACTED_SECRET,
      mat_khau: REDACTED_SECRET,
      "mat-khau": REDACTED_SECRET,
      matKhau: REDACTED_SECRET,
      safe: "visible",
    });
  });

  it("PII-C03: redacts dot-separated Luhn-valid cards while sparing IPv4, semver, and non-Luhn groups", () => {
    const visa = ["4111", "1111", "1111", "1111"].join(".");
    const amex = ["3782", "822463", "10005"].join(".");
    const prefix = `${visa}.123`;
    const input = `visa=${visa} amex=${amex} prefix=${prefix} ip=192.168.1.1 ver=1.2.3 noncard=1234.5678.9012.3456 badluhn=4111.1111.1111.1112`;
    const out = assertIdempotent(input);
    expect(out).toBe(
      `visa=${REDACTED_PII} amex=${REDACTED_PII} prefix=${REDACTED_PII}.123 ip=192.168.1.1 ver=1.2.3 noncard=1234.5678.9012.3456 badluhn=4111.1111.1111.1112`
    );
  });

  it("PII-C04: redacts RFC 6531 Unicode email local-parts including surrogate pairs without false positives", () => {
    const vi = "nguy\u1ec5n.v\u0103n@example.test";
    const es = "jos\u00e9+tag@example.org";
    const combining = "cafe\u0301@example.test";
    const astral = "\u{1d400}user@example.test";
    const input = `a=${vi}, b=${es}, c=${combining}, d=${astral}, icon=hero@2x.png`;
    const out = assertIdempotent(input);
    expect(out).toBe(
      `a=${REDACTED_PII}, b=${REDACTED_PII}, c=${REDACTED_PII}, d=${REDACTED_PII}, icon=hero@2x.png`
    );
  });

  it("PII-C05: redacts inline Cookie, Set-Cookie, and keyed credentials while sparing prose and placeholders", () => {
    const cookieLine = "Cookie: sid=demo12345; theme=dark";
    const setCookieLine = "Set-Cookie: sid=demo12345; Path=/; HttpOnly";
    const keyed = [
      "api_key: myDemoKey123",
      "x-api-key: demoHeaderKey",
      "api-key=demoDashKey1",
      'password="quotedSecret99"',
      "passwd: plainPassword9",
      "pwd=superPwd99",
      "mat_khau: biMat12345",
      "mat-khau=biMat67890",
      "matkhau: biMatAbcdef",
    ].join("\n");
    const raw = `${cookieLine}\n${setCookieLine}\n${keyed}`;
    const res = scrubTextDetailed(raw);
    expect(res.rulesApplied).toContain("inline-credential");
    expect(res.text).toBe(
      [
        `Cookie: ${REDACTED_SECRET}`,
        `Set-Cookie: ${REDACTED_SECRET}`,
        `api_key: ${REDACTED_SECRET}`,
        `x-api-key: ${REDACTED_SECRET}`,
        `api-key=${REDACTED_SECRET}`,
        `password="${REDACTED_SECRET}"`,
        `passwd: ${REDACTED_SECRET}`,
        `pwd=${REDACTED_SECRET}`,
        `mat_khau: ${REDACTED_SECRET}`,
        `mat-khau=${REDACTED_SECRET}`,
        `matkhau: ${REDACTED_SECRET}`,
      ].join("\n")
    );
    assertIdempotent(raw);

    // Negative cases: short values, prose/schema words, env refs, and already redacted markers
    // (Use prose prefix before "=" entries because start-of-line "key=val" belongs to URL/env query rule.)
    const prose = [
      "password: required",
      "note password=missing",
      "api_key: invalid",
      "pwd: string",
      "password: number",
      "password: boolean",
      "password: optional",
      "api_key: example",
      "password: placeholder",
      "password: redacted",
      "password: unchanged",
      "password: unknown",
      "password: masked",
      "password: hidden",
      "password: changeme",
      "note pwd=true",
      "note pwd=false",
      "note pwd=null",
      "note pwd=undefined",
      "note pwd=none",
      "note pwd=empty",
      "note pwd=12345",
      "password: ${MY_PASS}",
      "api_key: process.env.API_KEY",
      'api_key: os.environ["API_KEY"]',
      `Cookie: ${REDACTED_SECRET}`,
      `Set-Cookie: ${REDACTED_SECRET}`,
      "Cookie: just prose without pairs",
      "Set-Cookie: disabled",
    ].join("\n");
    expect(assertIdempotent(prose)).toBe(prose);
  });

  it("PII-C06: supports customRules with non-global regex cloning, zero-length guard, and default replacement", () => {
    const opts = {
      customRules: [
        { id: "ticket-id", pattern: /TICKET-\d+/ },
        { id: "tag-mask", pattern: /EMP-\d+/g, replacement: "[EMP]" },
        { id: "zero-len", pattern: /(?=a)/g, replacement: "X" },
      ],
    };
    const input = "TICKET-101 and TICKET-202 for EMP-42 alpha";
    const res = scrubTextDetailed(input, opts);
    expect(res.text).toBe(`${REDACTED_SECRET} and ${REDACTED_SECRET} for [EMP] alpha`);
    expect(res.rulesApplied).toEqual(["ticket-id", "tag-mask"]);
    assertIdempotent(input, opts);

    // Same-value replacement stays idempotent
    const sameOpts = {
      customRules: [{ id: "six-digits", pattern: /\d{6}/g, replacement: "000000" }],
    };
    const sameRes = assertIdempotent("code=123456", sameOpts);
    expect(sameRes).toBe("code=000000");
    expect(scrubTextDetailed(sameRes, sameOpts).redactedCount).toBe(0);
  });
});
