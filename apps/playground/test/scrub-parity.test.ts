// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/test/scrub-parity.test.ts
// language: TypeScript | runtime: Vitest | browser scrubber parity tests against core

import { describe, expect, it } from "vitest";
import {
  isSensitiveFieldKey,
  passesLuhn,
  REDACTED_PII,
  REDACTED_SECRET,
  scrubText,
  scrubValue,
} from "../src/scrub";

// Dynamically assemble synthetic fixtures so secret scanners do not trigger on tests.
const SYNTH_ANTHROPIC = ["sk", "ant", "fixture0123456789abcdef"].join("-");
const SYNTH_LINEAR = ["lin", "api", "fixture0123456789abcd"].join("_");
const SYNTH_SUPABASE = ["sbp", "fixture0123456789abcdef"].join("_");
const SYNTH_NEON = ["npg", "fixture0123456789abcdef"].join("_");
const SYNTH_SENDGRID = [
  "SG",
  "fixture0123456789abcdef",
  "fixture9876543210fedcba",
].join(".");
const SYNTH_AWS_STS_1 = ["FwoGZXIvYXdz", "A".repeat(44)].join("");
const SYNTH_AWS_STS_2 = ["IQoJb3JpZ2luX2Vj", "B".repeat(44)].join("");
const SYNTH_GOOGLE_OAUTH = ["ya29", "fixture0123456789abcdef"].join(".");
const SYNTH_PPLX = ["pplx", "fixture0123456789abcdef01"].join("-");
const SYNTH_XAI = ["xai", "fixture0123456789abcdef01"].join("-");
const SYNTH_PYPI = ["pypi", "fixture0123456789abcdef01"].join("-");
const SYNTH_CARD_VISA = ["4532", "0151", "1283", "0366"].join("-");
const SYNTH_CARD_AMEX = ["3782", "822463", "10005"].join(" ");

describe("playground scrubber parity with core", () => {
  it("redacts Luhn + IIN validated payment cards and preserves non-card numbers", () => {
    expect(passesLuhn(SYNTH_CARD_VISA.replace(/-/g, ""))).toBe(true);
    expect(passesLuhn("4532015112830367")).toBe(false);

    expect(scrubText(`charged card ${SYNTH_CARD_VISA} ok`)).toBe(
      `charged card ${REDACTED_PII} ok`
    );
    expect(scrubText(`amex ${SYNTH_CARD_AMEX} ok`)).toBe(
      `amex ${REDACTED_PII} ok`
    );
    // Invalid Luhn checksum and unknown IIN numbers must not be redacted
    expect(scrubText("order 4532-0151-1283-0367 and id 9999999999999999")).toBe(
      "order 4532-0151-1283-0367 and id 9999999999999999"
    );
  });

  it("redacts all core provider tokens (Linear, Supabase, Neon, SendGrid, AWS STS, Google OAuth, Perplexity, xAI, PyPI)", () => {
    const tokens = [
      SYNTH_LINEAR,
      SYNTH_SUPABASE,
      SYNTH_NEON,
      SYNTH_SENDGRID,
      SYNTH_AWS_STS_1,
      SYNTH_AWS_STS_2,
      SYNTH_GOOGLE_OAUTH,
      SYNTH_PPLX,
      SYNTH_XAI,
      SYNTH_PYPI,
    ];
    for (const token of tokens) {
      expect(scrubText(`token=${token} end`)).toBe(`token=${REDACTED_SECRET} end`);
    }
  });

  it("redacts \\u00xx unicode-escaped API tokens without corrupting normal escapes", () => {
    const escapedAnthropic = `\\u0073k-ant-fixture0123456789abcdef`;
    expect(scrubText(`{"k":"${escapedAnthropic}"}`)).toBe(
      `{"k":"${REDACTED_SECRET}"}`
    );

    const escapedXai = `x\\u0061i-fixture0123456789abcdef01`;
    expect(scrubText(`key ${escapedXai} done`)).toBe(
      `key ${REDACTED_SECRET} done`
    );

    // Double-escaped literal backslash before u0073 is not a JSON unicode escape
    const literalBackslash = `\\\\u0073k-ant-fixture0123456789abcdef`;
    expect(scrubText(literalBackslash)).toBe(literalBackslash);

    // Benign unicode escape without any secret remains intact
    expect(scrubText("hello\\u0020world")).toBe("hello\\u0020world");
  });

  it("handles @ and : inside DB URL passwords cleanly in linear O(n) time", () => {
    const dbUrlWithAt = [
      "postgres",
      "://user:",
      "p@ss:word",
      "@db.example.com/prod",
    ].join("");
    const scrubbed = scrubText(dbUrlWithAt);
    expect(scrubbed).toBe(`postgres://user:${REDACTED_SECRET}@db.example.com/prod`);
    expect(scrubbed).not.toContain("ss:");
    expect(scrubbed).not.toContain("word");

    // Markdown link parentheses around query secret URLs remain balanced
    expect(scrubText("(https://api.example.com/v1?api_key=fixturesecret123)")).toBe(
      `(https://api.example.com/v1?api_key=${REDACTED_SECRET})`
    );
  });

  it("uses linear email scanner protecting git@ SSH remotes and @2x/@3x retina asset names", () => {
    expect(scrubText("clone git@github.com:evalvcr/evalvcr.git now")).toBe(
      "clone git@github.com:evalvcr/evalvcr.git now"
    );
    expect(scrubText("assets logo@2x.png and hero@3x.webp")).toBe(
      "assets logo@2x.png and hero@3x.webp"
    );
    expect(scrubText("email alice+tag@sub.example.com.")).toBe(
      `email ${REDACTED_PII}.`
    );

    // Adversarial repeated @ signs must complete in linear time (10x growth: linear ~10x vs quadratic ~100x)
    scrubText("a@".repeat(100));
    const smallInput = "a@".repeat(2_000);
    const pathological = "a@".repeat(20_000);
    const measureMedian = (input: string): number => {
      const times: number[] = [];
      for (let i = 0; i < 3; i += 1) {
        const start = performance.now();
        expect(scrubText(input)).toBe(input);
        times.push(performance.now() - start);
      }
      times.sort((a, b) => a - b);
      return times[1]!;
    };
    const tSmall = measureMedian(smallInput);
    const tLarge = measureMedian(pathological);
    expect(tLarge).toBeLessThan(1500);
    expect(tLarge / Math.max(tSmall, 0.5)).toBeLessThan(35);
  });

  it("runs bounded multi-pass scrubbing and is idempotent across repeated invocations", () => {
    const layered = [
      "postgres://alice@example.com:p@ss:word@db.example.com/app",
      `?token=${SYNTH_XAI}`,
      ` card=${SYNTH_CARD_VISA}`,
      ` esc=\\u0073k-ant-fixture0123456789abcdef`,
    ].join("");
    const once = scrubText(layered);
    const twice = scrubText(once);

    expect(once).toBe(twice);
    expect(once).not.toContain("p@ss");
    expect(once).not.toContain("alice@example.com");
    expect(once).not.toContain(SYNTH_XAI);
    expect(once).not.toContain(SYNTH_CARD_VISA);
    expect(once).not.toContain("fixture0123456789abcdef");
  });

  it("scrubs secrets embedded in object keys and matches expanded sensitive field keys with core parity", () => {
    const input = {
      [SYNTH_ANTHROPIC]: "val",
      "alice@example.com": "contact",
      openai_api_key: "raw-openai",
      anthropic_api_key: "raw-anthropic",
      google_api_key: "raw-google",
      gemini_api_key: "raw-gemini",
      db_password: "raw-db-password",
      database_password: "raw-database-password",
      user_password: "raw-user-password",
      stripe_secret: "raw-stripe-secret",
      stripe_secret_key: "raw-stripe-secret-key",
      github_token: "raw-github-token",
      gitlab_token: "raw-gitlab-token",
      "x-api-key": "raw-header-key",
      clientSecret: {
        [SYNTH_NEON]: "nested-val",
      },
      // Non-sensitive keys (including x_api_key matching core contract) must stay untouched
      x_api_key: 1234,
      progressToken: 1,
      totalTokens: 120,
      max_tokens: 4096,
      secretCode: 12345,
      safe_field: "hello",
    };

    const scrubbed = scrubValue(input) as Record<string, unknown>;
    expect(scrubbed[REDACTED_SECRET]).toBe("val");
    expect(scrubbed[SYNTH_ANTHROPIC]).toBeUndefined();
    expect(scrubbed[REDACTED_PII]).toBe("contact");
    expect(scrubbed["alice@example.com"]).toBeUndefined();

    const sensitiveKeys = [
      "openai_api_key",
      "anthropic_api_key",
      "google_api_key",
      "gemini_api_key",
      "db_password",
      "database_password",
      "user_password",
      "stripe_secret",
      "stripe_secret_key",
      "github_token",
      "gitlab_token",
      "x-api-key",
    ];
    for (const key of sensitiveKeys) {
      expect(isSensitiveFieldKey(key)).toBe(true);
      expect(scrubbed[key]).toBe(REDACTED_SECRET);
    }

    expect(scrubbed.clientSecret).toEqual({
      [REDACTED_SECRET]: REDACTED_SECRET,
    });

    expect(isSensitiveFieldKey("x_api_key")).toBe(false);
    expect(isSensitiveFieldKey("progressToken")).toBe(false);
    expect(isSensitiveFieldKey("totalTokens")).toBe(false);
    expect(isSensitiveFieldKey("max_tokens")).toBe(false);
    expect(isSensitiveFieldKey("secretCode")).toBe(false);
    expect(isSensitiveFieldKey("safe_field")).toBe(false);

    expect(scrubbed.x_api_key).toBe(1234);
    expect(scrubbed.progressToken).toBe(1);
    expect(scrubbed.totalTokens).toBe(120);
    expect(scrubbed.max_tokens).toBe(4096);
    expect(scrubbed.secretCode).toBe(12345);
    expect(scrubbed.safe_field).toBe("hello");
  });
});
