// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/test/playground-v2-diagnostics.test.ts
// language: TypeScript | runtime: Vitest | unit tests for Playground v2 normalizers (#161), miss diff (#162), presets (#173-#175) & Draft 2020-12/policy (#175-#176)

import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { buildBadgeSpecFromArtifact } from "../src/badge";
import {
  renderAgentHandoffPanel,
  renderMcpSessionToolsPanel,
  renderNormalizerTsCode,
  runSchemaProbe,
} from "../src/diagnostics-ui";
import {
  formatInlineCode,
  generateMarkdownSummary,
  serializeDriftExportJson,
  serializeDriftExportMarkdown,
} from "../src/markdown";
import {
  applyRequestNormalizers,
  buildNormalizersFromConfig,
  computeNormalizedCassetteDrift,
  createVolatileProbeCassette,
  createVolatileProbePair,
  DEFAULT_NORMALIZER_SANDBOX_CONFIG,
  describeActiveNormalizers,
  fieldOverlapScore,
  findClosestCandidate,
  hasActiveNormalizers,
  iso8601Normalizer,
  mapRequestValues,
  matchesNormalizerPath,
  unixTimestampNormalizer,
  uuidNormalizer,
  volatileFieldsPreset,
} from "../src/normalizers";
import {
  defaultPolicyConfigForArtifact,
  DRAFT_2020_12_META_SCHEMA,
  evaluateAllowedToolsOnly,
  evaluateForbiddenTools,
  evaluatePolicySuite,
  evaluateToolCallCountBudget,
  evaluateToolCallOrder,
  extractArtifactToolCalls,
  extractInvokedToolNamesFromTrial,
  formatPerToolMaxSpec,
  generateScorerCodeSnippet,
  inspectArtifactSchema,
  inspectDraft202012Schema,
  parseCsvTokenList,
  parsePerToolMaxSpec,
} from "../src/policy";
import {
  SAMPLE_CASSETTE_MCP_LLM,
  SAMPLE_DRIFT_PAIR,
  SAMPLE_MCP_SESSION_RESUMPTION,
  SAMPLE_MULTI_AGENT_HANDOFF,
  SAMPLE_POLICY_FORBIDDEN_TOOLS,
  SAMPLE_PRESETS,
  SAMPLE_REPORT_PASSING,
  SAMPLE_REPORT_WITH_FINDINGS,
  SAMPLE_STREAMING_CASSETTE,
} from "../src/samples";
import { isSensitiveFieldKey, REDACTED_PII, REDACTED_SECRET, scrubText, scrubValue } from "../src/scrub";
import { buildTimelineFromCassette } from "../src/timeline";
import type { CassetteInteractionV1, CassetteV1, ReportV1 } from "../src/types";

const testDir = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(testDir, "../../..");

// Construct synthetic fixture values dynamically to avoid triggering secret scanners
const SYNTHETIC_API_TOKEN = ["sk", "proj", "fixture0123456789abcd"].join("-");
const SYNTHETIC_DB_URL = ["postgres", "://admin", ":", "fixturepass", "@db.local/app"].join("");
const SYNTHETIC_PEM_BLOCK = [
  `${"-----BEGIN"} RSA PRIVATE KEY-----`,
  "MIIEowIBAAKCAQEAfixture",
  `${"-----END"} RSA PRIVATE KEY-----`,
].join("\n");

describe("browser-side scrubber (scrub.ts)", () => {
  it("redacts secrets, tokens, URL credentials, query secrets, PEM blocks, SSNs, and emails", () => {
    expect(isSensitiveFieldKey("Authorization")).toBe(true);
    expect(isSensitiveFieldKey("api_key")).toBe(true);
    expect(isSensitiveFieldKey("safe_field")).toBe(false);

    expect(scrubText("Bearer abcdefghijklmnop12345")).toBe(REDACTED_SECRET);
    expect(scrubText(`key ${SYNTHETIC_API_TOKEN}`)).toBe(`key ${REDACTED_SECRET}`);
    expect(scrubText(SYNTHETIC_DB_URL)).toBe(
      `postgres://admin:${REDACTED_SECRET}@db.local/app`
    );
    expect(scrubText(`postgres://admin:${REDACTED_SECRET}@db.local/app`)).toBe(
      `postgres://admin:${REDACTED_SECRET}@db.local/app`
    );
    expect(scrubText("https://api.test/v1?api_key=fixtureval123&ok=1")).toBe(
      `https://api.test/v1?api_key=${REDACTED_SECRET}&ok=1`
    );
    expect(scrubText(`https://api.test/v1?api_key=${REDACTED_SECRET}`)).toBe(
      `https://api.test/v1?api_key=${REDACTED_SECRET}`
    );
    expect(scrubText(SYNTHETIC_PEM_BLOCK)).toBe(REDACTED_SECRET);
    expect(scrubText("ssn 123-45-6789 invalid 000-12-3456 666-12-3456 912-12-3456")).toBe(
      `ssn ${REDACTED_PII} invalid 000-12-3456 666-12-3456 912-12-3456`
    );
    expect(scrubText("Contact alice.smith@example.com for details")).toBe(
      `Contact ${REDACTED_PII} for details`
    );
  });

  it("scrubs nested sensitive keys, arrays, numbers, empty strings, and cycles safely", () => {
    const cyclic: Record<string, unknown> = {
      authorization: "Bearer fixture-token-value-123456",
      emptySecret: "",
      password: "",
      secretCode: 12345,
      api_key: ["k1", "k2"],
      clientSecret: { nested: "raw-val", flag: true },
      email: "user@example.com",
      dateObj: new Date("2026-01-01T00:00:00.000Z"),
    };
    cyclic.self = cyclic;

    const scrubbed = scrubValue(cyclic);
    expect(scrubbed.authorization).toBe(REDACTED_SECRET);
    expect(scrubbed.password).toBe("");
    expect(scrubbed.api_key).toEqual([REDACTED_SECRET, REDACTED_SECRET]);
    expect(scrubbed.clientSecret).toEqual({ nested: REDACTED_SECRET, flag: true });
    expect(scrubbed.email).toBe(REDACTED_PII);
    expect(scrubbed.self).toBe("[CIRCULAR]");
    expect(scrubbed.dateObj).toBeInstanceOf(Date);

    // Deep nesting guard: never leaks secrets or emails at depth 63, 64, 65, or 100
    for (const depth of [63, 64, 65, 100]) {
      let deep: unknown = { apiKey: SYNTHETIC_API_TOKEN, email: "leak@victim.example" };
      for (let i = 0; i < depth; i += 1) deep = { child: deep };
      const deepOut = scrubValue(deep);
      const serialized = JSON.stringify(deepOut);
      expect(serialized).not.toContain(SYNTHETIC_API_TOKEN);
      expect(serialized).not.toContain("leak@victim.example");
      if (depth >= 64) {
        expect(serialized).toContain("[MAX_DEPTH]");
      }
    }

    // Circular and deeply nested objects under sensitive keys must redact without stack overflow
    const circSecret: Record<string, unknown> = { inner: "secret-val" };
    circSecret.self = circSecret;
    const scrubbedCircSecret = scrubValue({
      apiKey: circSecret,
      databaseUrl: new URL("https://user:pass@db.local/app"),
    });
    expect(scrubbedCircSecret.apiKey).toEqual({
      inner: REDACTED_SECRET,
      self: REDACTED_SECRET,
    });
    expect(scrubbedCircSecret.databaseUrl).toBe(REDACTED_SECRET);

    let deepSecret: Record<string, unknown> = { leaf: "top-secret" };
    for (let i = 0; i < 70; i += 1) deepSecret = { nested: deepSecret };
    const scrubbedDeepSecret = scrubValue({ apiKey: deepSecret });
    expect(JSON.stringify(scrubbedDeepSecret)).not.toContain("top-secret");
    expect(JSON.stringify(scrubbedDeepSecret)).toContain(REDACTED_SECRET);
  });

  it("redacts closed, case-insensitive, and unclosed PEM private keys in linear O(N) time", () => {
    const lowerPem = [
      `${"-----begin"} rsa private key-----`,
      "MIIEowIBAAKCAQEAfixture123456",
      `${"-----end"} rsa private key-----`,
    ].join("\n");
    expect(scrubText(lowerPem)).toBe(REDACTED_SECRET);

    const blockPem = [
      `${"-----BEGIN"} PGP PRIVATE KEY BLOCK-----`,
      "Version: GnuPG v2",
      "MIIEowIBAAKCAQEAfixture123456",
      `${"-----END"} PGP PRIVATE KEY BLOCK-----`,
    ].join("\n");
    expect(scrubText(blockPem)).toBe(REDACTED_SECRET);

    const unclosedPem = [
      "prefix",
      `${"-----BEGIN"} EC PRIVATE KEY-----`,
      "Proc-Type: 4,ENCRYPTED",
      "",
      "MIIEowIBAAKCAQEAfixture123456",
      "trailing normal line",
    ].join("\n");
    expect(scrubText(unclosedPem)).toBe(`prefix\n${REDACTED_SECRET}\ntrailing normal line`);

    // Stray END token & invalid PEM headers must be ignored cleanly
    const strayEnd = `${"-----END"} RSA PRIVATE KEY-----\n${"-----BEGIN"} PUBLIC KEY-----\n${"-----BEGIN"} INVALID! PRIVATE KEY-----`;
    expect(scrubText(strayEnd)).toBe(strayEnd);

    // Pathological 216 KB unclosed PEM headers must complete in linear O(N) time (equal-work 16x split)
    const smallUnclosed = `${"-----BEGIN"} PRIVATE KEY-----`.repeat(500);
    const manyUnclosed = `${"-----BEGIN"} PRIVATE KEY-----`.repeat(8_000);
    expect(scrubText(smallUnclosed)).toBe(smallUnclosed);
    expect(scrubText(manyUnclosed)).toBe(manyUnclosed);

    const smallSamples: number[] = [];
    const fullSamples: number[] = [];
    for (let round = 0; round < 3; round += 1) {
      const s0 = performance.now();
      for (let i = 0; i < 16; i += 1) {
        expect(scrubText(smallUnclosed)).toBe(smallUnclosed);
      }
      smallSamples.push(performance.now() - s0);

      const f0 = performance.now();
      expect(scrubText(manyUnclosed)).toBe(manyUnclosed);
      fullSamples.push(performance.now() - f0);
    }

    const tSmallTotal = Math.min(...smallSamples);
    const tFull = Math.min(...fullSamples);
    expect(tFull).toBeLessThan(1500);
    expect(tFull / Math.max(tSmallTotal, 0.5)).toBeLessThan(5);
  });
});

describe("volatile-field normalizers (#161)", () => {
  it("matches normalizer paths with exact segments, wildcards, and array indices", () => {
    expect(matchesNormalizerPath("body.request_id")).toBe(true);
    expect(matchesNormalizerPath("body.items[0].id", ["body.items[*].id"])).toBe(true);
    expect(matchesNormalizerPath("body.items[0].id", ["body.items[1].id"])).toBe(false);
    expect(matchesNormalizerPath("body.a", ["body.a.b"])).toBe(false);
    expect(matchesNormalizerPath("", ["body.a"])).toBe(false);
    expect(matchesNormalizerPath("body[unclosed", ["body[unclosed"])).toBe(true);
  });

  it("normalizes UUIDs, ISO-8601 timestamps (with leap-year & offset checks), Unix epochs, and volatileFieldsPreset", () => {
    const ctx = { kind: "llm.chat" as const, provider: "openai" };
    const req = {
      method: "POST",
      target: "https://api.openai.com/v1/chat/completions",
      headers: { "content-type": "application/json" },
      body: {
        id: "req-12345",
        request_id: "11111111-2222-4333-8444-555555555555",
        inlineUuid: "trace=aaaaaaaa-1111-4222-8333-444444444444 done",
        timestamp: "2024-02-29T12:34:56.789+02:30",
        invalidIsoLeap: "2026-02-29T12:34:56Z",
        invalidIsoMonth: "2026-13-01T12:00:00Z",
        invalidIsoHour: "2026-04-30T25:00:00Z",
        invalidIsoOffset: "2026-04-30T12:00:00+25:00",
        inlineIso: "at 2026-12-18T20:21:30Z ok",
        created: 1796488800,
        createdMs: 1796488800123,
        smallInt: 42,
        floatVal: 0.25,
        customNonce: "nonce-abc",
      },
      mcp: {
        jsonrpc: "2.0" as const,
        method: "tools/call",
        params: { _meta: { traceId: "bbbbbbbb-1111-4222-8333-444444444444" } },
        transport: "streamable-http" as const,
      },
      sdk: { adapter: "openai" as const, model: "gpt-4.1-mini" },
    };

    const normalized = applyRequestNormalizers(
      req,
      [
        uuidNormalizer({ inline: true }),
        iso8601Normalizer({ inline: true }),
        unixTimestampNormalizer(),
        volatileFieldsPreset({ extraKeys: ["customNonce"] }),
      ],
      ctx
    );

    const body = normalized.body as Record<string, unknown>;
    expect(body.id).toBe("<string>");
    expect(body.request_id).toBe("<uuid>");
    expect(body.inlineUuid).toBe("trace=<uuid> done");
    expect(body.timestamp).toBe("<iso8601>");
    expect(body.invalidIsoLeap).toBe("2026-02-29T12:34:56Z");
    expect(body.invalidIsoMonth).toBe("2026-13-01T12:00:00Z");
    expect(body.invalidIsoHour).toBe("2026-04-30T25:00:00Z");
    expect(body.invalidIsoOffset).toBe("2026-04-30T12:00:00+25:00");
    expect(body.inlineIso).toBe("at <iso8601> ok");
    expect(body.created).toBe("<unix-s>");
    expect(body.createdMs).toBe("<unix-ms>");
    expect(body.smallInt).toBe(42);
    expect(body.floatVal).toBe(0.25);
    expect(body.customNonce).toBe("<string>");
    expect((normalized.mcp?.params as { _meta: { traceId: string } })._meta.traceId).toBe(
      "<uuid>"
    );

    // Exact mode (non-inline) leaves inline strings untouched & handles volatileFieldsPreset integer + idempotency
    const exactNorm = applyRequestNormalizers(
      {
        target: "https://example.test",
        body: {
          id: 99,
          created: 1796488800123,
          timestamp: "2026-12-01T00:00:00Z",
          request_id: "<uuid>",
          inlineUuid: "prefix aaaaaaaa-1111-4222-8333-444444444444",
          inlineIso: "prefix 2026-12-01T00:00:00Z",
          objVolatile: { nested: true },
        },
      },
      [uuidNormalizer(), iso8601Normalizer(), volatileFieldsPreset()],
      ctx
    );
    const eb = exactNorm.body as Record<string, unknown>;
    expect(eb.id).toBe("<int>");
    expect(eb.created).toBe("<unix-ms>");
    expect(eb.timestamp).toBe("<iso8601>");
    expect(eb.request_id).toBe("<uuid>");
    expect(eb.inlineUuid).toBe("prefix aaaaaaaa-1111-4222-8333-444444444444");
    expect(eb.inlineIso).toBe("prefix 2026-12-01T00:00:00Z");
    expect(eb.objVolatile).toEqual({ nested: true });

    // mapRequestValues handles circular values, Dates, non-string targets, and max depth
    const cyc: Record<string, unknown> = { a: [1, new Date("2026-01-01T00:00:00Z")] };
    cyc.self = cyc;
    const mapped = mapRequestValues({ target: "t", body: cyc }, ctx, (v, c) =>
      c.path === "target" ? 123 : v
    );
    expect(mapped.target).toBe("123");
    expect((mapped.body as Record<string, unknown>).self).toBe("[CIRCULAR]");

    const nullTarget = mapRequestValues({ target: "keep" }, ctx, (v, c) =>
      c.path === "target" ? null : v
    );
    expect(nullTarget.target).toBe("keep");
  });

  it("builds sandbox normalizers and generates TS configuration snippets", () => {
    expect(hasActiveNormalizers(DEFAULT_NORMALIZER_SANDBOX_CONFIG)).toBe(false);
    expect(renderNormalizerTsCode(DEFAULT_NORMALIZER_SANDBOX_CONFIG)).toContain(
      "Enable at least one"
    );

    const allOn = {
      uuid: true,
      iso8601: true,
      unixTimestamp: true,
      volatileFieldsPreset: true,
      inline: true,
      extraKeys: ["traceId"],
    };
    expect(hasActiveNormalizers(allOn)).toBe(true);
    expect(buildNormalizersFromConfig(allOn)).toHaveLength(4);
    expect(describeActiveNormalizers(allOn)).toEqual([
      "uuidNormalizer({ inline: true })",
      "iso8601Normalizer({ inline: true })",
      "unixTimestampNormalizer()",
      'volatileFieldsPreset({ extraKeys: ["traceId"] })',
    ]);
    const code = renderNormalizerTsCode(allOn);
    expect(code).toContain(
      'import { VCREngine, uuidNormalizer, iso8601Normalizer, unixTimestampNormalizer, volatileFieldsPreset } from "evalvcr";'
    );
    expect(code).toContain("requestNormalizers:");
  });
});

describe("closest-candidate miss matcher (#162) & normalized drift", () => {
  it("ranks closest candidates by kind -> provider -> target -> exact leaf overlap -> key overlap", () => {
    expect(findClosestCandidate([], SAMPLE_CASSETTE_MCP_LLM.interactions[0]!)).toBeNull();

    const base = SAMPLE_CASSETTE_MCP_LLM.interactions;
    const driftedLlm: CassetteInteractionV1 = {
      ...structuredClone(base[1]!),
      fingerprint: "0".repeat(64),
      request: {
        ...structuredClone(base[1]!.request),
        body: {
          model: "claude-sonnet-4-5",
          api_key: SYNTHETIC_API_TOKEN,
          messages: [{ role: "user", content: "Different prompt" }],
        },
      },
    };

    const match = findClosestCandidate(base, driftedLlm);
    expect(match).not.toBeNull();
    expect(match?.candidateIndex).toBe(1);
    expect(match?.providerMatch).toBe(true);
    expect(match?.targetMatch).toBe(true);
    expect(match?.normalizedMatch).toBe(false);
    const keyDiff = match?.rawDiffs.find((d) => d.path === "body.api_key");
    expect(keyDiff?.actual).toBe(REDACTED_SECRET);

    const cycA: Record<string, unknown> = { list: [1, 2], dt: new Date("2026-01-01T00:00:00Z") };
    cycA.self = cycA;
    const overlap = fieldOverlapScore(cycA, cycA);
    expect(overlap.exactMatches).toBeGreaterThanOrEqual(3);
  });

  it("live-recomputes resolved volatile diffs vs remaining semantic drift on SAMPLE_DRIFT_PAIR", () => {
    const strict = computeNormalizedCassetteDrift(
      SAMPLE_DRIFT_PAIR.expected,
      SAMPLE_DRIFT_PAIR.actual
    );
    expect(strict.hasDrift).toBe(true);
    expect(strict.rawDriftedCount).toBe(1);
    expect(strict.driftedCount).toBe(1);
    expect(strict.resolvedDiffsCount).toBe(0);
    const seq1Strict = strict.entries[1]!;
    expect(seq1Strict.closestCandidate?.candidateIndex).toBe(1);

    const normalized = computeNormalizedCassetteDrift(
      SAMPLE_DRIFT_PAIR.expected,
      SAMPLE_DRIFT_PAIR.actual,
      {
        normalizers: {
          uuid: true,
          iso8601: true,
          unixTimestamp: true,
          volatileFieldsPreset: false,
          inline: false,
          extraKeys: [],
        },
      }
    );
    expect(normalized.resolvedDiffsCount).toBe(3);
    const resolvedPaths = normalized.entries[1]!.resolvedDiffs.map((d) => d.path);
    expect(resolvedPaths).toEqual(
      expect.arrayContaining(["body.request_id", "body.timestamp", "body.created"])
    );
    const remainingPaths = normalized.entries[1]!.diffs.map((d) => d.path);
    expect(remainingPaths).toContain("sdk.model");
    expect(remainingPaths).toContain("body.temperature");
    expect(remainingPaths).toContain("response.sdk.toolCalls[0].args.amountUsd");
  });

  it("simulates volatile replay drift on any single cassette and resolves it completely with normalizers", () => {
    const allNormalizers = {
      uuid: true,
      iso8601: true,
      unixTimestamp: true,
      volatileFieldsPreset: true,
      inline: false,
      extraKeys: [],
    };
    for (const cassette of [
      SAMPLE_MCP_SESSION_RESUMPTION,
      SAMPLE_MULTI_AGENT_HANDOFF,
      SAMPLE_CASSETTE_MCP_LLM,
      SAMPLE_STREAMING_CASSETTE,
    ]) {
      const { baseline, probe, syntheticBaseline } = createVolatileProbePair(cassette);
      const before = computeNormalizedCassetteDrift(baseline, probe);
      expect(before.hasDrift).toBe(true);

      const after = computeNormalizedCassetteDrift(baseline, probe, {
        normalizers: allNormalizers,
      });
      expect(after.hasDrift).toBe(false);
      expect(after.driftedCount).toBe(0);
      expect(after.normalizedTotalDiffs).toBe(0);
      expect(after.normalizedMatchedCount).toBeGreaterThanOrEqual(1);
      expect(after.resolvedDiffsCount).toBeGreaterThanOrEqual(1);

      if (cassette === SAMPLE_CASSETTE_MCP_LLM || cassette === SAMPLE_STREAMING_CASSETTE) {
        expect(syntheticBaseline).toBe(true);
        expect(before.rawTotalDiffs).toBe(3);
        expect(after.resolvedDiffsCount).toBe(3);
      } else {
        expect(syntheticBaseline).toBe(false);
      }
    }

    // Active normalizers thread through Markdown summary, Drift exports, JSON export, and SVG badges
    const { baseline: mcpBase, probe: mcpProbe } = createVolatileProbePair(SAMPLE_CASSETTE_MCP_LLM);
    const cassetteArtifact = {
      kind: "cassette" as const,
      cassette: SAMPLE_CASSETTE_MCP_LLM,
      label: "MCP",
    };
    const normOpts = {
      customBaselineCassette: mcpBase,
      customActualCassette: mcpProbe,
      normalizerConfig: allNormalizers,
    };
    const normMd = generateMarkdownSummary(cassetteArtifact, normOpts);
    expect(normMd).toContain("✅");
    expect(normMd).toContain("normalized fingerprint match");
    expect(normMd).toContain("3 volatile field(s) normalized");

    const normExportMd = serializeDriftExportMarkdown(cassetteArtifact, normOpts);
    expect(normExportMd).not.toContain("### seq #");

    const normJson = JSON.parse(serializeDriftExportJson(cassetteArtifact, normOpts)) as {
      hasDrift: boolean;
      summary: { driftedCount: number; matchedCount: number; totalDiffs: number };
      normalizers: { resolvedDiffsCount: number; normalizedMatchedCount: number; active: string[] };
    };
    expect(normJson.hasDrift).toBe(false);
    expect(normJson.summary.driftedCount).toBe(0);
    expect(normJson.summary.totalDiffs).toBe(0);
    expect(normJson.normalizers.resolvedDiffsCount).toBe(3);
    expect(normJson.normalizers.normalizedMatchedCount).toBe(1);

    const normBadge = buildBadgeSpecFromArtifact(cassetteArtifact, "evalvcr", normOpts);
    expect(normBadge.color).toBe("#047857");
    expect(normBadge.message).toContain("normalized match");

    const partialBadge = buildBadgeSpecFromArtifact(
      {
        kind: "drift-pair",
        name: SAMPLE_DRIFT_PAIR.name,
        expected: SAMPLE_DRIFT_PAIR.expected,
        actual: SAMPLE_DRIFT_PAIR.actual,
        label: "drift",
      },
      "evalvcr",
      { normalizerConfig: allNormalizers }
    );
    expect(partialBadge.color).toBe("#be123c");
    expect(partialBadge.message).toContain("drift");

    // Exercise createVolatileProbeCassette across unix seconds, unix ms, string id, and integer volatile keys
    const customVolatileCassette: CassetteV1 = structuredClone(SAMPLE_MULTI_AGENT_HANDOFF);
    customVolatileCassette.interactions = [
      {
        ...structuredClone(customVolatileCassette.interactions[0]!),
        request: {
          target: "worker",
          body: {
            id: "run-alpha",
            created: 1796488800,
            tsMs: 1796488800123,
            nested: { id: 7 },
          },
        },
      },
    ];
    const customProbe = createVolatileProbeCassette(customVolatileCassette);
    const body = customProbe.interactions[0]!.request.body as Record<string, unknown>;
    expect(body.id).toBe("run-alpha-replay-2");
    expect(body.created).toBe(1796488800 + 3600);
    expect(body.tsMs).toBe(1796488800123 + 60_000);
    expect((body.nested as { id: number }).id).toBe(8);

    // formatInlineCode handles empty strings, embedded backticks, backslashes, pipes, and HTML chars cleanly
    expect(formatInlineCode("")).toBe("``");
    expect(formatInlineCode("a < b & c")).toBe("`a < b & c`");
    expect(formatInlineCode("`edge`")).toBe("`` `edge` ``");
    expect(formatInlineCode("a\\|b")).toBe("`a\\\\\\|b`");
  });

  it("reports missing interactions and fingerprint-only drift with closest-candidate metadata", () => {
    const shorter = structuredClone(SAMPLE_MULTI_AGENT_HANDOFF);
    shorter.interactions = shorter.interactions.slice(0, 2);
    const report = computeNormalizedCassetteDrift(SAMPLE_MULTI_AGENT_HANDOFF, shorter);
    expect(report.missingCount).toBe(2);
    expect(report.entries[2]?.status).toBe("missing");

    const fpOnly = structuredClone(SAMPLE_MULTI_AGENT_HANDOFF);
    fpOnly.interactions[0]!.fingerprint = "f".repeat(64);
    const fpReport = computeNormalizedCassetteDrift(SAMPLE_MULTI_AGENT_HANDOFF, fpOnly, {
      ignoreResponse: true,
    });
    expect(fpReport.driftedCount).toBe(1);
    expect(fpReport.entries[0]?.diffs[0]?.path).toBe("fingerprint");
  });
});

describe("Draft 2020-12 Schema Inspector (#176)", () => {
  it("validates all 8 built-in presets at both runtime (#) and strict typed (#/$defs/...) boundaries", () => {
    const coreCassetteSchema = JSON.parse(
      readFileSync(
        resolve(repoRoot, "packages/core/schemas/evalvcr.cassette.v1.schema.json"),
        "utf8"
      )
    ) as { $schema: string };
    expect(coreCassetteSchema.$schema).toBe(DRAFT_2020_12_META_SCHEMA);

    for (const preset of SAMPLE_PRESETS) {
      const report = inspectDraft202012Schema(preset.payload);
      expect(report.metaSchema).toBe(DRAFT_2020_12_META_SCHEMA);
      expect(report.runtimeValid).toBe(true);
      expect(report.typedValid).toBe(true);
      expect(report.runtimeIssues).toEqual([]);
      expect(report.typedIssues).toEqual([]);
    }

    expect(
      inspectArtifactSchema({ kind: "report", report: SAMPLE_REPORT_PASSING, label: "r" })
        .typedValid
    ).toBe(true);
    expect(
      inspectArtifactSchema({
        kind: "cassette",
        cassette: SAMPLE_MCP_SESSION_RESUMPTION,
        label: "c",
      }).typedValid
    ).toBe(true);
    expect(
      inspectArtifactSchema({
        kind: "drift-pair",
        name: SAMPLE_DRIFT_PAIR.name,
        expected: SAMPLE_DRIFT_PAIR.expected,
        actual: SAMPLE_DRIFT_PAIR.actual,
        label: "p",
      }).typedValid
    ).toBe(true);
    expect(
      inspectArtifactSchema({
        kind: "diff",
        label: "d",
        diff: {
          schemaVersion: "evalvcr.diff.v1",
          hasDrift: false,
          ignoreResponse: false,
          baseline: { name: "a", language: "typescript", sdkVersion: "0.7.0", interactions: 0 },
          actual: { name: "b", language: "typescript", sdkVersion: "0.7.0", interactions: 0 },
          summary: {
            baselineInteractions: 0,
            actualInteractions: 0,
            matchedCount: 0,
            driftedCount: 0,
            missingCount: 0,
            extraCount: 0,
            totalDiffs: 0,
          },
          entries: [],
        },
      }).runtimeValid
    ).toBe(true);
  });

  it("distinguishes runtime (#) validity from strict typed (#/$defs/CassetteV1 & #/$defs/ReportV1) violations", () => {
    expect(inspectDraft202012Schema(null).runtimeValid).toBe(false);
    expect(inspectDraft202012Schema({ schemaVersion: "v99" }).schemaId).toBe("unknown");

    const typedBadCassette: CassetteV1 = structuredClone(SAMPLE_CASSETTE_MCP_LLM);
    const badRaw = typedBadCassette as unknown as Record<string, unknown>;
    (badRaw.runtime as Record<string, unknown>).nodeVersion = 22;
    (badRaw.runtime as Record<string, unknown>).pythonVersion = 3;
    (badRaw.scrubbing as Record<string, unknown>).rulesApplied = [123];
    badRaw.metadata = "not-an-object";
    const ix0 = (badRaw.interactions as Array<Record<string, unknown>>)[0]!;
    (ix0.request as Record<string, unknown>).method = 123;
    (ix0.request as Record<string, unknown>).headers = { "x-bad": 42 };
    (ix0.request as Record<string, unknown>).mcp = {
      jsonrpc: "1.0",
      method: 99,
      transport: "ws",
      id: {},
    };
    (ix0.request as Record<string, unknown>).sdk = {
      adapter: "unknown-adapter",
      model: 12,
      operation: false,
      tools: [{ missingName: true }],
    };
    (ix0.response as Record<string, unknown>).status = "200";
    (ix0.response as Record<string, unknown>).headers = "bad";
    (ix0.response as Record<string, unknown>).mcp = {
      jsonrpc: "2.0",
      error: { code: "bad", message: 1 },
    };
    (ix0.response as Record<string, unknown>).sdk = {
      text: 123,
      finishReason: false,
      toolCalls: [{ name: "t" }],
      chunks: "not-array",
    };
    (ix0.response as Record<string, unknown>).error = { name: 1, message: null };

    const res = inspectDraft202012Schema(badRaw);
    expect(res.runtimeValid).toBe(true);
    expect(res.typedValid).toBe(false);
    expect(res.typedIssues.length).toBeGreaterThanOrEqual(12);
    expect(res.typedIssues.some((i) => i.pointer.endsWith("/request/sdk/adapter"))).toBe(true);
    expect(res.typedIssues.some((i) => i.pointer.endsWith("/request/mcp/transport"))).toBe(true);

    const badReport: ReportV1 = structuredClone(SAMPLE_REPORT_WITH_FINDINGS);
    const repRaw = badReport as unknown as Record<string, unknown>;
    (repRaw.runtime as Record<string, unknown>).gitSha = 123;
    (repRaw.runtime as Record<string, unknown>).branch = false;
    const s0 = (repRaw.suites as Array<Record<string, unknown>>)[0]!;
    delete s0.id;
    const c0 = (s0.cases as Array<Record<string, unknown>>)[0]!;
    delete c0.input;
    c0.cassettePath = 42;
    c0.columns = [{ label: 1 }];
    const t0 = (c0.trials as Array<Record<string, unknown>>)[0]!;
    delete t0.output;
    t0.usage = { inputTokens: "bad" };

    const repRes = inspectDraft202012Schema(repRaw);
    expect(repRes.typedValid).toBe(false);
    expect(repRes.typedIssues.length).toBeGreaterThanOrEqual(6);

    // Runtime-invalid cassette, report, drift-pair, and diff payloads exercise toRuntimeIssues + malformed findings/traces
    const badRuntimeCassette = { schemaVersion: "evalvcr.cassette.v1", id: "" };
    expect(inspectDraft202012Schema(badRuntimeCassette).runtimeValid).toBe(false);

    const badRuntimeReport = {
      ...structuredClone(SAMPLE_REPORT_PASSING),
      runId: "",
      suites: [
        "bad-suite",
        {
          ...structuredClone(SAMPLE_REPORT_PASSING.suites[0]!),
          cases: [
            {
              ...structuredClone(SAMPLE_REPORT_PASSING.suites[0]!.cases[0]!),
              trials: [
                {
                  ...structuredClone(SAMPLE_REPORT_PASSING.suites[0]!.cases[0]!.trials[0]!),
                  traces: [
                    {
                      spanId: "bad",
                      name: "bad",
                      kind: "bogus",
                      status: "unknown",
                      startMs: 0,
                      durationMs: 1,
                    },
                  ],
                },
              ],
            },
          ],
        },
      ],
      findings: ["not-obj", { ruleId: 1, severity: "critical", message: null, remediation: 2 }],
    };
    const badRep = inspectDraft202012Schema(badRuntimeReport);
    expect(badRep.runtimeValid).toBe(false);
    expect(badRep.typedIssues.length).toBeGreaterThanOrEqual(5);

    expect(
      inspectDraft202012Schema({ schemaVersion: "evalvcr.drift-pair.v1", name: "" }).runtimeValid
    ).toBe(false);
    expect(
      inspectDraft202012Schema({ schemaVersion: "evalvcr.diff.v1", hasDrift: "nope" }).runtimeValid
    ).toBe(false);

    // Extract tool calls on drift-pair & diff artifacts
    expect(
      extractArtifactToolCalls({
        kind: "drift-pair",
        name: SAMPLE_DRIFT_PAIR.name,
        expected: SAMPLE_DRIFT_PAIR.expected,
        actual: SAMPLE_DRIFT_PAIR.actual,
        label: "pair",
      }).invokedTools
    ).toEqual(["get_invoice", "issue_refund"]);
    expect(
      extractArtifactToolCalls({
        kind: "diff",
        label: "d",
        diff: {
          schemaVersion: "evalvcr.diff.v1",
          hasDrift: false,
          ignoreResponse: false,
          baseline: { name: "a", language: "typescript", sdkVersion: "0.7.0", interactions: 0 },
          actual: { name: "b", language: "typescript", sdkVersion: "0.7.0", interactions: 0 },
          summary: {
            baselineInteractions: 0,
            actualInteractions: 0,
            matchedCount: 0,
            driftedCount: 0,
            missingCount: 0,
            extraCount: 0,
            totalDiffs: 0,
          },
          entries: [],
        },
      }).invokedTools
    ).toEqual([]);

    expect(runSchemaProbe("   ").parseError).toContain("Paste a JSON object");
    expect(runSchemaProbe("{bad").parseError.length).toBeGreaterThan(0);
    expect(runSchemaProbe(JSON.stringify(SAMPLE_MULTI_AGENT_HANDOFF)).result?.typedValid).toBe(true);
  });
});

describe("Offline Tool Policy Scorers (#175) & 3 New Presets (#173-#175)", () => {
  it("extracts tool invocations cleanly while ignoring MCP discovery spans (#160)", () => {
    const mcpResumeTools = extractArtifactToolCalls({
      kind: "cassette",
      cassette: SAMPLE_MCP_SESSION_RESUMPTION,
      label: "mcp",
    });
    expect(mcpResumeTools.invokedTools).toEqual(["search_docs"]);
    expect(mcpResumeTools.ignoredDiscoveryCount).toBe(4);

    const handoffTools = extractArtifactToolCalls({
      kind: "cassette",
      cassette: SAMPLE_MULTI_AGENT_HANDOFF,
      label: "handoff",
    });
    expect(handoffTools.invokedTools).toEqual([
      "create_research_plan",
      "lookup_sources",
      "sign_off",
    ]);

    const policyTools = extractArtifactToolCalls({
      kind: "report",
      report: SAMPLE_POLICY_FORBIDDEN_TOOLS,
      label: "policy",
    });
    expect(policyTools.invokedTools).toEqual([
      "read_invoice",
      "delete_db",
      "shell_exec",
      "read_invoice",
    ]);

    expect(
      extractInvokedToolNamesFromTrial({
        content: [
          { type: "text", text: "hi" },
          { type: "tool_use", name: "fetch_user" },
        ],
      })
    ).toEqual(["fetch_user"]);
    expect(
      extractInvokedToolNamesFromTrial({
        tool_calls: [{ function: { name: "run_sql" } }],
      })
    ).toEqual(["run_sql"]);
    expect(
      extractInvokedToolNamesFromTrial(null, [
        {
          spanId: "1",
          name: "mcp.stdio tools/list",
          kind: "mcp",
          startMs: 0,
          durationMs: 1,
          status: "ok",
          attributes: { mcpMethod: "tools/list" },
        },
        {
          spanId: "2",
          name: "tool: fetch_issue",
          kind: "tool",
          startMs: 2,
          durationMs: 5,
          status: "ok",
        },
      ])
    ).toEqual(["fetch_issue"]);
  });

  it("evaluates forbiddenTools, allowedToolsOnly, toolCallCountBudget, and toolCallOrder faithfully", () => {
    const tools = ["read_invoice", "delete_db", "shell_exec"];

    expect(evaluateForbiddenTools(tools, []).active).toBe(false);
    const forbidFail = evaluateForbiddenTools(tools, ["DELETE_DB", "shell_exec"], {
      caseInsensitive: true,
    });
    expect(forbidFail.passed).toBe(false);
    expect(forbidFail.score).toBe(0);
    expect(forbidFail.findings[0]?.ruleId).toBe("evalvcr/forbidden-tools");
    expect(evaluateForbiddenTools(["read_invoice"], ["delete_db"]).passed).toBe(true);

    expect(evaluateAllowedToolsOnly(tools, []).active).toBe(false);
    expect(
      evaluateAllowedToolsOnly([], ["read_invoice"], { requireAtLeastOne: true }).passed
    ).toBe(false);
    expect(evaluateAllowedToolsOnly([], ["read_invoice"]).passed).toBe(true);
    const allowFail = evaluateAllowedToolsOnly(tools, ["read_invoice"]);
    expect(allowFail.passed).toBe(false);
    expect(allowFail.findings[0]?.ruleId).toBe("evalvcr/allowed-tools-only");
    expect(
      evaluateAllowedToolsOnly(["read_invoice"], ["READ_INVOICE"], { caseInsensitive: true }).passed
    ).toBe(true);

    expect(evaluateToolCallCountBudget(tools, null).active).toBe(false);
    const budgetFrac = evaluateToolCallCountBudget(tools, 2);
    expect(budgetFrac.passed).toBe(false);
    expect(budgetFrac.score).toBeCloseTo(2 / 3, 3);
    const budgetPerTool = evaluateToolCallCountBudget(["a", "a"], 5, {
      perToolMax: { a: 1 },
    });
    expect(budgetPerTool.passed).toBe(false);
    expect(budgetPerTool.score).toBe(0);
    expect(evaluateToolCallCountBudget(["a"], 5, { minCalls: 2 }).passed).toBe(false);
    expect(evaluateToolCallCountBudget(["a"], 2, { minCalls: 1 }).passed).toBe(true);

    expect(evaluateToolCallOrder(tools, []).active).toBe(false);
    expect(evaluateToolCallOrder(tools, ["read_invoice", "shell_exec"]).passed).toBe(true);
    expect(evaluateToolCallOrder(tools, ["shell_exec", "read_invoice"]).passed).toBe(false);
    expect(
      evaluateToolCallOrder(tools, ["read_invoice", "delete_db", "shell_exec"], {
        strict: true,
      }).passed
    ).toBe(true);
    expect(
      evaluateToolCallOrder(tools, ["read_invoice", "shell_exec"], { strict: true }).passed
    ).toBe(false);

    expect(parseCsvTokenList(" a, b \n c , ")).toEqual(["a", "b", "c"]);
    const perTool = parsePerToolMaxSpec("read:2, write:0, invalid, :1");
    expect(perTool).toEqual({ read: 2, write: 0 });
    expect(formatPerToolMaxSpec(perTool)).toBe("read:2, write:0");

    const artifact = {
      kind: "report" as const,
      report: SAMPLE_POLICY_FORBIDDEN_TOOLS,
      label: "Forbidden Tools Policy",
    };
    const cfg = defaultPolicyConfigForArtifact(artifact, "policy-forbidden-tools");
    const suite = evaluatePolicySuite(artifact, cfg);
    expect(suite.allPassed).toBe(false);
    expect(suite.findings.some((f) => f.ruleId === "evalvcr/forbidden-tools")).toBe(true);
    expect(suite.findings.some((f) => f.ruleId === "evalvcr/allowed-tools-only")).toBe(true);

    const snippet = generateScorerCodeSnippet(cfg);
    expect(snippet).toContain(
      'import { forbiddenTools, allowedToolsOnly, toolCallCountBudget, toolCallOrder } from "@evalvcr/scorers";'
    );
    expect(snippet).toContain(
      '  toolCallOrder(), // expected: { toolOrder: ["read_invoice"] }'
    );

    // Prototype key collision immunity for toString, constructor, __proto__, hasOwnProperty
    const protoCassette = structuredClone(SAMPLE_MULTI_AGENT_HANDOFF);
    protoCassette.interactions[0]!.response.body = {
      tool_calls: [
        { name: "toString" },
        { name: "constructor" },
        { name: "__proto__" },
        { name: "hasOwnProperty" },
      ],
    };
    const protoTools = extractArtifactToolCalls({
      kind: "cassette",
      cassette: protoCassette,
      label: "proto",
    });
    expect(Object.getPrototypeOf(protoTools.counts)).toBeNull();
    expect(protoTools.counts.toString).toBe(1);
    expect(protoTools.counts.constructor).toBe(1);
    expect(protoTools.counts["__proto__"]).toBe(1);
    expect(Object.prototype.hasOwnProperty.call(protoTools.counts, "__proto__")).toBe(true);

    const protoPerTool = parsePerToolMaxSpec("__proto__:1, constructor:2, toString:3");
    expect(Object.getPrototypeOf(protoPerTool)).toBeNull();
    expect(protoPerTool["__proto__"]).toBe(1);
    expect(protoPerTool.constructor).toBe(2);
    expect(protoPerTool.toString).toBe(3);
    expect(Object.prototype.hasOwnProperty.call(protoPerTool, "__proto__")).toBe(true);
    expect(
      generateScorerCodeSnippet({
        forbiddenTools: [],
        allowedTools: [],
        requireAtLeastOne: false,
        caseInsensitive: false,
        maxCalls: null,
        minCalls: 0,
        perToolMax: {},
        expectedOrder: [],
        strictOrder: false,
      })
    ).toContain("Configure at least one");
  });

  it("renders MCP session/tools schema view (#174), multi-agent handoff panels (#173), and timeline metadata", () => {
    const mcpTl = buildTimelineFromCassette(SAMPLE_MCP_SESSION_RESUMPTION);
    expect(mcpTl.entries).toHaveLength(5);
    expect(mcpTl.entries[2]?.sublabel).toContain("session=session-a");
    expect(mcpTl.entries[2]?.sublabel).toContain("Last-Event-ID=event-7");
    expect(mcpTl.entries[3]?.status).toBe("error");

    const toolsPanel = renderMcpSessionToolsPanel(SAMPLE_MCP_SESSION_RESUMPTION.interactions[1]!);
    expect(toolsPanel).toContain("tools/list Schema View");
    expect(toolsPanel).toContain("search_docs");
    expect(toolsPanel).toContain("query*: string");
    expect(renderMcpSessionToolsPanel(SAMPLE_CASSETTE_MCP_LLM.interactions[1]!)).toBe("");

    const handoffTl = buildTimelineFromCassette(SAMPLE_MULTI_AGENT_HANDOFF);
    expect(handoffTl.entries).toHaveLength(4);
    expect(handoffTl.entries[0]?.sublabel).toContain("toolCalls: create_research_plan");
    expect(handoffTl.entries[2]?.depth).toBe(1);

    const handoffPanel = renderAgentHandoffPanel(SAMPLE_MULTI_AGENT_HANDOFF.interactions[3]!);
    expect(handoffPanel).toContain("researcher -&gt; reviewer");
    expect(handoffPanel).toContain("reef-survey approved");
    expect(handoffPanel).toContain("sign_off");
    expect(renderAgentHandoffPanel(SAMPLE_CASSETTE_MCP_LLM.interactions[1]!)).toBe("");
  });
});
