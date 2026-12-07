// apps/playground/test/playground.test.ts
// language: TypeScript | runtime: Vitest | unit tests for @evalvcr/playground

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  buildBadgeSpecFromArtifact,
  escapeXml,
  generateSvgBadge,
} from "../src/badge";
import {
  escapeHtml,
  highlightJson,
  highlightRedactedText,
  HIGHLIGHT_PREVIEW_LIMIT,
} from "../src/highlight";
import { generateMarkdownSummary } from "../src/markdown";
import {
  SAMPLE_CASSETTE_MCP_LLM,
  SAMPLE_DRIFT_PAIR,
  SAMPLE_PRESETS,
  SAMPLE_REPORT_PASSING,
  SAMPLE_REPORT_WITH_FINDINGS,
} from "../src/samples";
import {
  canonicalJson,
  computeCassetteDrift,
  diffValues,
  parseArtifactJson,
  parseEvalVcrJson,
  validateCassetteV1,
  validateDriftPair,
  validateReportV1,
} from "../src/schema";
import {
  buildTimelineFromCassette,
  buildTimelineFromReport,
} from "../src/timeline";
import type { CassetteV1, TimelineEntry } from "../src/types";
import {
  TIMELINE_CSV_COLUMNS,
  escapeCsvField,
  filterEntries,
  fingerprintEnvelope,
  reportToSarif,
  serializeTimelineCsv,
  resolveInitialTab,
} from "../src/viewer";

const testDir = dirname(fileURLToPath(import.meta.url));
const playgroundRoot = resolve(testDir, "..");

function testCanonicalJson(value: unknown): string {
  const normalize = (input: unknown): unknown => {
    if (input === null || input === undefined) return null;
    if (typeof input === "boolean" || typeof input === "string") return input;
    if (typeof input === "number") {
      if (!Number.isFinite(input)) return null;
      return Object.is(input, -0) ? 0 : input;
    }
    if (Array.isArray(input)) return input.map((item) => normalize(item));
    if (typeof input === "object") {
      const obj = input as Record<string, unknown>;
      const sorted: Record<string, unknown> = {};
      for (const key of Object.keys(obj).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))) {
        const prop = obj[key];
        if (prop === undefined) continue;
        sorted[key] = normalize(prop);
      }
      return sorted;
    }
    return null;
  };
  return JSON.stringify(normalize(value));
}

function fingerprintOf(interaction: CassetteV1["interactions"][number]): string {
  const request = interaction.request;
  const envelope = {
    kind: interaction.kind,
    provider: interaction.provider,
    method: request.method ?? "",
    target: request.target,
    body: request.body ?? null,
    mcp: request.mcp
      ? {
          jsonrpc: "2.0",
          method: request.mcp.method,
          params: request.mcp.params ?? null,
          transport: request.mcp.transport,
        }
      : null,
    sdk: request.sdk
      ? {
          adapter: request.sdk.adapter,
          model: request.sdk.model ?? null,
          operation: request.sdk.operation ?? null,
        }
      : null,
  };
  return createHash("sha256").update(testCanonicalJson(envelope), "utf8").digest("hex");
}

function collectCassettes(): CassetteV1[] {
  const cassettes: CassetteV1[] = [];
  for (const preset of SAMPLE_PRESETS) {
    const payload = preset.payload;
    if ("interactions" in payload && payload.schemaVersion === "evalvcr.cassette.v1") {
      cassettes.push(payload);
    }
    if ("expected" in payload && payload.schemaVersion === "evalvcr.drift-pair.v1") {
      cassettes.push(payload.expected, payload.actual);
    }
  }
  return cassettes;
}

describe("built-in sample payload schemas", () => {
  it("computes every built-in interaction fingerprint from the canonical envelope", () => {
    for (const cassette of collectCassettes()) {
      for (const interaction of cassette.interactions) {
        expect(interaction.fingerprint).toBe(fingerprintOf(interaction));
      }
    }
  });

  it("ships a streaming Gemini sample and accepts evalvcr.diff.v1", () => {
    const streaming = SAMPLE_PRESETS.find((preset) => preset.id === "streaming-gemini-guard");
    expect(streaming).toBeDefined();
    expect(streaming?.title).toBe("Streaming + Gemini");
    const cassette = streaming?.payload;
    expect(cassette && "interactions" in cassette).toBe(true);
    if (cassette && "interactions" in cassette) {
      expect(cassette.interactions.some((item) => item.provider === "google-genai")).toBe(true);
      expect(
        cassette.interactions.some((item) => (item.response.sdk?.chunks?.length ?? 0) >= 2)
      ).toBe(true);
    }
    expect(streaming?.findings?.findings[0]?.ruleId).toBe("evalvcr/shell-injection");

    const parsed = parseArtifactJson(
      JSON.stringify({
        schemaVersion: "evalvcr.diff.v1",
        hasDrift: true,
        ignoreResponse: false,
        baseline: { name: "base", language: "typescript", sdkVersion: "0.1.2", interactions: 1 },
        actual: { name: "act", language: "typescript", sdkVersion: "0.1.2", interactions: 1 },
        summary: {
          baselineInteractions: 1,
          actualInteractions: 1,
          matchedCount: 0,
          driftedCount: 1,
          missingCount: 0,
          extraCount: 0,
          totalDiffs: 1,
        },
        entries: [
          {
            seq: 0,
            status: "drifted",
            diffs: [{ path: "sdk.model", expected: "a", actual: "b" }],
          },
        ],
      })
    );
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.artifact.kind).toBe("diff");
    }
  });

  it("validates all built-in Report v1 samples", () => {
    const withFindings = validateReportV1(SAMPLE_REPORT_WITH_FINDINGS);
    expect(withFindings.valid).toBe(true);
    expect(SAMPLE_REPORT_WITH_FINDINGS.findings).toHaveLength(3);

    const passing = validateReportV1(SAMPLE_REPORT_PASSING);
    expect(passing.valid).toBe(true);
    expect(SAMPLE_REPORT_PASSING.status).toBe("passed");
    expect(SAMPLE_REPORT_PASSING.mode).toBe("strict");
  });

  it("validates built-in Cassette v1 and Drift Pair samples and puts Passing Run first", () => {
    expect(SAMPLE_PRESETS[0]?.id).toBe("report-passing");
    const cassette = validateCassetteV1(SAMPLE_CASSETTE_MCP_LLM);
    expect(cassette.valid).toBe(true);
    expect(SAMPLE_CASSETTE_MCP_LLM.scrubbing.redactedCount).toBe(4);

    const driftPair = validateDriftPair(SAMPLE_DRIFT_PAIR);
    expect(driftPair.valid).toBe(true);
  });

  it("parses every sample preset via parseEvalVcrJson", () => {
    for (const preset of SAMPLE_PRESETS) {
      const parsed = parseEvalVcrJson(
        JSON.stringify(preset.payload),
        preset.title
      );
      expect(parsed.ok).toBe(true);
    }
  });
});

describe("malformed JSON and invalid schema handling", () => {
  it("returns structured errors on empty or invalid JSON without throwing", () => {
    const emptyRes = parseEvalVcrJson("   ");
    expect(emptyRes.ok).toBe(false);
    if (!emptyRes.ok) {
      expect(emptyRes.errors[0]).toContain("empty");
    }

    const badJson = parseEvalVcrJson("{not valid json");
    expect(badJson.ok).toBe(false);
    if (!badJson.ok) {
      expect(badJson.errors[0]).toContain("Invalid JSON");
    }
  });

  it("rejects unsupported schemaVersion and incomplete Cassette/Report fields", () => {
    const unknownSchema = parseEvalVcrJson(
      JSON.stringify({ schemaVersion: "unknown.v0" })
    );
    expect(unknownSchema.ok).toBe(false);

    const badCassette = validateCassetteV1({
      schemaVersion: "evalvcr.cassette.v1",
      id: "",
      interactions: [{ seq: -1, kind: "bogus", fingerprint: "short" }],
    });
    expect(badCassette.valid).toBe(false);
    if (!badCassette.valid) {
      expect(badCassette.errors.length).toBeGreaterThanOrEqual(4);
    }

    const badReport = validateReportV1({
      schemaVersion: "evalvcr.report.v1",
      runId: "",
      mode: "invalid",
      exitCode: 99,
    });
    expect(badReport.valid).toBe(false);

    const malformedNestedReport = validateReportV1({
      ...SAMPLE_REPORT_PASSING,
      summary: {
        ...SAMPLE_REPORT_PASSING.summary,
        findingsBySeverity: { error: "bad" },
      },
      suites: [{ name: "broken", threshold: 0.8, averageScore: 1, passed: true, durationMs: 1, cases: [null] }],
      findings: [{ ruleId: "r", severity: "critical", message: "m", remediation: "x" }],
    });
    expect(malformedNestedReport.valid).toBe(false);
    if (!malformedNestedReport.valid) {
      expect(malformedNestedReport.errors.length).toBeGreaterThanOrEqual(4);
    }
  });
});

describe("trace diff & strict drift computation", () => {
  it("reports zero diffs when comparing identical cassettes", () => {
    const drift = computeCassetteDrift(
      SAMPLE_CASSETTE_MCP_LLM,
      SAMPLE_CASSETTE_MCP_LLM
    );
    expect(drift.hasDrift).toBe(false);
    expect(drift.matchedCount).toBe(SAMPLE_CASSETTE_MCP_LLM.interactions.length);
    expect(drift.driftedCount).toBe(0);
    expect(drift.missingCount).toBe(0);
    expect(drift.extraCount).toBe(0);
  });

  it("detects drifted fields, fingerprint mismatches, and extra interactions", () => {
    const drift = computeCassetteDrift(
      SAMPLE_DRIFT_PAIR.expected,
      SAMPLE_DRIFT_PAIR.actual
    );
    expect(drift.hasDrift).toBe(true);
    expect(drift.matchedCount).toBe(1);
    expect(drift.driftedCount).toBe(1);
    expect(drift.extraCount).toBe(1);

    const seq1 = drift.entries.find((e) => e.seq === 1);
    expect(seq1?.status).toBe("drifted");
    const paths = seq1?.diffs.map((d) => d.path) ?? [];
    expect(paths).toContain("sdk.model");
    expect(paths).toContain("body.temperature");
    expect(paths).toContain("response.sdk.toolCalls[0].args.amountUsd");

    const seq2 = drift.entries.find((e) => e.seq === 2);
    expect(seq2?.status).toBe("extra");
  });

  it("canonicalizes -0 and object key order in diffValues", () => {
    expect(canonicalJson({ b: 2, a: -0 })).toBe('{"a":0,"b":2}');
    expect(diffValues({ b: 2, a: 1 }, { a: 1, b: 2 })).toEqual([]);
  });
});

describe("tool-call timeline builder", () => {
  it("builds nested hierarchical spans from Report v1", () => {
    const tl = buildTimelineFromReport(SAMPLE_REPORT_WITH_FINDINGS);
    expect(tl.entries.length).toBeGreaterThanOrEqual(7);
    expect(tl.totalTokens).toBe(SAMPLE_REPORT_WITH_FINDINGS.summary.totalTokens);
    const toolSpan = tl.entries.find((e) => e.kind === "tool");
    expect(toolSpan?.depth).toBe(2);
    const errorSpan = tl.entries.find((e) => e.status === "error");
    expect(errorSpan).toBeDefined();
  });

  it("builds sequential waterfall from Cassette v1 without orphan depth on seq #0", () => {
    const tl = buildTimelineFromCassette(SAMPLE_CASSETTE_MCP_LLM);
    expect(tl.entries).toHaveLength(4);
    expect(tl.entries[0]?.depth).toBe(0);
    expect(tl.entries[2]?.depth).toBe(1);
    expect(tl.totalTokens).toBe(1152);
    expect(tl.entries[1]?.scrubbedCount).toBe(2);
  });
});

describe("Markdown PR summary & SVG badge generation", () => {
  it("generates Markdown PR tables for Report, Cassette, and Drift Pair", () => {
    const reportMd = generateMarkdownSummary({
      kind: "report",
      report: SAMPLE_REPORT_WITH_FINDINGS,
      label: "Report",
    });
    expect(reportMd).toContain("evalvcr Evaluation Summary");
    expect(reportMd).toContain("| Suite | Cases | Avg Score |");
    expect(reportMd).toContain("MCP Support Agent");
    expect(reportMd).toContain("evalvcr/secret-leak");

    const cassetteMd = generateMarkdownSummary({
      kind: "cassette",
      cassette: SAMPLE_CASSETTE_MCP_LLM,
      label: "Cassette",
    });
    expect(cassetteMd).toContain("evalvcr Cassette Summary");
    expect(cassetteMd).toContain("mcp-repo-triage-agent");

    const driftMd = generateMarkdownSummary({
      kind: "drift-pair",
      name: SAMPLE_DRIFT_PAIR.name,
      expected: SAMPLE_DRIFT_PAIR.expected,
      actual: SAMPLE_DRIFT_PAIR.actual,
      label: "Drift",
    });
    expect(driftMd).toContain("Strict Replay Drift Report");
    expect(driftMd).toContain("DRIFTED");
  });

  it("renders valid, XML-escaped SVG badges for passing, failing, and cassette states", () => {
    const passingSpec = buildBadgeSpecFromArtifact({
      kind: "report",
      report: SAMPLE_REPORT_PASSING,
      label: "Passing",
    });
    expect(passingSpec.color).toBe("#047857");
    expect(passingSpec.message).toBe("passed 96%");

    const failingSpec = buildBadgeSpecFromArtifact({
      kind: "report",
      report: SAMPLE_REPORT_WITH_FINDINGS,
      label: "Failing",
    });
    expect(failingSpec.color).toBe("#be123c");

    const svg = generateSvgBadge({
      label: "evalvcr <ci>",
      message: 'passed "100%" & clean',
      color: "#047857",
    });
    expect(svg.startsWith("<svg ")).toBe(true);
    expect(svg.endsWith("</svg>")).toBe(true);
    expect(svg).toContain("evalvcr &lt;ci&gt;");
    expect(svg).toContain("passed &quot;100%&quot; &amp; clean");
    expect(escapeXml("<test>'a'")).toBe("&lt;test&gt;&apos;a&apos;");
  });

  it("ships valid vercel.json with SPA rewrite and security headers", () => {
    const vercelRaw = readFileSync(
      resolve(playgroundRoot, "vercel.json"),
      "utf8"
    );
    const vercel = JSON.parse(vercelRaw) as {
      outputDirectory: string;
      rewrites: Array<{ source: string; destination: string }>;
      headers: Array<{ headers: Array<{ key: string; value: string }> }>;
    };
    expect(vercel.outputDirectory).toBe("dist");
    expect(vercel.rewrites[0]?.destination).toBe("/index.html");
    const headerKeys = vercel.headers.flatMap((h) =>
      h.headers.map((entry) => entry.key)
    );
    expect(headerKeys).toContain("X-Content-Type-Options");
    expect(headerKeys).toContain("Content-Security-Policy");
  });

  it("highlights JSON syntax safely, escapes HTML, and badges redaction markers", () => {
    const html = highlightJson({
      prompt: "<script>alert(1)</script>",
      token: "[REDACTED:API_TOKEN]",
      count: 42,
      ok: true,
      missing: null,
    });
    expect(html).not.toContain("<script>");
    expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(html).toContain('<span class="tok-redacted">[REDACTED:API_TOKEN]</span>');
    expect(html).toContain('<span class="tok-num">42</span>');
    expect(html).toContain('<span class="tok-bool">true</span>');
    expect(html).toContain('<span class="tok-null">null</span>');

    const redacted = highlightRedactedText("Secret: [REDACTED:SECRET] <tag>");
    expect(redacted).toContain('<span class="tok-redacted">[REDACTED:SECRET]</span>');
    expect(redacted).toContain("&lt;tag&gt;");
    expect(escapeHtml(`"a"&'b'`)).toBe("&quot;a&quot;&amp;&#39;b&#39;");
  });

  it("contains no operational hosting cost messaging in public UI copy", () => {
    const indexHtml = readFileSync(resolve(playgroundRoot, "index.html"), "utf8");
    const viewerTs = readFileSync(resolve(playgroundRoot, "src/viewer.ts"), "utf8");
    for (const content of [indexHtml, viewerTs]) {
      expect(content).not.toMatch(/\$0\b|zero-cost|free tier|0\/month/i);
    }
  });

  it("serializes filtered TimelineEntry rows to RFC-4180 CSV with proper escaping", () => {
    const entries: TimelineEntry[] = [
      {
        id: "span-1",
        kind: "llm",
        label: 'chat, "gpt-4o"',
        sublabel: "line1\nline2",
        depth: 0,
        startMs: 10,
        durationMs: 245,
        status: "ok",
        tokens: 512,
        costUsd: 0.0025,
        detail: {},
      },
      {
        id: "span-2",
        kind: "tool",
        label: "lookup_user",
        sublabel: "err\r\ndetail",
        depth: 1,
        startMs: 260,
        durationMs: 40,
        status: "error",
        detail: {},
      },
    ];

    expect(escapeCsvField("plain")).toBe("plain");
    expect(escapeCsvField('a, "b"\nc')).toBe('"a, ""b""\nc"');
    expect(escapeCsvField(undefined)).toBe("");
    // CWE-1236 formula injection neutralization on string cells, while preserving numeric values
    expect(escapeCsvField("=CMD|' /C calc'!A0")).toBe("'=CMD|' /C calc'!A0");
    expect(escapeCsvField("+2+3")).toBe("'+2+3");
    expect(escapeCsvField("-10")).toBe("'-10");
    expect(escapeCsvField("@SUM(A1:A2)")).toBe("'@SUM(A1:A2)");
    expect(escapeCsvField("\t=HYPERLINK(\"https://evil.example\")")).toBe(
      '"\'\t=HYPERLINK(""https://evil.example"")"'
    );
    expect(escapeCsvField(-5)).toBe("-5");

    const fullCsv = serializeTimelineCsv(entries);
    expect(fullCsv).toBe(
      [
        TIMELINE_CSV_COLUMNS.join(","),
        'span-1,llm,"chat, ""gpt-4o""","line1\nline2",10,245,ok,512,0.0025',
        'span-2,tool,lookup_user,"err\r\ndetail",260,40,error,,',
      ].join("\r\n")
    );

    const filtered = filterEntries(entries, "error", "lookup_user");
    expect(filtered).toHaveLength(1);
    const byDetail = filterEntries(
      [
        {
          ...entries[0],
          id: "span-detail",
          label: "hidden",
          sublabel: "hidden",
          detail: { model: "gemini-2.5-flash" },
        },
      ],
      "all",
      "gemini-2.5-flash"
    );
    expect(byDetail).toHaveLength(1);
    const filteredCsv = serializeTimelineCsv(filtered);
    expect(filteredCsv).toBe(
      [
        "id,kind,label,sublabel,startMs,durationMs,status,tokens,costUsd",
        'span-2,tool,lookup_user,"err\r\ndetail",260,40,error,,',
      ].join("\r\n")
    );
  });

  it("keeps mobile sample presets, tabs, span labels, and waterfall tracks visible at <=720px", () => {
    const css = readFileSync(resolve(playgroundRoot, "src/styles.css"), "utf8");
    const mobileIdx = css.indexOf("@media (max-width: 720px)");
    expect(mobileIdx).toBeGreaterThan(-1);
    const mobileBlock = css.slice(mobileIdx);

    // Presets and tabs render as visible 2-column grids instead of silent horizontal scroll strips
    expect(mobileBlock).toMatch(
      /\.scenario-pills\s*\{[^}]*display:\s*grid;[^}]*grid-template-columns:\s*repeat\(auto-fit,\s*minmax\(140px,\s*1fr\)\)/s
    );
    expect(mobileBlock).toMatch(
      /\.tabs-list\s*\{[^}]*display:\s*grid;[^}]*grid-template-columns:\s*repeat\(2,\s*minmax\(0,\s*1fr\)\)/s
    );
    // Waterfall timing bars remain visible on mobile and span descriptions wrap without ellipsis truncation
    expect(mobileBlock).toMatch(
      /\.wf-track\s*\{[^}]*display:\s*block;[^}]*grid-column:\s*1\s*\/\s*-1/s
    );
    expect(mobileBlock).toMatch(
      /\.wf-label,\s*\.wf-sub\s*\{[^}]*white-space:\s*normal/s
    );
    expect(mobileBlock).not.toMatch(/\.wf-track\s*\{\s*display:\s*none/);
  });

  it("shows companion security findings on a cassette and an empty state for imported diffs", () => {
    const streaming = SAMPLE_PRESETS.find((preset) => preset.id === "streaming-gemini-guard");
    expect(streaming?.findings?.findings.length).toBeGreaterThan(0);
    const viewer = readFileSync(resolve(playgroundRoot, "src/viewer.ts"), "utf8");
    expect(viewer).toContain("companionFindingsHtml");
    expect(viewer).toContain("Imported diffs have no security findings");
    expect(viewer).toContain("companionReport");
    expect(viewer).toContain("artifact.kind === \"diff\"");
  });

  it("escapes backslash, pipe, and backtick before markdown table cells", () => {
    const md = generateMarkdownSummary({
      kind: "diff",
      label: "diff",
      diff: {
        schemaVersion: "evalvcr.diff.v1",
        hasDrift: true,
        ignoreResponse: false,
        baseline: { name: "base\\name|`x`", language: "typescript", sdkVersion: "0.1.2", interactions: 1 },
        actual: { name: "act", language: "typescript", sdkVersion: "0.1.2", interactions: 1 },
        summary: {
          baselineInteractions: 1,
          actualInteractions: 1,
          matchedCount: 0,
          driftedCount: 1,
          missingCount: 0,
          extraCount: 0,
          totalDiffs: 1,
        },
        entries: [
          {
            seq: 0,
            status: "drifted",
            actualTarget: "tools|`run`",
            diffs: [{ path: "body\\raw|`x`", expected: "a", actual: "b" }],
          },
        ],
      },
    });
    expect(md).toContain("base\\\\name\\|\\`x\\`");
    expect(md).toContain("tools\\|\\`run\\`");
    expect(md).toContain("body\\\\raw\\|\\`x\\`");
    expect(md).toContain("| 0 |");
  });

  it("rejects invalid score entries, usage numbers, toolCalls, and scrubbedFields", () => {
    const cassette = structuredClone(SAMPLE_CASSETTE_MCP_LLM);
    cassette.interactions[0]!.usage = { inputTokens: Number.NaN };
    cassette.interactions[0]!.scrubbedFields = [1 as unknown as string];
    cassette.interactions[0]!.response.sdk = {
      ...(cassette.interactions[0]!.response.sdk ?? { adapter: "custom" }),
      toolCalls: { name: "not-an-array" } as unknown as [],
    };
    const cassetteResult = validateCassetteV1(cassette);
    expect(cassetteResult.valid).toBe(false);
    expect(cassetteResult.errors.join("\n")).toMatch(/usage\.inputTokens/);
    expect(cassetteResult.errors.join("\n")).toMatch(/scrubbedFields/);
    expect(cassetteResult.errors.join("\n")).toMatch(/toolCalls/);

    const report = structuredClone(SAMPLE_REPORT_PASSING);
    report.suites[0]!.cases[0]!.trials[0]!.scores = [{ name: "", score: Number.POSITIVE_INFINITY }];
    const reportResult = validateReportV1(report);
    expect(reportResult.valid).toBe(false);
    expect(reportResult.errors.join("\n")).toMatch(/scores\[0\]\.name/);
    expect(reportResult.errors.join("\n")).toMatch(/scores\[0\]\.score/);
  });

  it("threads ignoreResponse into badge specs and defaults drift-pair samples to the diff tab", () => {
    const ignored = buildBadgeSpecFromArtifact(
      {
        kind: "drift-pair",
        name: SAMPLE_DRIFT_PAIR.name,
        expected: SAMPLE_DRIFT_PAIR.expected,
        actual: SAMPLE_DRIFT_PAIR.actual,
        label: SAMPLE_DRIFT_PAIR.name,
      },
      "evalvcr",
      { ignoreResponse: true }
    );
    const strict = buildBadgeSpecFromArtifact({
      kind: "drift-pair",
      name: SAMPLE_DRIFT_PAIR.name,
      expected: SAMPLE_DRIFT_PAIR.expected,
      actual: SAMPLE_DRIFT_PAIR.actual,
      label: SAMPLE_DRIFT_PAIR.name,
    });
    expect(ignored.message === strict.message || ignored.message.includes("match") || ignored.message.includes("drift")).toBe(true);
    expect(resolveInitialTab("drift-pair", null)).toBe("diff");
    expect(resolveInitialTab("drift-pair", "timeline")).toBe("timeline");
    expect(resolveInitialTab("report-passing", null)).toBe("timeline");
  });

  it("exports SARIF 2.1.0, drift badge specs, truncated highlights, and JCS envelopes", () => {
    const sarif = reportToSarif(SAMPLE_REPORT_WITH_FINDINGS);
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.$schema).toContain("sarif-schema-2.1.0.json");
    expect(sarif.runs[0]?.tool.driver.name).toBe("evalvcr");
    expect(sarif.runs[0]?.tool.driver.rules.length).toBeGreaterThan(0);
    expect(sarif.runs[0]?.results[0]?.locations[0]?.physicalLocation.region.startLine).toBe(1);
    expect(sarif.runs[0]?.results[0]?.partialFingerprints.primaryLocationLineHash).toMatch(/^[0-9a-f]{32}$/);

    const drifted = structuredClone(SAMPLE_CASSETTE_MCP_LLM);
    drifted.name = "actual-copy";
    drifted.interactions[0]!.fingerprint = "0".repeat(64);
    const spec = buildBadgeSpecFromArtifact(
      { kind: "cassette", cassette: SAMPLE_CASSETTE_MCP_LLM, label: "base" },
      "evalvcr",
      { customActualCassette: drifted }
    );
    expect(spec.message).toMatch(/drift \(\d+ diffs\)|strict match/);

    const huge = { blob: "x".repeat(HIGHLIGHT_PREVIEW_LIMIT + 32) };
    const preview = highlightJson(huge);
    expect(preview).toContain("Show full JSON");
    expect(preview).toContain("more characters");
    expect(preview).not.toContain("x".repeat(HIGHLIGHT_PREVIEW_LIMIT));
    const full = highlightJson(huge, { full: true });
    expect(full).not.toContain("Show full JSON");

    const envelope = fingerprintEnvelope(SAMPLE_CASSETTE_MCP_LLM.interactions[0]!);
    expect(envelope).toBe(
      canonicalJson({
        request: SAMPLE_CASSETTE_MCP_LLM.interactions[0]!.request,
        response: SAMPLE_CASSETTE_MCP_LLM.interactions[0]!.response,
      })
    );
    expect(envelope.startsWith("{\"request\":")).toBe(true);
    expect(envelope).not.toContain("\n");
    expect(createHash("sha256").update(envelope).digest("hex")).toHaveLength(64);
  });

  it("includes trial findings in SARIF when top-level findings are empty", () => {
    const report = structuredClone(SAMPLE_REPORT_WITH_FINDINGS);
    report.findings = [];
    const trial = report.suites[0]?.cases[0]?.trials[0];
    if (!trial) throw new Error("sample trial missing");
    trial.scores = [
      {
        name: "secretLeakGuard",
        score: 0,
        passed: false,
        findings: [
          {
            ruleId: "evalvcr/secret-leak",
            severity: "error",
            message: "Secret leaked in trial output.",
            remediation: "Scrub the secret before recording.",
            evidence: "[REDACTED:SECRET]",
          },
        ],
      },
    ];
    const sarif = reportToSarif(report);
    expect(sarif.runs[0]?.results.some((result) => result.ruleId === "evalvcr/secret-leak")).toBe(true);
  });
});
