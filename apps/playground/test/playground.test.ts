// apps/playground/test/playground.test.ts
// language: TypeScript | runtime: Vitest | unit tests for @evalvcr/playground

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
  parseEvalVcrJson,
  validateCassetteV1,
  validateDriftPair,
  validateReportV1,
} from "../src/schema";
import {
  buildTimelineFromCassette,
  buildTimelineFromReport,
} from "../src/timeline";
import type { TimelineEntry } from "../src/types";
import {
  TIMELINE_CSV_COLUMNS,
  escapeCsvField,
  filterEntries,
  serializeTimelineCsv,
} from "../src/viewer";

const testDir = dirname(fileURLToPath(import.meta.url));
const playgroundRoot = resolve(testDir, "..");

describe("built-in sample payload schemas", () => {
  it("validates all built-in Report v1 samples", () => {
    const withFindings = validateReportV1(SAMPLE_REPORT_WITH_FINDINGS);
    expect(withFindings.valid).toBe(true);
    expect(SAMPLE_REPORT_WITH_FINDINGS.findings).toHaveLength(3);

    const passing = validateReportV1(SAMPLE_REPORT_PASSING);
    expect(passing.valid).toBe(true);
    expect(SAMPLE_REPORT_PASSING.status).toBe("passed");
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

    const filtered = filterEntries(entries, "error", "");
    expect(filtered).toHaveLength(1);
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
      /\.scenario-pills\s*\{[^}]*display:\s*grid;[^}]*grid-template-columns:\s*repeat\(2,\s*minmax\(0,\s*1fr\)\)/s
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
});
