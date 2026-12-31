// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/otlp.test.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | OTLP/JSON exporter unit, CLI & TS<->Python parity tests

import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { runCli } from "../src/cli.js";
import { cassetteToOtlp, reportToOtlp } from "../src/reporters/otlp.js";
import { findPython } from "./python-bin.js";
import type { CassetteV1, ReportV1 } from "../src/types.js";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "../../..");
const pythonSrcDir = resolve(repoRoot, "python/evalvcr/src");
const pythonBin = findPython();

const FAKE_OPENAI = "sk-" + "1234567890abcdef".repeat(2);
const FAKE_OPENAI_2 = "sk-" + "fedcba0987654321".repeat(2);
const FAKE_GH = "ghp_" + "1234567890abcdef".repeat(3);

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-otlp-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

function buildSampleCassette(): CassetteV1 {
  return {
    schemaVersion: "evalvcr.cassette.v1",
    id: "cas-otlp-001",
    name: "agent-otlp-demo",
    createdAt: "2026-12-31T10:00:00.000Z",
    updatedAt: "2026-12-31T10:00:05.000Z",
    runtime: {
      language: "typescript",
      sdkVersion: "0.7.0",
    },
    scrubbing: {
      enabled: true,
      redactedCount: 0,
      rulesApplied: [],
    },
    interactions: [
      {
        seq: 0,
        kind: "llm.chat",
        provider: "openai",
        fingerprint: "a".repeat(64),
        timestamp: "2026-12-31T10:00:00.000Z",
        durationMs: 125.5,
        request: {
          target: "https://api.openai.com/v1/chat/completions",
          sdk: { adapter: "openai", model: "gpt-4o-mini" },
          body: { prompt: `secret ${FAKE_OPENAI}` },
        },
        response: {
          status: 200,
          sdk: { text: "ok", finishReason: "stop" },
        },
        usage: {
          inputTokens: 12,
          outputTokens: 8,
          totalTokens: 20,
          costUsd: 0.0005,
        },
      },
      {
        seq: 1,
        kind: "mcp.stdio",
        provider: "mcp",
        fingerprint: "b".repeat(64),
        timestamp: "2026-12-31T10:00:01.000Z",
        durationMs: 42,
        request: {
          target: "mcp://weather",
          mcp: {
            jsonrpc: "2.0",
            id: 1,
            method: "tools/call",
            params: { name: "get_forecast", arguments: { city: "Hanoi" } },
            transport: "stdio",
          },
        },
        response: {
          mcp: {
            jsonrpc: "2.0",
            id: 1,
            result: { tempC: 24 },
          },
        },
      },
      {
        seq: 2,
        kind: "http.fetch",
        provider: "fetch",
        fingerprint: "c".repeat(64),
        timestamp: "2026-12-31T10:00:02.000Z",
        durationMs: 0,
        request: {
          method: "POST",
          target: `https://api.example.com/hook?api_key=${FAKE_OPENAI_2}`,
        },
        response: {
          status: 503,
        },
      },
    ],
  };
}

function buildSampleReport(): ReportV1 {
  return {
    schemaVersion: "evalvcr.report.v1",
    runId: "run-otlp-001",
    createdAt: "2026-12-31T10:00:00.000Z",
    durationMs: 250,
    mode: "replay",
    runtime: {
      language: "typescript",
      version: "0.7.0",
    },
    threshold: 0.7,
    status: "failed",
    exitCode: 1,
    summary: {
      suitesTotal: 1,
      suitesPassed: 0,
      casesTotal: 1,
      casesPassed: 0,
      casesFailed: 1,
      trialsTotal: 1,
      averageScore: 0.4,
      passRate: 0,
      totalDurationMs: 250,
      totalTokens: 30,
      totalCostUsd: 0.001,
      findingsCount: 1,
      findingsBySeverity: { error: 1, warning: 0, info: 0 },
    },
    findings: [
      {
        ruleId: "EVALVCR-SEC-001",
        severity: "error",
        message: `Leaked key ${FAKE_OPENAI}`,
        evidence: `Bearer ${FAKE_GH}`,
        remediation: "Scrub credentials before saving.",
      },
    ],
    suites: [
      {
        id: "suite-1",
        name: "Agent Suite",
        file: "evals/agent.eval.ts",
        threshold: 0.7,
        averageScore: 0.4,
        passed: false,
        durationMs: 250,
        cases: [
          {
            id: "case-1",
            name: "handles outage",
            input: { token: FAKE_OPENAI },
            averageScore: 0.4,
            passed: false,
            durationMs: 250,
            cassettePath: "cassettes/outage.json",
            trials: [
              {
                trialIndex: 0,
                score: 0.4,
                passed: false,
                durationMs: 200,
                output: { raw: "ok" },
                drift: {
                  cassette: "outage.json",
                  seq: 1,
                  firstDiffPath: "$.body.model",
                },
                usage: {
                  inputTokens: 10,
                  outputTokens: 20,
                  totalTokens: 30,
                  costUsd: 0.001,
                },
                scores: [
                  {
                    name: "exact_match",
                    score: 0.4,
                    passed: false,
                  },
                ],
                traces: [
                  {
                    spanId: "sp-1",
                    name: "openai.chat",
                    kind: "llm",
                    startMs: 10,
                    durationMs: 50,
                    status: "ok",
                    attributes: { model: "gpt-4o-mini", cached: true },
                  },
                  {
                    spanId: "sp-2",
                    parentSpanId: "sp-1",
                    name: "mcp.call",
                    kind: "mcp",
                    startMs: 20,
                    durationMs: 15,
                    status: "error",
                  },
                ],
              },
            ],
          },
        ],
      },
    ],
  };
}

describe("OTLP/JSON offline trace exporter", () => {
  it("exports CassetteV1 with GenAI/MCP/HTTP semantic conventions and redacts secrets", () => {
    const cassette = buildSampleCassette();
    const otlpDefault = cassetteToOtlp(cassette);
    const jsonDefault = JSON.stringify(otlpDefault);
    expect(jsonDefault).not.toContain(FAKE_OPENAI);
    expect(jsonDefault).not.toContain(FAKE_OPENAI_2);

    const spans = otlpDefault.resourceSpans[0]!.scopeSpans[0]!.spans;
    expect(spans).toHaveLength(4);
    expect(spans[0]!.traceId).toMatch(/^[0-9a-f]{32}$/);
    expect(spans[0]!.spanId).toMatch(/^[0-9a-f]{16}$/);
    expect(spans[1]!.attributes).toContainEqual({
      key: "gen_ai.request.model",
      value: { stringValue: "gpt-4o-mini" },
    });
    expect(spans[2]!.attributes).toContainEqual({
      key: "gen_ai.tool.name",
      value: { stringValue: "get_forecast" },
    });
    expect(spans[3]!.status.code).toBe(2);

    const malformed = buildSampleCassette();
    malformed.interactions[2]!.timestamp = "not-a-timestamp";
    malformed.interactions[2]!.durationMs = -10;
    const malSpans = cassetteToOtlp(malformed).resourceSpans[0]!.scopeSpans[0]!.spans;
    expect(malSpans[3]!.startTimeUnixNano).toBe("0");
    expect(malSpans[3]!.endTimeUnixNano).toBe("0");

    const otlpWithContent = cassetteToOtlp(cassette, { includeContent: true });
    const jsonWithContent = JSON.stringify(otlpWithContent);
    expect(jsonWithContent).not.toContain(FAKE_OPENAI);
    expect(jsonWithContent).toContain("evalvcr.request.body");
  });

  it("exports ReportV1 hierarchy with nested TraceSpanV1, drift, scores, and scrubbed findings", () => {
    const report = buildSampleReport();
    const otlp = reportToOtlp(report, { includeContent: true });
    const json = JSON.stringify(otlp);
    expect(json).not.toContain(FAKE_OPENAI);
    expect(json).not.toContain(FAKE_GH);

    const spans = otlp.resourceSpans[0]!.scopeSpans[0]!.spans;
    expect(spans).toHaveLength(6); // run + suite + case + trial + 2 trace spans
    const trialSpan = spans[3]!;
    expect(trialSpan.attributes).toContainEqual({
      key: "evalvcr.drift.first_diff_path",
      value: { stringValue: "$.body.model" },
    });
    expect(trialSpan.events.some((e) => e.name === "evalvcr.scorer")).toBe(true);
    const traceChild = spans[5]!;
    expect(traceChild.parentSpanId).toBe(spans[4]!.spanId);
  });

  it("supports CLI evalvcr export --format otlp for both CassetteV1 and ReportV1", async () => {
    const dir = makeTempDir();
    const casPath = join(dir, "cassette.json");
    const casOut = join(dir, "cassette.otlp.json");
    const repPath = join(dir, "report.json");
    const repOut = join(dir, "report.otlp.json");

    writeFileSync(casPath, JSON.stringify(buildSampleCassette(), null, 2), "utf8");
    writeFileSync(repPath, JSON.stringify(buildSampleReport(), null, 2), "utf8");

    expect(await runCli(["export", casPath, "--format", "otlp", "--output", casOut])).toBe(0);
    expect(await runCli(["export", repPath, "--format", "otlp", "--output", repOut])).toBe(0);

    const casParsed = JSON.parse(readFileSync(casOut, "utf8"));
    const repParsed = JSON.parse(readFileSync(repOut, "utf8"));
    expect(casParsed.resourceSpans[0].scopeSpans[0].spans).toHaveLength(4);
    expect(repParsed.resourceSpans[0].scopeSpans[0].spans).toHaveLength(6);
  });

  it.each([false, true])("exports the offline example through both CLIs (includeContent=%s)", (includeContent) => {
    if (!pythonBin) {
      throw new Error("Python interpreter is required for the offline OTLP example");
    }
    const fixture = resolve(repoRoot, "examples/otlp-export/cassettes/offline-demo.evalvcr.json");
    const original = readFileSync(fixture, "utf8");
    const dir = makeTempDir();
    const tsOut = join(dir, "ts.otlp.json");
    const pyOut = join(dir, "py.otlp.json");
    const options = ["export", fixture, "--format", "otlp", ...(includeContent ? ["--include-content"] : [])];
    const ts = spawnSync(process.execPath, [
      resolve(repoRoot, "packages/core/dist/cli.js"), ...options, "--output", tsOut,
    ], { cwd: repoRoot, encoding: "utf8" });
    expect(ts.status, ts.stderr).toBe(0);
    const py = spawnSync(pythonBin, ["-m", "evalvcr", ...options, "--output", pyOut], {
      cwd: repoRoot,
      env: { ...process.env, PYTHONPATH: pythonSrcDir, PYTHONIOENCODING: "utf-8" },
      encoding: "utf8",
    });
    expect(py.status, py.stderr).toBe(0);
    const rendered = readFileSync(tsOut, "utf8");
    expect(rendered).toBe(readFileSync(pyOut, "utf8"));
    expect(readFileSync(fixture, "utf8")).toBe(original);
    expect(JSON.parse(original).interactions[0].request.headers.authorization).toBe("[REDACTED:SECRET]");
    expect(rendered).not.toContain("authorization");
    const spans = JSON.parse(rendered).resourceSpans[0].scopeSpans[0].spans;
    expect(spans).toHaveLength(3);
    for (const span of spans) {
      expect(span.traceId).toMatch(/^[0-9a-f]{32}$/);
      expect(span.spanId).toMatch(/^[0-9a-f]{16}$/);
    }
    expect(spans[1].attributes).toContainEqual({
      key: "gen_ai.request.model",
      value: { stringValue: "demo-model" },
    });
    expect(spans[2].attributes).toContainEqual({
      key: "gen_ai.tool.name",
      value: { stringValue: "lookup_parcel" },
    });
    if (includeContent) {
      expect(rendered).toContain("evalvcr.request.body");
      expect(rendered).toContain("evalvcr.response.body");
      expect(rendered).toContain("Summarize the fictional parcel status.");
      expect(rendered).toContain("The fictional parcel is ready.");
    } else {
      expect(rendered).not.toContain("evalvcr.request.body");
      expect(rendered).not.toContain("evalvcr.response.body");
      expect(rendered).not.toContain("Summarize the fictional parcel status.");
      expect(rendered).not.toContain("The fictional parcel is ready.");
    }
  });

  it("scrubs a synthetic secret in opt-in CLI content", async () => {
    const dir = makeTempDir();
    const input = join(dir, "synthetic.json");
    const output = join(dir, "trace.json");
    const cassette = buildSampleCassette();
    writeFileSync(input, JSON.stringify(cassette), "utf8");
    expect(await runCli(["export", input, "--format", "otlp", "--include-content", "--output", output])).toBe(0);
    const rendered = readFileSync(output, "utf8");
    expect(rendered).toContain("evalvcr.request.body");
    expect(rendered).toContain("[REDACTED:SECRET]");
    expect(rendered).not.toContain(FAKE_OPENAI);
    expect(rendered).not.toContain(FAKE_OPENAI_2);
  });

  it("produces byte-identical OTLP/JSON across TypeScript and Python", () => {
    if (!pythonBin) {
      throw new Error("Python interpreter is required for TS<->Python OTLP parity test");
    }
    const cassette = buildSampleCassette();
    const report = buildSampleReport();
    const dir = makeTempDir();
    const casPath = join(dir, "cas.json");
    const repPath = join(dir, "rep.json");
    writeFileSync(casPath, JSON.stringify(cassette), "utf8");
    writeFileSync(repPath, JSON.stringify(report), "utf8");

    const pyScript = [
      "import json, sys",
      "from evalvcr.otlp import cassette_to_otlp, report_to_otlp",
      "cas = json.load(open(sys.argv[1], encoding='utf-8'))",
      "rep = json.load(open(sys.argv[2], encoding='utf-8'))",
      "out = {",
      "  'cassette': cassette_to_otlp(cas, version='0.7.0'),",
      "  'report': report_to_otlp(rep, version='0.7.0'),",
      "}",
      "print(json.dumps(out, separators=(',', ':'), ensure_ascii=False))",
    ].join("\n");

    const pyRes = spawnSync(pythonBin, ["-c", pyScript, casPath, repPath], {
      cwd: repoRoot,
      env: { ...process.env, PYTHONPATH: pythonSrcDir, PYTHONIOENCODING: "utf-8" },
      encoding: "utf8",
    });
    expect(pyRes.status).toBe(0);
    const pyOut = JSON.parse(pyRes.stdout);

    const tsCassette = JSON.stringify(cassetteToOtlp(cassette, { version: "0.7.0" }));
    const tsReport = JSON.stringify(reportToOtlp(report, { version: "0.7.0" }));
    expect(tsCassette).toBe(JSON.stringify(pyOut.cassette));
    expect(tsReport).toBe(JSON.stringify(pyOut.report));
  });
});
