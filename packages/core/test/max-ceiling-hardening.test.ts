// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/max-ceiling-hardening.test.ts

import { describe, expect, it, vi } from "vitest";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import {
  canonicalJson,
  computeCassetteIntegrityDigest,
  computeFingerprint,
  validateReportV1,
} from "../src/schemas.js";
import { scrubValue } from "../src/scrub.js";
import { verifyArtifactFile, verifyArtifacts } from "../src/verify.js";
import {
  createMcpServer,
  diffReports,
  handleEvalvcrDiffReports,
  handleEvalvcrInspectCassette,
  handleEvalvcrScrubCheck,
  handleEvalvcrVerifyCassette,
  startMcpStdioServer,
} from "../src/mcp-server.js";
import {
  FaultEngine,
  mcpToolErrorFault,
  rateLimitFault,
  timeoutFault,
  truncatedStreamFault,
} from "../src/faults.js";
import { VCREngine } from "../src/cassette.js";
import { createVCRFetch } from "../src/interceptors/fetch.js";
import { runCli } from "../src/cli.js";
import type { CassetteV1, ReportV1 } from "../src/types.js";

function makeCleanCassette(): CassetteV1 {
  const req = {
    method: "POST",
    target: "https://api.openai.com/v1/chat/completions",
    body: { model: "gpt-4o-mini", messages: [{ role: "user", content: "hi" }] },
  };
  return {
    schemaVersion: "evalvcr.cassette.v1",
    id: "cas-max-1",
    name: "clean-cassette",
    createdAt: "2026-01-01T00:00:00Z",
    updatedAt: "2026-01-01T00:00:00Z",
    runtime: { language: "typescript", sdkVersion: "0.6.0" },
    scrubbing: { enabled: true, redactedCount: 0, rulesApplied: [] },
    interactions: [
      {
        seq: 0,
        kind: "llm.chat",
        provider: "openai",
        fingerprint: computeFingerprint("llm.chat", "openai", req),
        timestamp: "2026-01-01T00:00:00Z",
        durationMs: 10,
        request: req,
        response: { status: 200, body: { text: "ok" } },
      },
    ],
  };
}

function makeReport(overrides: Partial<ReportV1> = {}): ReportV1 {
  return {
    schemaVersion: "evalvcr.report.v1",
    runId: "run-1",
    createdAt: "2026-01-01T00:00:00Z",
    durationMs: 25,
    mode: "strict",
    runtime: { language: "typescript", version: "0.6.0" },
    threshold: 0.7,
    status: "passed",
    exitCode: 0,
    summary: {
      suitesTotal: 1,
      suitesPassed: 1,
      casesTotal: 1,
      casesPassed: 1,
      casesFailed: 0,
      trialsTotal: 1,
      averageScore: 0.9,
      passRate: 1,
      totalDurationMs: 25,
      totalTokens: 100,
      totalCostUsd: 0.01,
      findingsCount: 0,
      findingsBySeverity: { error: 0, warning: 0, info: 0 },
    },
    suites: [
      {
        id: "s1",
        name: "suite-1",
        file: "eval.mjs",
        passed: true,
        averageScore: 0.9,
        cases: [
          {
            id: "c1",
            name: "case-1",
            input: "hello",
            passed: true,
            averageScore: 0.9,
            durationMs: 25,
            trials: [],
          },
        ],
      },
    ],
    findings: [],
    ...overrides,
  };
}

describe("max-ceiling security, parity, chaos, and M8ven hardening", () => {
  it("handles 12,000-level deep nesting iteratively in canonicalJson without stack overflow", () => {
    let deep: unknown = 1;
    for (let i = 0; i < 12_000; i += 1) {
      deep = [deep];
    }
    const serialized = canonicalJson(deep);
    expect(serialized.length).toBe(24_001);
  });

  it("handles malformed report findings elements like [null] cleanly in verify without crashing", () => {
    const dir = mkdtempSync(join(tmpdir(), "evalvcr-max-null-"));
    try {
      const badReport = { ...makeReport(), findings: [null] };
      expect(validateReportV1(badReport).valid).toBe(true);

      const filePath = join(dir, "bad-report.json");
      writeFileSync(filePath, JSON.stringify(badReport), "utf8");
      const verified = verifyArtifactFile(filePath, dir);
      expect(verified.ok).toBe(false);
      expect(verified.issues.some((i) => i.includes("findings[0] must be an object"))).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("flags disabled scrubbing, non-monotonic seq, tampered integrity digest, and report secrets in verify", () => {
    const dir = mkdtempSync(join(tmpdir(), "evalvcr-max-verify-"));
    try {
      const scrubOff = makeCleanCassette();
      scrubOff.scrubbing.enabled = false;
      const p1 = join(dir, "scrub-off.evalvcr.json");
      writeFileSync(p1, JSON.stringify(scrubOff), "utf8");
      const r1 = verifyArtifactFile(p1, dir);
      expect(r1.ok).toBe(false);
      expect(r1.issues.some((i) => i.includes("scrubbing.enabled"))).toBe(true);

      const nonMono = makeCleanCassette();
      nonMono.interactions.push({ ...nonMono.interactions[0]!, seq: 0 });
      const p2 = join(dir, "non-mono.evalvcr.json");
      writeFileSync(p2, JSON.stringify(nonMono), "utf8");
      const r2 = verifyArtifactFile(p2, dir);
      expect(r2.ok).toBe(false);
      expect(r2.issues.some((i) => i.includes("strictly monotonic"))).toBe(true);

      const withIntegrity = {
        ...makeCleanCassette(),
        integrity: {
          algorithm: "sha256",
          digest: computeCassetteIntegrityDigest(makeCleanCassette()),
        },
      };
      const p3 = join(dir, "integrity-ok.evalvcr.json");
      writeFileSync(p3, JSON.stringify(withIntegrity), "utf8");
      expect(verifyArtifactFile(p3, dir).ok).toBe(true);

      const tampered = structuredClone(withIntegrity);
      tampered.interactions[0]!.response = { status: 200, body: { text: "TAMPERED" } };
      const p4 = join(dir, "integrity-bad.evalvcr.json");
      writeFileSync(p4, JSON.stringify(tampered), "utf8");
      const r4 = verifyArtifactFile(p4, dir);
      expect(r4.ok).toBe(false);
      expect(r4.issues.some((i) => i.includes("integrity digest mismatch"))).toBe(true);

      const tok = ["sk", "-ant-", "1234567890abcdef1234"].join("");
      const dirtyReport = makeReport({
        findings: [
          {
            ruleId: "evalvcr/test",
            severity: "warning",
            message: `Found ${tok} in message`,
            remediation: "rotate",
          },
        ],
      });
      const p5 = join(dir, "dirty-report.json");
      writeFileSync(p5, JSON.stringify(dirtyReport), "utf8");
      const r5 = verifyArtifactFile(p5, dir);
      expect(r5.ok).toBe(false);
      expect(r5.issues.some((i) => i.includes("findings[0].message"))).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("scrubs multimodal content-block split tokens and expanded sensitive keys", () => {
    const partA = ["sk", "-ant-", "12345678"].join("");
    const partB = "901234567890abcdef";
    const scrubbed = scrubValue({
      response: {
        body: {
          content: [
            { type: "text", text: partA },
            { type: "text", text: partB },
          ],
        },
      },
      openai_api_key: "custom-short-val",
      db_password: "my-local-password",
      stripe_secret: "local-stripe-val",
    });
    expect(JSON.stringify(scrubbed)).not.toContain("12345678");
    expect(scrubbed.openai_api_key).toBe("[REDACTED:SECRET]");
    expect(scrubbed.db_password).toBe("[REDACTED:SECRET]");
    expect(scrubbed.stripe_secret).toBe("[REDACTED:SECRET]");
  });

  it("fixes Chaos SSE truncation, mcp_error NaN id, and cumulative delay cap while preserving sequential rule chaining", async () => {
    const eng = new FaultEngine([
      rateLimitFault({ kind: "llm.chat" }, { id: "r1" }),
      rateLimitFault({ kind: "llm.chat" }, { id: "r2" }),
    ]);
    const rec = makeCleanCassette().interactions[0]!;
    const c1 = eng.evaluate({ slotIndex: 0, kind: "llm.chat", provider: "openai", request: rec.request, recorded: rec });
    const c2 = eng.evaluate({ slotIndex: 0, kind: "llm.chat", provider: "openai", request: rec.request, recorded: rec });
    const c3 = eng.evaluate({ slotIndex: 0, kind: "llm.chat", provider: "openai", request: rec.request, recorded: rec });
    expect([c1?.event.ruleId ?? null, c2?.event.ruleId ?? null, c3?.event.ruleId ?? null]).toEqual(["r1", "r2", null]);

    const mcpEng = new FaultEngine([mcpToolErrorFault({ seq: 0 }, "err")]);
    const nanRes = mcpEng.evaluate({
      slotIndex: 0,
      kind: "mcp.stdio",
      provider: "mcp",
      request: { target: "stdio://mcp", mcp: { jsonrpc: "2.0", id: Number.NaN, method: "tools/call", transport: "stdio" } },
      recorded: rec,
    });
    expect(nanRes?.syntheticInteraction?.response.mcp?.id).toBeNull();

    const dir = mkdtempSync(join(tmpdir(), "evalvcr-max-sse-"));
    try {
      const ssePath = join(dir, "sse.evalvcr.json");
      const req = { method: "POST", target: "https://api.example.com/sse" };
      const cas: CassetteV1 = {
        ...makeCleanCassette(),
        interactions: [
          {
            seq: 0,
            kind: "http.fetch",
            provider: "api.example.com",
            fingerprint: computeFingerprint("http.fetch", "api.example.com", req),
            timestamp: "2026-01-01T00:00:00Z",
            durationMs: 5,
            request: req,
            response: {
              status: 200,
              headers: { "content-type": "text/event-stream" },
              body: "data: chunk1\n\ndata: chunk2\n\ndata: chunk3\n\n",
            },
          },
        ],
      };
      writeFileSync(ssePath, JSON.stringify(cas), "utf8");
      const vcr = new VCREngine({
        name: "sse",
        cassettePath: ssePath,
        mode: "strict",
        faults: [truncatedStreamFault({ seq: 0 }, 1)],
      });
      const vcrFetch = createVCRFetch(vcr);
      const resp = await vcrFetch("https://api.example.com/sse", { method: "POST" });
      const reader = resp.body!.getReader();
      const got: string[] = [];
      await expect(async () => {
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          got.push(new TextDecoder().decode(value));
        }
      }).rejects.toThrow("Stream truncated after 1 chunk(s)");
      expect(got).toEqual(["data: chunk1\n\n"]);

      const cappedVcr = new VCREngine({
        name: "delay-cap",
        cassettePath: ssePath,
        mode: "strict",
        maxTotalDelayMs: 5,
        faults: [timeoutFault({ seq: 0, occurrence: [1, 2] }, { delayMs: 25 })],
      });
      const start = performance.now();
      await expect(createVCRFetch(cappedVcr)("https://api.example.com/sse", { method: "POST" })).rejects.toThrow("Injected timeout fault");
      await expect(createVCRFetch(cappedVcr)("https://api.example.com/sse", { method: "POST" })).rejects.toThrow("Injected timeout fault");
      expect(performance.now() - start).toBeLessThan(100);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("exposes named static MCP handlers, structured invalid UTF-8 verify result, and resilient scrub_check", async () => {
    expect(typeof handleEvalvcrInspectCassette).toBe("function");
    expect(typeof handleEvalvcrVerifyCassette).toBe("function");
    expect(typeof handleEvalvcrScrubCheck).toBe("function");
    expect(typeof handleEvalvcrDiffReports).toBe("function");

    const dir = mkdtempSync(join(tmpdir(), "evalvcr-max-mcp-"));
    try {
      writeFileSync(join(dir, "good.evalvcr.json"), JSON.stringify(makeCleanCassette(), null, 2), "utf8");
      writeFileSync(join(dir, "bad-utf8.evalvcr.json"), Buffer.from([0x7b, 0xff, 0xfe, 0x7d]));
      const srv = createMcpServer({ rootDir: dir });

      const vResp = await srv.handleMessage({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "evalvcr_verify_cassette", arguments: { path: "bad-utf8.evalvcr.json" } },
      });
      expect(vResp?.result).toBeDefined();
      const vRes = vResp?.result as { isError: boolean; structuredContent: { valid: boolean } };
      expect(vRes.isError).toBe(false);
      expect(vRes.structuredContent.valid).toBe(false);

      const sResp = await srv.handleMessage({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "evalvcr_scrub_check", arguments: { path: "." } },
      });
      const sRes = sResp?.result as {
        isError: boolean;
        structuredContent: { checkedFiles: number; dirtyFiles: number; files: Array<{ file: string; error?: string }> };
      };
      expect(sRes.isError).toBe(false);
      expect(sRes.structuredContent.checkedFiles).toBe(2);
      expect(sRes.structuredContent.dirtyFiles).toBe(1);
      expect(sRes.structuredContent.files.find((f) => f.file === "bad-utf8.evalvcr.json")?.error).toBeDefined();

      // Verify stdio backpressure loop handles burst cleanly
      const inp = new PassThrough();
      const out = new PassThrough();
      const lines: string[] = [];
      out.on("data", (c) => lines.push(c.toString("utf8")));
      const h = startMcpStdioServer({ rootDir: dir, input: inp, output: out });
      for (let i = 0; i < 10; i += 1) {
        inp.write(`${JSON.stringify({ jsonrpc: "2.0", id: i, method: "ping" })}\n`);
      }
      inp.end();
      await h.done;
      expect(lines.join("").trim().split("\n")).toHaveLength(10);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("enforces Report v1 diff regression budget gates in diffReports and CLI", async () => {
    const base = makeReport();
    const curr = makeReport({
      runId: "run-2",
      summary: { ...base.summary, averageScore: 0.87, totalCostUsd: 0.05 },
      suites: [
        {
          ...base.suites[0]!,
          averageScore: 0.87,
          cases: [{ ...base.suites[0]!.cases[0]!, averageScore: 0.87 }],
        },
      ],
    });

    // Within score drop budget (0.03 <= 0.05) and cost budget (0.04 <= 0.10) -> PASS
    const okDiff = diffReports(base, curr, {
      maxScoreDrop: 0.05,
      maxCostIncreaseUsd: 0.1,
      failOnNewFinding: "warning",
    });
    expect(okDiff.hasRegression).toBe(false);
    expect(okDiff.budget?.passed).toBe(true);

    // Exceeds cost budget (0.04 > 0.02) -> FAIL
    const costFail = diffReports(base, curr, {
      maxScoreDrop: 0.05,
      maxCostIncreaseUsd: 0.02,
    });
    expect(costFail.hasRegression).toBe(true);
    expect(costFail.budget?.breaches.some((b) => b.includes("Total cost increased"))).toBe(true);

    const dir = mkdtempSync(join(tmpdir(), "evalvcr-max-diff-"));
    try {
      const pBase = join(dir, "base.json");
      const pCurr = join(dir, "curr.json");
      writeFileSync(pBase, JSON.stringify(base), "utf8");
      writeFileSync(pCurr, JSON.stringify(curr), "utf8");
      const cassette = join(dir, "cassette.json");
      writeFileSync(cassette, JSON.stringify(makeCleanCassette()));
      for (const flag of [
        "--max-score-drop",
        "--max-latency-increase-pct",
        "--max-token-increase-pct",
        "--max-cost-increase-usd",
      ]) {
        for (const neg of ["-1", "-1e-3", "-1."]) {
          const stderrChunks: string[] = [];
          const spy = vi.spyOn(process.stderr, "write").mockImplementation((chunk) => {
            stderrChunks.push(String(chunk));
            return true;
          });
          try {
            expect(await runCli(["diff", pBase, pCurr, flag, neg])).toBe(2);
          } finally {
            spy.mockRestore();
          }
          expect(stderrChunks.join("")).toContain(`Invalid ${flag}`);
        }
      }
      for (const flag of ["--max-latency-increase-pct", "--max-token-increase-pct"]) {
        for (const value of ["-1", "NaN", "Infinity", "0x10"]) {
          expect(await runCli(["diff", pBase, pCurr, flag, value])).toBe(2);
        }
        expect(await runCli(["diff", cassette, cassette, flag, "10"])).toBe(2);
      }
      expect(
        await runCli(["diff", pBase, pCurr, "--max-score-drop", "0.05", "--max-cost-increase-usd", "0.10", "--json"])
      ).toBe(0);
      expect(
        await runCli(["diff", pBase, pCurr, "--max-score-drop", "0.01", "--json"])
      ).toBe(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("prunes uppercase NODE_MODULES on Windows during verify discovery", () => {
    const dir = mkdtempSync(join(tmpdir(), "evalvcr-max-prune-"));
    try {
      mkdirSync(join(dir, "NODE_MODULES"), { recursive: true });
      writeFileSync(join(dir, "root.evalvcr.json"), JSON.stringify(makeCleanCassette()), "utf8");
      writeFileSync(join(dir, "NODE_MODULES", "dep.evalvcr.json"), JSON.stringify(makeCleanCassette()), "utf8");
      const summary = verifyArtifacts([dir], dir);
      if (process.platform === "win32") {
        expect(summary.checked).toBe(1);
      } else {
        expect(summary.checked).toBe(2);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("scans entire ReportV1 tree for secrets (runId, suite/case names, trial score reasons, keys) and flags null entries cleanly", () => {
    const dir = mkdtempSync(join(tmpdir(), "evalvcr-r2-report-"));
    try {
      const tok = ["sk", "-ant-api03-", "1234567890abcdef1234567890"].join("");
      const report = makeReport({
        runId: `run-${tok}`,
        suites: [
          null as unknown as ReportV1["suites"][number],
          {
            name: `suite-${tok}`,
            passed: false,
            averageScore: 0,
            durationMs: 1,
            cases: [
              null as unknown as ReportV1["suites"][number]["cases"][number],
              {
                name: `case-${tok}`,
                passed: false,
                averageScore: 0,
                passRate: 0,
                trials: [
                  null as unknown as ReportV1["suites"][number]["cases"][number]["trials"][number],
                  {
                    trial: 1,
                    passed: false,
                    score: 0,
                    durationMs: 1,
                    scores: [
                      {
                        scorer: "regex",
                        score: 0,
                        passed: false,
                        reason: `reason-${tok}`,
                      },
                    ],
                  },
                ],
              },
            ],
          },
        ],
      });
      const filePath = join(dir, "leaky-nested-report.json");
      writeFileSync(filePath, JSON.stringify(report), "utf8");
      const verified = verifyArtifactFile(filePath, dir);
      expect(verified.ok).toBe(false);
      expect(JSON.stringify(verified)).not.toContain(tok);
      for (const expected of [
        "suites[0] must be an object",
        "suites[1].cases[0] must be an object",
        "suites[1].cases[1].trials[0] must be an object",
        "runId contains unscrubbed secret or PII",
        "suites[1].name contains unscrubbed secret or PII",
        "suites[1].cases[1].name contains unscrubbed secret or PII",
        "suites[1].cases[1].trials[1].scores[0].reason contains unscrubbed secret or PII",
      ]) {
        expect(verified.issues, `Missing issue: ${expected}`).toContain(expected);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects raw invalid UTF-8 bytes inside cassette JSON in verifyArtifactFile", () => {
    const dir = mkdtempSync(join(tmpdir(), "evalvcr-r2-utf8-"));
    try {
      const cleanJson = JSON.stringify(makeCleanCassette());
      const marker = '"name":"clean-cassette"';
      const idx = cleanJson.indexOf(marker);
      expect(idx).toBeGreaterThan(-1);
      const before = Buffer.from(cleanJson.slice(0, idx) + '"name":"a', "utf8");
      const after = Buffer.from('b"' + cleanJson.slice(idx + marker.length), "utf8");
      const rawBuf = Buffer.concat([before, Buffer.from([0xff]), after]);
      const p = join(dir, "embedded-bad-utf8.evalvcr.json");
      writeFileSync(p, rawBuf);
      const res = verifyArtifactFile(p, dir);
      expect(res.ok).toBe(false);
      expect(res.issues.some((i) => i.includes("Failed to read file"))).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("validates diffReports programmatic budgets and matches ROUND_HALF_UP breach rounding", () => {
    const base = makeReport({
      summary: { ...makeReport().summary, passRate: 0.5025, totalCostUsd: 0.1 },
    });
    const curr = makeReport({
      runId: "run-half-up",
      summary: { ...makeReport().summary, passRate: 0.5, totalCostUsd: 0.20025 },
    });

    const diff = diffReports(base, curr, { maxCostIncreaseUsd: 0.0001 });
    expect(diff.hasRegression).toBe(true);
    expect(diff.budget?.breaches).toContain("Pass rate regressed by 0.3%");
    expect(
      diff.budget?.breaches.some((b) => b.includes("Total cost increased by $0.1003"))
    ).toBe(true);

    expect(() => diffReports(base, curr, { maxScoreDrop: -1 })).toThrow(RangeError);
    expect(() => diffReports(base, curr, { maxScoreDrop: 1.5 })).toThrow(RangeError);
    expect(() => diffReports(base, curr, { maxScoreDrop: Number.NaN })).toThrow(RangeError);
    expect(() => diffReports(base, curr, { maxCostIncreaseUsd: -5 })).toThrow(RangeError);
    expect(() =>
      diffReports(base, curr, { failOnNewFinding: "critical" as unknown as "error" })
    ).toThrow(RangeError);
  });

  it("bounds enqueueOversizedError under flood and rejects trailing-space final path segments on Windows", async () => {
    const dir = mkdtempSync(join(tmpdir(), "evalvcr-r2-mcp-"));
    try {
      writeFileSync(join(dir, "a.evalvcr.json"), JSON.stringify(makeCleanCassette()), "utf8");
      const srv = createMcpServer({ rootDir: dir });

      if (process.platform === "win32") {
        for (const badPath of ["a.evalvcr.json ", "sub /a.evalvcr.json", "a.evalvcr.json."]) {
          const resp = await srv.handleMessage({
            jsonrpc: "2.0",
            id: badPath,
            method: "tools/call",
            params: { name: "evalvcr_inspect_cassette", arguments: { path: badPath } },
          });
          expect(resp?.error?.code, `Expected -32602 for ${JSON.stringify(badPath)}`).toBe(-32602);
        }
        const travResp = await srv.handleMessage({
          jsonrpc: "2.0",
          id: "trav",
          method: "tools/call",
          params: { name: "evalvcr_inspect_cassette", arguments: { path: "../outside.evalvcr.json" } },
        });
        expect(travResp?.error?.code).toBe(-32602);
        expect(travResp?.error?.message).toContain("path traversal");
      }

      // Flood >300 oversized lines in a single chunk and verify bounded queue rejection (-32603)
      const inp = new PassThrough();
      const out = new PassThrough();
      const chunks: string[] = [];
      out.on("data", (c) => chunks.push(c.toString("utf8")));
      const handle = startMcpStdioServer({
        rootDir: dir,
        input: inp,
        output: out,
        maxMessageBytes: 64,
      });
      const bigLine = "x".repeat(128) + "\n";
      inp.write(bigLine.repeat(300));
      inp.end();
      await handle.done;
      const responses = chunks
        .join("")
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line) as { error?: { code: number; message: string } });
      expect(responses).toHaveLength(300);
      expect(responses.some((r) => r.error?.code === -32603)).toBe(true);
      expect(responses.some((r) => r.error?.code === -32600)).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
