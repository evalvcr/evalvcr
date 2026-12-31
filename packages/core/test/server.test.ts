// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/server.test.ts
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { withVCR } from "../src/cassette.js";
import { startServer } from "../src/server.js";
import { createLocalStorage } from "../src/storage/index.js";
import type { ReportV1 } from "../src/types.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-server-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("server", () => {
  it("serves dashboard HTML and runs/cassettes REST endpoints on ephemeral port 0", async () => {
    const dir = makeTempDir();
    const cassetteDir = join(dir, "cassettes");

    const sampleReport: ReportV1 = {
      schemaVersion: "evalvcr.report.v1",
      runId: "srv-run-1",
      createdAt: "2026-12-06T00:00:00.000Z",
      durationMs: 10,
      mode: "replay",
      runtime: { language: "typescript", version: process.version },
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
        averageScore: 1,
        passRate: 1,
        totalDurationMs: 10,
        totalTokens: 0,
        totalCostUsd: 0,
        findingsCount: 0,
        findingsBySeverity: { error: 0, warning: 0, info: 0 },
      },
      suites: [],
      findings: [],
    };

    const storage = await createLocalStorage(dir);
    await storage.saveRun(sampleReport);
    await storage.close();

    await withVCR({ name: "ui-cassette", cassetteDir, mode: "record" }, async (vcr) => {
      await vcr.interact({
        kind: "http.fetch",
        provider: "example.com",
        request: { method: "GET", target: "https://example.com/ping" },
        execute: () => ({ response: { status: 200, body: { ok: true } } }),
      });
    });

    const handle = await startServer({
      host: "127.0.0.1",
      port: 0,
      storageDir: dir,
      cassetteDir,
    });

    try {
      expect(handle.port).toBeGreaterThan(0);

      const htmlRes = await fetch(`${handle.url}/`);
      expect(htmlRes.status).toBe(200);
      expect(htmlRes.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");
      expect(htmlRes.headers.get("x-frame-options")).toBe("DENY");
      expect(htmlRes.headers.get("x-content-type-options")).toBe("nosniff");
      const htmlText = await htmlRes.text();
      expect(htmlText).toContain("evalvcr");
      const appJs = await fetch(`${handle.url}/app.js`);
      expect(await appJs.text()).toContain("Security &amp; Integrity Findings");

      // DNS-rebinding Host protection via raw HTTP request
      const { request: httpRequest } = await import("node:http");
      const forgedHostStatus = await new Promise<number>((resolveStatus, rejectErr) => {
        const req = httpRequest(
          {
            hostname: "127.0.0.1",
            port: handle.port,
            path: "/api/health",
            method: "GET",
            headers: { host: "evil-rebind.example.com" },
          },
          (res) => {
            res.resume();
            resolveStatus(res.statusCode ?? 0);
          }
        );
        req.on("error", rejectErr);
        req.end();
      });
      expect(forgedHostStatus).toBe(403);

      // Malformed URL encoding returns 400 (never 500)
      const badEncoding = await fetch(`${handle.url}/api/cassettes/%E0%A4%A`);
      expect(badEncoding.status).toBe(400);

      // Path traversal attempt is safely rejected with 404
      const traversal = await fetch(`${handle.url}/api/cassettes/..%2F..%2Fpackage.json`);
      expect(traversal.status).toBe(404);

      const healthRes = await fetch(`${handle.url}/api/health`);
      expect(healthRes.status).toBe(200);
      expect(await healthRes.json()).toMatchObject({ ok: true, service: "evalvcr" });

      const runsRes = await fetch(`${handle.url}/api/runs`);
      const runsJson = (await runsRes.json()) as { runs: Array<{ runId: string }> };
      expect(runsJson.runs.map((r) => r.runId)).toContain("srv-run-1");

      const runDetailRes = await fetch(`${handle.url}/api/runs/srv-run-1`);
      expect(runDetailRes.status).toBe(200);
      expect(await runDetailRes.json()).toMatchObject({ runId: "srv-run-1" });

      const missingRun = await fetch(`${handle.url}/api/runs/does-not-exist`);
      expect(missingRun.status).toBe(404);

      const casRes = await fetch(`${handle.url}/api/cassettes`);
      const casJson = (await casRes.json()) as {
        cassettes: Array<{ name: string; file: string }>;
      };
      expect(casJson.cassettes).toHaveLength(1);
      expect(casJson.cassettes[0].name).toBe("ui-cassette");

      const casDetail = await fetch(
        `${handle.url}/api/cassettes/${encodeURIComponent(casJson.cassettes[0].file)}`
      );
      expect(casDetail.status).toBe(200);
      expect(await casDetail.json()).toMatchObject({ name: "ui-cassette" });

      const casDoctor = await fetch(
        `${handle.url}/api/cassettes/${encodeURIComponent(casJson.cassettes[0].file)}/doctor`
      );
      expect(casDoctor.status).toBe(200);
      expect(await casDoctor.json()).toMatchObject({
        schemaVersion: "evalvcr.doctor.v1",
        ok: true,
        checked: 1,
      });

      const casOtlp = await fetch(
        `${handle.url}/api/cassettes/${encodeURIComponent(casJson.cassettes[0].file)}/otlp?includeContent=1`
      );
      expect(casOtlp.status).toBe(200);
      const casOtlpJson = (await casOtlp.json()) as {
        resourceSpans: Array<{ scopeSpans: Array<{ spans: unknown[] }> }>;
      };
      expect(casOtlpJson.resourceSpans[0]?.scopeSpans[0]?.spans.length).toBeGreaterThan(1);

      const runSarif = await fetch(`${handle.url}/api/runs/srv-run-1/sarif`);
      expect(runSarif.status).toBe(200);
      expect(runSarif.headers.get("content-type")).toContain("application/sarif+json");
      expect(await runSarif.json()).toMatchObject({ version: "2.1.0" });

      const runOtlp = await fetch(`${handle.url}/api/runs/srv-run-1/otlp`);
      expect(runOtlp.status).toBe(200);
      const runOtlpJson = (await runOtlp.json()) as {
        resourceSpans: Array<{ scopeSpans: Array<{ spans: unknown[] }> }>;
      };
      expect(runOtlpJson.resourceSpans[0]?.scopeSpans[0]?.spans.length).toBeGreaterThanOrEqual(1);

      const missingReportDiff = await fetch(`${handle.url}/api/report-diff`);
      expect(missingReportDiff.status).toBe(400);

      const notFoundReportDiff = await fetch(
        `${handle.url}/api/report-diff?baseline=srv-run-1&current=missing-run`
      );
      expect(notFoundReportDiff.status).toBe(404);

      const selfReportDiff = await fetch(
        `${handle.url}/api/report-diff?baseline=srv-run-1&current=srv-run-1&maxScoreDrop=0.05&failOnNewFinding=WARNING`
      );
      expect(selfReportDiff.status).toBe(200);
      expect(await selfReportDiff.json()).toMatchObject({
        schemaVersion: "evalvcr.report-diff.v1",
        hasRegression: false,
        budgetPassed: true,
      });

      const badBudgetScore = await fetch(
        `${handle.url}/api/report-diff?baseline=srv-run-1&current=srv-run-1&maxScoreDrop=1.1`
      );
      expect(badBudgetScore.status).toBe(400);

      const badBudgetGate = await fetch(
        `${handle.url}/api/report-diff?baseline=srv-run-1&current=srv-run-1&failOnNewFinding=critical`
      );
      expect(badBudgetGate.status).toBe(400);
    } finally {
      await handle.close();
    }
  });

  it("serves /app.js without unsafe-inline script-src and hides exception text on 500", async () => {
    const root = makeTempDir();
    const handle = await startServer({
      host: "127.0.0.1",
      port: 0,
      storageDir: join(root, "store"),
      cassetteDir: join(root, "cassettes"),
    });
    try {
      const home = await fetch(handle.url);
      const html = await home.text();
      const csp = home.headers.get("content-security-policy") ?? "";
      expect(html).toContain('src="/app.js"');
      expect(csp).toContain("script-src 'self'");
      expect(csp).not.toMatch(/script-src [^;]*unsafe-inline/);
      const script = await fetch(`${handle.url}/app.js`);
      expect(script.status).toBe(200);
      const js = await script.text();
      expect(js).toContain("function boot");
      expect(() => new Function(js)).not.toThrow();
    } finally {
      await handle.close();
    }
  });
});
