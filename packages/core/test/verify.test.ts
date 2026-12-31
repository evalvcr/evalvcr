// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/verify.test.ts
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { computeFingerprint, verifyArtifacts } from "../src/index.js";
import { countExampleCassettes } from "./example-cassettes.js";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "../../..");
const cliPath = resolve(repoRoot, "packages/core/dist/cli.js");
const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-verify-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe("evalvcr verify", () => {
  it("verifies all checked-in example cassettes cleanly with exit code 0", () => {
    const res = spawnSync(
      process.execPath,
      [cliPath, "verify", "examples", "--json"],
      { cwd: repoRoot, encoding: "utf8" }
    );
    expect(res.status, res.stderr).toBe(0);
    const summary = JSON.parse(res.stdout) as {
      schemaVersion: string;
      ok: boolean;
      checked: number;
      passed: number;
      failed: number;
    };
    const count = countExampleCassettes(repoRoot);
    expect(count).toBeGreaterThan(0);
    expect(summary).toMatchObject({
      schemaVersion: "evalvcr.verify.v1",
      ok: true,
      checked: count,
      passed: count,
      failed: 0,
    });
  });

  it("detects unscrubbed secrets, stale fingerprints, and malformed artifacts without mutating disk", () => {
    const dir = makeTempDir();
    const rawSecret = "sk-proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2";

    const dirtyCassettePath = join(dir, "dirty.evalvcr.json");
    const dirtyContent = JSON.stringify(
      {
        schemaVersion: "evalvcr.cassette.v1",
        id: "cas-dirty",
        name: "dirty",
        createdAt: "2026-12-14T00:00:00.000Z",
        updatedAt: "2026-12-14T00:00:00.000Z",
        runtime: { language: "typescript", sdkVersion: "0.3.0" },
        scrubbing: { enabled: true, redactedCount: 0, rulesApplied: [] },
        interactions: [
          {
            seq: 0,
            kind: "http.fetch",
            provider: "example.test",
            fingerprint: "0".repeat(64),
            timestamp: "2026-12-14T00:00:00.000Z",
            durationMs: 1,
            request: {
              method: "POST",
              target: "https://api.example.test/v1/chat",
              body: { token: rawSecret },
            },
            response: { status: 200, body: { ok: true } },
          },
        ],
      },
      null,
      2
    );
    writeFileSync(dirtyCassettePath, dirtyContent, "utf8");

    const staleCassettePath = join(dir, "stale.evalvcr.json");
    const cleanReq = { method: "GET", target: "https://api.example.test/ping" };
    writeFileSync(
      staleCassettePath,
      JSON.stringify({
        schemaVersion: "evalvcr.cassette.v1",
        id: "cas-stale",
        name: "stale",
        createdAt: "2026-12-14T00:00:00.000Z",
        updatedAt: "2026-12-14T00:00:00.000Z",
        runtime: { language: "typescript", sdkVersion: "0.3.0" },
        scrubbing: { enabled: true, redactedCount: 0, rulesApplied: [] },
        interactions: [
          {
            seq: 0,
            kind: "http.fetch",
            provider: "example.test",
            fingerprint: "f".repeat(64),
            timestamp: "2026-12-14T00:00:00.000Z",
            durationMs: 1,
            request: cleanReq,
            response: { status: 200, body: { ok: true } },
          },
        ],
      }),
      "utf8"
    );
    expect(computeFingerprint("http.fetch", "example.test", cleanReq)).not.toBe("f".repeat(64));

    const badReportPath = join(dir, "bad-report.json");
    writeFileSync(
      badReportPath,
      JSON.stringify({
        schemaVersion: "evalvcr.report.v1",
        runId: "run-1",
        createdAt: "2026-12-14T00:00:00.000Z",
        durationMs: 5,
        mode: "strict",
        runtime: { language: "typescript", version: "v22.0.0" },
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
          averageScore: 0,
          passRate: 0,
          totalDurationMs: 5,
          totalTokens: 0,
          totalCostUsd: 0,
          findingsCount: 1,
          findingsBySeverity: { error: 1, warning: 0, info: 0 },
        },
        suites: [],
        findings: [
          {
            ruleId: "evalvcr/secret-leak",
            severity: "error",
            message: "Leaked token",
            evidence: `Bearer ${rawSecret}`,
            remediation: "Scrub token",
          },
        ],
      }),
      "utf8"
    );

    const brokenJsonPath = join(dir, "broken.evalvcr.json");
    writeFileSync(brokenJsonPath, "{not-json", "utf8");

    const cliRes = spawnSync(
      process.execPath,
      [cliPath, "verify", dir, badReportPath, "--json"],
      { cwd: repoRoot, encoding: "utf8" }
    );
    expect(cliRes.status).toBe(1);
    expect(cliRes.stdout).not.toContain(rawSecret);

    const parsed = JSON.parse(cliRes.stdout) as {
      ok: boolean;
      checked: number;
      failed: number;
      files: Array<{ file: string; ok: boolean; issues: string[] }>;
    };
    expect(parsed.ok).toBe(false);
    expect(parsed.checked).toBe(4);
    expect(parsed.failed).toBe(4);
    expect(readFileSync(dirtyCassettePath, "utf8")).toBe(dirtyContent);
  });

  it("exits with code 2 and concise stderr on missing paths or empty directories", () => {
    const emptyDir = makeTempDir();
    const emptyRes = spawnSync(
      process.execPath,
      [cliPath, "verify", emptyDir],
      { cwd: repoRoot, encoding: "utf8" }
    );
    expect(emptyRes.status).toBe(2);
    expect(emptyRes.stderr).toContain("evalvcr:");
    expect(emptyRes.stderr).not.toContain("at ");

    const missingRes = spawnSync(
      process.execPath,
      [cliPath, "verify", "./definitely-missing-verify-target.json"],
      { cwd: repoRoot, encoding: "utf8" }
    );
    expect(missingRes.status).toBe(2);
    expect(missingRes.stderr).toContain("evalvcr:");
    expect(missingRes.stderr).not.toContain("at ");

    expect(() => verifyArtifacts(["./definitely-missing-verify-target.json"])).toThrow();
  });

  it("emits SARIF 2.1.0 for verify failures via --format sarif --output and refuses overwriting inputs", () => {
    const dir = makeTempDir();
    const rawSecret = "sk-proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2";
    const dirtyPath = join(dir, "dirty.evalvcr.json");
    writeFileSync(
      dirtyPath,
      JSON.stringify({
        schemaVersion: "evalvcr.cassette.v1",
        id: "cas-dirty-sarif",
        name: "dirty-sarif",
        createdAt: "2026-12-14T00:00:00.000Z",
        updatedAt: "2026-12-14T00:00:00.000Z",
        runtime: { language: "typescript", sdkVersion: "0.6.0" },
        scrubbing: { enabled: true, redactedCount: 0, rulesApplied: [] },
        interactions: [
          {
            seq: 0,
            kind: "http.fetch",
            provider: "example.test",
            fingerprint: "0".repeat(64),
            timestamp: "2026-12-14T00:00:00.000Z",
            durationMs: 1,
            request: {
              method: "POST",
              target: "https://api.example.test/v1/chat",
              body: { token: rawSecret },
            },
            response: { status: 200, body: { ok: true } },
          },
        ],
      }),
      "utf8"
    );

    const outSarif = join(dir, "verify.sarif");
    const res = spawnSync(
      process.execPath,
      [cliPath, "verify", dirtyPath, "--format", "sarif", "--output", outSarif],
      { cwd: repoRoot, encoding: "utf8" }
    );
    expect(res.status).toBe(1);
    const sarifText = readFileSync(outSarif, "utf8");
    expect(sarifText).not.toContain(rawSecret);
    const sarif = JSON.parse(sarifText) as {
      version: string;
      runs: Array<{
        tool: { driver: { rules: Array<{ id: string }> } };
        results: Array<{ ruleId: string; partialFingerprints: { primaryLocationLineHash: string } }>;
      }>;
    };
    expect(sarif.version).toBe("2.1.0");
    const ruleIds = sarif.runs[0]!.results.map((r) => r.ruleId);
    expect(ruleIds).toContain("evalvcr/verify-unscrubbed-secret");
    expect(ruleIds).toContain("evalvcr/verify-fingerprint-mismatch");
    expect(sarif.runs[0]!.tool.driver.rules).toHaveLength(2);

    const overwriteRes = spawnSync(
      process.execPath,
      [cliPath, "verify", dirtyPath, "--format", "sarif", "--output", dirtyPath],
      { cwd: repoRoot, encoding: "utf8" }
    );
    expect(overwriteRes.status).toBe(2);
    expect(overwriteRes.stderr).toContain("Refusing to overwrite");
  });

  it("reports an unscrubbed object key once with its parent path", () => {
    const dir = makeTempDir();
    const rawEmail = "owner" + "@example.test";
    const reportPath = join(dir, "dirty-key-report.json");
    writeFileSync(
      reportPath,
      JSON.stringify({
        schemaVersion: "evalvcr.report.v1",
        runId: "run-key",
        createdAt: "2026-12-14T00:00:00.000Z",
        durationMs: 5,
        mode: "strict",
        runtime: { language: "typescript", version: "v22.0.0" },
        threshold: 0.7,
        status: "passed",
        exitCode: 0,
        summary: {
          suitesTotal: 0,
          suitesPassed: 0,
          casesTotal: 0,
          casesPassed: 0,
          casesFailed: 0,
          trialsTotal: 0,
          averageScore: 1,
          passRate: 1,
          totalDurationMs: 0,
          totalTokens: 0,
          totalCostUsd: 0,
          findingsCount: 0,
          findingsBySeverity: { error: 0, warning: 0, info: 0 },
        },
        suites: [],
        findings: [],
        meta: { [rawEmail]: "clean" },
      }),
      "utf8"
    );

    const summary = verifyArtifacts([reportPath], dir);
    expect(summary.ok).toBe(false);
    expect(JSON.stringify(summary)).not.toContain(rawEmail);
    expect(summary.files[0]?.issues).toEqual([
      "meta.[REDACTED:PII] contains unscrubbed secret or PII",
    ]);

    const collisionPath = join(dir, "collision-report.json");
    writeFileSync(
      collisionPath,
      JSON.stringify({
        schemaVersion: "evalvcr.report.v1",
        runId: "run-collision",
        createdAt: "2026-12-14T00:00:00.000Z",
        durationMs: 5,
        mode: "strict",
        runtime: { language: "typescript", version: "v22.0.0" },
        threshold: 0.7,
        status: "passed",
        exitCode: 0,
        summary: {
          suitesTotal: 0,
          suitesPassed: 0,
          casesTotal: 0,
          casesPassed: 0,
          casesFailed: 0,
          trialsTotal: 0,
          averageScore: 1,
          passRate: 1,
          totalDurationMs: 0,
          totalTokens: 0,
          totalCostUsd: 0,
          findingsCount: 0,
          findingsBySeverity: { error: 0, warning: 0, info: 0 },
        },
        suites: [],
        findings: [],
        meta: {
          [rawEmail]: { x: "clean" },
          "[REDACTED:PII]": { x: "different", realLeak: "second@example.test" },
        },
      }),
      "utf8"
    );
    const collisionSummary = verifyArtifacts([collisionPath], dir);
    expect(collisionSummary.ok).toBe(false);
    expect(collisionSummary.files[0]?.issues).toEqual([
      "meta.[REDACTED:PII] contains unscrubbed secret or PII",
      "meta.[REDACTED:PII].realLeak contains unscrubbed secret or PII",
    ]);
  });
});
