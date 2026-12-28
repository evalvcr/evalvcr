// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/doctor.test.ts

import { spawnSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { runCli } from "../src/cli.js";
import {
  doctorCassette,
  doctorCassettes,
  doctorFile,
  doctorSummaryToSarif,
  formatDoctorPretty,
} from "../src/doctor.js";
import { computeFingerprint } from "../src/schemas.js";
import type { CassetteInteractionRequestV1, CassetteV1 } from "../src/types.js";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "../../..");
const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-doctor-test-"));
  tempDirs.push(dir);
  return dir;
}

function makeCleanCassette(
  requestOverrides: Partial<CassetteInteractionRequestV1> = {},
  cassetteOverrides: Partial<CassetteV1> = {}
): CassetteV1 {
  const request: CassetteInteractionRequestV1 = {
    method: "POST",
    target: "https://api.example.test/v1/chat",
    headers: {
      "content-type": "application/json",
      authorization: "[REDACTED:SECRET]",
      "x-request-id": "11111111-2222-4333-8444-555555555555",
    },
    body: { prompt: "hello" },
    ...requestOverrides,
  };
  const fp = computeFingerprint("http.fetch", "api.example.test", request);
  return {
    schemaVersion: "evalvcr.cassette.v1",
    id: "cas-doctor-1",
    name: "doctor-test",
    createdAt: "2026-12-01T00:00:00.000Z",
    updatedAt: "2026-12-01T00:00:00.000Z",
    runtime: { language: "typescript", sdkVersion: "0.6.0" },
    scrubbing: { enabled: true, redactedCount: 0, rulesApplied: [] },
    interactions: [
      {
        seq: 0,
        kind: "http.fetch",
        provider: "api.example.test",
        fingerprint: fp,
        timestamp: "2026-12-01T00:00:00.000Z",
        durationMs: 1,
        request,
        response: { status: 200, body: { ok: true } },
      },
    ],
    ...cassetteOverrides,
  };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("evalvcr doctor", () => {
  it("passes cleanly on valid cassettes and ignores excluded fields and placeholders", () => {
    const clean = makeCleanCassette({
      target: "https://api.example.test/v1/items/<uuid>",
      body: {
        id: "<uuid>",
        created: "<unix-s>",
        tsMs: "<unix-ms>",
        sentAt: "<iso8601>",
        note: "<volatile>",
        prompt: "plain text",
      },
      mcp: {
        jsonrpc: "2.0",
        id: "11111111-2222-4333-8444-555555555555",
        method: "tools/call",
        params: { name: "search", arguments: { query: "evalvcr" } },
        transport: "stdio",
      },
    });
    const summary = doctorCassette(clean, "clean.evalvcr.json");
    expect(summary.schemaVersion).toBe("evalvcr.doctor.v1");
    expect(summary.ok).toBe(true);
    expect(summary.counts).toEqual({ error: 0, warning: 0, info: 0 });
    expect(summary.findings).toEqual([]);
  });

  it("detects schema-invalid, unscrubbed secrets, disabled scrubbing, and fingerprint/integrity mismatches", () => {
    const dir = makeTempDir();
    const broken = join(dir, "broken.evalvcr.json");
    writeFileSync(broken, "{not-json", "utf8");
    const brokenSummary = doctorFile(broken, { cwd: dir });
    expect(brokenSummary.ok).toBe(false);
    expect(brokenSummary.findings[0]?.ruleId).toBe("evalvcr/doctor-schema-invalid");

    const rawSecret = "sk-proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2";
    const dirty = makeCleanCassette(
      { body: { token: rawSecret } },
      { scrubbing: { enabled: false, redactedCount: 0, rulesApplied: [] } }
    );
    dirty.interactions[0]!.fingerprint = "0".repeat(64);
    (dirty as unknown as Record<string, unknown>).integrity = {
      algorithm: "sha256",
      digest: "f".repeat(64),
    };
    const dirtySummary = doctorCassette(dirty, "dirty.evalvcr.json");
    expect(dirtySummary.ok).toBe(false);
    const rules = dirtySummary.findings.map((f) => f.ruleId);
    expect(rules).toContain("evalvcr/doctor-unscrubbed-secret");
    expect(rules).toContain("evalvcr/doctor-fingerprint-mismatch");
    expect(JSON.stringify(dirtySummary)).not.toContain(rawSecret);
    expect(formatDoctorPretty(dirtySummary)).not.toContain(rawSecret);
    expect(JSON.stringify(doctorSummaryToSarif(dirtySummary))).not.toContain(rawSecret);
  });

  it("detects volatile keys, UUIDs, ISO-8601 timestamps, inline matches, and Unix timestamps", () => {
    const rawUuid = "11111111-2222-4333-8444-555555555555";
    const rawIso = "2026-12-14T10:20:30.123Z";
    const cas = makeCleanCassette({
      target: `https://api.example.test/v1/runs/${rawUuid}`,
      body: {
        request_id: "req-abc",
        sessionUuid: rawUuid,
        sentAt: rawIso,
        inlineMsg: `run=${rawUuid} at ${rawIso}`,
        unixSec: 1797243330,
        unixMs: 1797243330123,
      },
      mcp: {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { timestamp: 1797243330 },
        transport: "stdio",
      },
    });
    const summary = doctorCassette(cas, "volatile.evalvcr.json", { failOn: "warning" });
    expect(summary.ok).toBe(false);
    expect(summary.counts.warning).toBe(9);
    const serialized = JSON.stringify(summary);
    expect(serialized).not.toContain(rawUuid);
    expect(serialized).not.toContain(rawIso);
    expect(serialized).not.toContain("req-abc");
    const suggestions = summary.findings.map((f) => f.suggestedNormalizer);
    expect(suggestions).toContain("volatileFieldsPreset()");
    expect(suggestions).toContain('uuidNormalizer({ paths: ["body.sessionUuid"] })');
    expect(suggestions).toContain('iso8601Normalizer({ paths: ["body.sentAt"] })');
    expect(suggestions).toContain('uuidNormalizer({ paths: ["target"], inline: true })');
    expect(suggestions).toContain('unixTimestampNormalizer({ paths: ["body.unixSec"], unit: "seconds" })');
    expect(suggestions).toContain('unixTimestampNormalizer({ paths: ["body.unixMs"], unit: "milliseconds" })');
  });

  it("detects oversized cassettes, duplicate fingerprints, non-monotonic seq, and stale cassettes", () => {
    const req = { method: "POST", target: "https://api.example.test/v1/chat", body: { prompt: "hi" } };
    const fp = computeFingerprint("http.fetch", "api.example.test", req);
    const cas: CassetteV1 = {
      schemaVersion: "evalvcr.cassette.v1",
      id: "cas-doctor-2",
      name: "hygiene",
      createdAt: "2026-12-01T00:00:00.000Z",
      updatedAt: "2026-12-01T00:00:00.000Z",
      runtime: { language: "typescript", sdkVersion: "0.6.0" },
      scrubbing: { enabled: true, redactedCount: 0, rulesApplied: [] },
      interactions: [
        {
          seq: 2,
          kind: "http.fetch",
          provider: "api.example.test",
          fingerprint: fp,
          timestamp: "2026-12-01T00:00:00.000Z",
          durationMs: 1,
          request: req,
          response: { status: 200 },
        },
        {
          seq: 1,
          kind: "http.fetch",
          provider: "api.example.test",
          fingerprint: fp,
          timestamp: "2026-12-01T00:00:01.000Z",
          durationMs: 1,
          request: req,
          response: { status: 200 },
        },
      ],
    };

    const exactBoundary = doctorCassette(cas, "hygiene.evalvcr.json", {
      maxAgeDays: 10,
      now: "2026-12-11T00:00:00.000Z",
    });
    expect(exactBoundary.findings.some((f) => f.ruleId === "evalvcr/doctor-stale-cassette")).toBe(false);

    const summary = doctorCassette(cas, "hygiene.evalvcr.json", {
      failOn: "warning",
      maxBytes: 100,
      maxInteractions: 1,
      maxAgeDays: 10,
      now: "2026-12-12T00:00:00.000Z",
    });
    expect(summary.ok).toBe(false);
    const rules = summary.findings.map((f) => f.ruleId);
    expect(rules).toContain("evalvcr/doctor-seq-non-monotonic");
    expect(rules).toContain("evalvcr/doctor-duplicate-fingerprint");
    expect(rules).toContain("evalvcr/doctor-oversized-cassette");
    expect(rules).toContain("evalvcr/doctor-stale-cassette");

    const offSummary = doctorCassette(cas, "hygiene.evalvcr.json", {
      failOn: "off",
      maxBytes: 100,
    });
    expect(offSummary.ok).toBe(true);

    const leapSummary = doctorCassette(
      { ...cas, updatedAt: "2026-12-01T00:00:60Z" },
      "leap.evalvcr.json",
      {
        maxAgeDays: 10,
        now: "2026-12-12T00:00:00.000Z",
      }
    );
    expect(
      leapSummary.findings.some(
        (f) =>
          f.ruleId === "evalvcr/doctor-stale-cassette" &&
          f.message.includes("not a valid ISO-8601 timestamp")
      )
    ).toBe(true);
  });

  it("caps walk depth at 64, guards circular references, and skips symlinks", () => {
    let deep: Record<string, unknown> = {
      sessionUuid: "11111111-2222-4333-8444-555555555555",
    };
    for (let i = 0; i < 70; i += 1) {
      deep = { nested: deep };
    }
    const circular: Record<string, unknown> = { ok: true };
    circular.self = circular;
    const cas = makeCleanCassette({ body: { deep, circular } });
    const summary = doctorCassette(cas, "depth.evalvcr.json");
    expect(summary.counts.warning).toBe(0);

    const dir = makeTempDir();
    const realDir = join(dir, "real");
    mkdirSync(realDir, { recursive: true });
    const targetFile = join(realDir, "clean.evalvcr.json");
    writeFileSync(targetFile, JSON.stringify(makeCleanCassette(), null, 2), "utf8");
    const linkFile = join(realDir, "alias.evalvcr.json");
    try {
      symlinkSync(targetFile, linkFile);
      const dirSummary = doctorCassettes([realDir], { cwd: dir });
      expect(dirSummary.checked).toBe(1);
    } catch {
      // Symlink creation may require elevated privileges on some Windows setups.
    }
  });

  it("runs evalvcr doctor examples/ cleanly and validates CLI flags, SARIF output, and .pre-commit-hooks.yaml", async () => {
    const examplesSummary = doctorCassettes([join(repoRoot, "examples")], {
      cwd: repoRoot,
    });
    expect(examplesSummary.ok).toBe(true);
    expect(examplesSummary.counts.error).toBe(0);
    expect(examplesSummary.checked).toBeGreaterThanOrEqual(16);

    const hooksYaml = readFileSync(join(repoRoot, ".pre-commit-hooks.yaml"), "utf8");
    expect(hooksYaml).toContain("- id: evalvcr-verify");
    expect(hooksYaml).toContain("- id: evalvcr-doctor");
    expect(hooksYaml).toContain("language: python");
    expect(hooksYaml).toContain("\\.evalvcr\\.json$");

    const dir = makeTempDir();
    const casPath = join(dir, "warn.evalvcr.json");
    writeFileSync(
      casPath,
      JSON.stringify(
        makeCleanCassette({
          body: { request_id: "req-123" },
        }),
        null,
        2
      ),
      "utf8"
    );

    const sarifOut = join(dir, "doctor.sarif");
    const cliEntry = join(repoRoot, "packages/core/dist/cli.js");
    const sarifRes = spawnSync(
      process.execPath,
      [cliEntry, "doctor", casPath, "--format", "sarif", "--fail-on", "warning", "--output", sarifOut],
      { cwd: repoRoot, encoding: "utf8" }
    );
    expect(sarifRes.status).toBe(1);
    const sarif = JSON.parse(readFileSync(sarifOut, "utf8")) as {
      version: string;
      runs: Array<{ results: Array<{ ruleId: string; level: string }> }>;
    };
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0]?.results[0]?.ruleId).toBe("evalvcr/doctor-volatile-field");
    expect(sarif.runs[0]?.results[0]?.level).toBe("warning");

    expect(await runCli(["doctor", casPath, "--output", casPath])).toBe(2);
    for (const bad of ["0", "-1", "1.5", "abc", "Infinity", ""]) {
      expect(await runCli(["doctor", casPath, "--max-bytes", bad])).toBe(2);
      expect(await runCli(["doctor", casPath, "--max-interactions", bad])).toBe(2);
      expect(await runCli(["doctor", casPath, "--max-age-days", bad])).toBe(2);
    }
  });
});
