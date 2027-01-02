// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/multiwriter-storage.test.ts
// Regression tests for EV-10 (cassette file locking + CAS/merge) and EV-11 (JsonFileStorage locking).

import { spawn, spawnSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  unlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  atomicWriteFile,
  isProcessAlive,
  withFileLock,
} from "../src/file-lock.js";
import {
  CassetteConcurrentWriteError,
  computeCassetteIntegrityDigest,
  JsonFileStorage,
  validateCassetteV1,
  VCREngine,
  verifyArtifactFile,
} from "../src/index.js";
import type { CassetteV1, ConcurrentWritePolicy, ReportV1 } from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const distIndexUrl = pathToFileURL(resolve(here, "../dist/index.js")).href;

function makeReport(runId: string, idx: number): ReportV1 {
  const ts = new Date(Date.UTC(2026, 0, 1, 0, 0, idx)).toISOString();
  return {
    schemaVersion: "evalvcr.report.v1",
    runId,
    createdAt: ts,
    durationMs: 12,
    mode: "strict",
    runtime: { language: "typescript", version: "0.7.0", branch: "main" },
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
      totalDurationMs: 12,
      totalTokens: 10,
      totalCostUsd: 0.001,
      findingsCount: 0,
      findingsBySeverity: { error: 0, warning: 0, info: 0 },
    },
    suites: [],
    findings: [],
  };
}

function assertNoLeftoverTempOrLockFiles(dir: string): void {
  const entries = readdirSync(dir);
  const leftovers = entries.filter(
    (name) => name.endsWith(".lock") || name.includes(".tmp")
  );
  expect(leftovers).toEqual([]);
}

function runNodeChild(
  script: string,
  env: Record<string, string>
): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(process.execPath, ["--input-type=module", "-e", script], {
      env: { ...process.env, ...env },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk: Buffer) => {
      stdout += chunk.toString("utf8");
    });
    child.stderr.on("data", (chunk: Buffer) => {
      stderr += chunk.toString("utf8");
    });
    child.on("error", rejectPromise);
    child.on("close", (code) => {
      resolvePromise({ code, stdout, stderr });
    });
  });
}

function getGuaranteedDeadPid(): number {
  const proc = spawnSync(process.execPath, ["-e", "process.exit(0)"], {
    encoding: "utf8",
  });
  expect(proc.status).toBe(0);
  expect(typeof proc.pid).toBe("number");
  return proc.pid!;
}

describe("Collision-safe multiwriter cassettes & JsonFileStorage (EV-10, EV-11)", () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "evalvcr-multiwriter-"));
  });

  afterEach(() => {
    rmSync(tmpDir, { recursive: true, force: true });
  });

  describe("file-lock & atomicWriteFile primitives", () => {
    it("validates options, detects process liveness, recovers stale dead locks, and never steals live locks", async () => {
      const target = join(tmpDir, "locked.json");
      const lockPath = `${target}.lock`;

      await expect(
        withFileLock(target, () => {}, { timeoutMs: 0 })
      ).rejects.toThrow(RangeError);
      await expect(
        withFileLock(target, () => {}, { staleMs: -1 })
      ).rejects.toThrow(RangeError);
      await expect(
        withFileLock(target, () => {}, { retryDelayMs: 0 })
      ).rejects.toThrow(RangeError);

      expect(isProcessAlive(process.pid)).toBe(true);
      expect(isProcessAlive(0)).toBe(false);
      expect(isProcessAlive(-5)).toBe(false);
      expect(isProcessAlive(1.5)).toBe(false);

      // Dead PID + old mtime -> stale lock is recovered automatically.
      const deadPid = getGuaranteedDeadPid();
      expect(isProcessAlive(deadPid)).toBe(false);
      writeFileSync(
        lockPath,
        JSON.stringify({
          pid: deadPid,
          token: "dead-token",
          createdAt: "2020-01-01T00:00:00.000Z",
        }),
        "utf8"
      );
      const oldDate = new Date(Date.now() - 60_000);
      utimesSync(lockPath, oldDate, oldDate);

      let ran = false;
      await withFileLock(
        target,
        () => {
          ran = true;
        },
        { staleMs: 1_000, timeoutMs: 2_000, retryDelayMs: 10 }
      );
      expect(ran).toBe(true);
      assertNoLeftoverTempOrLockFiles(tmpDir);

      // Live PID + old mtime -> lock must NOT be stolen; times out cleanly.
      writeFileSync(
        lockPath,
        JSON.stringify({
          pid: process.pid,
          token: "live-token",
          createdAt: "2020-01-01T00:00:00.000Z",
        }),
        "utf8"
      );
      utimesSync(lockPath, oldDate, oldDate);
      await expect(
        withFileLock(target, () => {}, {
          staleMs: 50,
          timeoutMs: 120,
          retryDelayMs: 10,
        })
      ).rejects.toThrow(/Timed out/);
      // Clean up manually created live lock.
      unlinkSync(lockPath);
      assertNoLeftoverTempOrLockFiles(tmpDir);

      // Failed atomic write cleans up temp file and leaves target untouched.
      const dirTarget = join(tmpDir, "existing-dir");
      mkdirSync(dirTarget);
      await expect(atomicWriteFile(dirTarget, "content")).rejects.toThrow();
      assertNoLeftoverTempOrLockFiles(tmpDir);
    });
  });

  describe("EV-11: JsonFileStorage cross-process and in-process concurrency (RUN-D04)", () => {
    it.each([2, 8, 32])(
      "preserves all %d concurrent in-process saveRun writes with 0 lost updates and 0 leftover files",
      async (workerCount) => {
        const subDir = join(tmpDir, `inproc-json-${workerCount}`);
        mkdirSync(subDir, { recursive: true });
        const historyPath = join(subDir, "history.json");

        await Promise.all(
          Array.from({ length: workerCount }, async (_, idx) => {
            const storage = new JsonFileStorage(historyPath);
            await storage.saveRun(makeReport(`run-${idx}`, idx));
          })
        );

        const verifier = new JsonFileStorage(historyPath);
        const runs = await verifier.listRuns({ limit: 500 });
        expect(runs).toHaveLength(workerCount);
        for (let i = 0; i < workerCount; i += 1) {
          const found = await verifier.getRun(`run-${i}`);
          expect(found?.runId).toBe(`run-${i}`);
        }
        assertNoLeftoverTempOrLockFiles(subDir);
      }
    );

    it("preserves all 8 concurrent real spawned Node processes writing to JsonFileStorage", async () => {
      const subDir = join(tmpDir, "proc-json-8");
      mkdirSync(subDir, { recursive: true });
      const historyPath = join(subDir, "history.json");

      const workerScript = `
        import { JsonFileStorage } from ${JSON.stringify(distIndexUrl)};
        const idx = Number(process.env.WORKER_IDX);
        const storage = new JsonFileStorage(process.env.HISTORY_PATH);
        await storage.saveRun({
          schemaVersion: "evalvcr.report.v1",
          runId: "proc-run-" + idx,
          createdAt: new Date(Date.UTC(2026, 0, 1, 0, 0, idx)).toISOString(),
          durationMs: 5,
          mode: "strict",
          runtime: { language: "typescript", version: "0.7.0", branch: "main" },
          threshold: 0.7,
          status: "passed",
          exitCode: 0,
          summary: {
            suitesTotal: 1, suitesPassed: 1, casesTotal: 1, casesPassed: 1, casesFailed: 0,
            trialsTotal: 1, averageScore: 1, passRate: 1, totalDurationMs: 5,
            totalTokens: 1, totalCostUsd: 0, findingsCount: 0,
            findingsBySeverity: { error: 0, warning: 0, info: 0 }
          },
          suites: [],
          findings: []
        });
      `;

      const results = await Promise.all(
        Array.from({ length: 8 }, (_, idx) =>
          runNodeChild(workerScript, {
            WORKER_IDX: String(idx),
            HISTORY_PATH: historyPath,
          })
        )
      );

      for (const res of results) {
        expect(res.code, res.stderr).toBe(0);
      }

      const verifier = new JsonFileStorage(historyPath);
      const runs = await verifier.listRuns({ limit: 500 });
      expect(runs).toHaveLength(8);
      for (let i = 0; i < 8; i += 1) {
        expect((await verifier.getRun(`proc-run-${i}`))?.runId).toBe(
          `proc-run-${i}`
        );
      }
      assertNoLeftoverTempOrLockFiles(subDir);
    }, 30_000);
  });

  describe("EV-10: VCREngine CAS, merge, overwrite, and atomic failure safety (RUN-D04, RUN-D05)", () => {
    it("defaults onConcurrentWrite to error, throws CassetteConcurrentWriteError, and keeps disk cassette intact", async () => {
      const subDir = join(tmpDir, "cas-error");
      mkdirSync(subDir, { recursive: true });
      const cassettePath = join(subDir, "shared.evalvcr.json");

      // Invalid onConcurrentWrite throws RangeError.
      expect(
        () =>
          new VCREngine({
            name: "invalid-policy",
            cassettePath,
            mode: "record",
            onConcurrentWrite: "drop" as unknown as ConcurrentWritePolicy,
          })
      ).toThrow(RangeError);

      const w1 = new VCREngine({
        name: "shared",
        cassettePath,
        mode: "record",
      });
      const w2 = new VCREngine({
        name: "shared",
        cassettePath,
        mode: "record",
      });

      await w1.interact({
        kind: "http.fetch",
        provider: "api",
        request: { method: "GET", target: "https://api.example.test/from-w1" },
        execute: () => ({ response: { status: 200, body: { writer: 1 } } }),
      });
      await w2.interact({
        kind: "http.fetch",
        provider: "api",
        request: { method: "GET", target: "https://api.example.test/from-w2" },
        execute: () => ({ response: { status: 200, body: { writer: 2 } } }),
      });

      await w1.save();
      const bytesAfterW1 = readFileSync(cassettePath, "utf8");

      let caught: unknown;
      try {
        await w2.save();
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(CassetteConcurrentWriteError);
      expect((caught as CassetteConcurrentWriteError).cassetteName).toBe(
        "shared"
      );
      expect((caught as CassetteConcurrentWriteError).cassettePath).toBe(
        cassettePath
      );

      // Existing cassette on disk is untouched and passes strict integrity verification.
      expect(readFileSync(cassettePath, "utf8")).toBe(bytesAfterW1);
      expect(verifyArtifactFile(cassettePath, subDir).ok).toBe(true);
      const strictReload = new VCREngine({
        name: "shared",
        cassettePath,
        mode: "strict",
        verifyIntegrity: "strict",
      });
      expect(strictReload.getStats().recordedCount).toBe(1);
      assertNoLeftoverTempOrLockFiles(subDir);
    });

    it.each([2, 8, 32])(
      "merges %d concurrent in-process VCREngine writers cleanly with monotonic seq and valid integrity",
      async (workerCount) => {
        const subDir = join(tmpDir, `inproc-merge-${workerCount}`);
        mkdirSync(subDir, { recursive: true });
        const cassettePath = join(subDir, "merged.evalvcr.json");

        await Promise.all(
          Array.from({ length: workerCount }, async (_, idx) => {
            const vcr = new VCREngine({
              name: "merged",
              cassettePath,
              mode: "record",
              onConcurrentWrite: "merge",
              semanticHeaderAllowlist:
                idx % 2 === 0 ? ["accept-language"] : ["x-tenant-mode"],
            });
            await vcr.interact({
              kind: "http.fetch",
              provider: "api",
              request: {
                method: "POST",
                target: `https://api.example.test/worker/${idx}`,
                headers:
                  idx % 2 === 0
                    ? { "accept-language": "en-US" }
                    : { "x-tenant-mode": "pro" },
                body: { worker: idx, contact: `u${idx}@example.com` },
              },
              execute: () => ({
                response: { status: 200, body: { ack: idx } },
              }),
            });
            await vcr.save();
          })
        );

        const raw = readFileSync(cassettePath, "utf8");
        expect(raw).not.toContain("@example.com");
        const parsed = JSON.parse(raw) as CassetteV1;
        expect(validateCassetteV1(parsed).valid).toBe(true);
        expect(parsed.interactions).toHaveLength(workerCount);
        expect(parsed.interactions.map((ix) => ix.seq)).toEqual(
          Array.from({ length: workerCount }, (_, i) => i)
        );
        const targets = new Set(
          parsed.interactions.map((ix) => ix.request.target)
        );
        expect(targets.size).toBe(workerCount);
        expect(parsed.matching?.semanticHeaderAllowlist).toEqual([
          "accept-language",
          "x-tenant-mode",
        ]);
        expect(parsed.integrity?.digest).toBe(
          computeCassetteIntegrityDigest(parsed)
        );

        const strictReload = new VCREngine({
          name: "merged",
          cassettePath,
          mode: "replay",
          verifyIntegrity: "strict",
        });
        expect(strictReload.getStats().recordedCount).toBe(workerCount);
        assertNoLeftoverTempOrLockFiles(subDir);
      }
    );

    it("merges 8 concurrent real spawned Node processes writing to one cassette with 0 lost updates", async () => {
      const subDir = join(tmpDir, "proc-merge-8");
      mkdirSync(subDir, { recursive: true });
      const cassettePath = join(subDir, "proc-merged.evalvcr.json");

      const workerScript = `
        import { VCREngine } from ${JSON.stringify(distIndexUrl)};
        const idx = Number(process.env.WORKER_IDX);
        const vcr = new VCREngine({
          name: "proc-merged",
          cassettePath: process.env.CASSETTE_PATH,
          mode: "record",
          onConcurrentWrite: "merge",
        });
        await vcr.interact({
          kind: "http.fetch",
          provider: "api",
          request: { method: "GET", target: "https://api.example.test/proc/" + idx },
          execute: () => ({ response: { status: 200, body: { worker: idx } } }),
        });
        await vcr.save();
      `;

      const results = await Promise.all(
        Array.from({ length: 8 }, (_, idx) =>
          runNodeChild(workerScript, {
            WORKER_IDX: String(idx),
            CASSETTE_PATH: cassettePath,
          })
        )
      );

      for (const res of results) {
        expect(res.code, res.stderr).toBe(0);
      }

      const parsed = JSON.parse(
        readFileSync(cassettePath, "utf8")
      ) as CassetteV1;
      expect(validateCassetteV1(parsed).valid).toBe(true);
      expect(parsed.interactions).toHaveLength(8);
      expect(parsed.interactions.map((ix) => ix.seq)).toEqual([
        0, 1, 2, 3, 4, 5, 6, 7,
      ]);
      expect(
        new Set(parsed.interactions.map((ix) => ix.request.target)).size
      ).toBe(8);
      expect(verifyArtifactFile(cassettePath, subDir).ok).toBe(true);
      assertNoLeftoverTempOrLockFiles(subDir);
    }, 30_000);

    it("serializes onConcurrentWrite: overwrite cleanly under lock", async () => {
      const subDir = join(tmpDir, "overwrite-test");
      mkdirSync(subDir, { recursive: true });
      const cassettePath = join(subDir, "overwrite.evalvcr.json");

      const w1 = new VCREngine({
        name: "overwrite",
        cassettePath,
        mode: "record",
        onConcurrentWrite: "overwrite",
      });
      const w2 = new VCREngine({
        name: "overwrite",
        cassettePath,
        mode: "record",
        onConcurrentWrite: "overwrite",
      });
      await w1.interact({
        kind: "http.fetch",
        provider: "api",
        request: { method: "GET", target: "https://api.example.test/one" },
        execute: () => ({ response: { status: 200, body: { v: 1 } } }),
      });
      await w2.interact({
        kind: "http.fetch",
        provider: "api",
        request: { method: "GET", target: "https://api.example.test/two" },
        execute: () => ({ response: { status: 200, body: { v: 2 } } }),
      });

      await Promise.all([w1.save(), w2.save()]);

      const parsed = JSON.parse(
        readFileSync(cassettePath, "utf8")
      ) as CassetteV1;
      expect(validateCassetteV1(parsed).valid).toBe(true);
      expect(parsed.interactions).toHaveLength(1);
      expect(verifyArtifactFile(cassettePath, subDir).ok).toBe(true);
      assertNoLeftoverTempOrLockFiles(subDir);
    });
  });
});
