// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/storage-comprehensive.test.ts
// language: TypeScript | runtime: Vitest | comprehensive storage tests (Node 20/22/24 safe)

import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  createLocalStorage,
  JsonFileStorage,
  SqliteStorage,
} from "../src/storage/index.js";
import type { ReportV1 } from "../src/types.js";

const [nodeMajor, nodeMinor] = process.versions.node.split(".").map(Number);
const hasNodeSqlite =
  nodeMajor > 22 || (nodeMajor === 22 && nodeMinor >= 5);

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-storage-comp-"));
  tempDirs.push(dir);
  return dir;
}

function makeReport(
  runId: string,
  opts: {
    branch?: string;
    gitSha?: string;
    createdAt?: string;
    averageScore?: number;
    status?: ReportV1["status"];
  } = {}
): ReportV1 {
  const status = opts.status ?? "passed";
  return {
    schemaVersion: "evalvcr.report.v1",
    runId,
    createdAt: opts.createdAt ?? new Date().toISOString(),
    durationMs: 14.5,
    mode: "replay",
    runtime: {
      language: "typescript",
      version: process.version,
      ...(opts.branch !== undefined ? { branch: opts.branch } : {}),
      ...(opts.gitSha !== undefined ? { gitSha: opts.gitSha } : {}),
    },
    threshold: 0.7,
    status,
    exitCode: status === "passed" ? 0 : 1,
    summary: {
      suitesTotal: 1,
      suitesPassed: status === "passed" ? 1 : 0,
      casesTotal: 2,
      casesPassed: status === "passed" ? 2 : 1,
      casesFailed: status === "passed" ? 0 : 1,
      trialsTotal: 2,
      averageScore: opts.averageScore ?? 0.92,
      passRate: status === "passed" ? 1 : 0.5,
      totalDurationMs: 14.5,
      totalTokens: 80,
      totalCostUsd: 0.001,
      findingsCount: 0,
      findingsBySeverity: { error: 0, warning: 0, info: 0 },
    },
    suites: [],
    findings: [],
  };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe("JsonFileStorage comprehensive behavior", () => {
  it("lazily initializes on saveRun, getRun, and listRuns without explicit init()", async () => {
    const dir1 = makeTempDir();
    const s1 = new JsonFileStorage(join(dir1, "nested-save"));
    await s1.saveRun(makeReport("lazy-save"));
    expect((await s1.getRun("lazy-save"))?.runId).toBe("lazy-save");
    await s1.close();

    const dir2 = makeTempDir();
    const s2 = new JsonFileStorage(join(dir2, "nested-get"));
    expect(await s2.getRun("missing")).toBeNull();
    await s2.close();

    const dir3 = makeTempDir();
    const s3 = new JsonFileStorage(join(dir3, "nested-list"));
    expect(await s3.listRuns()).toEqual([]);
    await s3.close();
  });

  it("loads existing valid and malformed-shape files, detects corrupt JSON, and handles external truncation", async () => {
    const dir = makeTempDir();

    // Valid pre-existing file loaded on init()
    const validFile = join(dir, "preexisting.json");
    writeFileSync(
      validFile,
      JSON.stringify({
        version: 1,
        runs: [
          makeReport("pre-1", { createdAt: "2026-12-01T00:00:00.000Z" }),
          makeReport("pre-2", {
            branch: "feat/a",
            gitSha: "deadbeef",
            createdAt: "2026-12-02T00:00:00.000Z",
          }),
        ],
      }),
      "utf8"
    );
    const store = new JsonFileStorage(validFile);
    await store.init();

    const listed = await store.listRuns();
    expect(listed.map((r) => r.runId)).toEqual(["pre-2", "pre-1"]);
    // pre-1 has no branch/gitSha; pre-2 has both
    expect(listed[0]?.branch).toBe("feat/a");
    expect(listed[0]?.gitSha).toBe("deadbeef");
    expect("branch" in listed[1]!).toBe(false);
    expect("gitSha" in listed[1]!).toBe(false);

    // Limit clamping: limit 0 -> 1, unmatched branch -> []
    expect(await store.listRuns({ limit: 0 })).toHaveLength(1);
    expect(await store.listRuns({ branch: "nonexistent" })).toEqual([]);

    // External overwrite to non-array runs resets runs to []
    writeFileSync(validFile, JSON.stringify({ version: 1, runs: "bad" }), "utf8");
    expect(await store.listRuns()).toEqual([]);

    // External truncation to empty string resets runs to []
    await store.saveRun(makeReport("before-trunc"));
    expect(await store.listRuns()).toHaveLength(1);
    writeFileSync(validFile, "", "utf8");
    expect(await store.listRuns()).toEqual([]);
    await store.close();

    // Pre-existing file with non-array runs on fresh init()
    const nonArrayFile = join(dir, "non-array.json");
    writeFileSync(nonArrayFile, JSON.stringify({ version: 1 }), "utf8");
    const nonArrayStore = new JsonFileStorage(nonArrayFile);
    await nonArrayStore.init();
    expect(await nonArrayStore.listRuns()).toEqual([]);
    await nonArrayStore.close();

    // Corrupt JSON throws on init()
    const corruptFile = join(dir, "corrupt.json");
    writeFileSync(corruptFile, "{not valid json", "utf8");
    const corruptStore = new JsonFileStorage(corruptFile);
    await expect(corruptStore.init()).rejects.toThrow();
  });

  it("enforces the 500-run history retention cap on disk", async () => {
    const dir = makeTempDir();
    const filePath = join(dir, "capped.json");
    const existingRuns = Array.from({ length: 500 }, (_, i) =>
      makeReport(`seed-${i}`, {
        createdAt: `2026-12-01T00:00:${String(i % 60).padStart(2, "0")}.000Z`,
      })
    );
    writeFileSync(filePath, JSON.stringify({ version: 1, runs: existingRuns }), "utf8");

    const store = new JsonFileStorage(filePath);
    await store.saveRun(
      makeReport("newest-501", { createdAt: "2026-12-31T23:59:59.000Z" })
    );

    const onDisk = JSON.parse(readFileSync(filePath, "utf8")) as {
      runs: ReportV1[];
    };
    expect(onDisk.runs).toHaveLength(500);
    expect(onDisk.runs[0]?.runId).toBe("newest-501");
    expect(onDisk.runs.some((r) => r.runId === "seed-499")).toBe(false);
    await store.close();
  });

  it("cleans up temp file and rethrows when atomic persist fails", async () => {
    const dir = makeTempDir();
    // Filename long enough that appending .<pid>.<ts>.<hex>.tmp exceeds OS 255-char path component limit
    const overlongPath = join(dir, `${"a".repeat(250)}.json`);
    const store = new JsonFileStorage(overlongPath);
    await expect(store.saveRun(makeReport("will-fail"))).rejects.toThrow();
    await store.close();
  });
});

describe("SqliteStorage & createLocalStorage comprehensive behavior", () => {
  it("normalizes dbPath, rejects operations before init(), and allows idempotent close()", async () => {
    const dir = makeTempDir();
    const dirStore = new SqliteStorage(dir);
    expect(dirStore.dbPath).toBe(join(dir, "evalvcr.db"));

    const explicitStore = new SqliteStorage(join(dir, "custom.db"));
    expect(explicitStore.dbPath).toBe(join(dir, "custom.db"));

    await expect(explicitStore.saveRun(makeReport("x"))).rejects.toThrow("not initialized");
    await expect(explicitStore.getRun("x")).rejects.toThrow("not initialized");
    await expect(explicitStore.listRuns()).rejects.toThrow("not initialized");

    // Closing before init is a no-op
    await expect(explicitStore.close()).resolves.toBeUndefined();
  });

  it("filters SQLite experimental warnings during init() while forwarding unrelated warnings", async () => {
    const dir = makeTempDir();
    const dbPath = join(dir, "warn-filter.db");
    const store = new SqliteStorage(dbPath);

    const originalEmit = process.emitWarning;
    const forwarded: Array<[unknown, unknown[]]> = [];
    const mockEmit = vi.fn((warning: unknown, ...args: unknown[]) => {
      forwarded.push([warning, args]);
    });
    process.emitWarning = mockEmit as unknown as typeof process.emitWarning;

    let initPromise: Promise<void> | undefined;
    try {
      initPromise = store.init();

      // While awaiting dynamic import("node:sqlite"), the patched emitWarning filter is active
      process.emitWarning("SQLite is an experimental feature");
      process.emitWarning(new Error("SQLite API notice"), "ExperimentalWarning");
      process.emitWarning("Unrelated warning", "DeprecationWarning");
      process.emitWarning(42 as unknown as string, 99 as unknown as string);

      if (hasNodeSqlite) {
        await initPromise;
      } else {
        await expect(initPromise).rejects.toThrow();
      }
    } finally {
      process.emitWarning = originalEmit;
      await store.close();
    }

    expect(forwarded).toHaveLength(2);
    expect(forwarded[0]?.[0]).toBe("Unrelated warning");
    expect(forwarded[1]?.[0]).toBe(42);
  });

  it("persists across re-open, handles optional branch/gitSha, and cleans up on corrupt DB (Node >= 22.5)", async () => {
    if (!hasNodeSqlite) {
      return;
    }

    const dir = makeTempDir();
    const dbPath = join(dir, "persist.db");

    const writer = new SqliteStorage(dbPath);
    await writer.init();
    await writer.saveRun(
      makeReport("sq-plain", {
        createdAt: "2026-12-01T00:00:00.000Z",
        averageScore: 0.75,
      })
    );
    await writer.saveRun(
      makeReport("sq-branch", {
        branch: "release/v1",
        gitSha: "1234abcd",
        createdAt: "2026-12-02T00:00:00.000Z",
        averageScore: 0.98,
        status: "failed",
      })
    );
    await writer.close();
    await writer.close(); // idempotent second close

    // Re-open with a brand-new SqliteStorage instance
    const reader = new SqliteStorage(dbPath);
    await reader.init();
    const loadedPlain = await reader.getRun("sq-plain");
    expect(loadedPlain?.summary.averageScore).toBe(0.75);
    expect(loadedPlain?.runtime.branch).toBeUndefined();

    const all = await reader.listRuns();
    expect(all.map((r) => r.runId)).toEqual(["sq-branch", "sq-plain"]);
    expect(all[0]?.branch).toBe("release/v1");
    expect(all[0]?.gitSha).toBe("1234abcd");
    expect("branch" in all[1]!).toBe(false);
    expect("gitSha" in all[1]!).toBe(false);

    expect(await reader.listRuns({ limit: 0 })).toHaveLength(1);
    expect(await reader.listRuns({ branch: "missing-branch" })).toEqual([]);
    await reader.close();

    // Corrupt non-SQLite file opens DB handle and fails on PRAGMA/exec -> catch closes handle cleanly
    const corruptDbPath = join(dir, "corrupt.db");
    writeFileSync(corruptDbPath, "NOT A VALID SQLITE FILE HEADER\0\0\0", "utf8");
    const corruptStore = new SqliteStorage(corruptDbPath);
    await expect(corruptStore.init()).rejects.toThrow();
    await expect(corruptStore.getRun("any")).rejects.toThrow("not initialized");

    // Directory masquerading as .db fails when opening DatabaseSync (this.db stays null)
    const dirAsDb = join(dir, "folder.db");
    mkdirSync(dirAsDb);
    const badPathStore = new SqliteStorage(dirAsDb);
    await expect(badPathStore.init()).rejects.toThrow();
  });

  it("createLocalStorage falls back transparently to JsonFileStorage when SQLite init fails", async () => {
    const dir = makeTempDir();
    // Place corrupt bytes at evalvcr.db so SqliteStorage.init() fails and createLocalStorage falls back to JsonFileStorage
    writeFileSync(join(dir, "evalvcr.db"), "CORRUPT_NON_SQLITE_BYTES", "utf8");

    const storage = await createLocalStorage(dir);
    expect(storage).toBeInstanceOf(JsonFileStorage);
    await storage.saveRun(makeReport("fallback-run", { branch: "main" }));
    expect((await storage.getRun("fallback-run"))?.runId).toBe("fallback-run");
    expect(await storage.listRuns({ branch: "main" })).toHaveLength(1);
    await storage.close();
  });
});
