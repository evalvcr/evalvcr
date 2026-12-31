// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/storage.test.ts
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  createLocalStorage,
  JsonFileStorage,
  SqliteStorage,
} from "../src/storage/index.js";
import type { ReportV1 } from "../src/types.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-storage-test-"));
  tempDirs.push(dir);
  return dir;
}

function makeSampleReport(runId: string, branch?: string): ReportV1 {
  return {
    schemaVersion: "evalvcr.report.v1",
    runId,
    createdAt: new Date().toISOString(),
    durationMs: 12.5,
    mode: "replay",
    runtime: {
      language: "typescript",
      version: process.version,
      ...(branch ? { branch } : {}),
    },
    threshold: 0.7,
    status: "passed",
    exitCode: 0,
    summary: {
      suitesTotal: 1,
      suitesPassed: 1,
      casesTotal: 2,
      casesPassed: 2,
      casesFailed: 0,
      trialsTotal: 2,
      averageScore: 0.95,
      passRate: 1,
      totalDurationMs: 12.5,
      totalTokens: 100,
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
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("storage", () => {
  it("persists, retrieves, and filters runs in JsonFileStorage", async () => {
    const dir = makeTempDir();
    const store = new JsonFileStorage(dir);
    await store.init();
    await store.saveRun(makeSampleReport("run-1", "main"));
    await store.saveRun(makeSampleReport("run-2", "feat/vcr"));

    const loaded = await store.getRun("run-2");
    expect(loaded?.runId).toBe("run-2");
    expect(await store.getRun("missing")).toBeNull();

    const mainRuns = await store.listRuns({ branch: "main" });
    expect(mainRuns).toHaveLength(1);
    expect(mainRuns[0].runId).toBe("run-1");

    const allRuns = await store.listRuns({ limit: 1 });
    expect(allRuns).toHaveLength(1);
    await store.close();
  });

  it("persists and queries runs via SqliteStorage on Node >= 22.5 and createLocalStorage", async () => {
    const dir = makeTempDir();
    const local = await createLocalStorage(dir);
    await local.saveRun(makeSampleReport("run-local-1", "main"));
    const fetched = await local.getRun("run-local-1");
    expect(fetched?.summary.averageScore).toBe(0.95);
    const listed = await local.listRuns();
    expect(listed.map((r) => r.runId)).toContain("run-local-1");
    await local.close();

    // Direct SqliteStorage test when node:sqlite is supported in current Node
    const majorMinor = process.versions.node.split(".").map(Number);
    const hasNodeSqlite =
      majorMinor[0] > 22 || (majorMinor[0] === 22 && majorMinor[1] >= 5);
    if (hasNodeSqlite) {
      const sqliteDir = makeTempDir();
      const sqlite = new SqliteStorage(sqliteDir);
      await sqlite.init();
      await sqlite.saveRun(makeSampleReport("sq-1", "main"));
      await sqlite.saveRun(makeSampleReport("sq-2", "pr-42"));
      expect((await sqlite.getRun("sq-2"))?.runtime.branch).toBe("pr-42");
      expect(await sqlite.listRuns({ branch: "pr-42" })).toHaveLength(1);
      await sqlite.close();
    }
  });
});
