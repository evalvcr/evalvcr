// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/storage-neon/test/neon-branch-boundary.test.ts
// language: TypeScript | runtime: Vitest | EV-25 scopeToBranch convenience-filter boundary & scrubbing tests

import { describe, expect, it } from "vitest";
import type { ReportV1 } from "evalvcr/types";
import { NeonStorageAdapter, type SqlExecutor } from "../src/index.js";

interface StoredRow {
  run_id: string;
  branch: string;
  git_sha: string | null;
  status: ReportV1["status"];
  mode: ReportV1["mode"];
  average_score: number;
  pass_rate: number;
  duration_ms: number;
  cases_total: number;
  cases_passed: number;
  findings_count: number;
  created_at: string;
  report_json: string;
}

function makeReport(
  runId: string,
  overrides: { branch?: string; gitSha?: string; createdAt?: string } = {}
): ReportV1 {
  return {
    schemaVersion: "evalvcr.report.v1",
    runId,
    createdAt: overrides.createdAt ?? "2026-12-31T00:00:00.000Z",
    durationMs: 42,
    mode: "replay",
    runtime: {
      language: "typescript",
      version: "0.7.0",
      ...(overrides.branch !== undefined ? { branch: overrides.branch } : {}),
      ...(overrides.gitSha !== undefined ? { gitSha: overrides.gitSha } : {}),
    },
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
      totalDurationMs: 42,
      totalTokens: 10,
      totalCostUsd: 0.0001,
      findingsCount: 0,
      findingsBySeverity: { error: 0, warning: 0, info: 0 },
    },
    suites: [],
    findings: [],
  };
}

function createInMemoryNeonExecutor(): {
  executor: SqlExecutor;
  calls: Array<{ sql: string; params: unknown[] }>;
  rows: Map<string, StoredRow>;
} {
  const calls: Array<{ sql: string; params: unknown[] }> = [];
  const rows = new Map<string, StoredRow>();

  const executor: SqlExecutor = {
    async query<TRow = Record<string, unknown>>(sql: string, params: unknown[] = []) {
      calls.push({ sql, params });

      if (sql.startsWith("INSERT INTO evalvcr_runs")) {
        const row: StoredRow = {
          run_id: String(params[0]),
          branch: String(params[1]),
          git_sha: params[2] === null ? null : String(params[2]),
          status: params[3] as ReportV1["status"],
          mode: params[4] as ReportV1["mode"],
          average_score: Number(params[5]),
          pass_rate: Number(params[6]),
          duration_ms: Number(params[7]),
          cases_total: Number(params[8]),
          cases_passed: Number(params[9]),
          findings_count: Number(params[10]),
          created_at: String(params[11]),
          report_json: String(params[12]),
        };
        rows.set(row.run_id, row);
        return { rows: [], rowCount: 1 };
      }

      if (sql.includes("SELECT report_json FROM evalvcr_runs WHERE run_id = $1 AND branch = $2")) {
        const runId = String(params[0]);
        const branch = String(params[1]);
        const found = rows.get(runId);
        return {
          rows: found && found.branch === branch ? ([{ report_json: found.report_json }] as unknown as TRow[]) : [],
        };
      }

      if (sql.includes("SELECT report_json FROM evalvcr_runs WHERE run_id = $1 LIMIT 1")) {
        const runId = String(params[0]);
        const found = rows.get(runId);
        return {
          rows: found ? ([{ report_json: found.report_json }] as unknown as TRow[]) : [],
        };
      }

      if (sql.includes("FROM evalvcr_runs") && sql.includes("WHERE branch = $1")) {
        const branch = String(params[0]);
        const limit = Number(params[1]);
        const matched = Array.from(rows.values())
          .filter((r) => r.branch === branch)
          .sort((a, b) => (a.created_at < b.created_at ? 1 : a.created_at > b.created_at ? -1 : 0))
          .slice(0, limit);
        return { rows: matched as unknown as TRow[] };
      }

      if (sql.includes("FROM evalvcr_runs")) {
        const limit = Number(params[0]);
        const matched = Array.from(rows.values())
          .sort((a, b) => (a.created_at < b.created_at ? 1 : a.created_at > b.created_at ? -1 : 0))
          .slice(0, limit);
        return { rows: matched as unknown as TRow[] };
      }

      return { rows: [] };
    },
  };

  return { executor, calls, rows };
}

describe("NeonStorageAdapter scopeToBranch convenience-filter boundary (EV-25)", () => {
  it("defaults scopeToBranch to false so getRun and listRuns query across all branches", async () => {
    const { executor, calls } = createInMemoryNeonExecutor();
    const adapter = new NeonStorageAdapter({
      executor,
      branch: "pr-42",
    });

    await adapter.saveRun(
      makeReport("run-main", { branch: "main", createdAt: "2026-12-31T01:00:00.000Z" })
    );
    await adapter.saveRun(
      makeReport("run-pr", { branch: "pr-42", createdAt: "2026-12-31T02:00:00.000Z" })
    );
    calls.length = 0;

    const mainRun = await adapter.getRun("run-main");
    expect(mainRun?.runId).toBe("run-main");
    expect(calls[0]?.sql).toBe(
      "SELECT report_json FROM evalvcr_runs WHERE run_id = $1 LIMIT 1"
    );
    expect(calls[0]?.params).toEqual(["run-main"]);

    const allRuns = await adapter.listRuns();
    expect(allRuns.map((r) => r.runId)).toEqual(["run-pr", "run-main"]);
    expect(calls[1]?.sql).not.toContain("WHERE branch =");
    expect(calls[1]?.params).toEqual([50]);
  });

  it("scopes getRun and default listRuns when scopeToBranch is true while allowing explicit listRuns({ branch }) override", async () => {
    const { executor, calls } = createInMemoryNeonExecutor();
    const adapter = new NeonStorageAdapter({
      executor,
      branch: "refs/heads/pr-42",
      scopeToBranch: true,
    });

    await adapter.saveRun(
      makeReport("run-other", { branch: "other", createdAt: "2026-12-31T01:00:00.000Z" })
    );
    await adapter.saveRun(
      makeReport("run-pr", { branch: "pr-42", createdAt: "2026-12-31T02:00:00.000Z" })
    );
    calls.length = 0;

    // getRun scopes SQL with WHERE run_id = $1 AND branch = $2
    const sameBranch = await adapter.getRun("run-pr");
    expect(sameBranch?.runId).toBe("run-pr");
    expect(calls[0]?.sql).toBe(
      "SELECT report_json FROM evalvcr_runs WHERE run_id = $1 AND branch = $2 LIMIT 1"
    );
    expect(calls[0]?.params).toEqual(["run-pr", "pr-42"]);

    const otherBranchGet = await adapter.getRun("run-other");
    expect(otherBranchGet).toBeNull();
    expect(calls[1]?.params).toEqual(["run-other", "pr-42"]);

    // Default listRuns() filters to branchContext.branch ("pr-42")
    const scopedList = await adapter.listRuns();
    expect(scopedList.map((r) => r.runId)).toEqual(["run-pr"]);
    expect(calls[2]?.sql).toContain("WHERE branch = $1");
    expect(calls[2]?.params).toEqual(["pr-42", 50]);

    // Explicit listRuns({ branch: "other" }) intentionally queries another branch
    // (confirming scopeToBranch is a convenience filter, not a multi-tenant authz boundary)
    const explicitOther = await adapter.listRuns({ branch: "other" });
    expect(explicitOther.map((r) => r.runId)).toEqual(["run-other"]);
    expect(calls[3]?.sql).toContain("WHERE branch = $1");
    expect(calls[3]?.params).toEqual(["other", 50]);
  });

  it("persists into shared evalvcr_runs respecting scrubbed report.runtime.branch and fallback branchContext.branch", async () => {
    const { executor, rows } = createInMemoryNeonExecutor();
    const rawEmail = "dev@example.test";
    const adapter = new NeonStorageAdapter({
      executor,
      branch: `refs/heads/fallback/${rawEmail}`,
      scopeToBranch: true,
    });

    await adapter.saveRun(
      makeReport("run-explicit-branch", {
        branch: `refs/heads/feat/${rawEmail}`,
      })
    );
    await adapter.saveRun(makeReport("run-fallback-branch"));
    await adapter.saveRun(makeReport("run-blank-branch", { branch: "   " }));

    expect(rows.get("run-explicit-branch")?.branch).toBe("feat/[REDACTED:PII]");
    expect(rows.get("run-fallback-branch")?.branch).toBe("fallback/[REDACTED:PII]");
    expect(rows.get("run-blank-branch")?.branch).toBe("fallback/[REDACTED:PII]");

    for (const stored of rows.values()) {
      expect(stored.branch).not.toContain(rawEmail);
      expect(stored.report_json).not.toContain(rawEmail);
    }
  });
});
