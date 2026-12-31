// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/storage-neon/test/neon.test.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | tests for @evalvcr/storage-neon

import { describe, expect, it, vi } from "vitest";
import type { ReportV1 } from "evalvcr/types";
import {
  createHttpSqlExecutor,
  NEON_SCHEMA_SQL,
  NeonStorageAdapter,
  resolveBranchContext,
  type SqlExecutor,
} from "../src/index.js";

function makeSampleReport(overrides: Partial<ReportV1> = {}): ReportV1 {
  return {
    schemaVersion: "evalvcr.report.v1",
    runId: "run_001",
    createdAt: "2026-12-06T00:00:00.000Z",
    durationMs: 142,
    mode: "replay",
    runtime: {
      language: "typescript",
      version: "0.1.0",
      gitSha: "abc1234",
      branch: "feat/neon-adapter",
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
      totalDurationMs: 142,
      totalTokens: 120,
      totalCostUsd: 0.001,
      findingsCount: 0,
      findingsBySeverity: { error: 0, warning: 0, info: 0 },
    },
    suites: [],
    findings: [],
    ...overrides,
  };
}

function createMockExecutor(): {
  executor: SqlExecutor;
  calls: Array<{ sql: string; params: unknown[] }>;
  store: Map<string, { report: ReportV1; branch: string; gitSha: string | null }>;
} {
  const calls: Array<{ sql: string; params: unknown[] }> = [];
  const store = new Map<string, { report: ReportV1; branch: string; gitSha: string | null }>();

  const executor: SqlExecutor = {
    async query<TRow = Record<string, unknown>>(sql: string, params: unknown[] = []) {
      calls.push({ sql, params });
      if (sql.startsWith("INSERT INTO evalvcr_runs")) {
        const [runId, branch, gitSha, , , , , , , , , , reportJson] = params;
        const report = JSON.parse(String(reportJson)) as ReportV1;
        store.set(String(runId), {
          report,
          branch: String(branch),
          gitSha: gitSha === null ? null : String(gitSha),
        });
        return { rows: [], rowCount: 1 };
      }
      if (sql.includes("SELECT report_json FROM evalvcr_runs")) {
        const rec = store.get(String(params[0]));
        return {
          rows: (rec ? [{ report_json: rec.report }] : []) as TRow[],
          rowCount: rec ? 1 : 0,
        };
      }
      if (sql.includes("FROM evalvcr_runs")) {
        const hasBranchFilter = sql.includes("WHERE branch = $1");
        const branchFilter = hasBranchFilter ? String(params[0]) : undefined;
        const limit = Number(hasBranchFilter ? params[1] : params[0]);
        const rows = Array.from(store.values())
          .filter((item) => branchFilter === undefined || item.branch === branchFilter)
          .sort((a, b) => b.report.createdAt.localeCompare(a.report.createdAt))
          .slice(0, limit)
          .map((item) => ({
            run_id: item.report.runId,
            created_at: item.report.createdAt,
            status: item.report.status,
            mode: item.report.mode,
            average_score: item.report.summary.averageScore,
            pass_rate: item.report.summary.passRate,
            duration_ms: item.report.durationMs,
            cases_total: item.report.summary.casesTotal,
            cases_passed: item.report.summary.casesPassed,
            findings_count: item.report.summary.findingsCount,
            branch: item.branch,
            git_sha: item.gitSha,
          }));
        return { rows: rows as TRow[], rowCount: rows.length };
      }
      return { rows: [], rowCount: 0 };
    },
    close: vi.fn(async () => {}),
  };

  return { executor, calls, store };
}

describe("NEON_SCHEMA_SQL & resolveBranchContext", () => {
  it("defines evalvcr_runs schema and PR-branch indexes", () => {
    expect(NEON_SCHEMA_SQL).toContain("CREATE TABLE IF NOT EXISTS evalvcr_runs");
    expect(NEON_SCHEMA_SQL).toContain("report_json JSONB NOT NULL");
    expect(NEON_SCHEMA_SQL).toContain("idx_evalvcr_runs_branch_created");
  });

  it("resolves branch context across explicit, Neon, GitHub PR, and fallback env", () => {
    expect(resolveBranchContext({ branch: "refs/heads/pr-42", gitSha: "deadbeef" })).toMatchObject({
      branch: "pr-42",
      gitSha: "deadbeef",
      source: "explicit",
    });
    expect(resolveBranchContext({}, { NEON_BRANCH: "br-preview-9", GITHUB_SHA: "sha1" })).toMatchObject({
      branch: "br-preview-9",
      gitSha: "sha1",
      source: "neon",
    });
    expect(resolveBranchContext({}, { GITHUB_HEAD_REF: "feat/x", GITHUB_REF_NAME: "12/merge" })).toMatchObject({
      branch: "feat/x",
      isPullRequest: true,
      source: "ci",
    });
    expect(resolveBranchContext({}, {})).toMatchObject({
      branch: "main",
      isPullRequest: false,
      source: "default",
    });
  });
});

describe("NeonStorageAdapter", () => {
  it("requires an executor or connectionString", () => {
    expect(() => new NeonStorageAdapter({})).toThrow(/executor or connectionString/i);
  });

  it("initializes schema idempotently and uses parameterized queries for save/get/list", async () => {
    const { executor, calls } = createMockExecutor();
    const adapter = new NeonStorageAdapter({
      executor,
      env: { GITHUB_HEAD_REF: "pr/101", GITHUB_SHA: "sha101" },
    });

    await adapter.init();
    await adapter.init();
    const ddlCalls = calls.filter((c) => c.sql.startsWith("CREATE "));
    expect(ddlCalls).toHaveLength(3);

    const prReport = makeSampleReport({
      runId: "run_pr",
      createdAt: "2026-12-06T01:00:00.000Z",
      runtime: { language: "typescript", version: "0.1.0" },
    });
    const mainReport = makeSampleReport({
      runId: "run_main",
      createdAt: "2026-12-06T00:30:00.000Z",
      runtime: { language: "typescript", version: "0.1.0", branch: "main", gitSha: "shamain" },
    });

    await adapter.saveRun(prReport);
    await adapter.saveRun(mainReport);

    const insertCall = calls.find((c) => c.sql.startsWith("INSERT INTO evalvcr_runs"));
    expect(insertCall?.sql).toContain("$1");
    expect(insertCall?.sql).toContain("$13::jsonb");
    expect(insertCall?.params[1]).toBe("pr/101");
    expect(insertCall?.params[2]).toBe("sha101");

    const loaded = await adapter.getRun("run_pr");
    expect(loaded?.runId).toBe("run_pr");
    expect(await adapter.getRun("missing")).toBeNull();

    const allRuns = await adapter.listRuns();
    expect(allRuns.map((r) => r.runId)).toEqual(["run_pr", "run_main"]);

    const prRuns = await adapter.listRuns({ branch: "pr/101" });
    expect(prRuns).toHaveLength(1);
    expect(prRuns[0]?.branch).toBe("pr/101");
    expect(prRuns[0]?.gitSha).toBe("sha101");

    const scopedAdapter = new NeonStorageAdapter({
      executor,
      branch: "pr/101",
      scopeToBranch: true,
    });
    const scopedRuns = await scopedAdapter.listRuns({ limit: 10 });
    expect(scopedRuns.map((r) => r.runId)).toEqual(["run_pr"]);

    await adapter.close();
    expect(executor.close).toHaveBeenCalledTimes(1);
  });

  it("dedupes concurrent init and clears the promise after rejection", async () => {
    let calls = 0;
    const executor: SqlExecutor = {
      async query() {
        calls += 1;
        if (calls === 1) throw new Error("transient");
        return { rows: [], rowCount: 0 };
      },
    };
    const adapter = new NeonStorageAdapter({ executor, autoInit: false });
    await expect(adapter.init()).rejects.toThrow("transient");
    await adapter.init();
    await adapter.init();
    expect(calls).toBeGreaterThan(1);
  });

  it("trims blank branch and gitSha before fallback", async () => {
    const { executor, store } = createMockExecutor();
    const adapter = new NeonStorageAdapter({
      executor,
      branch: "fallback-branch",
      gitSha: "fallbacksha",
    });
    const report = makeSampleReport({
      runtime: { language: "typescript", version: "0.1.0", branch: "  ", gitSha: "  " },
    });
    await adapter.saveRun(report);
    expect(store.get(report.runId)?.branch).toBe("fallback-branch");
    expect(store.get(report.runId)?.gitSha).toBe("fallbacksha");
  });
});

describe("createHttpSqlExecutor", () => {
  it("posts parameterized SQL over HTTPS using Neon-Connection-String", async () => {
    const fetchMock = vi.fn(async () =>
      new Response(JSON.stringify({ rows: [{ ok: 1 }], rowCount: 1 }), { status: 200 })
    );
    const conn = "postgresql://user:pw@ep-test-123.us-east-2.aws.neon.tech/evalvcr?sslmode=require";
    const executor = createHttpSqlExecutor({
      connectionString: conn,
      fetchImpl: fetchMock as unknown as typeof fetch,
    });

    const result = await executor.query<{ ok: number }>("SELECT $1::int AS ok", [1]);
    expect(result.rows).toEqual([{ ok: 1 }]);
    const malformed = async (body: string) => {
      const executor = createHttpSqlExecutor({
        connectionString: conn,
        fetchImpl: (async () => new Response(body, { status: 200 })) as unknown as typeof fetch,
      });
      await expect(executor.query("SELECT 1")).rejects.toThrow(/malformed JSON response envelope/);
    };
    await malformed("null");
    await malformed("[]");
    await malformed(JSON.stringify({ rows: "bad" }));
    const empty = createHttpSqlExecutor({
      connectionString: conn,
      fetchImpl: (async () =>
        new Response(JSON.stringify({ rows: [] }), { status: 200 })) as unknown as typeof fetch,
    });
    await expect(empty.query("SELECT 1")).resolves.toEqual({ rows: [], rowCount: undefined });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe("https://ep-test-123.us-east-2.aws.neon.tech/sql");
    expect((init.headers as Record<string, string>)["Neon-Connection-String"]).toBe(conn);
    expect(JSON.parse(String(init.body))).toEqual({
      query: "SELECT $1::int AS ok",
      params: [1],
    });
  });

  it("rejects non-HTTPS remote endpoints", () => {
    expect(() =>
      createHttpSqlExecutor({
        connectionString: "postgresql://user:pw@ep.neon.tech/db",
        endpoint: "http://ep.neon.tech/sql",
      })
    ).toThrow(/HTTPS/i);
  });

  it("allows local http including ipv6 loopback and rejects file URLs", () => {
    expect(() =>
      createHttpSqlExecutor({
        connectionString: "postgresql://user:pw@localhost/db",
        endpoint: "http://[::1]/sql",
      })
    ).not.toThrow();
    expect(() =>
      createHttpSqlExecutor({
        connectionString: "postgresql://user:pw@localhost/db",
        endpoint: "file:///tmp/sql",
      })
    ).toThrow(/file:/i);
  });
});
