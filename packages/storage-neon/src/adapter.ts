// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/storage-neon/src/adapter.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | Neon Postgres EvalStorage adapter

import { sanitizeReportForPersistence, scrubText } from "evalvcr/scrub";
import type { EvalStorage, ReportStatus, ReportV1, RunSummaryRecord, VCRMode } from "evalvcr/types";
import { normalizeBranchName, resolveBranchContext, type BranchContext } from "./branch.js";
import { NEON_SCHEMA_SQL } from "./schema.js";

export interface SqlQueryResult<TRow = Record<string, unknown>> {
  rows: TRow[];
  rowCount?: number;
}

export interface SqlExecutor {
  query<TRow = Record<string, unknown>>(
    sql: string,
    params?: unknown[]
  ): Promise<SqlQueryResult<TRow>>;
  close?(): Promise<void>;
}

export interface NeonHttpExecutorOptions {
  connectionString: string;
  endpoint?: string;
  fetchImpl?: typeof fetch;
}

export interface NeonStorageAdapterOptions {
  executor?: SqlExecutor;
  connectionString?: string;
  branch?: string;
  gitSha?: string;
  /**
   * Convenience query filter for PR-branch history (defaults to `false`).
   *
   * When `true`, `getRun()` filters by `branchContext.branch` and `listRuns()`
   * defaults its branch filter to `branchContext.branch` unless `opts.branch`
   * is explicitly provided. This is NOT a multi-tenant authorization or data
   * isolation boundary: `listRuns({ branch })` can query other branches, and
   * `saveRun()` writes to the shared `evalvcr_runs` table. For strict tenant
   * or environment isolation, use separate Neon branches or databases,
   * dedicated Postgres roles, or Postgres Row-Level Security (RLS).
   */
  scopeToBranch?: boolean;
  autoInit?: boolean;
  env?: Record<string, string | undefined>;
}

interface RunSummaryRow {
  run_id: string;
  created_at: string | Date;
  status: ReportStatus;
  mode: VCRMode;
  average_score: number | string;
  pass_rate: number | string;
  duration_ms: number | string;
  cases_total: number | string;
  cases_passed: number | string;
  findings_count: number | string;
  branch: string;
  git_sha: string | null;
}

function isLocalHttpHost(hostname: string): boolean {
  const host = hostname.replace(/^\[|\]$/g, "").toLowerCase();
  return host === "localhost" || host === "127.0.0.1" || host === "::1";
}

function resolveHttpEndpoint(connectionString: string, explicitEndpoint?: string): string {
  if (explicitEndpoint) {
    const parsed = new URL(explicitEndpoint);
    if (parsed.protocol === "file:") {
      throw new Error("Neon HTTP SQL endpoint must not use file://.");
    }
    const isLocal = isLocalHttpHost(parsed.hostname);
    if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLocal)) {
      throw new Error("Neon HTTP SQL endpoint must use HTTPS.");
    }
    return parsed.toString();
  }
  let parsedConn: URL;
  try {
    parsedConn = new URL(connectionString);
  } catch {
    throw new Error("Invalid Neon connectionString URL.");
  }
  if (!parsedConn.hostname || !/^postgres(?:ql)?:$/.test(parsedConn.protocol)) {
    throw new Error("Neon connectionString must use postgres:// or postgresql://.");
  }
  return `https://${parsedConn.hostname}/sql`;
}

export function createHttpSqlExecutor(options: NeonHttpExecutorOptions): SqlExecutor {
  const endpoint = resolveHttpEndpoint(options.connectionString, options.endpoint);
  const fetchFn = options.fetchImpl ?? globalThis.fetch;
  if (typeof fetchFn !== "function") {
    throw new Error("Global fetch is unavailable; provide fetchImpl.");
  }

  return {
    async query<TRow = Record<string, unknown>>(
      sql: string,
      params: unknown[] = []
    ): Promise<SqlQueryResult<TRow>> {
      let response: Response;
      try {
        response = await fetchFn(endpoint, {
          method: "POST",
          redirect: "error",
          headers: {
            "Content-Type": "application/json",
            "Neon-Connection-String": options.connectionString,
          },
          body: JSON.stringify({ query: sql, params }),
          ...(typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
            ? { signal: AbortSignal.timeout(30_000) }
            : {}),
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        throw new Error(`Neon HTTP SQL request failed: ${scrubText(msg)}`);
      }
      if (!response.ok) {
        const text = await response.text().catch(() => "");
        throw new Error(
          `Neon HTTP SQL error (${response.status}): ${scrubText(text || response.statusText)}`
        );
      }
      let payload: unknown;
      try {
        payload = await response.json();
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        throw new Error(`Neon HTTP SQL error: invalid JSON response (${scrubText(msg)})`);
      }
      if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
        throw new Error("Neon HTTP SQL error: malformed JSON response envelope");
      }
      const rec = payload as { rows?: TRow[]; rowCount?: number; error?: unknown; message?: unknown };
      if ("error" in rec && rec.error) {
        const errText = typeof rec.error === "string" ? rec.error : JSON.stringify(rec.error);
        throw new Error(`Neon HTTP SQL error: ${scrubText(errText)}`);
      }
      if (typeof rec.message === "string" && !("rows" in rec)) {
        throw new Error(`Neon HTTP SQL error: ${scrubText(rec.message)}`);
      }
      if ("rows" in rec && !Array.isArray(rec.rows)) {
        throw new Error("Neon HTTP SQL error: malformed JSON response envelope");
      }
      return {
        rows: Array.isArray(rec.rows) ? rec.rows : [],
        rowCount: rec.rowCount,
      };
    },
  };
}

export class NeonStorageAdapter implements EvalStorage {
  private readonly executor: SqlExecutor;
  private readonly autoInit: boolean;
  private readonly scopeToBranch: boolean;
  private initialized = false;
  private initPromise: Promise<void> | null = null;
  readonly branchContext: BranchContext;

  constructor(options: NeonStorageAdapterOptions) {
    if (options.executor) {
      this.executor = options.executor;
    } else if (options.connectionString) {
      this.executor = createHttpSqlExecutor({ connectionString: options.connectionString });
    } else {
      throw new Error("NeonStorageAdapter requires either an executor or connectionString.");
    }
    this.autoInit = options.autoInit ?? false;
    this.scopeToBranch = options.scopeToBranch ?? false;
    this.branchContext = resolveBranchContext(
      { branch: options.branch, gitSha: options.gitSha },
      options.env
    );
  }

  async init(): Promise<void> {
    if (this.initialized) return;
    if (!this.initPromise) {
      this.initPromise = this._runInit().catch((err) => {
        this.initPromise = null;
        throw err;
      });
    }
    await this.initPromise;
  }

  private async _runInit(): Promise<void> {
    if (this.initialized) return;
    const statements = NEON_SCHEMA_SQL.split(/;\s*(?:\r?\n|$)/)
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
    for (const stmt of statements) {
      await this.executor.query(stmt);
    }
    this.initialized = true;
  }

  private ensureInitialized(): Promise<void> {
    if (this.initialized || !this.autoInit) return Promise.resolve();
    return this.init();
  }

  async saveRun(report: ReportV1): Promise<void> {
    await this.ensureInitialized();
    const safeReport = sanitizeReportForPersistence(report);
    const branch = scrubText(
      normalizeBranchName(
        (safeReport.runtime.branch ?? this.branchContext.branch ?? "").trim() ||
          this.branchContext.branch
      )
    );
    const rawGitSha =
      (safeReport.runtime.gitSha ?? this.branchContext.gitSha ?? "").trim() ||
      this.branchContext.gitSha ||
      null;
    const gitSha = rawGitSha !== null ? scrubText(rawGitSha) : null;
    const sql = `
INSERT INTO evalvcr_runs (
  run_id, branch, git_sha, status, mode,
  average_score, pass_rate, duration_ms,
  cases_total, cases_passed, findings_count,
  created_at, report_json
) VALUES (
  $1, $2, $3, $4, $5,
  $6, $7, $8,
  $9, $10, $11,
  $12, $13::jsonb
)
ON CONFLICT (run_id) DO UPDATE SET
  branch = EXCLUDED.branch,
  git_sha = EXCLUDED.git_sha,
  status = EXCLUDED.status,
  mode = EXCLUDED.mode,
  average_score = EXCLUDED.average_score,
  pass_rate = EXCLUDED.pass_rate,
  duration_ms = EXCLUDED.duration_ms,
  cases_total = EXCLUDED.cases_total,
  cases_passed = EXCLUDED.cases_passed,
  findings_count = EXCLUDED.findings_count,
  created_at = EXCLUDED.created_at,
  report_json = EXCLUDED.report_json`.trim();

    await this.executor.query(sql, [
      safeReport.runId,
      branch,
      gitSha,
      safeReport.status,
      safeReport.mode,
      safeReport.summary.averageScore,
      safeReport.summary.passRate,
      Math.round(safeReport.durationMs),
      safeReport.summary.casesTotal,
      safeReport.summary.casesPassed,
      safeReport.summary.findingsCount,
      safeReport.createdAt,
      JSON.stringify(safeReport),
    ]);
  }

  async getRun(runId: string): Promise<ReportV1 | null> {
    await this.ensureInitialized();
    const res = this.scopeToBranch
      ? await this.executor.query<{ report_json: ReportV1 | string }>(
          "SELECT report_json FROM evalvcr_runs WHERE run_id = $1 AND branch = $2 LIMIT 1",
          [runId, this.branchContext.branch]
        )
      : await this.executor.query<{ report_json: ReportV1 | string }>(
          "SELECT report_json FROM evalvcr_runs WHERE run_id = $1 LIMIT 1",
          [runId]
        );
    const row = res.rows[0];
    if (!row) return null;
    return typeof row.report_json === "string"
      ? (JSON.parse(row.report_json) as ReportV1)
      : row.report_json;
  }

  /**
   * Lists recent run summaries. When `scopeToBranch` is `true`, defaults to
   * `branchContext.branch`; passing `opts.branch` explicitly queries that
   * branch instead (convenience filter, not an authorization boundary).
   */
  async listRuns(opts?: { limit?: number; branch?: string }): Promise<RunSummaryRecord[]> {
    await this.ensureInitialized();
    const requested = opts?.limit ?? 50;
    const limit = Number.isFinite(requested)
      ? Math.max(1, Math.min(500, Math.floor(requested)))
      : 50;
    const branchFilter = opts?.branch !== undefined
      ? normalizeBranchName(opts.branch.trim())
      : this.scopeToBranch
        ? this.branchContext.branch
        : undefined;

    const sql = branchFilter !== undefined
      ? `SELECT run_id, created_at, status, mode, average_score, pass_rate, duration_ms, cases_total, cases_passed, findings_count, branch, git_sha
FROM evalvcr_runs
WHERE branch = $1
ORDER BY created_at DESC
LIMIT $2`
      : `SELECT run_id, created_at, status, mode, average_score, pass_rate, duration_ms, cases_total, cases_passed, findings_count, branch, git_sha
FROM evalvcr_runs
ORDER BY created_at DESC
LIMIT $1`;

    const params = branchFilter !== undefined ? [branchFilter, limit] : [limit];
    const res = await this.executor.query<RunSummaryRow>(sql, params);

    return res.rows.map((row) => ({
      runId: row.run_id,
      createdAt: row.created_at instanceof Date ? row.created_at.toISOString() : String(row.created_at),
      status: row.status,
      mode: row.mode,
      averageScore: Number(row.average_score),
      passRate: Number(row.pass_rate),
      durationMs: Number(row.duration_ms),
      casesTotal: Number(row.cases_total),
      casesPassed: Number(row.cases_passed),
      findingsCount: Number(row.findings_count),
      branch: row.branch,
      ...(row.git_sha ? { gitSha: row.git_sha } : {}),
    }));
  }

  async close(): Promise<void> {
    await this.executor.close?.();
  }
}
