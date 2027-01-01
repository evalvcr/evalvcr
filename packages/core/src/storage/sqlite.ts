// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/storage/sqlite.ts
// language: TypeScript | runtime: Node >= 22.5 (node:sqlite) | local SQLite storage adapter

import { mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { sanitizeReportForPersistence } from "../scrub.js";
import type { EvalStorage, ReportV1, RunSummaryRecord, VCRMode } from "../types.js";

interface SqliteStatement {
  run(...params: unknown[]): unknown;
  get(...params: unknown[]): Record<string, unknown> | undefined;
  all(...params: unknown[]): Array<Record<string, unknown>>;
}

interface SqliteDatabase {
  exec(sql: string): void;
  prepare(sql: string): SqliteStatement;
  close(): void;
}

export class SqliteStorage implements EvalStorage {
  readonly dbPath: string;
  private db: SqliteDatabase | null = null;

  constructor(dirOrDbPath = ".evalvcr") {
    this.dbPath = dirOrDbPath.endsWith(".db")
      ? dirOrDbPath
      : join(dirOrDbPath, "evalvcr.db");
  }

  async init(): Promise<void> {
    if (this.db) {
      return;
    }
    mkdirSync(dirname(this.dbPath), { recursive: true });
    // Dynamic import so Node 20 without node:sqlite does not fail at module load time
    const modName = "node:sqlite";
    const previousEmit = process.emitWarning;
    process.emitWarning = ((warning: unknown, ...args: unknown[]) => {
      const text = typeof warning === "string" ? warning : warning instanceof Error ? warning.message : "";
      const type = typeof args[0] === "string" ? args[0] : "";
      if (text.includes("SQLite") && text.toLowerCase().includes("experimental")) return;
      if (type === "ExperimentalWarning" && text.includes("SQLite")) return;
      return Reflect.apply(previousEmit, process, [warning, ...args]);
    }) as typeof process.emitWarning;
    try {
      const sqliteMod = (await import(modName)) as {
        DatabaseSync: new (path: string) => SqliteDatabase;
      };
      this.db = new sqliteMod.DatabaseSync(this.dbPath);
      this.db.exec(`PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;`);
      this.db.exec(`
      CREATE TABLE IF NOT EXISTS eval_runs (
        run_id TEXT PRIMARY KEY,
        created_at TEXT NOT NULL,
        status TEXT NOT NULL,
        mode TEXT NOT NULL,
        average_score REAL NOT NULL,
        pass_rate REAL NOT NULL,
        duration_ms REAL NOT NULL,
        cases_total INTEGER NOT NULL,
        cases_passed INTEGER NOT NULL,
        findings_count INTEGER NOT NULL,
        branch TEXT,
        git_sha TEXT,
        report_json TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_eval_runs_created_at ON eval_runs (created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_eval_runs_branch ON eval_runs (branch);
    `);
    } catch (err) {
      if (this.db) {
        try {
          this.db.close();
        } catch {
          // Ignore close failures while surfacing the original init error.
        }
        this.db = null;
      }
      throw err;
    } finally {
      process.emitWarning = previousEmit;
    }
  }

  private ensureDb(): SqliteDatabase {
    if (!this.db) {
      throw new Error("SqliteStorage not initialized; call init() first");
    }
    return this.db;
  }

  async saveRun(report: ReportV1): Promise<void> {
    const db = this.ensureDb();
    const safeReport = sanitizeReportForPersistence(report);
    const stmt = db.prepare(`
      INSERT INTO eval_runs (
        run_id, created_at, status, mode, average_score, pass_rate,
        duration_ms, cases_total, cases_passed, findings_count,
        branch, git_sha, report_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(run_id) DO UPDATE SET
        created_at = excluded.created_at,
        status = excluded.status,
        mode = excluded.mode,
        average_score = excluded.average_score,
        pass_rate = excluded.pass_rate,
        duration_ms = excluded.duration_ms,
        cases_total = excluded.cases_total,
        cases_passed = excluded.cases_passed,
        findings_count = excluded.findings_count,
        branch = excluded.branch,
        git_sha = excluded.git_sha,
        report_json = excluded.report_json
    `);
    stmt.run(
      safeReport.runId,
      safeReport.createdAt,
      safeReport.status,
      safeReport.mode,
      safeReport.summary.averageScore,
      safeReport.summary.passRate,
      safeReport.durationMs,
      safeReport.summary.casesTotal,
      safeReport.summary.casesPassed,
      safeReport.summary.findingsCount,
      safeReport.runtime.branch ?? null,
      safeReport.runtime.gitSha ?? null,
      JSON.stringify(safeReport)
    );
  }

  async getRun(runId: string): Promise<ReportV1 | null> {
    const db = this.ensureDb();
    const row = db
      .prepare("SELECT report_json FROM eval_runs WHERE run_id = ?")
      .get(runId);
    if (!row || typeof row.report_json !== "string") {
      return null;
    }
    return JSON.parse(row.report_json) as ReportV1;
  }

  async listRuns(opts?: {
    limit?: number;
    branch?: string;
  }): Promise<RunSummaryRecord[]> {
    const db = this.ensureDb();
    const limit = Math.max(1, Math.min(opts?.limit ?? 50, 500));
    const rows = opts?.branch
      ? db
          .prepare(
            `SELECT run_id, created_at, status, mode, average_score, pass_rate,
                    duration_ms, cases_total, cases_passed, findings_count,
                    branch, git_sha
             FROM eval_runs
             WHERE branch = ?
             ORDER BY created_at DESC, rowid DESC
             LIMIT ?`
          )
          .all(opts.branch, limit)
      : db
          .prepare(
            `SELECT run_id, created_at, status, mode, average_score, pass_rate,
                    duration_ms, cases_total, cases_passed, findings_count,
                    branch, git_sha
             FROM eval_runs
             ORDER BY created_at DESC, rowid DESC
             LIMIT ?`
          )
          .all(limit);

    return rows.map((row) => ({
      runId: String(row.run_id),
      createdAt: String(row.created_at),
      status: String(row.status) as RunSummaryRecord["status"],
      mode: String(row.mode) as VCRMode,
      averageScore: Number(row.average_score),
      passRate: Number(row.pass_rate),
      durationMs: Number(row.duration_ms),
      casesTotal: Number(row.cases_total),
      casesPassed: Number(row.cases_passed),
      findingsCount: Number(row.findings_count),
      ...(typeof row.branch === "string" ? { branch: row.branch } : {}),
      ...(typeof row.git_sha === "string" ? { gitSha: row.git_sha } : {}),
    }));
  }

  async close(): Promise<void> {
    if (this.db) {
      this.db.close();
      this.db = null;
    }
  }
}
