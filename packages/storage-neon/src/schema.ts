// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/storage-neon/src/schema.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | Neon Postgres schema DDL for evalvcr

export const NEON_RUNS_TABLE = "evalvcr_runs";

export const NEON_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS evalvcr_runs (
  run_id TEXT PRIMARY KEY,
  branch TEXT NOT NULL DEFAULT 'main',
  git_sha TEXT,
  status TEXT NOT NULL,
  mode TEXT NOT NULL,
  average_score DOUBLE PRECISION NOT NULL,
  pass_rate DOUBLE PRECISION NOT NULL,
  duration_ms INTEGER NOT NULL,
  cases_total INTEGER NOT NULL,
  cases_passed INTEGER NOT NULL,
  findings_count INTEGER NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  report_json JSONB NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_evalvcr_runs_branch_created
  ON evalvcr_runs (branch, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_evalvcr_runs_created
  ON evalvcr_runs (created_at DESC);
`.trim();
