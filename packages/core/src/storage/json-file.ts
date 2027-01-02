// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/storage/json-file.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | pure-JS JSON file history storage

import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import {
  atomicWriteFile,
  readFileTextWithRetry,
  withFileLock,
} from "../file-lock.js";
import { sanitizeReportForPersistence } from "../scrub.js";
import type { EvalStorage, ReportV1, RunSummaryRecord } from "../types.js";

interface HistoryFileShape {
  version: 1;
  runs: ReportV1[];
}

function parseRunsJson(raw: string): ReportV1[] {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return [];
  }
  const parsed = JSON.parse(trimmed) as Partial<HistoryFileShape>;
  return Array.isArray(parsed.runs) ? parsed.runs : [];
}

export class JsonFileStorage implements EvalStorage {
  readonly filePath: string;
  private runs: ReportV1[] = [];
  private initialized = false;

  constructor(dirOrFilePath = ".evalvcr") {
    this.filePath = dirOrFilePath.endsWith(".json")
      ? dirOrFilePath
      : join(dirOrFilePath, "history.json");
  }

  private readFreshRunsLocked(): ReportV1[] {
    if (!existsSync(this.filePath)) {
      return [];
    }
    return parseRunsJson(readFileSync(this.filePath, "utf8"));
  }

  private async reloadSafe(): Promise<void> {
    const raw = await readFileTextWithRetry(this.filePath);
    if (raw === null) {
      this.runs = [];
      return;
    }
    this.runs = parseRunsJson(raw);
  }

  async init(): Promise<void> {
    if (this.initialized) {
      return;
    }
    mkdirSync(dirname(this.filePath), { recursive: true });
    await this.reloadSafe();
    this.initialized = true;
  }

  async saveRun(report: ReportV1): Promise<void> {
    if (!this.initialized) {
      await this.init();
    }
    await withFileLock(this.filePath, async () => {
      const runs = this.readFreshRunsLocked();
      const safeReport = sanitizeReportForPersistence(report);
      const idx = runs.findIndex((r) => r.runId === safeReport.runId);
      if (idx >= 0) {
        runs[idx] = safeReport;
      } else {
        runs.unshift(safeReport);
      }
      // Keep up to 500 most recent runs to bound disk usage
      const bounded = runs.length > 500 ? runs.slice(0, 500) : runs;
      const payload: HistoryFileShape = {
        version: 1,
        runs: bounded,
      };
      await atomicWriteFile(
        this.filePath,
        `${JSON.stringify(payload, null, 2)}\n`
      );
      this.runs = bounded;
    });
  }

  async getRun(runId: string): Promise<ReportV1 | null> {
    if (!this.initialized) {
      await this.init();
    }
    await this.reloadSafe();
    return this.runs.find((r) => r.runId === runId) ?? null;
  }

  async listRuns(opts?: {
    limit?: number;
    branch?: string;
  }): Promise<RunSummaryRecord[]> {
    if (!this.initialized) {
      await this.init();
    }
    await this.reloadSafe();
    const limit = Math.max(1, Math.min(opts?.limit ?? 50, 500));
    const filtered = opts?.branch
      ? this.runs.filter((r) => r.runtime.branch === opts.branch)
      : this.runs;

    const sorted = [...filtered].sort((a, b) =>
      b.createdAt.localeCompare(a.createdAt)
    );

    return sorted.slice(0, limit).map((r) => ({
      runId: r.runId,
      createdAt: r.createdAt,
      status: r.status,
      mode: r.mode,
      averageScore: r.summary.averageScore,
      passRate: r.summary.passRate,
      durationMs: r.durationMs,
      casesTotal: r.summary.casesTotal,
      casesPassed: r.summary.casesPassed,
      findingsCount: r.summary.findingsCount,
      ...(r.runtime.branch !== undefined ? { branch: r.runtime.branch } : {}),
      ...(r.runtime.gitSha !== undefined ? { gitSha: r.runtime.gitSha } : {}),
    }));
  }

  async close(): Promise<void> {
    this.initialized = false;
  }
}
