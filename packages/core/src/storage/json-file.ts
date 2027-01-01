// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/storage/json-file.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | pure-JS JSON file history storage

import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { sanitizeReportForPersistence } from "../scrub.js";
import type { EvalStorage, ReportV1, RunSummaryRecord } from "../types.js";

interface HistoryFileShape {
  version: 1;
  runs: ReportV1[];
}

export class JsonFileStorage implements EvalStorage {
  readonly filePath: string;
  private runs: ReportV1[] = [];
  private initialized = false;
  private loadedMtimeMs = 0;
  private loadedSize = 0;

  constructor(dirOrFilePath = ".evalvcr") {
    this.filePath = dirOrFilePath.endsWith(".json")
      ? dirOrFilePath
      : join(dirOrFilePath, "history.json");
  }

  private snapshotStat(): void {
    if (!existsSync(this.filePath)) {
      this.loadedMtimeMs = 0;
      this.loadedSize = 0;
      return;
    }
    const st = statSync(this.filePath);
    this.loadedMtimeMs = st.mtimeMs;
    this.loadedSize = st.size;
  }

  private reloadIfChanged(): void {
    if (!existsSync(this.filePath)) {
      if (this.loadedSize !== 0 || this.loadedMtimeMs !== 0) {
        this.runs = [];
        this.snapshotStat();
      }
      return;
    }
    const st = statSync(this.filePath);
    if (st.mtimeMs === this.loadedMtimeMs && st.size === this.loadedSize) {
      return;
    }
    const raw = readFileSync(this.filePath, "utf8").trim();
    if (raw.length > 0) {
      const parsed = JSON.parse(raw) as Partial<HistoryFileShape>;
      this.runs = Array.isArray(parsed.runs) ? parsed.runs : [];
    } else {
      this.runs = [];
    }
    this.snapshotStat();
  }

  async init(): Promise<void> {
    if (this.initialized) {
      return;
    }
    mkdirSync(dirname(this.filePath), { recursive: true });
    if (existsSync(this.filePath)) {
      const raw = readFileSync(this.filePath, "utf8").trim();
      if (raw.length > 0) {
        const parsed = JSON.parse(raw) as Partial<HistoryFileShape>;
        this.runs = Array.isArray(parsed.runs) ? parsed.runs : [];
      }
    }
    this.snapshotStat();
    this.initialized = true;
  }

  private persist(): void {
    mkdirSync(dirname(this.filePath), { recursive: true });
    const tmpPath = `${this.filePath}.${process.pid}.${Date.now()}.${randomBytes(4).toString("hex")}.tmp`;
    const payload: HistoryFileShape = {
      version: 1,
      runs: this.runs,
    };
    try {
      writeFileSync(tmpPath, `${JSON.stringify(payload, null, 2)}\n`, "utf8");
      renameSync(tmpPath, this.filePath);
    } catch (err) {
      try {
        unlinkSync(tmpPath);
      } catch {
        // Temp file may not exist if the write itself failed.
      }
      throw err;
    }
  }

  async saveRun(report: ReportV1): Promise<void> {
    if (!this.initialized) {
      await this.init();
    }
    this.reloadIfChanged();
    const safeReport = sanitizeReportForPersistence(report);
    const idx = this.runs.findIndex((r) => r.runId === safeReport.runId);
    if (idx >= 0) {
      this.runs[idx] = safeReport;
    } else {
      this.runs.unshift(safeReport);
    }
    // Keep up to 500 most recent runs to bound disk usage
    if (this.runs.length > 500) {
      this.runs = this.runs.slice(0, 500);
    }
    this.persist();
    this.snapshotStat();
  }

  async getRun(runId: string): Promise<ReportV1 | null> {
    if (!this.initialized) {
      await this.init();
    }
    this.reloadIfChanged();
    return this.runs.find((r) => r.runId === runId) ?? null;
  }

  async listRuns(opts?: {
    limit?: number;
    branch?: string;
  }): Promise<RunSummaryRecord[]> {
    if (!this.initialized) {
      await this.init();
    }
    this.reloadIfChanged();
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
