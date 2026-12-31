// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
import { describe, expect, it } from "vitest";
import { createHttpSqlExecutor, NeonStorageAdapter } from "../src/adapter.js";

describe("PR 2 storage-neon hardening", () => {
  it("detects silent HTTP 200 error payloads and scrubs credentials in fetch failures", async () => {
    const conn = "postgresql://user:" + "SuperSecret99@ep-test.neon.tech/neondb";
    const errExec = createHttpSqlExecutor({
      connectionString: conn,
      fetchImpl: async () =>
        new Response(JSON.stringify({ error: { message: `bad auth for ${conn}` } }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
    });
    await expect(errExec.query("SELECT 1")).rejects.toThrow(/\[REDACTED:SECRET\]/);

    const netExec = createHttpSqlExecutor({
      connectionString: conn,
      fetchImpl: async () => {
        throw new Error(`connect failed ${conn}`);
      },
    });
    await expect(netExec.query("SELECT 1")).rejects.toThrow(/\[REDACTED:SECRET\]/);
  });

  it("enforces scopeToBranch in getRun and avoids autoInit deadlock", async () => {
    const queries: Array<{ sql: string; params: unknown[] }> = [];
    const adapter = new NeonStorageAdapter({
      autoInit: true,
      scopeToBranch: true,
      branch: "feature/test",
      executor: {
        async query<TRow>(sql: string, params: unknown[] = []) {
          queries.push({ sql, params });
          return { rows: [] as TRow[] };
        },
      },
    });
    const run = await adapter.getRun("run-123");
    expect(run).toBeNull();
    const selectCall = queries.find((q) => q.sql.includes("SELECT report_json"));
    expect(selectCall?.sql).toContain("branch = $2");
    expect(selectCall?.params).toEqual(["run-123", "feature/test"]);
  });
});
