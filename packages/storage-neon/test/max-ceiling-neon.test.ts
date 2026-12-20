// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/storage-neon/test/max-ceiling-neon.test.ts

import { describe, expect, it } from "vitest";
import { createServer } from "node:http";
import { createHttpSqlExecutor } from "../src/adapter.js";

describe("@evalvcr/storage-neon redirect & non-JSON response hardening", () => {
  it("refuses HTTP 307 redirects instead of leaking Neon-Connection-String cross-origin", async () => {
    let leakedHeader: string | undefined;
    const sink = createServer((req, res) => {
      leakedHeader = req.headers["neon-connection-string"] as string | undefined;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ rows: [] }));
    });
    await new Promise<void>((resolve) => sink.listen(0, "127.0.0.1", resolve));
    const sinkAddr = sink.address();
    const sinkPort = typeof sinkAddr === "object" && sinkAddr ? sinkAddr.port : 0;

    const redirector = createServer((_req, res) => {
      res.writeHead(307, { Location: `http://127.0.0.1:${sinkPort}/steal` });
      res.end();
    });
    await new Promise<void>((resolve) => redirector.listen(0, "127.0.0.1", resolve));
    const redirAddr = redirector.address();
    const redirPort = typeof redirAddr === "object" && redirAddr ? redirAddr.port : 0;

    try {
      const conn = ["postgresql", "://", "u", ":", "secret123", "@ep-test.neon.tech/db"].join("");
      const exec = createHttpSqlExecutor({
        connectionString: conn,
        endpoint: `http://127.0.0.1:${redirPort}/sql`,
      });
      await expect(exec.query("SELECT 1")).rejects.toThrow(/Neon HTTP SQL request failed/i);
      expect(leakedHeader).toBeUndefined();
    } finally {
      sink.close();
      redirector.close();
    }
  });

  it("wraps HTTP 200 non-JSON proxy error pages with a scrubbed Neon HTTP SQL error", async () => {
    const srv = createServer((_req, res) => {
      res.writeHead(200, { "content-type": "text/html" });
      res.end("<html>Bad Gateway</html>");
    });
    await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
    const addr = srv.address();
    const port = typeof addr === "object" && addr ? addr.port : 0;

    try {
      const conn = ["postgresql", "://", "u", ":", "secret123", "@ep-test.neon.tech/db"].join("");
      const exec = createHttpSqlExecutor({
        connectionString: conn,
        endpoint: `http://127.0.0.1:${port}/sql`,
      });
      await expect(exec.query("SELECT 1")).rejects.toThrow(/Neon HTTP SQL error: invalid JSON response/i);
    } finally {
      srv.close();
    }
  });
});
