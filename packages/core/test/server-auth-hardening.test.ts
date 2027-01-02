// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/server-auth-hardening.test.ts
// language: TypeScript | runtime: Node >= 20 (Vitest) | EV-15 serve auth, Host/Origin, and remote-bind hardening tests

import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { request as httpRequest, type IncomingHttpHeaders } from "node:http";
import { createConnection } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { withVCR } from "../src/cassette.js";
import { runCli } from "../src/cli.js";
import { EvalVCRInputError } from "../src/runner.js";
import { isLoopbackHost, startServer } from "../src/server.js";
import { createLocalStorage } from "../src/storage/index.js";
import type { ReportV1 } from "../src/types.js";

const here = dirname(fileURLToPath(import.meta.url));
const cliDistPath = resolve(here, "../dist/cli.js");
const VALID_TOKEN = "evalvcr-test-auth-token-0123456789abcdef";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-server-auth-"));
  tempDirs.push(dir);
  return dir;
}

function rawHttpGet(options: {
  port: number;
  path: string;
  headers?: Record<string, string>;
}): Promise<{
  status: number;
  headers: IncomingHttpHeaders;
  body: string;
}> {
  return new Promise((resolvePromise, rejectPromise) => {
    const req = httpRequest(
      {
        hostname: "127.0.0.1",
        port: options.port,
        path: options.path,
        method: "GET",
        headers: options.headers,
      },
      (res) => {
        let body = "";
        res.setEncoding("utf8");
        res.on("data", (chunk: string) => {
          body += chunk;
        });
        res.on("end", () => {
          resolvePromise({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body,
          });
        });
      }
    );
    req.on("error", rejectPromise);
    req.end();
  });
}

function rawTcpHttpGet(
  port: number,
  rawRequest: string
): Promise<{ status: number; body: string }> {
  return new Promise((resolvePromise, rejectPromise) => {
    const socket = createConnection({ host: "127.0.0.1", port }, () => {
      socket.write(rawRequest);
    });
    let rawResponse = "";
    socket.setEncoding("utf8");
    socket.on("data", (chunk: string) => {
      rawResponse += chunk;
    });
    socket.on("end", () => {
      const splitIdx = rawResponse.indexOf("\r\n\r\n");
      const head = splitIdx === -1 ? rawResponse : rawResponse.slice(0, splitIdx);
      const body = splitIdx === -1 ? "" : rawResponse.slice(splitIdx + 4);
      const statusLine = head.split("\r\n")[0] ?? "";
      const match = /^HTTP\/\d+\.\d+\s+(\d{3})\b/.exec(statusLine);
      resolvePromise({
        status: match ? Number(match[1]) : 0,
        body,
      });
    });
    socket.on("error", rejectPromise);
  });
}

async function captureCli(
  argv: string[]
): Promise<{ code: number; stdout: string; stderr: string }> {
  let stdout = "";
  let stderr = "";
  const outSpy = vi
    .spyOn(process.stdout, "write")
    .mockImplementation((chunk: string | Uint8Array) => {
      stdout += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
      return true;
    });
  const errSpy = vi
    .spyOn(process.stderr, "write")
    .mockImplementation((chunk: string | Uint8Array) => {
      stderr += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
      return true;
    });
  try {
    const code = await runCli(argv);
    return { code, stdout, stderr };
  } finally {
    outSpy.mockRestore();
    errSpy.mockRestore();
  }
}

async function seedServerFixture(dir: string): Promise<{
  storageDir: string;
  cassetteDir: string;
  runId: string;
  cassetteName: string;
}> {
  const cassetteDir = join(dir, "cassettes");
  const runId = "auth-run-1";
  const cassetteName = "auth-cassette";

  const report: ReportV1 = {
    schemaVersion: "evalvcr.report.v1",
    runId,
    createdAt: "2026-12-20T00:00:00.000Z",
    durationMs: 12,
    mode: "replay",
    runtime: { language: "typescript", version: process.version },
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
      totalDurationMs: 12,
      totalTokens: 0,
      totalCostUsd: 0,
      findingsCount: 0,
      findingsBySeverity: { error: 0, warning: 0, info: 0 },
    },
    suites: [],
    findings: [],
  };

  const storage = await createLocalStorage(dir);
  await storage.saveRun(report);
  await storage.close();

  await withVCR(
    { name: cassetteName, cassetteDir, mode: "record" },
    async (vcr) => {
      await vcr.interact({
        kind: "http.fetch",
        provider: "example.com",
        request: { method: "GET", target: "https://example.com/status" },
        execute: () => ({ response: { status: 200, body: { ok: true } } }),
      });
    }
  );

  return { storageDir: dir, cassetteDir, runId, cassetteName };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe("isLoopbackHost", () => {
  it("accepts standard IPv4 and IPv6 loopback hosts", () => {
    for (const host of [
      "localhost",
      "LOCALHOST",
      " 127.0.0.1 ",
      "127.0.0.2",
      "127.255.255.254",
      "::1",
      "[::1]",
    ]) {
      expect(isLoopbackHost(host), host).toBe(true);
    }
  });

  it("rejects wildcard, LAN, octal, malformed, and empty hosts", () => {
    for (const host of [
      "",
      "   ",
      "0.0.0.0",
      "::",
      "[::]",
      "192.168.1.10",
      "10.0.0.1",
      "127.256.0.1",
      "127.01.0.1",
      "127.0.0",
      "localhost.evil.example",
      "example.com",
    ]) {
      expect(isLoopbackHost(host), host).toBe(false);
    }
  });
});

describe("startServer remote-bind and auth fail-closed validation (SERV-E05)", () => {
  it("rejects empty host, non-loopback without allowRemote/token, short tokens, and invalid allowedHosts without leaking secrets", async () => {
    const dir = makeTempDir();

    await expect(
      startServer({ host: "   ", port: 0, storageDir: dir })
    ).rejects.toThrow(EvalVCRInputError);

    await expect(
      startServer({ host: "0.0.0.0", port: 0, storageDir: dir })
    ).rejects.toThrow(/--allow-remote/i);

    await expect(
      startServer({
        host: "0.0.0.0",
        port: 0,
        storageDir: dir,
        allowRemote: true,
      })
    ).rejects.toThrow(/at least 16 characters/i);

    const shortRemoteSecret = "short-remote-15";
    let remoteErr: unknown;
    try {
      await startServer({
        host: "0.0.0.0",
        port: 0,
        storageDir: dir,
        allowRemote: true,
        authToken: shortRemoteSecret,
      });
    } catch (err) {
      remoteErr = err;
    }
    expect(remoteErr).toBeInstanceOf(EvalVCRInputError);
    expect(String(remoteErr)).not.toContain(shortRemoteSecret);

    const paddedShortSecret = "   short-pad   ";
    let paddedErr: unknown;
    try {
      await startServer({
        host: "0.0.0.0",
        port: 0,
        storageDir: dir,
        allowRemote: true,
        authToken: paddedShortSecret,
      });
    } catch (err) {
      paddedErr = err;
    }
    expect(paddedErr).toBeInstanceOf(EvalVCRInputError);
    expect(String(paddedErr)).not.toContain("short-pad");

    const shortLoopbackSecret = "tiny-loop-secret";
    let loopErr: unknown;
    try {
      await startServer({
        host: "127.0.0.1",
        port: 0,
        storageDir: dir,
        authToken: shortLoopbackSecret.slice(0, 12),
      });
    } catch (err) {
      loopErr = err;
    }
    expect(loopErr).toBeInstanceOf(EvalVCRInputError);
    expect(String(loopErr)).not.toContain("tiny-loop");

    await expect(
      startServer({
        host: "0.0.0.0",
        port: 0,
        storageDir: dir,
        allowRemote: true,
        authToken: VALID_TOKEN,
        allowedHosts: ["bad host/evil"],
      })
    ).rejects.toThrow(EvalVCRInputError);
  });
});

describe("startServer API auth, Host allowlist, and Origin enforcement (SERV-E05..E06)", () => {
  it("protects every /api/* route with constant-time Bearer or X-EvalVCR-Token and rejects query-string tokens", async () => {
    const dir = makeTempDir();
    const fixture = await seedServerFixture(dir);
    const handle = await startServer({
      host: "0.0.0.0",
      port: 0,
      storageDir: fixture.storageDir,
      cassetteDir: fixture.cassetteDir,
      allowRemote: true,
      authToken: VALID_TOKEN,
      allowedHosts: ["inspector.internal:4310"],
    });

    try {
      const apiPaths = [
        "/api/health",
        "/api/runs",
        `/api/runs/${fixture.runId}`,
        `/api/runs/${fixture.runId}/sarif`,
        `/api/runs/${fixture.runId}/otlp`,
        "/api/cassettes",
        `/api/cassettes/${fixture.cassetteName}`,
        `/api/cassettes/${fixture.cassetteName}/doctor`,
        `/api/cassettes/${fixture.cassetteName}/otlp`,
        `/api/diff?left=${fixture.cassetteName}&right=${fixture.cassetteName}`,
        `/api/report-diff?baseline=${fixture.runId}&current=${fixture.runId}`,
      ];

      const hostHeader = `127.0.0.1:${handle.port}`;

      for (const apiPath of apiPaths) {
        const unauth = await rawHttpGet({
          port: handle.port,
          path: apiPath,
          headers: { host: hostHeader },
        });
        expect(unauth.status, `unauth ${apiPath}`).toBe(401);
        expect(unauth.headers["www-authenticate"]).toBe(
          'Bearer realm="evalvcr"'
        );
        expect(JSON.parse(unauth.body)).toEqual({ error: "Unauthorized" });

        const sep = apiPath.includes("?") ? "&" : "?";
        const queryTokenRes = await rawHttpGet({
          port: handle.port,
          path: `${apiPath}${sep}token=${encodeURIComponent(VALID_TOKEN)}`,
          headers: { host: hostHeader },
        });
        expect(queryTokenRes.status, `query-token ${apiPath}`).toBe(401);

        const bearerOk = await rawHttpGet({
          port: handle.port,
          path: apiPath,
          headers: {
            host: hostHeader,
            authorization: `Bearer ${VALID_TOKEN}`,
          },
        });
        expect(bearerOk.status, `bearer ${apiPath}`).toBe(200);

        const customOk = await rawHttpGet({
          port: handle.port,
          path: apiPath,
          headers: {
            host: hostHeader,
            "x-evalvcr-token": VALID_TOKEN,
          },
        });
        expect(customOk.status, `custom-header ${apiPath}`).toBe(200);
      }

      // Wrong token, wrong Bearer + valid X-EvalVCR-Token, and case-insensitive Bearer
      const wrongBearer = await rawHttpGet({
        port: handle.port,
        path: "/api/health",
        headers: {
          host: hostHeader,
          authorization: "Bearer wrong-token-value-000000",
          "x-evalvcr-token": VALID_TOKEN,
        },
      });
      expect(wrongBearer.status).toBe(401);

      const wrongCustom = await rawHttpGet({
        port: handle.port,
        path: "/api/health",
        headers: {
          host: hostHeader,
          "x-evalvcr-token": "wrong-token-value-000000",
        },
      });
      expect(wrongCustom.status).toBe(401);

      const lowerBearer = await rawHttpGet({
        port: handle.port,
        path: "/api/health",
        headers: {
          host: hostHeader,
          authorization: `bearer\t ${VALID_TOKEN}`,
        },
      });
      expect(lowerBearer.status).toBe(200);

      // Static UI remains accessible without auth and enforces strict CSP
      const htmlRes = await rawHttpGet({
        port: handle.port,
        path: "/",
        headers: { host: hostHeader },
      });
      expect(htmlRes.status).toBe(200);
      const csp = String(htmlRes.headers["content-security-policy"] ?? "");
      expect(csp).toContain("script-src 'self'");
      expect(csp).not.toMatch(/script-src [^;]*unsafe-inline/);

      const appJsRes = await rawHttpGet({
        port: handle.port,
        path: "/app.js",
        headers: { host: hostHeader },
      });
      expect(appJsRes.status).toBe(200);
      expect(() => new Function(appJsRes.body)).not.toThrow();
      expect(appJsRes.body).toContain("X-EvalVCR-Token");
      expect(appJsRes.body).toContain("sessionStorage");
      expect(appJsRes.body).toContain("evalvcrAuthTokenInput");
      expect(appJsRes.body).not.toMatch(/\beval\s*\(/);

      // Host allowlist enforcement
      const allowedRemoteHost = await rawHttpGet({
        port: handle.port,
        path: "/api/health",
        headers: {
          host: `inspector.internal:${handle.port}`,
          authorization: `Bearer ${VALID_TOKEN}`,
        },
      });
      expect(allowedRemoteHost.status).toBe(200);

      const ipv6LoopbackHost = await rawHttpGet({
        port: handle.port,
        path: "/api/health",
        headers: {
          host: `[::1]:${handle.port}`,
          authorization: `Bearer ${VALID_TOKEN}`,
        },
      });
      expect(ipv6LoopbackHost.status).toBe(200);

      const disallowedRemoteHost = await rawHttpGet({
        port: handle.port,
        path: "/api/health",
        headers: {
          host: `other.internal:${handle.port}`,
          authorization: `Bearer ${VALID_TOKEN}`,
        },
      });
      expect(disallowedRemoteHost.status).toBe(403);
      expect(JSON.parse(disallowedRemoteHost.body)).toEqual({
        error: "Forbidden Host header",
      });

      const emptyHostRes = await rawTcpHttpGet(
        handle.port,
        `GET /api/health HTTP/1.0\r\nHost: \r\nAuthorization: Bearer ${VALID_TOKEN}\r\nConnection: close\r\n\r\n`
      );
      expect(emptyHostRes.status, "empty Host header").toBe(403);
      expect(JSON.parse(emptyHostRes.body)).toEqual({
        error: "Forbidden Host header",
      });

      const missingHostRes = await rawTcpHttpGet(
        handle.port,
        `GET /api/health HTTP/1.0\r\nAuthorization: Bearer ${VALID_TOKEN}\r\nConnection: close\r\n\r\n`
      );
      expect(missingHostRes.status, "missing Host header").toBe(403);
      expect(JSON.parse(missingHostRes.body)).toEqual({
        error: "Forbidden Host header",
      });

      const malformedHosts = [
        "bad host",
        "127.0.0.1/evil",
        "127.0.0.1\\evil",
        "user@127.0.0.1",
        "127.0.0.1?q=1",
        "127.0.0.1#frag",
        "127.0.0.1:0",
        "127.0.0.1:99999",
        "a:b:c",
        ".localhost",
        "localhost.",
        "a..b",
        "[::1]:99999",
        "[not-valid-v6]",
      ];
      for (const badHost of malformedHosts) {
        const res = await rawHttpGet({
          port: handle.port,
          path: "/api/health",
          headers: {
            host: badHost,
            authorization: `Bearer ${VALID_TOKEN}`,
          },
        });
        expect(res.status, `host=${JSON.stringify(badHost)}`).toBe(403);
        expect(JSON.parse(res.body)).toEqual({
          error: "Forbidden Host header",
        });
      }

      // Origin enforcement (exact host + port match, no cross-origin / userinfo / path spoof)
      const sameOriginLoopback = await rawHttpGet({
        port: handle.port,
        path: "/api/health",
        headers: {
          host: hostHeader,
          origin: `http://${hostHeader}`,
          authorization: `Bearer ${VALID_TOKEN}`,
        },
      });
      expect(sameOriginLoopback.status).toBe(200);

      const sameOriginRemoteHttps = await rawHttpGet({
        port: handle.port,
        path: "/api/health",
        headers: {
          host: `inspector.internal:${handle.port}`,
          origin: `https://inspector.internal:${handle.port}`,
          authorization: `Bearer ${VALID_TOKEN}`,
        },
      });
      expect(sameOriginRemoteHttps.status).toBe(200);

      const badOrigins = [
        "https://evil.example",
        "http://127.0.0.1:9999",
        "null",
        "file:///etc/passwd",
        `http://user@${hostHeader}`,
        `http://${hostHeader}/path`,
        `http://${hostHeader}?a=1`,
        "not a url",
      ];
      for (const badOrigin of badOrigins) {
        const res = await rawHttpGet({
          port: handle.port,
          path: "/api/health",
          headers: {
            host: hostHeader,
            origin: badOrigin,
            authorization: `Bearer ${VALID_TOKEN}`,
          },
        });
        expect(res.status, `origin=${JSON.stringify(badOrigin)}`).toBe(403);
        expect(JSON.parse(res.body)).toEqual({
          error: "Forbidden Origin header",
        });
      }
    } finally {
      await handle.close();
    }
  });

  it("enforces optional authToken on loopback and allows arbitrary valid Host when remote has no allowedHosts", async () => {
    const dirA = makeTempDir();
    const loopbackAuth = await startServer({
      host: "127.0.0.1",
      port: 0,
      storageDir: dirA,
      authToken: VALID_TOKEN,
    });
    try {
      const hostHeader = `127.0.0.1:${loopbackAuth.port}`;
      const denied = await rawHttpGet({
        port: loopbackAuth.port,
        path: "/api/health",
        headers: { host: hostHeader },
      });
      expect(denied.status).toBe(401);

      const allowed = await rawHttpGet({
        port: loopbackAuth.port,
        path: "/api/health",
        headers: {
          host: hostHeader,
          "x-evalvcr-token": VALID_TOKEN,
        },
      });
      expect(allowed.status).toBe(200);

      const nonLoopbackHost = await rawHttpGet({
        port: loopbackAuth.port,
        path: "/api/health",
        headers: {
          host: `remote.example.test:${loopbackAuth.port}`,
          "x-evalvcr-token": VALID_TOKEN,
        },
      });
      expect(nonLoopbackHost.status).toBe(403);
    } finally {
      await loopbackAuth.close();
    }

    const dirB = makeTempDir();
    const remoteAnyHost = await startServer({
      host: "0.0.0.0",
      port: 0,
      storageDir: dirB,
      allowRemote: true,
      authToken: VALID_TOKEN,
    });
    try {
      const validRemoteHost = await rawHttpGet({
        port: remoteAnyHost.port,
        path: "/api/health",
        headers: {
          host: `ci-inspector.example.test:${remoteAnyHost.port}`,
          authorization: `Bearer ${VALID_TOKEN}`,
        },
      });
      expect(validRemoteHost.status).toBe(200);
    } finally {
      await remoteAnyHost.close();
    }
  });
});

describe("CLI serve --allow-remote and --auth-token flags", () => {
  it("documents remote auth flags in --help and fails closed with exit code 2 without echoing tokens", async () => {
    const helpRes = await captureCli(["--help"]);
    expect(helpRes.code).toBe(0);
    expect(helpRes.stdout).toContain("--allow-remote");
    expect(helpRes.stdout).toContain("--auth-token");
    expect(helpRes.stdout).toContain("EVALVCR_SERVE_TOKEN");

    const res1 = await captureCli(["serve", "--host", "0.0.0.0"]);
    expect(res1.code).toBe(2);
    expect(res1.stderr).toContain("--allow-remote");

    const shortCliToken = "cli-short-123";
    const res2 = await captureCli([
      "serve",
      "--host",
      "0.0.0.0",
      "--allow-remote",
      "--auth-token",
      shortCliToken,
    ]);
    expect(res2.code).toBe(2);
    expect(res2.stderr).not.toContain(shortCliToken);

    // Real subprocess check using EVALVCR_SERVE_TOKEN env fallback
    const shortEnvToken = "env-short-999";
    const proc = spawnSync(
      process.execPath,
      [cliDistPath, "serve", "--host", "0.0.0.0", "--allow-remote"],
      {
        encoding: "utf8",
        env: { ...process.env, EVALVCR_SERVE_TOKEN: shortEnvToken },
      }
    );
    expect(proc.status).toBe(2);
    expect(proc.stderr).not.toContain(shortEnvToken);
    expect(proc.stderr).not.toMatch(/^\s+at\s+/m);
  });
});
