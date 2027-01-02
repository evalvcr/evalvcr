// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/mcp-filesystem-matrix.test.ts
// language: TypeScript | runtime: Node >= 20 (Vitest) | EV-29 MCP filesystem containment, TOCTOU, Windows junction & stdio framing matrix

import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { PassThrough } from "node:stream";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import {
  createMcpServer,
  readLocalTextFile,
  startMcpStdioServer,
  type InspectCassetteResult,
  type McpJsonRpcResponse,
  type McpToolCallResult,
  type ScrubCheckResult,
  type VerifyCassetteResult,
} from "../src/mcp-server.js";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "../../..");
const sampleCassetteAbs = join(
  repoRoot,
  "examples/ts-agent-eval/cassettes/support-agent-mcp--refund-lookup-and-reply.evalvcr.json"
);
const sampleReportAbs = join(
  repoRoot,
  "packages/core/test/fixtures/junit/report.json"
);

const tempDirs: string[] = [];

function makeTempDir(prefix = "evalvcr-mcp-matrix-"): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  tempDirs.push(dir);
  return dir;
}

function trySymlink(
  target: string,
  linkPath: string,
  type?: "file" | "dir" | "junction"
): boolean {
  try {
    symlinkSync(target, linkPath, type);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "EPERM" || code === "EACCES") {
      return false;
    }
    throw err;
  }
}

function parseOkPayload<T>(resp: McpJsonRpcResponse | null): T {
  expect(resp).not.toBeNull();
  expect(resp!.error).toBeUndefined();
  const res = resp!.result as McpToolCallResult;
  expect(res.isError).toBe(false);
  return JSON.parse(res.content[0].text) as T;
}

async function runStdioChunks(
  chunks: Array<Buffer | string>,
  options: { rootDir: string; maxMessageBytes?: number }
): Promise<McpJsonRpcResponse[]> {
  const input = new PassThrough();
  const output = new PassThrough();
  let rawOut = "";
  output.setEncoding("utf8");
  output.on("data", (chunk: string) => {
    rawOut += chunk;
  });

  const handle = startMcpStdioServer({
    input,
    output,
    rootDir: options.rootDir,
    ...(options.maxMessageBytes !== undefined
      ? { maxMessageBytes: options.maxMessageBytes }
      : {}),
  });

  for (const chunk of chunks) {
    input.write(chunk);
  }
  input.end();
  await handle.done;

  return rawOut
    .split("\n")
    .filter((line) => line.length > 0)
    .map((line) => JSON.parse(line) as McpJsonRpcResponse);
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe("MCP filesystem containment: symlinks, dangling links, and cycles (MCP-E01)", () => {
  it("rejects external file/dir symlinks, chained escapes, broken external symlinks, and symlink cycles while allowing internal symlinks", async () => {
    const root = makeTempDir("evalvcr-mcp-root-");
    const outside = makeTempDir("evalvcr-mcp-outside-");

    const insideFile = join(root, "inside.evalvcr.json");
    const outsideFile = join(outside, "secret.evalvcr.json");
    const outsideReport = join(outside, "outside-report.json");
    copyFileSync(sampleCassetteAbs, insideFile);
    copyFileSync(sampleCassetteAbs, outsideFile);
    copyFileSync(sampleReportAbs, outsideReport);

    const server = createMcpServer({ rootDir: root });

    // External file symlink
    const extFileLink = join(root, "ext-file.evalvcr.json");
    const hasFileSymlink = trySymlink(outsideFile, extFileLink, "file");
    if (hasFileSymlink) {
      for (const toolName of [
        "evalvcr_inspect_cassette",
        "evalvcr_verify_cassette",
        "evalvcr_scrub_check",
      ]) {
        const resp = await server.handleMessage({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: {
            name: toolName,
            arguments: { path: "ext-file.evalvcr.json" },
          },
        });
        expect(resp?.error?.code, toolName).toBe(-32602);
        expect(resp?.error?.message).toContain("escapes workspace root");
      }

      // Chained symlink hop1 -> hop2 -> outsideFile
      const hop2 = join(root, "hop2.evalvcr.json");
      const hop1 = join(root, "hop1.evalvcr.json");
      expect(trySymlink(outsideFile, hop2, "file")).toBe(true);
      expect(trySymlink(hop2, hop1, "file")).toBe(true);
      const chainResp = await server.handleMessage({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "evalvcr_inspect_cassette",
          arguments: { path: "hop1.evalvcr.json" },
        },
      });
      expect(chainResp?.error?.code).toBe(-32602);
      expect(chainResp?.error?.message).toContain("escapes workspace root");

      // Broken / dangling external file symlink -> must reject with -32602 (not File not found)
      const danglingExt = join(root, "dangling-ext.evalvcr.json");
      expect(
        trySymlink(join(outside, "does-not-exist.evalvcr.json"), danglingExt, "file")
      ).toBe(true);
      const danglingResp = await server.handleMessage({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "evalvcr_inspect_cassette",
          arguments: { path: "dangling-ext.evalvcr.json" },
        },
      });
      expect(danglingResp?.error?.code).toBe(-32602);
      expect(danglingResp?.error?.message).toContain("escapes workspace root");

      // Symlink cycle loopA -> loopB -> loopA -> must reject with -32602 symlink loop
      const loopA = join(root, "loop-a.evalvcr.json");
      const loopB = join(root, "loop-b.evalvcr.json");
      expect(trySymlink(loopB, loopA, "file")).toBe(true);
      expect(trySymlink(loopA, loopB, "file")).toBe(true);
      const loopResp = await server.handleMessage({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: {
          name: "evalvcr_inspect_cassette",
          arguments: { path: "loop-a.evalvcr.json" },
        },
      });
      expect(loopResp?.error?.code).toBe(-32602);
      expect(loopResp?.error?.message).toContain("symlink loop");

      // Internal valid symlink stays allowed and deduplicated in scrub_check
      const internalLink = join(root, "alias.evalvcr.json");
      expect(trySymlink(insideFile, internalLink, "file")).toBe(true);
      const aliasOk = parseOkPayload<InspectCassetteResult>(
        await server.handleMessage({
          jsonrpc: "2.0",
          id: 5,
          method: "tools/call",
          params: {
            name: "evalvcr_inspect_cassette",
            arguments: { path: "alias.evalvcr.json" },
          },
        })
      );
      expect(aliasOk.schemaVersion).toBe("evalvcr.cassette.v1");
    }

    // External dir symlink (or junction fallback on Windows)
    const dirLinkType = process.platform === "win32" ? "junction" : "dir";
    const extDirLink = join(root, "ext-dir");
    expect(trySymlink(outside, extDirLink, dirLinkType)).toBe(true);

    const extDirChildResp = await server.handleMessage({
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: {
        name: "evalvcr_inspect_cassette",
        arguments: { path: "ext-dir/secret.evalvcr.json" },
      },
    });
    expect(extDirChildResp?.error?.code).toBe(-32602);
    expect(extDirChildResp?.error?.message).toContain("escapes workspace root");

    // Non-existent file under an escaping directory link must still reject with -32602
    const extDirMissingResp = await server.handleMessage({
      jsonrpc: "2.0",
      id: 7,
      method: "tools/call",
      params: {
        name: "evalvcr_inspect_cassette",
        arguments: { path: "ext-dir/missing.evalvcr.json" },
      },
    });
    expect(extDirMissingResp?.error?.code).toBe(-32602);
    expect(extDirMissingResp?.error?.message).toContain("escapes workspace root");

    // Diff reports rejecting external link on either side
    const extReportDiff = await server.handleMessage({
      jsonrpc: "2.0",
      id: 8,
      method: "tools/call",
      params: {
        name: "evalvcr_diff_reports",
        arguments: {
          baselinePath: "ext-dir/outside-report.json",
          currentPath: "ext-dir/outside-report.json",
        },
      },
    });
    expect(extReportDiff?.error?.code).toBe(-32602);

    // Internal directory cycle (sub/back -> root) must terminate cleanly in scrub_check
    const subDir = join(root, "sub");
    mkdirSync(subDir);
    const cycleDirLink = join(subDir, "back-to-root");
    expect(trySymlink(root, cycleDirLink, dirLinkType)).toBe(true);

    // Recursive scrub_check must skip external links, dangling links, and cycles, scanning only inside.evalvcr.json once
    const scrub = parseOkPayload<ScrubCheckResult>(
      await server.handleMessage({
        jsonrpc: "2.0",
        id: 9,
        method: "tools/call",
        params: {
          name: "evalvcr_scrub_check",
          arguments: { path: "." },
        },
      })
    );
    expect(scrub.clean).toBe(true);
    expect(scrub.checkedFiles).toBe(1);
    expect(scrub.files.map((f) => f.file)).toEqual(["inside.evalvcr.json"]);
  });
});

describe("MCP OS path-escape matrix & Windows junction isolation (MCP-E02)", () => {
  it("rejects sibling prefix collisions, UNC/URI/drive-relative/control/oversize paths, and platform-specific tricks", async () => {
    const parent = makeTempDir("evalvcr-mcp-prefix-");
    const root = join(parent, "ws");
    const sibling = join(parent, "ws-evil");
    mkdirSync(root);
    mkdirSync(sibling);

    copyFileSync(sampleCassetteAbs, join(root, "safe.evalvcr.json"));
    const siblingFile = join(sibling, "steal.evalvcr.json");
    copyFileSync(sampleCassetteAbs, siblingFile);

    const server = createMcpServer({ rootDir: root });

    const crossPlatformInvalid = [
      siblingFile,
      "\\\\server\\share\\a.evalvcr.json",
      "//server/share/a.evalvcr.json",
      "C:relative.evalvcr.json",
      "file:///etc/passwd",
      "http://127.0.0.1/a.json",
      "data:text/plain,hello",
      "safe.evalvcr.json\x00.txt",
      "safe.evalvcr.json\x1f",
      "safe.evalvcr.json\x7f",
      "a".repeat(4097),
    ];

    for (const badPath of crossPlatformInvalid) {
      const resp = await server.handleMessage({
        jsonrpc: "2.0",
        id: 10,
        method: "tools/call",
        params: {
          name: "evalvcr_inspect_cassette",
          arguments: { path: badPath },
        },
      });
      expect(resp?.error?.code, `path=${badPath.slice(0, 60)}`).toBe(-32602);
    }

    if (process.platform === "win32") {
      const winInvalid = [
        "safe.evalvcr.json:stream",
        "sub/safe.evalvcr.json:$DATA",
        "safe.evalvcr.json.",
        "safe.evalvcr.json ",
        "sub./safe.evalvcr.json",
        "CON",
        "PRN.evalvcr.json",
        "AUX",
        "NUL.json",
        "COM1",
        "LPT9.evalvcr.json",
        "nested/nul.evalvcr.json",
      ];
      for (const badWinPath of winInvalid) {
        const resp = await server.handleMessage({
          jsonrpc: "2.0",
          id: 11,
          method: "tools/call",
          params: {
            name: "evalvcr_inspect_cassette",
            arguments: { path: badWinPath },
          },
        });
        expect(resp?.error?.code, `winPath=${JSON.stringify(badWinPath)}`).toBe(
          -32602
        );
      }

      // Case-insensitive valid in-root access on Windows
      const upperServer = createMcpServer({ rootDir: root.toUpperCase() });
      const caseOk = parseOkPayload<InspectCassetteResult>(
        await upperServer.handleMessage({
          jsonrpc: "2.0",
          id: 12,
          method: "tools/call",
          params: {
            name: "evalvcr_inspect_cassette",
            arguments: { path: join(root.toLowerCase(), "SAFE.EVALVCR.JSON") },
          },
        })
      );
      expect(caseOk.schemaVersion).toBe("evalvcr.cassette.v1");

      // Real Windows directory junction pointing outside root
      const junctionPath = join(root, "win-junction");
      symlinkSync(sibling, junctionPath, "junction");
      const juncDirect = await server.handleMessage({
        jsonrpc: "2.0",
        id: 13,
        method: "tools/call",
        params: {
          name: "evalvcr_inspect_cassette",
          arguments: { path: "win-junction/steal.evalvcr.json" },
        },
      });
      expect(juncDirect?.error?.code).toBe(-32602);
      expect(juncDirect?.error?.message).toContain("escapes workspace root");

      const juncScrub = parseOkPayload<ScrubCheckResult>(
        await server.handleMessage({
          jsonrpc: "2.0",
          id: 14,
          method: "tools/call",
          params: {
            name: "evalvcr_scrub_check",
            arguments: { path: "." },
          },
        })
      );
      expect(juncScrub.checkedFiles).toBe(1);
      expect(juncScrub.files.map((f) => f.file)).toEqual(["safe.evalvcr.json"]);
    }
  });
});

describe("MCP file-type, size-cap, UTF-8, and TOCTOU fd-read hardening (MCP-E03)", () => {
  it("enforces exact maxFileBytes boundary, multi-chunk >64KiB reads, BOM stripping, UTF-8 validation, and closes fds on error", async () => {
    const root = makeTempDir("evalvcr-mcp-read-");
    const outside = makeTempDir("evalvcr-mcp-read-out-");
    const rootReal = realpathSync(root);

    const exactBytes = 128;
    const exactFile = join(root, "exact.txt");
    writeFileSync(exactFile, "a".repeat(exactBytes), "utf8");
    expect(readLocalTextFile(exactFile, "exact.txt", exactBytes, rootReal)).toBe(
      "a".repeat(exactBytes)
    );

    const overFile = join(root, "over.txt");
    writeFileSync(overFile, "a".repeat(exactBytes + 1), "utf8");
    expect(() =>
      readLocalTextFile(overFile, "over.txt", exactBytes, rootReal)
    ).toThrow(/exceeds maximum allowed size/);
    // Immediately unlink to verify no file descriptor leak (especially on Windows)
    unlinkSync(overFile);

    // Multi-chunk (> 64 KiB) read with UTF-8 BOM
    const largePayload = `\uFEFF${"x".repeat(150 * 1024)}`;
    const largeFile = join(root, "large.txt");
    writeFileSync(largeFile, largePayload, "utf8");
    const largeRead = readLocalTextFile(
      largeFile,
      "large.txt",
      200 * 1024,
      rootReal
    );
    expect(largeRead.length).toBe(150 * 1024);
    expect(largeRead.startsWith("x")).toBe(true);

    // Invalid UTF-8 bytes
    const badUtf8 = join(root, "bad-utf8.evalvcr.json");
    writeFileSync(badUtf8, Buffer.from([0xff, 0xfe, 0x80, 0x81]));
    expect(() =>
      readLocalTextFile(badUtf8, "bad-utf8.evalvcr.json", 1024, rootReal)
    ).toThrow(/Unable to read file/);

    const server = createMcpServer({ rootDir: root, maxFileBytes: 256 });
    const verifyBadUtf8 = parseOkPayload<VerifyCassetteResult>(
      await server.handleMessage({
        jsonrpc: "2.0",
        id: 20,
        method: "tools/call",
        params: {
          name: "evalvcr_verify_cassette",
          arguments: { path: "bad-utf8.evalvcr.json" },
        },
      })
    );
    expect(verifyBadUtf8.valid).toBe(false);
    expect(verifyBadUtf8.issues[0]).toContain("Unable to read file");

    // Oversized file through MCP tool returns isError: true
    copyFileSync(sampleCassetteAbs, join(root, "big.evalvcr.json"));
    const bigResp = await server.handleMessage({
      jsonrpc: "2.0",
      id: 21,
      method: "tools/call",
      params: {
        name: "evalvcr_inspect_cassette",
        arguments: { path: "big.evalvcr.json" },
      },
    });
    const bigRes = bigResp?.result as McpToolCallResult;
    expect(bigRes.isError).toBe(true);
    expect(bigRes.content[0].text).toContain("exceeds maximum allowed size");

    // Directory passed directly to readLocalTextFile
    const subDir = join(root, "nested-dir");
    mkdirSync(subDir);
    expect(() =>
      readLocalTextFile(subDir, "nested-dir", 1024, rootReal)
    ).toThrow(/Expected a file but got directory/);

    // Missing file
    expect(() =>
      readLocalTextFile(join(root, "missing.json"), "missing.json", 1024, rootReal)
    ).toThrow(/File not found/);

    // Direct TOCTOU check: outside file passed directly to readLocalTextFile is rejected while fd is open
    const outsideFile = join(outside, "escaped.txt");
    writeFileSync(outsideFile, "secret", "utf8");
    expect(() =>
      readLocalTextFile(outsideFile, "escaped.txt", 1024, rootReal)
    ).toThrow(/escapes workspace root/);
    unlinkSync(outsideFile);

    // Direct TOCTOU symlink check (O_NOFOLLOW ELOOP on POSIX, lstatSync re-check on Windows)
    const linkTarget = join(root, "real-target.txt");
    writeFileSync(linkTarget, "hello", "utf8");
    const directLink = join(root, "direct-link.txt");
    if (trySymlink(linkTarget, directLink, "file")) {
      expect(() =>
        readLocalTextFile(directLink, "direct-link.txt", 1024, rootReal)
      ).toThrow(/Refusing to read symbolic link/);
      unlinkSync(directLink);
    }

    // Verify invalid UTF-8 file also had its fd closed cleanly
    unlinkSync(badUtf8);
    expect(readFileSync(exactFile, "utf8")).toHaveLength(exactBytes);
  });
});

describe("MCP fragmented stdio JSON-RPC framing (MCP-E04)", () => {
  it("handles 1-byte chunks, split multi-byte UTF-8, batched multi-frame chunks, and oversized frames without corrupting later requests", async () => {
    const req1 = JSON.stringify({
      jsonrpc: "2.0",
      id: "utf8-caf\u00e9-\u65e5\u672c-\ud83d\ude80",
      method: "ping",
    });
    const req1Bytes = Buffer.from(`${req1}\n`, "utf8");
    const oneByteChunks: Buffer[] = [];
    for (let i = 0; i < req1Bytes.length; i += 1) {
      oneByteChunks.push(req1Bytes.subarray(i, i + 1));
    }

    const notif = JSON.stringify({
      jsonrpc: "2.0",
      method: "notifications/initialized",
    });
    const req2 = JSON.stringify({ jsonrpc: "2.0", id: 2, method: "ping" });
    const req3 = JSON.stringify({ jsonrpc: "2.0", id: 3, method: "ping" });
    const oversizedPartA = "a".repeat(200);
    const oversizedPartB = "b".repeat(200);
    const req4 = JSON.stringify({ jsonrpc: "2.0", id: 4, method: "ping" });
    const oversizedNoNewline = "z".repeat(400);

    const responses = await runStdioChunks(
      [
        ...oneByteChunks,
        `${notif}\r\n${req2}\n${req3}\r\n`,
        oversizedPartA,
        `${oversizedPartB}\n`,
        `${req4}\n`,
        oversizedNoNewline,
      ],
      { rootDir: repoRoot, maxMessageBytes: 256 }
    );

    expect(responses).toEqual([
      {
        jsonrpc: "2.0",
        id: "utf8-caf\u00e9-\u65e5\u672c-\ud83d\ude80",
        result: {},
      },
      { jsonrpc: "2.0", id: 2, result: {} },
      { jsonrpc: "2.0", id: 3, result: {} },
      {
        jsonrpc: "2.0",
        id: null,
        error: {
          code: -32600,
          message: "Invalid Request: message exceeds maximum size of 256 bytes.",
        },
      },
      { jsonrpc: "2.0", id: 4, result: {} },
      {
        jsonrpc: "2.0",
        id: null,
        error: {
          code: -32600,
          message: "Invalid Request: message exceeds maximum size of 256 bytes.",
        },
      },
    ]);
  });
});
