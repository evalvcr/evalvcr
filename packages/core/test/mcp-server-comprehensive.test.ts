// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/mcp-server-comprehensive.test.ts
// language: TypeScript | runtime: Vitest | comprehensive behavioral tests for mcp-server.ts

import {
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { PassThrough, Writable } from "node:stream";
import { afterEach, describe, expect, it } from "vitest";
import {
  createMcpServer,
  diffReports,
  EVALVCR_MCP_TOOLS,
  startMcpStdioServer,
  type InspectCassetteResult,
  type McpJsonRpcResponse,
  type McpToolCallResult,
  type ScrubCheckResult,
  type VerifyCassetteResult,
} from "../src/mcp-server.js";
import { computeFingerprint } from "../src/schemas.js";
import type { CassetteV1, ReportV1, SecurityFindingV1 } from "../src/types.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-mcp-comp-"));
  tempDirs.push(dir);
  return dir;
}

function makeCleanCassette(overrides: Partial<CassetteV1> = {}): CassetteV1 {
  const req = {
    method: "GET",
    target: "https://example.test/ping",
  };
  return {
    schemaVersion: "evalvcr.cassette.v1",
    id: "cass-mcp-1",
    name: "mcp-clean",
    createdAt: "2026-12-10T00:00:00.000Z",
    updatedAt: "2026-12-10T00:00:00.000Z",
    runtime: {
      language: "typescript",
      sdkVersion: "0.4.1",
      nodeVersion: "v24.0.0",
    },
    scrubbing: {
      enabled: true,
      redactedCount: 0,
      rulesApplied: [],
    },
    interactions: [
      {
        seq: 0,
        kind: "http.fetch",
        provider: "fetch",
        fingerprint: computeFingerprint("http.fetch", "fetch", req),
        timestamp: "2026-12-10T00:00:00.000Z",
        durationMs: 3,
        request: req,
        response: { status: 200, body: { ok: true } },
      },
    ],
    ...overrides,
  };
}

function makeReport(overrides: Partial<ReportV1> = {}): ReportV1 {
  return {
    schemaVersion: "evalvcr.report.v1",
    runId: "run-mcp-1",
    createdAt: "2026-12-10T00:00:00.000Z",
    durationMs: 10,
    mode: "replay",
    runtime: { language: "typescript", version: "v24.0.0" },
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
      totalDurationMs: 10,
      totalTokens: 50,
      totalCostUsd: 0.001,
      findingsCount: 0,
      findingsBySeverity: { error: 0, warning: 0, info: 0 },
    },
    suites: [
      {
        id: "suite-1",
        name: "Suite One",
        file: "evals/one.eval.ts",
        threshold: 0.7,
        averageScore: 1,
        passed: true,
        durationMs: 10,
        cases: [
          {
            id: "case-1",
            name: "case-one",
            input: "hi",
            averageScore: 1,
            passed: true,
            durationMs: 10,
            trials: [
              {
                trialIndex: 0,
                score: 1,
                passed: true,
                durationMs: 10,
                output: "hello",
                scores: [],
                traces: [],
              },
            ],
          },
        ],
      },
    ],
    findings: [],
    ...overrides,
  };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe("MCP server JSON-RPC protocol & validation edge cases", () => {
  it("supports default options, getTools(), non-existent rootDir fallback, and all protocol validation branches", async () => {
    const defaultServer = createMcpServer();
    expect(defaultServer.getTools()).toEqual(EVALVCR_MCP_TOOLS);

    const missingRoot = join(makeTempDir(), "does-not-exist-yet");
    const server = createMcpServer({ rootDir: missingRoot });
    expect(server.rootDir).toBe(missingRoot);

    // Non-notifications/ notification without id -> returns null
    expect(
      await server.handleMessage({
        jsonrpc: "2.0",
        method: "custom/event",
      })
    ).toBeNull();

    // notifications/initialized WITH an id -> returns empty result
    expect(
      await server.handleMessage({
        jsonrpc: "2.0",
        id: "init-ack",
        method: "notifications/initialized",
      })
    ).toEqual({ jsonrpc: "2.0", id: "init-ack", result: {} });

    // initialize with invalid params & invalid protocolVersion
    const initBadParams = await server.handleMessage({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: "not-an-object",
    });
    expect(initBadParams?.error?.code).toBe(-32602);

    const initBadProto = await server.handleMessage({
      jsonrpc: "2.0",
      id: 2,
      method: "initialize",
      params: { protocolVersion: 12345 },
    });
    expect(initBadProto?.error?.code).toBe(-32602);

    // tools/list with invalid params, invalid cursor, and valid string cursor
    const listBadParams = await server.handleMessage({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/list",
      params: ["bad"],
    });
    expect(listBadParams?.error?.code).toBe(-32602);

    const listBadCursor = await server.handleMessage({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/list",
      params: { cursor: 99 },
    });
    expect(listBadCursor?.error?.code).toBe(-32602);

    const listGoodCursor = await server.handleMessage({
      jsonrpc: "2.0",
      id: 5,
      method: "tools/list",
      params: { cursor: "page-1" },
    });
    expect((listGoodCursor?.result as { tools: unknown[] }).tools).toHaveLength(4);

    // tools/call invalid params, missing/empty name, and omitted arguments
    const callBadParams = await server.handleMessage({
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: null,
    });
    expect(callBadParams?.error?.code).toBe(-32602);

    const callBadName = await server.handleMessage({
      jsonrpc: "2.0",
      id: 7,
      method: "tools/call",
      params: { name: "" },
    });
    expect(callBadName?.error?.code).toBe(-32602);

    const callNoArgs = await server.handleMessage({
      jsonrpc: "2.0",
      id: 8,
      method: "tools/call",
      params: { name: "evalvcr_inspect_cassette" },
    });
    expect(callNoArgs?.error?.code).toBe(-32602);
  });

  it("rejects overlong paths, parent-directory escapes, and Windows alternate-data-stream colons", async () => {
    const dir = makeTempDir();
    const nestedRoot = join(dir, "workspace");
    mkdirSync(nestedRoot);
    const server = createMcpServer({ rootDir: nestedRoot });

    // Exceeds MAX_PATH_LENGTH (4096)
    const tooLong = await server.handleMessage({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: {
        name: "evalvcr_inspect_cassette",
        arguments: { path: `${"a".repeat(4100)}.json` },
      },
    });
    expect(tooLong?.error?.code).toBe(-32602);
    expect(tooLong?.error?.message).toContain("maximum length");

    // Exact parent directory of rootDir -> relative(root, parent) === ".."
    const exactParent = await server.handleMessage({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: {
        name: "evalvcr_inspect_cassette",
        arguments: { path: dirname(nestedRoot) },
      },
    });
    expect(exactParent?.error?.code).toBe(-32602);
    expect(exactParent?.error?.message).toContain("escapes workspace root");

    // Windows ADS colon after a path separator (bypasses URI-scheme regex, caught by win32 colon check)
    if (process.platform === "win32") {
      const adsColon = await server.handleMessage({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "evalvcr_inspect_cassette",
          arguments: { path: "sub/cassette.evalvcr.json:hidden" },
        },
      });
      expect(adsColon?.error?.code).toBe(-32602);
      expect(adsColon?.error?.message).toContain("colon");
    }

    // Non-existent nested path under root resolves via nearestExistingRealpath -> File not found tool error
    const deepMissing = await server.handleMessage({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: {
        name: "evalvcr_inspect_cassette",
        arguments: { path: "no/such/deep/file.evalvcr.json" },
      },
    });
    expect((deepMissing?.result as McpToolCallResult).isError).toBe(true);
    expect((deepMissing?.result as McpToolCallResult).content[0]?.text).toContain(
      "File not found"
    );
  });
});

describe("MCP tool execution edge cases (inspect, verify, scrub_check, diff_reports)", () => {
  it("handles maxFileBytes limits, malformed JSON, invalid schemas, Python runtime metadata, and scrub_check errors", async () => {
    const dir = makeTempDir();
    const pyCassette = makeCleanCassette({
      runtime: {
        language: "python",
        sdkVersion: "0.4.1",
        pythonVersion: "3.12.4",
      },
      scrubbing: {
        enabled: true,
        redactedCount: 2,
        rulesApplied: ["email", "bearer_token"],
      },
    });
    writeFileSync(join(dir, "py.evalvcr.json"), JSON.stringify(pyCassette, null, 2), "utf8");
    writeFileSync(join(dir, "malformed.evalvcr.json"), "{broken", "utf8");
    writeFileSync(
      join(dir, "bad-schema.evalvcr.json"),
      JSON.stringify({ schemaVersion: 123, interactions: [{ bad: true }] }),
      "utf8"
    );

    // Valid cassette with scrubbing.enabled=false -> scrub_check marks dirty (changed without new redactions -> issueCount += 1)
    const scrubDisabled = makeCleanCassette({
      scrubbing: { enabled: false, redactedCount: 0, rulesApplied: [] },
    });
    writeFileSync(
      join(dir, "scrub-disabled.evalvcr.json"),
      `${JSON.stringify(scrubDisabled, null, 2)}\n`,
      "utf8"
    );

    writeFileSync(join(dir, "valid-report.json"), JSON.stringify(makeReport()), "utf8");
    writeFileSync(
      join(dir, "invalid-report.json"),
      JSON.stringify({ schemaVersion: "evalvcr.report.v1", runId: "" }),
      "utf8"
    );

    // Enforce maxFileBytes rejection
    const tinyServer = createMcpServer({ rootDir: dir, maxFileBytes: 16 });
    const tooBig = await tinyServer.handleMessage({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: {
        name: "evalvcr_inspect_cassette",
        arguments: { path: "py.evalvcr.json" },
      },
    });
    expect((tooBig?.result as McpToolCallResult).isError).toBe(true);
    expect((tooBig?.result as McpToolCallResult).content[0]?.text).toContain(
      "exceeds maximum allowed size"
    );

    const server = createMcpServer({ rootDir: dir });

    // Inspect Python cassette (pythonVersion + rulesApplied)
    const pyInspectResp = await server.handleMessage({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: {
        name: "evalvcr_inspect_cassette",
        arguments: { path: "py.evalvcr.json" },
      },
    });
    const pyInspected = (pyInspectResp?.result as McpToolCallResult)
      .structuredContent as unknown as InspectCassetteResult;
    expect(pyInspected.runtime.pythonVersion).toBe("3.12.4");
    expect(pyInspected.runtime.nodeVersion).toBeUndefined();
    expect(pyInspected.scrubbing.rulesApplied).toEqual(["email", "bearer_token"]);

    // Inspect malformed JSON & invalid Cassette v1 schema
    const inspectMalformed = await server.handleMessage({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: {
        name: "evalvcr_inspect_cassette",
        arguments: { path: "malformed.evalvcr.json" },
      },
    });
    expect((inspectMalformed?.result as McpToolCallResult).isError).toBe(true);
    expect((inspectMalformed?.result as McpToolCallResult).content[0]?.text).toContain(
      "Malformed JSON"
    );

    const inspectBadSchema = await server.handleMessage({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: {
        name: "evalvcr_inspect_cassette",
        arguments: { path: "bad-schema.evalvcr.json" },
      },
    });
    expect((inspectBadSchema?.result as McpToolCallResult).isError).toBe(true);
    expect((inspectBadSchema?.result as McpToolCallResult).content[0]?.text).toContain(
      "Invalid Cassette v1"
    );

    // Verify invalid schema with non-string schemaVersion & array interactions
    const verifyBad = await server.handleMessage({
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: {
        name: "evalvcr_verify_cassette",
        arguments: { path: "bad-schema.evalvcr.json" },
      },
    });
    const verifyBadData = (verifyBad?.result as McpToolCallResult)
      .structuredContent as unknown as VerifyCassetteResult;
    expect(verifyBadData.schemaVersion).toBeNull();
    expect(verifyBadData.interactionCount).toBe(1);
    expect(verifyBadData.schemaValid).toBe(false);

    // scrub_check on missing path
    const scrubMissing = await server.handleMessage({
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: {
        name: "evalvcr_scrub_check",
        arguments: { path: "no-such-path" },
      },
    });
    expect((scrubMissing?.result as McpToolCallResult).isError).toBe(true);
    expect((scrubMissing?.result as McpToolCallResult).content[0]?.text).toContain(
      "Path not found"
    );

    // scrub_check on invalid cassette schema
    const scrubBadSchema = await server.handleMessage({
      jsonrpc: "2.0",
      id: 7,
      method: "tools/call",
      params: {
        name: "evalvcr_scrub_check",
        arguments: { path: "bad-schema.evalvcr.json" },
      },
    });
    expect((scrubBadSchema?.result as McpToolCallResult).isError).toBe(true);
    expect((scrubBadSchema?.result as McpToolCallResult).content[0]?.text).toContain(
      "Invalid Cassette v1"
    );

    // scrub_check on scrubbing.enabled=false (changed with 0 new redactions -> issueCount = 1)
    const scrubDisabledResp = await server.handleMessage({
      jsonrpc: "2.0",
      id: 8,
      method: "tools/call",
      params: {
        name: "evalvcr_scrub_check",
        arguments: { path: "scrub-disabled.evalvcr.json" },
      },
    });
    const scrubDisabledData = (scrubDisabledResp?.result as McpToolCallResult)
      .structuredContent as unknown as ScrubCheckResult;
    expect(scrubDisabledData.clean).toBe(false);
    expect(scrubDisabledData.dirtyFiles).toBe(1);
    expect(scrubDisabledData.issueCount).toBe(1);

    // diff_reports with valid baseline and invalid current report
    const diffBadCurr = await server.handleMessage({
      jsonrpc: "2.0",
      id: 9,
      method: "tools/call",
      params: {
        name: "evalvcr_diff_reports",
        arguments: {
          baselinePath: "valid-report.json",
          currentPath: "invalid-report.json",
        },
      },
    });
    expect((diffBadCurr?.result as McpToolCallResult).isError).toBe(true);
    expect((diffBadCurr?.result as McpToolCallResult).content[0]?.text).toContain(
      "Invalid current Report v1"
    );
  });

  it("skips escaping junctions/symlinks and deduplicates cyclic directory links during evalvcr_scrub_check", async () => {
    const dir = makeTempDir();
    const outsideDir = makeTempDir();
    const subDir = join(dir, "sub");
    mkdirSync(subDir, { recursive: true });
    writeFileSync(
      join(subDir, "ok.evalvcr.json"),
      `${JSON.stringify(makeCleanCassette(), null, 2)}\n`,
      "utf8"
    );
    writeFileSync(join(outsideDir, "outside.evalvcr.json"), "{not-valid", "utf8");

    const linkType = process.platform === "win32" ? "junction" : "dir";
    try {
      symlinkSync(outsideDir, join(dir, "escape-dir"), linkType);
      symlinkSync(subDir, join(dir, "dup-sub"), linkType);
    } catch {
      // If environment forbids even junctions, test still validates clean sub walk.
    }

    const server = createMcpServer({ rootDir: dir });
    const resp = await server.handleMessage({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: {
        name: "evalvcr_scrub_check",
        arguments: { path: "." },
      },
    });
    const data = (resp?.result as McpToolCallResult)
      .structuredContent as unknown as ScrubCheckResult;
    expect(data.clean).toBe(true);
    expect(data.checkedFiles).toBe(1);
  });
});

describe("diffReports edge cases", () => {
  it("handles error status rank, missing findingsBySeverity fallback, malformed/duplicate cases, and multiset findings", () => {
    const base = makeReport({
      status: "failed",
      summary: {
        suitesTotal: 1,
        suitesPassed: 0,
        casesTotal: 2,
        casesPassed: 1,
        casesFailed: 1,
        trialsTotal: 2,
        averageScore: 0.8,
        passRate: 0.5,
        totalDurationMs: 10,
        totalTokens: 10,
        totalCostUsd: 0.001,
        findingsCount: 2,
        findingsBySeverity: {
          error: Number.NaN,
          warning: Number.NaN,
          info: Number.NaN,
        },
      },
      suites: [
        null as unknown as ReportV1["suites"][number],
        {
          id: "",
          name: "",
          file: "inline",
          threshold: 0.7,
          averageScore: 0.8,
          passed: true,
          durationMs: 5,
          cases: [
            null as unknown as ReportV1["suites"][number]["cases"][number],
            {
              id: "",
              name: "",
              input: "a",
              averageScore: Number.NaN,
              passed: true,
              durationMs: 1,
              trials: [],
            },
            {
              id: "",
              name: "dup-case",
              input: "b",
              averageScore: 0.8,
              passed: true,
              durationMs: 1,
              trials: [],
            },
            {
              id: "",
              name: "dup-case",
              input: "b2",
              averageScore: 0.8,
              passed: true,
              durationMs: 1,
              trials: [],
            },
          ],
        },
      ],
      findings: [
        {
          ruleId: "evalvcr/dup",
          severity: "info",
          message: "Same finding",
          remediation: "None",
        },
        {
          ruleId: "evalvcr/dup",
          severity: "info",
          message: "Same finding",
          remediation: "None",
        },
      ],
    });

    const curr = makeReport({
      status: "error",
      summary: {
        ...base.summary,
        findingsBySeverity: {
          error: Number.NaN,
          warning: Number.NaN,
          info: Number.NaN,
        },
      },
      suites: [
        {
          id: "",
          name: "Named Fallback Suite",
          file: "inline",
          threshold: 0.7,
          averageScore: 0.8,
          passed: true,
          durationMs: 5,
          cases: null as unknown as ReportV1["suites"][number]["cases"],
        },
      ],
      findings: [
        {
          ruleId: undefined as unknown as string,
          severity: "unknown" as unknown as SecurityFindingV1["severity"],
          message: undefined as unknown as string,
          remediation: undefined as unknown as string,
        },
        {
          ruleId: undefined as unknown as string,
          severity: "unknown" as unknown as SecurityFindingV1["severity"],
          message: undefined as unknown as string,
          remediation: undefined as unknown as string,
        },
      ],
    });

    const diff = diffReports(base, curr);
    expect(diff.hasRegression).toBe(true);
    expect(diff.counts.removedCases).toBe(3);
    expect(diff.counts.resolvedFindings).toBe(2);
    expect(diff.counts.newFindings).toBe(2);
    expect(diff.newFindings[0]?.severity).toBe("info");
    expect(diff.newFindings[0]?.ruleId).toBe("evalvcr/finding");

    // Non-array suites & findings defensively handled; new warning triggers hasRegression while new info does not
    const cleanA = makeReport({
      suites: null as unknown as ReportV1["suites"],
      findings: null as unknown as ReportV1["findings"],
    });
    const withInfo = makeReport({
      suites: [],
      findings: [
        {
          ruleId: "evalvcr/info",
          severity: "info",
          message: "FYI",
          remediation: "None",
        },
      ],
    });
    expect(diffReports(cleanA, withInfo).hasRegression).toBe(false);

    const withWarning = makeReport({
      suites: [],
      findings: [
        {
          ruleId: "evalvcr/warn",
          severity: "warning",
          message: "Watch out",
          remediation: "Check",
        },
      ],
    });
    expect(diffReports(cleanA, withWarning).hasRegression).toBe(true);
  });
});

describe("startMcpStdioServer stream framing, shutdown, and error paths", () => {
  it("handles multi-chunk oversized lines, EOF oversized lines without newline, split UTF-8, and string chunks", async () => {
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
      maxMessageBytes: 64,
    });

    // Multi-chunk oversized line exceeding 64 bytes BEFORE newline arrives -> enters discardingOversized
    input.write(Buffer.from("a".repeat(40), "utf8"));
    input.write(Buffer.from("b".repeat(40), "utf8"));
    input.write(Buffer.from("c".repeat(10) + "\n", "utf8"));

    // Valid ping split across multi-byte UTF-8 sequence (emoji in string id)
    const utf8Req = Buffer.from(
      `${JSON.stringify({ jsonrpc: "2.0", id: "ok-😀", method: "ping" })}\n`,
      "utf8"
    );
    const splitPoint = utf8Req.indexOf(0xf0) + 2;
    input.write(utf8Req.subarray(0, splitPoint));
    input.write(utf8Req.subarray(splitPoint));

    // Oversized message at EOF with NO trailing newline -> handled by finish()
    input.write(Buffer.from("z".repeat(80), "utf8"));
    input.end();

    await handle.done;

    const responses = rawOut
      .split("\n")
      .filter((l) => l.length > 0)
      .map((l) => JSON.parse(l) as McpJsonRpcResponse);

    expect(responses).toHaveLength(3);
    expect(responses[0]?.error?.code).toBe(-32600);
    expect(responses[1]).toEqual({ jsonrpc: "2.0", id: "ok-😀", result: {} });
    expect(responses[2]?.error?.code).toBe(-32600);
  });

  it("handles trailing incomplete UTF-8 at EOF, string encoding, close(), onError, onClose, and write exceptions", async () => {
    // 1. Trailing truncated UTF-8 byte at EOF + string-encoded stream
    const strInput = new PassThrough();
    strInput.setEncoding("utf8");
    const strOutput = new PassThrough();
    let strOut = "";
    strOutput.setEncoding("utf8");
    strOutput.on("data", (c: string) => {
      strOut += c;
    });
    const h1 = startMcpStdioServer({ input: strInput, output: strOutput });
    strInput.write(`${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" })}\n`);
    strInput.end();
    await h1.done;
    expect(JSON.parse(strOut.trim())).toEqual({ jsonrpc: "2.0", id: 1, result: {} });

    // Truncated multi-byte UTF-8 buffer triggers decoder.end() non-empty branch
    const utfInput = new PassThrough();
    const utfOutput = new PassThrough();
    let utfOut = "";
    utfOutput.setEncoding("utf8");
    utfOutput.on("data", (c: string) => {
      utfOut += c;
    });
    const hUtf = startMcpStdioServer({ input: utfInput, output: utfOutput });
    utfInput.write(Buffer.from([0xe2, 0x82])); // incomplete 3-byte UTF-8 sequence
    utfInput.end();
    await hUtf.done;
    expect(JSON.parse(utfOut.trim()).error?.code).toBe(-32700);

    // 2. Explicit close() + idempotent second close() + ignored data after close
    const closeInput = new PassThrough();
    const closeOutput = new PassThrough();
    const h2 = startMcpStdioServer({ input: closeInput, output: closeOutput });
    h2.close();
    h2.close();
    closeInput.emit("data", `${JSON.stringify({ jsonrpc: "2.0", id: 9, method: "ping" })}\n`);
    await h2.done;

    // 3. Stream "error" event triggers finish()
    const errInput = new PassThrough();
    const errOutput = new PassThrough();
    const h3 = startMcpStdioServer({ input: errInput, output: errOutput });
    errInput.emit("error", new Error("pipe broken"));
    await h3.done;

    // 4. Stream "close" event triggers finish() + throwing output.write() is swallowed cleanly
    const rawCloseInput = new PassThrough();
    const throwingOutput = new Writable({
      write(_chunk, _enc, cb) {
        cb();
      },
    });
    throwingOutput.write = (() => {
      throw new Error("EPIPE");
    }) as typeof throwingOutput.write;

    const h4 = startMcpStdioServer({ input: rawCloseInput, output: throwingOutput });
    rawCloseInput.write(`${JSON.stringify({ jsonrpc: "2.0", id: 2, method: "ping" })}\n`);
    rawCloseInput.emit("close");
    await h4.done;
  });
});
