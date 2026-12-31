// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/mcp-server.test.ts
// language: TypeScript | runtime: Node >= 20 (Vitest) | unit + real stdio E2E tests for evalvcr MCP server

import { spawn, spawnSync } from "node:child_process";
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { PassThrough } from "node:stream";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import {
  createMcpServer,
  diffReports,
  EVALVCR_MCP_TOOLS,
  MCP_PROTOCOL_VERSION,
  startMcpStdioServer,
  type InspectCassetteResult,
  type McpJsonRpcResponse,
  type McpToolCallResult,
  type ReportDiffV1,
  type ScrubCheckResult,
  type VerifyCassetteResult,
} from "../src/mcp-server.js";
import { validateCassetteV1, validateReportV1 } from "../src/schemas.js";
import type { CassetteV1, ReportV1 } from "../src/types.js";
import { EVALVCR_VERSION } from "../src/version.js";
import { countExampleCassettes } from "./example-cassettes.js";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "../../..");
const cliPath = resolve(here, "../dist/cli.js");
const sampleCassetteRel =
  "examples/ts-agent-eval/cassettes/support-agent-mcp--refund-lookup-and-reply.evalvcr.json";
const sampleCassetteAbs = join(repoRoot, sampleCassetteRel);
const reportFixtureRel = "packages/core/test/fixtures/junit/report.json";
const driftReportFixtureRel =
  "packages/core/test/fixtures/junit/drift-report.json";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-mcp-test-"));
  tempDirs.push(dir);
  return dir;
}

function loadFixtureCassette(): CassetteV1 {
  const raw = JSON.parse(readFileSync(sampleCassetteAbs, "utf8")) as unknown;
  const checked = validateCassetteV1(raw);
  if (!checked.valid) {
    throw new Error(`Invalid fixture cassette: ${checked.errors.join("; ")}`);
  }
  return checked.data;
}

function loadFixtureReport(relPath: string): ReportV1 {
  const raw = JSON.parse(
    readFileSync(join(repoRoot, relPath), "utf8")
  ) as unknown;
  const checked = validateReportV1(raw);
  if (!checked.valid) {
    throw new Error(`Invalid fixture report: ${checked.errors.join("; ")}`);
  }
  return checked.data;
}

function parseToolPayload<T>(resp: McpJsonRpcResponse | null): T {
  expect(resp).not.toBeNull();
  expect(resp!.error).toBeUndefined();
  const result = resp!.result as McpToolCallResult;
  expect(result.isError).toBe(false);
  expect(result.content).toHaveLength(1);
  expect(result.content[0].type).toBe("text");
  const fromText = JSON.parse(result.content[0].text) as T;
  expect(result.structuredContent).toEqual(fromText);
  return fromText;
}

function runMcpChildProcess(
  lines: string[],
  options: { cwd?: string; args?: string[] } = {}
): Promise<{
  code: number | null;
  stdoutLines: string[];
  stderr: string;
}> {
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(
      process.execPath,
      [cliPath, "mcp", ...(options.args ?? [])],
      {
        cwd: options.cwd ?? repoRoot,
        stdio: ["pipe", "pipe", "pipe"],
      }
    );

    let stdoutBuf = "";
    let stderrBuf = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => {
      stdoutBuf += chunk;
    });
    child.stderr.on("data", (chunk: string) => {
      stderrBuf += chunk;
    });
    child.on("error", rejectPromise);
    child.on("close", (code) => {
      const stdoutLines = stdoutBuf
        .split(/\r?\n/)
        .filter((line) => line.length > 0);
      resolvePromise({ code, stdoutLines, stderr: stderrBuf });
    });

    for (const line of lines) {
      child.stdin.write(`${line}\n`);
    }
    child.stdin.end();
  });
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe("MCP server protocol & lifecycle", () => {
  it("handles initialize negotiation, notifications/initialized, ping, and tools/list", async () => {
    const server = createMcpServer({ rootDir: repoRoot });

    const initCurrent = await server.handleMessage({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2025-11-25",
        capabilities: {},
        clientInfo: { name: "test-client", version: "1.0.0" },
      },
    });
    expect(initCurrent).toEqual({
      jsonrpc: "2.0",
      id: 1,
      result: {
        protocolVersion: "2025-11-25",
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: {
          name: "evalvcr",
          title: "evalvcr",
          version: EVALVCR_VERSION,
        },
        instructions: expect.any(String),
      },
    });

    const initLegacy = await server.handleMessage({
      jsonrpc: "2.0",
      id: "init-legacy",
      method: "initialize",
      params: { protocolVersion: "2024-11-05" },
    });
    expect((initLegacy?.result as { protocolVersion: string }).protocolVersion).toBe(
      "2024-11-05"
    );

    const initUnknownVer = await server.handleMessage({
      jsonrpc: "2.0",
      id: 2,
      method: "initialize",
      params: { protocolVersion: "2099-01-01" },
    });
    expect(
      (initUnknownVer?.result as { protocolVersion: string }).protocolVersion
    ).toBe(MCP_PROTOCOL_VERSION);

    const notif = await server.handleMessage({
      jsonrpc: "2.0",
      method: "notifications/initialized",
    });
    expect(notif).toBeNull();

    const cancelled = await server.handleMessage({
      jsonrpc: "2.0",
      method: "notifications/cancelled",
      params: { requestId: 99 },
    });
    expect(cancelled).toBeNull();

    const ping = await server.handleMessage({
      jsonrpc: "2.0",
      id: 3,
      method: "ping",
    });
    expect(ping).toEqual({ jsonrpc: "2.0", id: 3, result: {} });

    const pingZeroId = await server.handleMessage({
      jsonrpc: "2.0",
      id: 0,
      method: "ping",
    });
    expect(pingZeroId).toEqual({ jsonrpc: "2.0", id: 0, result: {} });

    const pingEmptyId = await server.handleMessage({
      jsonrpc: "2.0",
      id: "",
      method: "ping",
    });
    expect(pingEmptyId).toEqual({ jsonrpc: "2.0", id: "", result: {} });

    const undefIdNotif = await server.handleMessage({
      jsonrpc: "2.0",
      id: undefined,
      method: "notifications/initialized",
    });
    expect(undefIdNotif).toBeNull();

    const list = await server.handleMessage({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/list",
    });
    const tools = (list?.result as { tools: typeof EVALVCR_MCP_TOOLS }).tools;
    expect(tools).toHaveLength(4);
    expect(tools.map((t) => t.name)).toEqual([
      "evalvcr_inspect_cassette",
      "evalvcr_verify_cassette",
      "evalvcr_scrub_check",
      "evalvcr_diff_reports",
    ]);
    for (const tool of tools) {
      expect(tool.inputSchema.additionalProperties).toBe(false);
      expect(tool.annotations).toEqual({
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      });
    }
  });

  it("returns standard JSON-RPC errors on malformed JSON, invalid requests, and unknown methods/tools", async () => {
    const server = createMcpServer({ rootDir: repoRoot });

    expect(await server.handleLine("   ")).toBeNull();

    const parseErr = JSON.parse(
      (await server.handleLine("{not-json"))!
    ) as McpJsonRpcResponse;
    expect(parseErr).toMatchObject({
      jsonrpc: "2.0",
      id: null,
      error: { code: -32700 },
    });

    const arrayReq = await server.handleMessage([]);
    expect(arrayReq?.error?.code).toBe(-32600);

    const badId = await server.handleMessage({
      jsonrpc: "2.0",
      id: { nested: true },
      method: "ping",
    });
    expect(badId).toMatchObject({ id: null, error: { code: -32600 } });

    const badVersion = await server.handleMessage({
      jsonrpc: "1.0",
      id: 1,
      method: "ping",
    });
    expect(badVersion?.error?.code).toBe(-32600);

    const unknownMethod = await server.handleMessage({
      jsonrpc: "2.0",
      id: 5,
      method: "resources/list",
    });
    expect(unknownMethod).toMatchObject({
      id: 5,
      error: { code: -32601 },
    });

    for (const bogusTool of ["nonexistent_tool", "__proto__", "constructor", "toString"]) {
      const unknownTool = await server.handleMessage({
        jsonrpc: "2.0",
        id: 6,
        method: "tools/call",
        params: { name: bogusTool, arguments: {} },
      });
      expect(unknownTool?.error?.code, bogusTool).toBe(-32602);
    }

    const badArgsType = await server.handleMessage({
      jsonrpc: "2.0",
      id: 7,
      method: "tools/call",
      params: { name: "evalvcr_inspect_cassette", arguments: ["bad"] },
    });
    expect(badArgsType?.error?.code).toBe(-32602);

    const extraArg = await server.handleMessage({
      jsonrpc: "2.0",
      id: 8,
      method: "tools/call",
      params: {
        name: "evalvcr_inspect_cassette",
        arguments: { path: sampleCassetteRel, cmd: "whoami" },
      },
    });
    expect(extraArg?.error?.code).toBe(-32602);
    expect(extraArg?.error?.message).toContain("Unexpected argument");
  });
});

describe("MCP tools on real fixtures & edge cases", () => {
  it("evalvcr_inspect_cassette returns schema, counts, kinds, fingerprints, and scrubbed status", async () => {
    const server = createMcpServer({ rootDir: repoRoot });

    const resp = await server.handleMessage({
      jsonrpc: "2.0",
      id: 10,
      method: "tools/call",
      params: {
        name: "evalvcr_inspect_cassette",
        arguments: { path: sampleCassetteRel },
      },
    });
    const inspected = parseToolPayload<InspectCassetteResult>(resp);
    expect(inspected.schemaVersion).toBe("evalvcr.cassette.v1");
    expect(inspected.interactionCount).toBeGreaterThan(0);
    expect(inspected.fingerprints).toHaveLength(inspected.interactionCount);
    for (const fp of inspected.fingerprints) {
      expect(fp).toMatch(/^[0-9a-f]{64}$/);
    }
    const kindTotal = Object.values(inspected.kinds).reduce((a, b) => a + b, 0);
    expect(kindTotal).toBe(inspected.interactionCount);
    expect(inspected.scrubbing.enabled).toBe(true);
    expect(inspected.scrubbing.clean).toBe(true);
    expect(inspected.scrubbing.unscrubbedCount).toBe(0);
  });

  it("evalvcr_inspect_cassette flags unscrubbed cassettes without leaking raw secrets or mutating disk", async () => {
    const dir = makeTempDir();
    const secret = "sk-proj-" + "InspectSecretToken1234567890";
    const email = "leak-user@example.com";
    const dirty = structuredClone(loadFixtureCassette());
    dirty.name = `dirty-${secret}`;
    dirty.interactions[0].request.target = `https://api.example.test/?api_key=${secret}`;
    dirty.interactions[0].response.body = { contact: email };

    const filePath = join(dir, "dirty.evalvcr.json");
    const rawOnDisk = JSON.stringify(dirty, null, 2);
    writeFileSync(filePath, rawOnDisk, "utf8");

    const server = createMcpServer({ rootDir: dir });
    const resp = await server.handleMessage({
      jsonrpc: "2.0",
      id: 11,
      method: "tools/call",
      params: {
        name: "evalvcr_inspect_cassette",
        arguments: { path: "dirty.evalvcr.json" },
      },
    });

    const serialized = JSON.stringify(resp);
    expect(serialized).not.toContain(secret);
    expect(serialized).not.toContain(email);

    const inspected = parseToolPayload<InspectCassetteResult>(resp);
    expect(inspected.scrubbing.clean).toBe(false);
    expect(inspected.scrubbing.unscrubbedCount).toBeGreaterThanOrEqual(3);
    expect(readFileSync(filePath, "utf8")).toBe(rawOnDisk);
  });

  it("evalvcr_verify_cassette validates clean cassettes and detects tampered fingerprints, secrets, and invalid schemas", async () => {
    const repoServer = createMcpServer({ rootDir: repoRoot });
    const okResp = await repoServer.handleMessage({
      jsonrpc: "2.0",
      id: 20,
      method: "tools/call",
      params: {
        name: "evalvcr_verify_cassette",
        arguments: { path: sampleCassetteRel },
      },
    });
    const okData = parseToolPayload<VerifyCassetteResult>(okResp);
    expect(okData).toMatchObject({
      schemaVersion: "evalvcr.cassette.v1",
      valid: true,
      schemaValid: true,
      fingerprintsValid: true,
      scrubbedClean: true,
      unscrubbedCount: 0,
      mismatchedFingerprints: [],
      issues: [],
    });

    const dir = makeTempDir();
    const tampered = structuredClone(loadFixtureCassette());
    const originalFp = tampered.interactions[0].fingerprint;
    tampered.interactions[0].fingerprint = "0".repeat(64);
    writeFileSync(join(dir, "tampered.evalvcr.json"), JSON.stringify(tampered), "utf8");

    const rawSecret = "sk-ant-" + "api03-VerifyLeakTest1234567890";
    const leaky = structuredClone(loadFixtureCassette());
    leaky.interactions[0].response.body = { secret: rawSecret };
    writeFileSync(join(dir, "leaky.evalvcr.json"), JSON.stringify(leaky), "utf8");

    writeFileSync(join(dir, "bad-schema.evalvcr.json"), JSON.stringify({ schemaVersion: "wrong" }), "utf8");
    writeFileSync(join(dir, "broken.evalvcr.json"), "{broken", "utf8");

    const tempServer = createMcpServer({ rootDir: dir });

    const tamperedData = parseToolPayload<VerifyCassetteResult>(
      await tempServer.handleMessage({
        jsonrpc: "2.0",
        id: 21,
        method: "tools/call",
        params: {
          name: "evalvcr_verify_cassette",
          arguments: { path: "tampered.evalvcr.json" },
        },
      })
    );
    expect(tamperedData.valid).toBe(false);
    expect(tamperedData.schemaValid).toBe(true);
    expect(tamperedData.fingerprintsValid).toBe(false);
    expect(tamperedData.mismatchedFingerprints).toEqual([
      {
        index: 0,
        seq: tampered.interactions[0].seq,
        recorded: "0".repeat(64),
        expected: originalFp,
      },
    ]);

    const leakyResp = await tempServer.handleMessage({
      jsonrpc: "2.0",
      id: 22,
      method: "tools/call",
      params: {
        name: "evalvcr_verify_cassette",
        arguments: { path: "leaky.evalvcr.json" },
      },
    });
    expect(JSON.stringify(leakyResp)).not.toContain(rawSecret);
    const leakyData = parseToolPayload<VerifyCassetteResult>(leakyResp);
    expect(leakyData.valid).toBe(false);
    expect(leakyData.scrubbedClean).toBe(false);
    expect(leakyData.unscrubbedCount).toBe(1);

    const badSchemaData = parseToolPayload<VerifyCassetteResult>(
      await tempServer.handleMessage({
        jsonrpc: "2.0",
        id: 23,
        method: "tools/call",
        params: {
          name: "evalvcr_verify_cassette",
          arguments: { path: "bad-schema.evalvcr.json" },
        },
      })
    );
    expect(badSchemaData.valid).toBe(false);
    expect(badSchemaData.schemaValid).toBe(false);
    expect(badSchemaData.issues.length).toBeGreaterThan(0);

    const brokenData = parseToolPayload<VerifyCassetteResult>(
      await tempServer.handleMessage({
        jsonrpc: "2.0",
        id: 24,
        method: "tools/call",
        params: {
          name: "evalvcr_verify_cassette",
          arguments: { path: "broken.evalvcr.json" },
        },
      })
    );
    expect(brokenData.valid).toBe(false);
    expect(brokenData.schemaValid).toBe(false);
    expect(brokenData.issues[0]).toContain("Invalid JSON");
  });

  it("evalvcr_scrub_check audits single files and directories without modifying files", async () => {
    const repoServer = createMcpServer({ rootDir: repoRoot });
    const examplesCheck = parseToolPayload<ScrubCheckResult>(
      await repoServer.handleMessage({
        jsonrpc: "2.0",
        id: 30,
        method: "tools/call",
        params: {
          name: "evalvcr_scrub_check",
          arguments: { path: "examples" },
        },
      })
    );
    expect(examplesCheck.clean).toBe(true);
    expect(examplesCheck.checkedFiles).toBe(countExampleCassettes(repoRoot));
    expect(examplesCheck.dirtyFiles).toBe(0);
    expect(examplesCheck.issueCount).toBe(0);

    const dir = makeTempDir();
    copyFileSync(sampleCassetteAbs, join(dir, "clean.evalvcr.json"));
    mkdirSync(join(dir, "node_modules"));
    writeFileSync(
      join(dir, "node_modules", "ignored.evalvcr.json"),
      "{should-be-pruned",
      "utf8"
    );

    const secret = "ghp_" + "AbCdEf0123456789GhIjKlMnOpQr";
    const email = "ops@example.com";
    const dirty = structuredClone(loadFixtureCassette());
    dirty.interactions[0].response.body = {
      note: `token=${secret} contact=${email}`,
    };
    const dirtyFile = join(dir, "nested", "dirty.evalvcr.json");
    mkdirSync(dirname(dirtyFile), { recursive: true });
    const dirtyRaw = JSON.stringify(dirty, null, 2);
    writeFileSync(dirtyFile, dirtyRaw, "utf8");

    const tempServer = createMcpServer({ rootDir: dir });
    const dirResp = await tempServer.handleMessage({
      jsonrpc: "2.0",
      id: 31,
      method: "tools/call",
      params: {
        name: "evalvcr_scrub_check",
        arguments: { path: "." },
      },
    });
    expect(JSON.stringify(dirResp)).not.toContain(secret);
    expect(JSON.stringify(dirResp)).not.toContain(email);
    const dirResult = parseToolPayload<ScrubCheckResult>(dirResp);
    expect(dirResult.clean).toBe(false);
    expect(dirResult.checkedFiles).toBe(2);
    expect(dirResult.dirtyFiles).toBe(1);
    expect(dirResult.issueCount).toBe(2);
    expect(readFileSync(dirtyFile, "utf8")).toBe(dirtyRaw);

    const singleFileRes = parseToolPayload<ScrubCheckResult>(
      await tempServer.handleMessage({
        jsonrpc: "2.0",
        id: 32,
        method: "tools/call",
        params: {
          name: "evalvcr_scrub_check",
          arguments: { path: "clean.evalvcr.json" },
        },
      })
    );
    expect(singleFileRes.clean).toBe(true);
    expect(singleFileRes.checkedFiles).toBe(1);
    expect(singleFileRes.issueCount).toBe(0);

    const emptyDir = join(dir, "empty");
    mkdirSync(emptyDir);
    const emptyRes = parseToolPayload<ScrubCheckResult>(
      await tempServer.handleMessage({
        jsonrpc: "2.0",
        id: 33,
        method: "tools/call",
        params: {
          name: "evalvcr_scrub_check",
          arguments: { path: "empty" },
        },
      })
    );
    expect(emptyRes.clean).toBe(true);
    expect(emptyRes.checkedFiles).toBe(0);
    expect(emptyRes.issueCount).toBe(0);
  });

  it("evalvcr_diff_reports produces deterministic Report v1 regression summaries and scrubs findings", async () => {
    const repoServer = createMcpServer({ rootDir: repoRoot });

    const sameDiff = parseToolPayload<ReportDiffV1>(
      await repoServer.handleMessage({
        jsonrpc: "2.0",
        id: 40,
        method: "tools/call",
        params: {
          name: "evalvcr_diff_reports",
          arguments: {
            baselinePath: reportFixtureRel,
            currentPath: reportFixtureRel,
          },
        },
      })
    );
    expect(sameDiff.schemaVersion).toBe("evalvcr.report-diff.v1");
    expect(sameDiff.hasRegression).toBe(false);
    expect(sameDiff.deltas.averageScore).toBe(0);
    expect(sameDiff.deltas.passRate).toBe(0);
    expect(sameDiff.regressions).toEqual([]);
    expect(sameDiff.improvements).toEqual([]);
    expect(sameDiff.newFindings).toEqual([]);
    expect(sameDiff.resolvedFindings).toEqual([]);

    const fixtureDiff = parseToolPayload<ReportDiffV1>(
      await repoServer.handleMessage({
        jsonrpc: "2.0",
        id: 41,
        method: "tools/call",
        params: {
          name: "evalvcr_diff_reports",
          arguments: {
            baselinePath: reportFixtureRel,
            currentPath: driftReportFixtureRel,
          },
        },
      })
    );
    expect(fixtureDiff.hasRegression).toBe(true);
    expect(fixtureDiff.deltas.averageScore).toBeLessThan(0);
    expect(fixtureDiff.counts.addedCases).toBe(6);
    expect(fixtureDiff.counts.removedCases).toBe(3);

    // Deterministic regression + improvement + secret scrubbing test
    const baseReport = loadFixtureReport(reportFixtureRel);
    const currReport = structuredClone(baseReport);
    const rawSecret = "sk-proj-" + "ReportFindingSecret1234567890";
    currReport.runId = "run-junit-2";
    currReport.suites[1].cases[0].passed = false;
    currReport.suites[1].cases[0].averageScore = 0.25;
    currReport.suites[0].cases[0].passed = true;
    currReport.suites[0].cases[0].averageScore = 1;
    currReport.summary.averageScore = 0.45;
    currReport.summary.findingsCount = 4;
    currReport.summary.findingsBySeverity.error = 2;
    currReport.findings.push({
      ruleId: "evalvcr/secret-leak",
      severity: "error",
      message: "Secret leaked in output",
      evidence: `Authorization: Bearer ${rawSecret}`,
      remediation: "Scrub token",
    });

    const diffA = diffReports(baseReport, currReport);
    expect(diffA.hasRegression).toBe(true);
    expect(diffA.counts.regressedCases).toBe(1);
    expect(diffA.counts.improvedCases).toBe(1);
    expect(diffA.counts.newFindings).toBe(1);
    expect(diffA.regressions[0]).toMatchObject({
      suite: "Smoke",
      caseName: "greets",
      baselinePassed: true,
      currentPassed: false,
      scoreDelta: -0.75,
      statusChanged: true,
    });
    expect(diffA.improvements[0]).toMatchObject({
      caseName: "no-pii",
      baselinePassed: false,
      currentPassed: true,
    });
    expect(JSON.stringify(diffA)).not.toContain(rawSecret);
    expect(diffA.newFindings[0].evidence).toContain("[REDACTED:SECRET]");

    // Reordering suites and findings must yield byte-identical JSON
    const reorderedBase = structuredClone(baseReport);
    reorderedBase.suites.reverse();
    reorderedBase.findings.reverse();
    const reorderedCurr = structuredClone(currReport);
    reorderedCurr.suites.reverse();
    reorderedCurr.findings.reverse();
    expect(JSON.stringify(diffReports(reorderedBase, reorderedCurr))).toBe(
      JSON.stringify(diffA)
    );
  });
});

describe("MCP security hardening & invalid-input handling", () => {
  it("rejects path traversal, null bytes, control chars, UNC paths, URIs, and out-of-root paths with -32602 and scrubs secrets from errors", async () => {
    const dir = makeTempDir();
    const outsideDir = makeTempDir();
    const outsideFile = join(outsideDir, "outside.evalvcr.json");
    copyFileSync(sampleCassetteAbs, outsideFile);

    const server = createMcpServer({ rootDir: dir });
    const secret = "sk-proj-" + "PathErrorSecretLeak1234567890";

    const invalidPaths = [
      "",
      "   ",
      "../outside.evalvcr.json",
      "sub/../../outside.evalvcr.json",
      "..\\outside.evalvcr.json",
      "..",
      "clean.evalvcr.json\0.txt",
      "clean.evalvcr.json\n",
      "\\\\evil-host\\share\\cassette.evalvcr.json",
      "//evil-host/share/cassette.evalvcr.json",
      "file:///etc/passwd",
      "https://example.com/cassette.evalvcr.json",
      "C:relative-drive.json",
      outsideFile,
      `../${secret}.evalvcr.json`,
    ];

    for (const badPath of invalidPaths) {
      const resp = await server.handleMessage({
        jsonrpc: "2.0",
        id: 50,
        method: "tools/call",
        params: {
          name: "evalvcr_inspect_cassette",
          arguments: { path: badPath },
        },
      });
      expect(resp?.error?.code, `path=${JSON.stringify(badPath)}`).toBe(-32602);
      expect(JSON.stringify(resp)).not.toContain(secret);
    }

    // Missing required parameter -> -32602
    const missingParam = await server.handleMessage({
      jsonrpc: "2.0",
      id: 51,
      method: "tools/call",
      params: {
        name: "evalvcr_diff_reports",
        arguments: { baselinePath: "a.json" },
      },
    });
    expect(missingParam?.error?.code).toBe(-32602);

    // Symlink inside root escaping outside root -> -32602
    const escapeLink = join(dir, "escape.evalvcr.json");
    let symlinkCreated = false;
    try {
      symlinkSync(outsideFile, escapeLink);
      symlinkCreated = true;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code !== "EPERM" && code !== "EACCES") {
        throw err;
      }
    }
    if (symlinkCreated) {
      const escapeResp = await server.handleMessage({
        jsonrpc: "2.0",
        id: 52,
        method: "tools/call",
        params: {
          name: "evalvcr_inspect_cassette",
          arguments: { path: "escape.evalvcr.json" },
        },
      });
      expect(escapeResp?.error?.code).toBe(-32602);
      expect(escapeResp?.error?.message).toContain("escapes workspace root");
    }
  });

  it("returns scrubbed isError tool results on missing files, directories, and wrong artifact types", async () => {
    const dir = makeTempDir();
    mkdirSync(join(dir, "subdir"));
    writeFileSync(join(dir, "bad.json"), "{invalid", "utf8");
    copyFileSync(sampleCassetteAbs, join(dir, "cassette.evalvcr.json"));
    copyFileSync(join(repoRoot, reportFixtureRel), join(dir, "report.json"));

    const server = createMcpServer({ rootDir: dir });
    const email = "secret-user@example.com";

    const missing = await server.handleMessage({
      jsonrpc: "2.0",
      id: 60,
      method: "tools/call",
      params: {
        name: "evalvcr_inspect_cassette",
        arguments: { path: `${email}-missing.evalvcr.json` },
      },
    });
    expect(missing?.error).toBeUndefined();
    const missingRes = missing?.result as McpToolCallResult;
    expect(missingRes.isError).toBe(true);
    expect(missingRes.content[0].text).toContain("File not found");
    expect(missingRes.content[0].text).not.toContain(email);
    expect(missingRes.content[0].text).toContain("[REDACTED:PII]");

    const dirAsFile = await server.handleMessage({
      jsonrpc: "2.0",
      id: 61,
      method: "tools/call",
      params: {
        name: "evalvcr_inspect_cassette",
        arguments: { path: "subdir" },
      },
    });
    expect((dirAsFile?.result as McpToolCallResult).isError).toBe(true);
    expect((dirAsFile?.result as McpToolCallResult).content[0].text).toContain(
      "Expected a file but got directory"
    );

    const wrongTypeForDiff = await server.handleMessage({
      jsonrpc: "2.0",
      id: 62,
      method: "tools/call",
      params: {
        name: "evalvcr_diff_reports",
        arguments: {
          baselinePath: "cassette.evalvcr.json",
          currentPath: "report.json",
        },
      },
    });
    expect((wrongTypeForDiff?.result as McpToolCallResult).isError).toBe(true);
    expect((wrongTypeForDiff?.result as McpToolCallResult).content[0].text).toContain(
      "Invalid baseline Report v1"
    );
  });
});

describe("MCP stdio stream framing", () => {
  it("handles chunked UTF-8 input, CRLF, interleaved notifications, trailing lines without LF, and oversized lines", async () => {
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
      rootDir: repoRoot,
      maxMessageBytes: 512,
    });

    const req1 = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" });
    input.write(req1.slice(0, 12));
    input.write(`${req1.slice(12)}\r\n`);
    input.write(`${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`);
    input.write(`\n`);
    input.write(`${"x".repeat(600)}\n`);
    input.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "ping" }));
    input.end();

    await handle.done;

    const responses = rawOut
      .split("\n")
      .filter((l) => l.length > 0)
      .map((l) => JSON.parse(l) as McpJsonRpcResponse);

    expect(responses).toEqual([
      { jsonrpc: "2.0", id: 1, result: {} },
      {
        jsonrpc: "2.0",
        id: null,
        error: {
          code: -32600,
          message: "Invalid Request: message exceeds maximum size of 512 bytes.",
        },
      },
      { jsonrpc: "2.0", id: 2, result: {} },
    ]);
  });
});

describe("evalvcr mcp real child-process stdio E2E", () => {
  it("runs initialize, tools/list, all 4 tools/call tools, and error handling over real stdin/stdout", async () => {
    const requests = [
      JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-11-25",
          capabilities: {},
          clientInfo: { name: "e2e-harness", version: "1.0.0" },
        },
      }),
      JSON.stringify({
        jsonrpc: "2.0",
        method: "notifications/initialized",
      }),
      JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "ping",
      }),
      JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/list",
      }),
      JSON.stringify({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: {
          name: "evalvcr_inspect_cassette",
          arguments: { path: sampleCassetteRel },
        },
      }),
      JSON.stringify({
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: {
          name: "evalvcr_verify_cassette",
          arguments: { path: sampleCassetteRel },
        },
      }),
      JSON.stringify({
        jsonrpc: "2.0",
        id: 6,
        method: "tools/call",
        params: {
          name: "evalvcr_scrub_check",
          arguments: { path: "examples" },
        },
      }),
      JSON.stringify({
        jsonrpc: "2.0",
        id: 7,
        method: "tools/call",
        params: {
          name: "evalvcr_diff_reports",
          arguments: {
            baselinePath: reportFixtureRel,
            currentPath: driftReportFixtureRel,
          },
        },
      }),
      JSON.stringify({
        jsonrpc: "2.0",
        id: 8,
        method: "tools/call",
        params: {
          name: "evalvcr_inspect_cassette",
          arguments: { path: "../../etc/passwd" },
        },
      }),
      JSON.stringify({
        jsonrpc: "2.0",
        id: 9,
        method: "tools/call",
        params: {
          name: "evalvcr_verify_cassette",
          arguments: { path: "examples/bad\0path.json" },
        },
      }),
      "{broken-json",
    ];

    const res = await runMcpChildProcess(requests, { cwd: repoRoot });
    expect(res.code, res.stderr).toBe(0);
    expect(res.stderr).toBe("");
    // 11 lines sent, 1 notification -> exactly 10 JSON-RPC response lines
    expect(res.stdoutLines).toHaveLength(10);

    const parsed = res.stdoutLines.map(
      (line) => JSON.parse(line) as McpJsonRpcResponse
    );
    expect(parsed.map((m) => m.id)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9, null]);

    expect(parsed[0].result).toMatchObject({
      protocolVersion: "2025-11-25",
      serverInfo: { name: "evalvcr", version: EVALVCR_VERSION },
    });
    expect(parsed[1].result).toEqual({});
    expect((parsed[2].result as { tools: unknown[] }).tools).toHaveLength(4);

    const inspected = parseToolPayload<InspectCassetteResult>(parsed[3]);
    expect(inspected.schemaVersion).toBe("evalvcr.cassette.v1");
    expect(inspected.scrubbing.clean).toBe(true);

    const verified = parseToolPayload<VerifyCassetteResult>(parsed[4]);
    expect(verified.valid).toBe(true);
    expect(verified.fingerprintsValid).toBe(true);

    const scrubbed = parseToolPayload<ScrubCheckResult>(parsed[5]);
    expect(scrubbed.clean).toBe(true);
    expect(scrubbed.checkedFiles).toBe(countExampleCassettes(repoRoot));

    const diffed = parseToolPayload<ReportDiffV1>(parsed[6]);
    expect(diffed.schemaVersion).toBe("evalvcr.report-diff.v1");
    expect(diffed.hasRegression).toBe(true);

    expect(parsed[7].error?.code).toBe(-32602);
    expect(parsed[8].error?.code).toBe(-32602);
    expect(parsed[9].error?.code).toBe(-32700);
  });

  it("supports --root flag and rejects invalid CLI flags/arguments with exit code 2", async () => {
    const dir = makeTempDir();
    copyFileSync(sampleCassetteAbs, join(dir, "local.evalvcr.json"));

    const res = await runMcpChildProcess(
      [
        JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: {
            name: "evalvcr_verify_cassette",
            arguments: { path: "local.evalvcr.json" },
          },
        }),
      ],
      { cwd: repoRoot, args: ["--root", dir] }
    );
    expect(res.code, res.stderr).toBe(0);
    expect(res.stdoutLines).toHaveLength(1);
    const verified = parseToolPayload<VerifyCassetteResult>(
      JSON.parse(res.stdoutLines[0]) as McpJsonRpcResponse
    );
    expect(verified.valid).toBe(true);

    const help = spawnSync(process.execPath, [cliPath, "--help"], {
      encoding: "utf8",
    });
    expect(help.status).toBe(0);
    expect(help.stdout).toContain("evalvcr mcp");

    const badArg = spawnSync(process.execPath, [cliPath, "mcp", "extra"], {
      encoding: "utf8",
    });
    expect(badArg.status).toBe(2);
    expect(badArg.stderr).toContain("evalvcr:");
    expect(badArg.stderr).not.toContain("at ");

    const badRoot = spawnSync(
      process.execPath,
      [cliPath, "mcp", "--root", join(dir, "missing-root")],
      { encoding: "utf8" }
    );
    expect(badRoot.status).toBe(2);
    expect(badRoot.stderr).toContain("evalvcr: Root directory not found");
  });
});

describe("Official MCP Registry server.json manifest", () => {
  it("conforms to the official 2025-12-11 server.schema.json and stays synced with package.json", () => {
    const manifest = JSON.parse(
      readFileSync(join(repoRoot, "server.json"), "utf8")
    ) as {
      $schema: string;
      name: string;
      title?: string;
      description: string;
      version: string;
      repository: { url: string; source: string };
      packages: Array<{
        registryType: string;
        registryBaseUrl?: string;
        identifier: string;
        version: string;
        transport: { type: string };
        packageArguments?: Array<{ type: string; value?: string }>;
      }>;
    };

    const corePkg = JSON.parse(
      readFileSync(join(repoRoot, "packages/core/package.json"), "utf8")
    ) as { name: string; version: string; mcpName?: string };

    expect(manifest.$schema).toBe(
      "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json"
    );
    expect(manifest.name).toBe("io.github.evalvcr/evalvcr");
    expect(corePkg.mcpName).toBe(manifest.name);
    expect(manifest.description.length).toBeGreaterThanOrEqual(1);
    expect(manifest.description.length).toBeLessThanOrEqual(100);
    expect(manifest.version).toBe(EVALVCR_VERSION);
    expect(manifest.repository).toEqual({
      url: "https://github.com/evalvcr/evalvcr",
      source: "github",
    });
    expect(manifest.packages).toHaveLength(1);
    expect(manifest.packages[0]).toMatchObject({
      registryType: "npm",
      registryBaseUrl: "https://registry.npmjs.org",
      identifier: corePkg.name,
      version: EVALVCR_VERSION,
      transport: { type: "stdio" },
      packageArguments: [{ type: "positional", value: "mcp" }],
    });
  });
});

describe("Glama MCP directory manifest and Dockerfile.mcp contract", () => {
  it("keeps root glama.json compliant with https://glama.ai/mcp/schemas/server.json", () => {
    const raw = JSON.parse(
      readFileSync(join(repoRoot, "glama.json"), "utf8")
    ) as Record<string, unknown>;

    expect(Object.keys(raw).sort()).toEqual(["$schema", "maintainers"]);
    expect(raw.$schema).toBe("https://glama.ai/mcp/schemas/server.json");
    expect(Array.isArray(raw.maintainers)).toBe(true);

    const maintainers = raw.maintainers as unknown[];
    expect(maintainers.length).toBeGreaterThanOrEqual(1);
    const seen = new Set<string>();
    for (const handle of maintainers) {
      expect(typeof handle).toBe("string");
      expect(handle).toMatch(/^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,37}[a-zA-Z0-9])?$/);
      expect(seen.has(handle as string)).toBe(false);
      seen.add(handle as string);
    }
    expect(seen.has("northgardtracker")).toBe(true);
  });

  it("ships a hardened non-root SHA-pinned Dockerfile.mcp defaulting to mcp --root /workspace", () => {
    const cliDockerfile = readFileSync(join(repoRoot, "Dockerfile"), "utf8");
    const mcpDockerfile = readFileSync(join(repoRoot, "Dockerfile.mcp"), "utf8");

    const cliDigest = cliDockerfile.match(/node:22-alpine@(sha256:[a-f0-9]{64})/)?.[1];
    expect(cliDigest).toBeDefined();

    const fromLines = mcpDockerfile
      .split(/\r?\n/)
      .filter((line) => /^\s*FROM\s+/i.test(line));
    expect(fromLines).toHaveLength(2);
    for (const line of fromLines) {
      expect(line).toContain(`node:22-alpine@${cliDigest}`);
    }

    expect(mcpDockerfile).toContain("RUN pnpm install --frozen-lockfile --ignore-scripts");
    expect(mcpDockerfile).toContain("COPY packages/core/src packages/core/src/");
    expect(mcpDockerfile).toContain("COPY packages/core/schemas packages/core/schemas/");
    expect(mcpDockerfile).toContain("RUN pnpm --filter evalvcr build");
    expect(mcpDockerfile).toContain(
      "COPY --from=builder /build/packages/core/package.json ./packages/core/package.json"
    );
    expect(mcpDockerfile).toContain(
      "COPY --from=builder /build/packages/core/dist ./packages/core/dist"
    );
    expect(mcpDockerfile).toContain(
      "COPY --from=builder /build/packages/core/schemas ./packages/core/schemas"
    );
    expect(mcpDockerfile).toContain("USER evalvcr");
    expect(mcpDockerfile).toContain("WORKDIR /workspace");
    expect(mcpDockerfile).toContain('ENTRYPOINT ["node", "/app/packages/core/dist/cli.js"]');
    expect(mcpDockerfile).toContain('CMD ["mcp", "--root", "/workspace"]');

    // Root CLI Dockerfile must keep its default CLI help behavior intact.
    expect(cliDockerfile).toContain('CMD ["--help"]');
  });

  it("answers initialize, ping, and tools/list cleanly on an empty workspace root over stdio", async () => {
    const emptyWorkspace = makeTempDir();
    const res = await runMcpChildProcess(
      [
        JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: MCP_PROTOCOL_VERSION,
            capabilities: {},
            clientInfo: { name: "glama-inspector-sim", version: "1.0.0" },
          },
        }),
        JSON.stringify({
          jsonrpc: "2.0",
          method: "notifications/initialized",
        }),
        JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "ping",
        }),
        JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "tools/list",
        }),
      ],
      { cwd: emptyWorkspace, args: ["--root", emptyWorkspace] }
    );

    expect(res.code).toBe(0);
    expect(res.stderr).toBe("");
    expect(res.stdoutLines).toHaveLength(3);

    const [initResp, pingResp, listResp] = res.stdoutLines.map(
      (line) => JSON.parse(line) as McpJsonRpcResponse
    );
    expect(initResp.id).toBe(1);
    expect(initResp.result).toMatchObject({
      protocolVersion: MCP_PROTOCOL_VERSION,
      capabilities: { tools: { listChanged: false } },
      serverInfo: { name: "evalvcr", version: EVALVCR_VERSION },
    });
    expect(pingResp).toEqual({ jsonrpc: "2.0", id: 2, result: {} });
    const tools = (listResp.result as { tools: typeof EVALVCR_MCP_TOOLS }).tools;
    expect(tools).toHaveLength(4);
    for (const tool of tools) {
      expect(tool.annotations).toEqual({
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      });
    }
  });
});
