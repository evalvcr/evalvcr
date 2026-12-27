// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/interop.test.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | bidirectional TS <-> Python Cassette v1 & Report v1 strict interop tests

import { spawnSync } from "node:child_process";
import { findPython } from "./python-bin.js";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { CassetteDriftError, VCREngine, withVCR } from "../src/cassette.js";
import { createSeededRng, type FaultRule } from "../src/faults.js";
import {
  applyRequestNormalizers,
  iso8601Normalizer,
  unixTimestampNormalizer,
  uuidNormalizer,
} from "../src/normalizers.js";
import { REDACTED_SECRET, scrubValue } from "../src/scrub.js";
import { toSarif } from "../src/reporters/sarif.js";
import { verifyArtifacts, verifySummaryToSarif } from "../src/verify.js";
import { EVALVCR_VERSION } from "../src/version.js";
import {
  doctorCassettes,
  doctorSummaryToSarif,
  formatDoctorPretty,
} from "../src/doctor.js";
import { compareBaseline, reportToSarif } from "../../../action/lib.mjs";
import { wrapMCPClient } from "../src/interceptors/mcp.js";
import {
  canonicalJson,
  computeFingerprint,
  validateCassetteV1,
  validateReportV1,
} from "../src/schemas.js";
import type {
  CassetteInteractionRequestV1,
  CassetteInteractionResponseV1,
  InteractionKind,
  RequestNormalizer,
} from "../src/types.js";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "../../..");
const pythonSrcDir = resolve(repoRoot, "python/evalvcr/src");
const pythonBin = findPython();

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-interop-test-"));
  tempDirs.push(dir);
  return dir;
}

function runPython(args: string[], cwd?: string) {
  if (!pythonBin) throw new Error("Interop tests require Python (set PYTHON or install python3/python).");
  return spawnSync(pythonBin, args, {
    cwd: cwd ?? repoRoot,
    env: {
      ...process.env,
      PYTHONPATH: pythonSrcDir,
      PYTHONIOENCODING: "utf-8",
    },
    encoding: "utf8",
  });
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("TS <-> Python Cassette v1 & Report v1 interop", () => {
  it("matches JCS canonicalJson and SHA-256 fingerprints across floats, falsy values, UTF-8 unicode keys, and mcp.id normalization", () => {
    const syntheticBearer = ["Bearer ", "interop_dummy_1234567890abcdef"].join("");
    const unicodePayload = {
      zFloatOne: 1.0,
      aFloatZero: 0.0,
      negZero: -0,
      emptyStr: "",
      zeroNum: 0,
      falseBool: false,
      emptyArr: [],
      emptyObj: {},
      "\uffff": "bmp-max",
      "\ud801\udc37": "astral-deseret",
      "clé": "utf8-french",
      "日本語": "utf8-jp",
    };

    const mcpReqId1 = {
      method: "POST" as const,
      target: "stdio://interop-mcp",
      headers: {
        authorization: syntheticBearer,
      },
      mcp: {
        jsonrpc: "2.0" as const,
        id: 1,
        method: "tools/call",
        params: {
          name: "echo",
          arguments: unicodePayload,
        },
        transport: "stdio" as const,
      },
    };

    const mcpReqId999 = {
      ...mcpReqId1,
      mcp: {
        ...mcpReqId1.mcp,
        id: 999,
      },
    };

    const tsCanon = canonicalJson(unicodePayload);
    const tsFp1 = computeFingerprint("mcp.stdio", "interop-mcp", mcpReqId1);
    const tsFp999 = computeFingerprint("mcp.stdio", "interop-mcp", mcpReqId999);
    expect(tsFp1).toBe(tsFp999);

    const pyProbe = [
      "import json",
      "from evalvcr.cassette import canonical_json, compute_fingerprint",
      'synthetic_bearer = "Bearer " + "interop_dummy_1234567890abcdef"',
      "payload = {",
      '    "zFloatOne": 1.0,',
      '    "aFloatZero": 0.0,',
      '    "negZero": -0.0,',
      '    "emptyStr": "",',
      '    "zeroNum": 0,',
      '    "falseBool": False,',
      '    "emptyArr": [],',
      '    "emptyObj": {},',
      '    "\\uffff": "bmp-max",',
      '    "\\U00010437": "astral-deseret",',
      '    "cl\\u00e9": "utf8-french",',
      '    "\\u65e5\\u672c\\u8a9e": "utf8-jp",',
      "}",
      "req = {",
      '    "method": "POST",',
      '    "target": "stdio://interop-mcp",',
      '    "headers": {"authorization": synthetic_bearer},',
      '    "mcp": {',
      '        "jsonrpc": "2.0",',
      '        "id": "custom-py-id",',
      '        "method": "tools/call",',
      '        "params": {"name": "echo", "arguments": payload},',
      '        "transport": "stdio",',
      "    },",
      "}",
      'print(json.dumps({"canon": canonical_json(payload), "fp": compute_fingerprint("mcp.stdio", "interop-mcp", req)}, ensure_ascii=False))',
    ].join("\n");

    const proc = runPython(["-c", pyProbe]);
    expect(proc.status, proc.stderr).toBe(0);
    const pyOut = JSON.parse(proc.stdout.trim()) as { canon: string; fp: string };
    expect(pyOut.canon).toBe(tsCanon);
    expect(pyOut.fp).toBe(tsFp1);
  });

  it("replays a TS-recorded Cassette v1 strictly in Python via `python -m evalvcr` and emits valid Report v1", async () => {
    const dir = makeTempDir();
    const cassetteDir = join(dir, "cassettes");
    const cassettePath = join(cassetteDir, "ts-to-py.evalvcr.json");
    const syntheticBearer = ["Bearer ", "ts_secret_dummy_1234567890"].join("");

    await withVCR(
      { name: "ts-to-py", cassettePath, mode: "record" },
      async (vcr) => {
        const mcpClient = wrapMCPClient(
          {
            callTool: async (params: {
              name: string;
              arguments?: Record<string, unknown>;
            }) => ({
              content: [{ type: "text", text: `ok:${params.name}` }],
            }),
          },
          vcr,
          {
            provider: "interop-mcp",
            target: "stdio://interop-mcp",
            transport: "stdio",
          }
        );

        const mcpResult = await mcpClient.callTool({
          name: "compute",
          arguments: {
            ratio: 1.0,
            offset: 0.0,
            empty: "",
            count: 0,
            flag: false,
            "\uffff": 1,
            "\ud801\udc37": 2,
          },
        });
        expect(mcpResult).toEqual({
          content: [{ type: "text", text: "ok:compute" }],
        });

        const llmRes = await vcr.interact({
          kind: "llm.chat",
          provider: "openai",
          request: {
            method: "POST",
            target: "https://api.openai.com/v1/chat/completions",
            headers: {
              authorization: syntheticBearer,
            },
            body: {
              model: "gpt-4o-mini",
              temperature: 1.0,
              frequency_penalty: 0.0,
              seed: 0,
              stream: false,
              user: "",
              meta: {
                "clé": "valeur",
                "\uffff": "bmp",
                "\ud801\udc37": "astral",
              },
            },
            sdk: {
              adapter: "openai",
              model: "gpt-4o-mini",
              operation: "chat.completions.create",
            },
          },
          execute: () => ({
            response: {
              status: 200,
              sdk: { text: "ts-recorded-ok" },
            },
            usage: {
              inputTokens: 12,
              outputTokens: 4,
              totalTokens: 16,
              costUsd: 0.0002,
            },
          }),
        });
        expect(llmRes.response.sdk?.text).toBe("ts-recorded-ok");
      }
    );

    const inspectTsCassette = runPython([
      "-m",
      "evalvcr",
      "inspect",
      cassettePath,
      "--json",
    ]);
    expect(inspectTsCassette.status, inspectTsCassette.stderr).toBe(0);
    const inspected = JSON.parse(inspectTsCassette.stdout) as {
      scrubbing: { redactedCount: number };
    };
    expect(inspected.scrubbing.redactedCount).toBeGreaterThanOrEqual(1);

    const pyEvalPath = join(dir, "py_strict_eval.py");
    writeFileSync(
      pyEvalPath,
      `from evalvcr import define_eval
from evalvcr.interceptors import wrap_mcp_stdio
from evalvcr.scorers import exact_match

def run_task(_inp, ctx):
    def live_fail(_payload):
        raise AssertionError("live MCP handler must not execute in strict replay")

    mcp_call = wrap_mcp_stdio(
        ctx.vcr,
        live_fail,
        provider="interop-mcp",
        target="stdio://interop-mcp",
    )
    mcp_resp = mcp_call(
        "tools/call",
        {
            "name": "compute",
            "arguments": {
                "ratio": 1.0,
                "offset": 0.0,
                "empty": "",
                "count": 0,
                "flag": False,
                "\\uffff": 1,
                "\\U00010437": 2,
            },
        },
        request_id=9876,
    )
    assert mcp_resp["id"] == 9876

    llm_resp = ctx.vcr.interact(
        "llm.chat",
        "openai",
        {
            "method": "POST",
            "target": "https://api.openai.com/v1/chat/completions",
            "headers": {"authorization": "Bearer " + "different_live_dummy_9876543210"},
            "body": {
                "model": "gpt-4o-mini",
                "temperature": 1.0,
                "frequency_penalty": 0.0,
                "seed": 0,
                "stream": False,
                "user": "",
                "meta": {
                    "cl\\u00e9": "valeur",
                    "\\uffff": "bmp",
                    "\\U00010437": "astral",
                },
            },
            "sdk": {
                "adapter": "openai",
                "model": "gpt-4o-mini",
                "operation": "chat.completions.create",
            },
        },
        lambda: (_ for _ in ()).throw(AssertionError("live LLM must not execute in strict replay")),
    )
    return f"{mcp_resp['result']['content'][0]['text']}|{llm_resp['response']['sdk']['text']}"

define_eval(
    "ts-to-py-suite",
    data=[{
        "name": "strict-interop",
        "input": "go",
        "expected": "ok:compute|ts-recorded-ok",
        "cassette": "ts-to-py",
    }],
    task=run_task,
    scorers=[exact_match()],
)
`,
      "utf8"
    );

    const pyRun = runPython([
      "-m",
      "evalvcr",
      "run",
      pyEvalPath,
      "--mode",
      "strict",
      "--cassette-dir",
      cassetteDir,
      "--json",
    ]);
    expect(pyRun.status, pyRun.stderr).toBe(0);
    const pyReport = JSON.parse(pyRun.stdout) as unknown;
    const validReport = validateReportV1(pyReport);
    expect(validReport.valid, JSON.stringify(validReport)).toBe(true);
    if (validReport.valid) {
      expect(validReport.data.status).toBe("passed");
      expect(validReport.data.runtime.language).toBe("python");
      expect(validReport.data.summary.casesPassed).toBe(1);
    }
  });

  it("records a Cassette v1 and Report v1 in Python via `python -m evalvcr` and replays strictly in TS", async () => {
    const dir = makeTempDir();
    const cassetteDir = join(dir, "cassettes");
    const pyReportPath = join(dir, "py-report.json");
    const pyEvalPath = join(dir, "py_record_eval.py");
    const syntheticToken = ["py-token-", "dummy_value_1234567890"].join("");

    writeFileSync(
      pyEvalPath,
      `from evalvcr import define_eval
from evalvcr.interceptors import wrap_mcp_stdio
from evalvcr.scorers import exact_match

def run_task(_inp, ctx):
    def live_mcp(payload):
        return {
            "jsonrpc": "2.0",
            "id": payload["id"],
            "result": {"content": [{"type": "text", "text": "py-mcp-ok"}]},
        }

    mcp_call = wrap_mcp_stdio(
        ctx.vcr,
        live_mcp,
        provider="py-mcp",
        target="stdio://py-mcp",
    )
    mcp_resp = mcp_call(
        "tools/call",
        {
            "name": "lookup",
            "arguments": {
                "scale": 1.0,
                "zeroFloat": 0.0,
                "negZero": -0.0,
                "empty": "",
                "zeroInt": 0,
                "boolFalse": False,
                "\\uffff": "bmp",
                "\\U00010437": "astral",
                "cl\\u00e9": "fr",
            },
        },
        request_id=42,
    )

    llm_resp = ctx.vcr.interact(
        "llm.chat",
        "anthropic",
        {
            "method": "POST",
            "target": "https://api.anthropic.com/v1/messages",
            "headers": {"x-api-key": "py-token-" + "dummy_value_1234567890"},
            "body": {
                "model": "claude-sonnet-4-5",
                "temperature": 0.0,
                "top_p": 1.0,
                "stream": False,
                "system": "",
                "max_tokens": 0,
                "labels": {"\\u65e5\\u672c\\u8a9e": True, "\\U00010437": 1.0},
            },
            "sdk": {
                "adapter": "anthropic",
                "model": "claude-sonnet-4-5",
                "operation": "messages.create",
            },
        },
        lambda: {
            "response": {
                "status": 200,
                "sdk": {"text": "py-llm-ok"},
            },
            "usage": {"inputTokens": 7, "outputTokens": 3, "totalTokens": 10, "costUsd": 0.0001},
        },
    )
    return f"{mcp_resp['result']['content'][0]['text']}|{llm_resp['response']['sdk']['text']}"

define_eval(
    "py-to-ts-suite",
    data=[{
        "name": "record-interop",
        "input": "start",
        "expected": "py-mcp-ok|py-llm-ok",
        "cassette": "py-to-ts",
    }],
    task=run_task,
    scorers=[exact_match()],
)
`,
      "utf8"
    );

    const pyRun = runPython([
      "-m",
      "evalvcr",
      "run",
      pyEvalPath,
      "--mode",
      "record",
      "--cassette-dir",
      cassetteDir,
      "--json",
      "--output",
      pyReportPath,
    ]);
    expect(pyRun.status, pyRun.stderr).toBe(0);

    const pyReportRaw = JSON.parse(readFileSync(pyReportPath, "utf8")) as unknown;
    const validReport = validateReportV1(pyReportRaw);
    expect(validReport.valid, JSON.stringify(validReport)).toBe(true);

    const cassettePath = join(cassetteDir, "py-to-ts.evalvcr.json");
    const pyCassetteRaw = JSON.parse(readFileSync(cassettePath, "utf8")) as unknown;
    const validCassette = validateCassetteV1(pyCassetteRaw);
    expect(validCassette.valid, JSON.stringify(validCassette)).toBe(true);
    if (validCassette.valid) {
      expect(validCassette.data.runtime.language).toBe("python");
      expect(validCassette.data.scrubbing.redactedCount).toBeGreaterThanOrEqual(1);
      expect(JSON.stringify(pyCassetteRaw)).not.toContain(syntheticToken);
      expect(JSON.stringify(pyCassetteRaw)).toContain("[REDACTED:SECRET]");
    }

    // Strict replay in TS (note: wrapMCPClient starts at id=1 whereas Python recorded id=42)
    await withVCR(
      { name: "py-to-ts", cassettePath, mode: "strict" },
      async (vcr) => {
        const mcpClient = wrapMCPClient(
          {
            callTool: async () => {
              throw new Error("live MCP must not execute in TS strict replay");
            },
          },
          vcr,
          {
            provider: "py-mcp",
            target: "stdio://py-mcp",
            transport: "stdio",
          }
        );

        const mcpRes = await mcpClient.callTool({
          name: "lookup",
          arguments: {
            scale: 1.0,
            zeroFloat: 0.0,
            negZero: -0,
            empty: "",
            zeroInt: 0,
            boolFalse: false,
            "\uffff": "bmp",
            "\ud801\udc37": "astral",
            "clé": "fr",
          },
        });
        expect(mcpRes).toEqual({
          content: [{ type: "text", text: "py-mcp-ok" }],
        });

        const llmRes = await vcr.interact({
          kind: "llm.chat",
          provider: "anthropic",
          request: {
            method: "POST",
            target: "https://api.anthropic.com/v1/messages",
            headers: { "x-api-key": ["ts-different-", "dummy_key_1234"].join("") },
            body: {
              model: "claude-sonnet-4-5",
              temperature: 0.0,
              top_p: 1.0,
              stream: false,
              system: "",
              max_tokens: 0,
              labels: { "日本語": true, "\ud801\udc37": 1.0 },
            },
            sdk: {
              adapter: "anthropic",
              model: "claude-sonnet-4-5",
              operation: "messages.create",
            },
          },
          execute: () => {
            throw new Error("live LLM must not execute in TS strict replay");
          },
        });
        expect(llmRes.response.sdk?.text).toBe("py-llm-ok");
      }
    );

    // Negative falsy-preservation check: changing 0 -> false must trigger CassetteDriftError
    const driftVcr = new VCREngine({
      name: "py-to-ts-drift",
      cassettePath,
      mode: "strict",
    });
    await expect(
      driftVcr.interact({
        kind: "mcp.stdio",
        provider: "py-mcp",
        request: {
          method: "POST",
          target: "stdio://py-mcp",
          mcp: {
            jsonrpc: "2.0",
            id: 1,
            method: "tools/call",
            params: {
              name: "lookup",
              arguments: {
                scale: 1.0,
                zeroFloat: 0.0,
                negZero: 0,
                empty: "",
                zeroInt: false,
                boolFalse: false,
                "\uffff": "bmp",
                "\ud801\udc37": "astral",
                "clé": "fr",
              },
            },
            transport: "stdio",
          },
        },
        execute: () => ({ response: {} }),
      })
    ).rejects.toBeInstanceOf(CassetteDriftError);
  });

  it("matches TS and Python canonical JSON and SHA-256 fingerprints for integer-index and own __proto__ keys", () => {
    const rawJson = '{"10":1,"2":2,"!":5,"__proto__":{"a":1},"b":2}';
    const payload = JSON.parse(rawJson) as Record<string, unknown>;
    const tsCanonical = canonicalJson(payload);
    expect(tsCanonical).toBe('{"!":5,"10":1,"2":2,"__proto__":{"a":1},"b":2}');

    const req = {
      method: "POST" as const,
      target: "https://example.test/v1/parity",
      body: payload,
    };
    const tsFingerprint = computeFingerprint("http.fetch", "parity", req);

    const pyCheck = runPython([
      "-c",
      `import json
from evalvcr.cassette import canonical_json, compute_fingerprint
payload = json.loads(${JSON.stringify(rawJson)})
req = {"method": "POST", "target": "https://example.test/v1/parity", "body": payload}
print(json.dumps({
    "canonical": canonical_json(payload),
    "fingerprint": compute_fingerprint("http.fetch", "parity", req),
}))`,
    ]);
    expect(pyCheck.status, pyCheck.stderr).toBe(0);
    const pyOut = JSON.parse(pyCheck.stdout) as { canonical: string; fingerprint: string };
    expect(pyOut.canonical).toBe(tsCanonical);
    expect(pyOut.fingerprint).toBe(tsFingerprint);
  });

  it("migrates pre-fix cassettes via scrub --check -> --write -> --check and strictly replays in TS and Python", async () => {
    const dir = makeTempDir();
    const cassetteDir = join(dir, "cassettes");
    const cassettePath = join(cassetteDir, "migration-case.evalvcr.json");
    const cliPath = resolve(repoRoot, "packages/core/dist/cli.js");
    const syntheticLongKey = ["AIza", "x".repeat(45)].join("");
    const rawTarget = "https://[REDACTED:PII]:secretpass@example.test/v1/query";
    const rawBodyJson = `{"2":2,"10":1,"__proto__":{"a":1},"note":"${syntheticLongKey}"}`;
    const rawBody = JSON.parse(rawBodyJson) as Record<string, unknown>;

    const preFixCassette = {
      schemaVersion: "evalvcr.cassette.v1",
      id: "00000000-0000-4000-8000-000000000001",
      name: "migration-case",
      createdAt: "2026-12-08T00:00:00.000Z",
      updatedAt: "2026-12-08T00:00:00.000Z",
      runtime: { language: "typescript", sdkVersion: "0.2.0" },
      scrubbing: { enabled: true, redactedCount: 0, rulesApplied: [] },
      interactions: [
        {
          seq: 0,
          kind: "http.fetch",
          provider: "example.test",
          fingerprint: "0".repeat(64),
          timestamp: "2026-12-08T00:00:00.000Z",
          durationMs: 1,
          request: {
            method: "POST",
            target: rawTarget,
            body: rawBody,
          },
          response: {
            status: 200,
            body: { ok: true },
          },
        },
      ],
    };
    const fsModule = await import("node:fs");
    fsModule.mkdirSync(cassetteDir, { recursive: true });
    writeFileSync(cassettePath, JSON.stringify(preFixCassette, null, 2), "utf8");

    const preCheck = spawnSync(process.execPath, [cliPath, "scrub", cassetteDir, "--check", "--json"], {
      cwd: repoRoot,
      encoding: "utf8",
    });
    expect(preCheck.status, preCheck.stderr).toBe(1);
    expect((JSON.parse(preCheck.stdout) as { changed: string[] }).changed).toHaveLength(1);

    const migrateWrite = spawnSync(process.execPath, [cliPath, "scrub", cassetteDir, "--write", "--json"], {
      cwd: repoRoot,
      encoding: "utf8",
    });
    expect(migrateWrite.status, migrateWrite.stderr).toBe(0);
    const writeSummary = JSON.parse(migrateWrite.stdout) as {
      files: Array<{ file: string; changed: boolean; redactedCount: number }>;
    };
    expect(writeSummary.files).toHaveLength(1);
    expect(writeSummary.files[0]?.changed).toBe(true);

    const migratedRaw = readFileSync(cassettePath, "utf8");
    expect(migratedRaw).not.toContain("secretpass");
    expect(migratedRaw).not.toContain(syntheticLongKey);
    expect(validateCassetteV1(JSON.parse(migratedRaw)).valid).toBe(true);

    const postCheckTs = spawnSync(process.execPath, [cliPath, "scrub", cassetteDir, "--check", "--json"], {
      cwd: repoRoot,
      encoding: "utf8",
    });
    expect(postCheckTs.status, postCheckTs.stderr).toBe(0);
    expect((JSON.parse(postCheckTs.stdout) as { changed: string[] }).changed).toEqual([]);

    const postCheckPy = runPython(["-m", "evalvcr", "scrub", cassetteDir, "--check", "--json"]);
    expect(postCheckPy.status, postCheckPy.stderr).toBe(0);
    expect((JSON.parse(postCheckPy.stdout) as { changed: string[] }).changed).toEqual([]);

    await withVCR({ name: "migration-case", cassettePath, mode: "strict" }, async (vcr) => {
      const replayed = await vcr.interact({
        kind: "http.fetch",
        provider: "example.test",
        request: {
          method: "POST",
          target: rawTarget,
          body: JSON.parse(rawBodyJson) as Record<string, unknown>,
        },
        execute: () => {
          throw new Error("live call must not run in strict replay");
        },
      });
      expect(replayed.response.body).toEqual({ ok: true });
    });

    const pyReplay = runPython([
      "-c",
      `import json
from evalvcr.cassette import VCREngine
vcr = VCREngine(name="migration-case", cassette_path=${JSON.stringify(cassettePath)}, mode="strict")
res = vcr.interact(
    kind="http.fetch",
    provider="example.test",
    request={"method": "POST", "target": ${JSON.stringify(rawTarget)}, "body": json.loads(${JSON.stringify(rawBodyJson)})},
    execute=lambda: (_ for _ in ()).throw(AssertionError("live call must not run")),
)
assert res["response"]["body"] == {"ok": True}, res
print("PY_MIGRATION_REPLAY_OK")`,
    ]);
    expect(pyReplay.status, pyReplay.stderr).toBe(0);
    expect(pyReplay.stdout).toContain("PY_MIGRATION_REPLAY_OK");
  });

  it("shares shape-preserving normalizer fingerprints and drift parity between TS and Python", async () => {
    const dir = makeTempDir();
    const tsCassette = join(dir, "ts-norm.evalvcr.json");
    const pyCassette = join(dir, "py-norm.evalvcr.json");

    await withVCR(
      {
        name: "ts-norm",
        cassettePath: tsCassette,
        mode: "record",
        requestNormalizers: [
          uuidNormalizer({ paths: ["body.requestId"] }),
          iso8601Normalizer({ paths: ["body.sentAt"] }),
        ],
      },
      async (vcr) => {
        await vcr.interact({
          kind: "http.fetch",
          provider: "example.test",
          request: {
            method: "POST",
            target: "https://api.example.test/v1/turn",
            body: {
              requestId: "11111111-2222-4333-8444-555555555555",
              sentAt: "2026-12-14T10:00:00.000Z",
              prompt: "hello",
            },
          },
          execute: () => ({ response: { status: 200, body: { reply: "ok-from-ts" } } }),
        });
      }
    );

    const pyReplayTs = runPython([
      "-c",
      `from evalvcr import CassetteDriftError, CassetteVCR, iso8601_normalizer, uuid_normalizer
norms = [uuid_normalizer(paths=["body.requestId"]), iso8601_normalizer(paths=["body.sentAt"])]
with CassetteVCR("ts-norm", cassette_path=${JSON.stringify(tsCassette)}, mode="strict", request_normalizers=norms) as vcr:
    res = vcr.interact(
        "http.fetch",
        "example.test",
        {"method": "POST", "target": "https://api.example.test/v1/turn", "body": {"requestId": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", "sentAt": "2026-12-14T19:05:00+07:00", "prompt": "hello"}},
        lambda: (_ for _ in ()).throw(AssertionError("live call forbidden")),
    )
    assert res["response"]["body"] == {"reply": "ok-from-ts"}
try:
    with CassetteVCR("ts-norm", cassette_path=${JSON.stringify(tsCassette)}, mode="strict", request_normalizers=norms) as vcr:
        vcr.interact(
            "http.fetch",
            "example.test",
            {"method": "POST", "target": "https://api.example.test/v1/turn", "body": {"requestId": "bad-id", "sentAt": "2026-12-14T19:05:00Z", "prompt": "hello"}},
            lambda: {"response": {"status": 200}},
        )
    raise AssertionError("expected CassetteDriftError")
except CassetteDriftError as exc:
    assert exc.diffs == [{"path": "body.requestId", "expected": "<uuid>", "actual": "bad-id"}], exc.diffs
print("PY_REPLAYS_TS_NORM_OK")`,
    ]);
    expect(pyReplayTs.status, pyReplayTs.stderr).toBe(0);
    expect(pyReplayTs.stdout).toContain("PY_REPLAYS_TS_NORM_OK");

    const pyRecord = runPython([
      "-c",
      `from evalvcr import CassetteVCR, unix_timestamp_normalizer, uuid_normalizer
norms = [uuid_normalizer(paths=["body.requestId"]), unix_timestamp_normalizer(paths=["body.ts"], unit="milliseconds")]
with CassetteVCR("py-norm", cassette_path=${JSON.stringify(pyCassette)}, mode="record", request_normalizers=norms) as vcr:
    vcr.interact(
        "http.fetch",
        "example.test",
        {"method": "POST", "target": "https://api.example.test/v1/turn", "body": {"requestId": "11111111-2222-4333-8444-555555555555", "ts": 1797243330123, "prompt": "hello"}},
        lambda: {"response": {"status": 200, "body": {"reply": "ok-from-py"}}},
    )
print("PY_RECORD_NORM_OK")`,
    ]);
    expect(pyRecord.status, pyRecord.stderr).toBe(0);
    expect(pyRecord.stdout).toContain("PY_RECORD_NORM_OK");

    await withVCR(
      {
        name: "py-norm",
        cassettePath: pyCassette,
        mode: "strict",
        requestNormalizers: [
          uuidNormalizer({ paths: ["body.requestId"] }),
          unixTimestampNormalizer({ paths: ["body.ts"], unit: "milliseconds" }),
        ],
      },
      async (vcr) => {
        const hit = await vcr.interact({
          kind: "http.fetch",
          provider: "example.test",
          request: {
            method: "POST",
            target: "https://api.example.test/v1/turn",
            body: {
              requestId: "ffffffff-eeee-4ddd-8ccc-bbbbbbbbbbbb",
              ts: 1797299999000,
              prompt: "hello",
            },
          },
          execute: () => {
            throw new Error("live call forbidden");
          },
        });
        expect(hit.response.body).toEqual({ reply: "ok-from-py" });
      }
    );

    await expect(
      withVCR(
        {
          name: "py-norm",
          cassettePath: pyCassette,
          mode: "strict",
          requestNormalizers: [
            uuidNormalizer({ paths: ["body.requestId"] }),
            unixTimestampNormalizer({ paths: ["body.ts"], unit: "milliseconds" }),
          ],
        },
        async (vcr) => {
          await vcr.interact({
            kind: "http.fetch",
            provider: "example.test",
            request: {
              method: "POST",
              target: "https://api.example.test/v1/turn",
              body: {
                requestId: "ffffffff-eeee-4ddd-8ccc-bbbbbbbbbbbb",
                ts: 42,
                prompt: "hello",
              },
            },
            execute: () => ({ response: { status: 200 } }),
          });
        }
      )
    ).rejects.toMatchObject({
      name: "CassetteDriftError",
      diffs: [{ path: "body.ts", expected: "<unix-ms>", actual: 42 }],
    });
  });

  it("matches evalvcr verify JSON summaries across TypeScript and Python CLIs", () => {
    const cliEntry = resolve(repoRoot, "packages/core/dist/cli.js");
    const tsVerify = spawnSync(
      process.execPath,
      [cliEntry, "verify", "examples", "--json"],
      { cwd: repoRoot, encoding: "utf8" }
    );
    expect(tsVerify.status, tsVerify.stderr).toBe(0);

    const pyVerify = runPython(["-m", "evalvcr", "verify", "examples", "--json"]);
    expect(pyVerify.status, pyVerify.stderr).toBe(0);

    const tsSummary = JSON.parse(tsVerify.stdout) as {
      schemaVersion: string;
      ok: boolean;
      checked: number;
      passed: number;
      failed: number;
      files: Array<{ file: string; kind: string; ok: boolean; interactions?: number }>;
    };
    const pySummary = JSON.parse(pyVerify.stdout) as typeof tsSummary;

    expect(tsSummary.schemaVersion).toBe("evalvcr.verify.v1");
    expect(pySummary).toEqual(tsSummary);
  });

  it("agrees on baseline gates across the CLI runtimes and the standalone Action", () => {
    const baseline = join(here, "fixtures/junit/report.json");
    const current = JSON.parse(readFileSync(baseline, "utf8"));
    const actual = join(makeTempDir(), "actual.json");
    const cli = resolve(repoRoot, "packages/core/dist/cli.js");
    for (const tokens of [0, 1]) {
      Object.assign(current.summary, {
        averageScore: 0.48, totalDurationMs: 1168.75, totalTokens: tokens, totalCostUsd: 0.00001,
      });
      writeFileSync(actual, JSON.stringify(current));
      const args = [
        "diff", baseline, actual, "--json", "--max-score-drop", "0.02",
        "--max-latency-increase-pct", "10", "--max-token-increase-pct", "0",
        "--max-cost-increase-usd", "0.00001", "--fail-on-new-finding", "warning",
      ];
      const ts = spawnSync(process.execPath, [cli, ...args], { encoding: "utf8" });
      const py = runPython(["-m", "evalvcr", ...args]);
      expect(ts.status, ts.stderr).toBe(tokens);
      expect(py.status, py.stderr).toBe(ts.status);
      expect(py.stdout).toBe(ts.stdout);
      const comparison = compareBaseline(current, {
        INPUT_BASELINE_REPORT: baseline,
        INPUT_MAX_SCORE_DROP: "0.02",
        INPUT_MAX_LATENCY_INCREASE_PCT: "10",
        INPUT_MAX_TOKEN_INCREASE_PCT: "0",
        INPUT_MAX_COST_INCREASE_USD: "0.00001",
        INPUT_FAIL_ON_NEW_FINDING: "warning",
      });
      const report = JSON.parse(ts.stdout);
      expect(comparison.failed).toBe(!report.budgetPassed);
      expect(report.deltas).toMatchObject(comparison.deltas);
      expect(comparison.checks.map((check: unknown[]) => check[3]))
        .toEqual(report.budgetChecks.map((check: { passed: boolean }) => check.passed));
    }
  });

  it("exports byte-identical JUnit drift <properties> across TypeScript and Python CLIs", () => {
    const cliEntry = resolve(repoRoot, "packages/core/dist/cli.js");
    const driftReportPath = resolve(repoRoot, "packages/core/test/fixtures/junit/drift-report.json");
    const dir = makeTempDir();
    const tsOut = join(dir, "ts-drift.xml");
    const pyOut = join(dir, "py-drift.xml");

    const tsExport = spawnSync(
      process.execPath,
      [cliEntry, "export", driftReportPath, "--format", "junit", "--output", tsOut],
      { cwd: repoRoot, encoding: "utf8" }
    );
    expect(tsExport.status, tsExport.stderr).toBe(0);

    const pyExport = runPython([
      "-m",
      "evalvcr",
      "export",
      driftReportPath,
      "--format",
      "junit",
      "--output",
      pyOut,
    ]);
    expect(pyExport.status, pyExport.stderr).toBe(0);

    expect(readFileSync(pyOut)).toEqual(readFileSync(tsOut));
  });

  it("matches MCP, Streamable HTTP session resumption and SSE vectors across TS and Python", async () => {
    const fixturePath = resolve(
      repoRoot,
      "packages/core/test/fixtures/mcp-streaming-conformance.json"
    );
    const fixture = JSON.parse(readFileSync(fixturePath, "utf8")) as {
      schemaVersion: string;
      vectors: Array<{
        id: string;
        kind: InteractionKind;
        provider: string;
        normalizers?: {
          uuidPaths?: string[];
          iso8601Paths?: string[];
          unixMsPaths?: string[];
        };
        requestA: CassetteInteractionRequestV1;
        requestB: CassetteInteractionRequestV1;
        response: CassetteInteractionResponseV1;
        expectedResponseHeaders?: Record<string, string>;
        expectedFingerprint?: string;
      }>;
    };
    expect(fixture.schemaVersion).toBe("evalvcr.conformance.v1");
    expect(fixture.vectors.length).toBeGreaterThanOrEqual(7);

    const cassetteDir = makeTempDir();
    const tsResults = [];
    for (const vec of fixture.vectors) {
      const normalizers: RequestNormalizer[] = [];
      if (vec.normalizers?.uuidPaths?.length) {
        normalizers.push(uuidNormalizer({ paths: vec.normalizers.uuidPaths }));
      }
      if (vec.normalizers?.iso8601Paths?.length) {
        normalizers.push(iso8601Normalizer({ paths: vec.normalizers.iso8601Paths }));
      }
      if (vec.normalizers?.unixMsPaths?.length) {
        normalizers.push(
          unixTimestampNormalizer({ paths: vec.normalizers.unixMsPaths, unit: "milliseconds" })
        );
      }
      const ctx = { kind: vec.kind, provider: vec.provider };
      const normalize = (request: CassetteInteractionRequestV1) => {
        const normalized = applyRequestNormalizers(scrubValue(request), normalizers, ctx);
        if (request.headers) {
          const headers = { ...request.headers };
          if (headers.Authorization) headers.Authorization = REDACTED_SECRET;
          expect(normalized.headers, vec.id).toEqual(headers);
        }
        return normalized;
      };
      const normA = normalize(vec.requestA);
      const normB = normalize(vec.requestB);
      const fpA = computeFingerprint(vec.kind, vec.provider, normA);
      const fpB = computeFingerprint(vec.kind, vec.provider, normB);
      expect(fpA, vec.id).toBe(fpB);
      if (vec.expectedFingerprint) expect(fpA, vec.id).toBe(vec.expectedFingerprint);

      const response = scrubValue(vec.response);
      expect(response, vec.id).toEqual(
        vec.expectedResponseHeaders
          ? { ...vec.response, headers: vec.expectedResponseHeaders }
          : vec.response
      );
      const options = { name: vec.id, cassetteDir, requestNormalizers: normalizers };
      await withVCR({ ...options, mode: "record" }, (vcr) =>
        vcr.interact({
          ...ctx,
          request: vec.requestA,
          execute: () => ({ response: vec.response }),
        })
      );
      const hit = await withVCR({ ...options, mode: "strict" }, (vcr) =>
        vcr.interact({
          ...ctx,
          request: vec.requestB,
          execute: () => {
            throw new Error("unexpected live fallback on " + vec.id);
          },
        })
      );
      expect(hit.request, vec.id).toEqual(normA);
      expect(hit.response, vec.id).toEqual(response);
      expect(hit.fingerprint, vec.id).toBe(fpA);
      tsResults.push({
        id: vec.id,
        canonA: canonicalJson(normA),
        canonB: canonicalJson(normB),
        canonResponse: canonicalJson(response),
        fp: fpA,
      });
    }

    const pyScript = [
      "import json, sys",
      "from evalvcr.cassette import canonical_json, compute_fingerprint",
      "from evalvcr.normalizers import apply_request_normalizers, iso8601_normalizer, unix_timestamp_normalizer, uuid_normalizer",
      "from evalvcr.scrub import scrub_value",
      "fixture = json.loads(open(sys.argv[1], encoding='utf-8').read())",
      "out = []",
      "for vec in fixture['vectors']:",
      "    norms = []",
      "    ncfg = vec.get('normalizers') or {}",
      "    if ncfg.get('uuidPaths'): norms.append(uuid_normalizer(paths=ncfg['uuidPaths']))",
      "    if ncfg.get('iso8601Paths'): norms.append(iso8601_normalizer(paths=ncfg['iso8601Paths']))",
      "    if ncfg.get('unixMsPaths'): norms.append(unix_timestamp_normalizer(paths=ncfg['unixMsPaths'], unit='milliseconds'))",
      "    ctx = {'kind': vec['kind'], 'provider': vec['provider']}",
      "    na = apply_request_normalizers(scrub_value(vec['requestA']), norms, ctx)",
      "    nb = apply_request_normalizers(scrub_value(vec['requestB']), norms, ctx)",
      "    fpa = compute_fingerprint(vec['kind'], vec['provider'], na)",
      "    fpb = compute_fingerprint(vec['kind'], vec['provider'], nb)",
      "    assert fpa == fpb, vec['id']",
      "    out.append({'id': vec['id'], 'canonA': canonical_json(na), 'canonB': canonical_json(nb), 'canonResponse': canonical_json(scrub_value(vec['response'])), 'fp': fpa})",
      "print(json.dumps(out))",
    ].join("\n");

    const pyRes = runPython(["-c", pyScript, fixturePath]);
    expect(pyRes.status, pyRes.stderr).toBe(0);
    const pyResults = JSON.parse(pyRes.stdout.trim()) as typeof tsResults;
    expect(pyResults).toEqual(tsResults);
  });

  it("matches Mulberry32 PRNG outputs and fault-injection history 1:1 across TS and Python", async () => {
    const seeds = [
      Number.MIN_SAFE_INTEGER,
      -2147483648,
      -1,
      0,
      1,
      42,
      0x6d2b79f5,
      0xffffffff,
      2 ** 32,
      Number.MAX_SAFE_INTEGER,
    ];
    const tsDraws: Record<string, number[]> = {};
    for (const seed of seeds) {
      const rng = createSeededRng(seed);
      tsDraws[String(seed)] = Array.from({ length: 25 }, () => rng());
    }

    const dir = makeTempDir();
    const cassettePath = join(dir, "fault-parity.evalvcr.json");
    await withVCR({ name: "fault-parity", cassettePath, mode: "record" }, async (vcr) => {
      await vcr.interact({
        kind: "http.fetch",
        provider: "api.example.test",
        request: { method: "GET", target: "https://api.example.test/v1/items" },
        execute: () => ({
          response: { status: 200, headers: { "content-type": "application/json" }, body: { ok: true } },
        }),
      });
    });

    const rules: FaultRule[] = [
      {
        id: "prob-429",
        match: { kind: "http.fetch", httpMethod: "GET", targetIncludes: "/v1/items", probability: 0.45 },
        action: { type: "http_status", status: 429, headers: { "retry-after": "1" }, body: { error: "rl" } },
      },
      {
        id: "prob-503",
        match: { provider: "api.example.test", probability: 0.35 },
        action: { type: "http_status", status: 503, body: { error: "down" } },
      },
    ];
    const faultSeed = 20261220;
    const beforeBytes = readFileSync(cassettePath);

    const tsStatuses: number[] = [];
    let tsHistory: unknown[] = [];
    await withVCR(
      { name: "fault-parity", cassettePath, mode: "strict", faults: rules, faultSeed },
      async (vcr) => {
        for (let i = 0; i < 12; i += 1) {
          const resp = await vcr.interact({
            kind: "http.fetch",
            provider: "api.example.test",
            request: { method: "GET", target: "https://api.example.test/v1/items" },
            execute: () => {
              throw new Error("no live");
            },
          });
          tsStatuses.push(resp.response.status ?? 0);
          if (resp.response.status === 200) {
            break;
          }
        }
        tsHistory = vcr.getFaultHistory();
      }
    );
    expect(readFileSync(cassettePath).equals(beforeBytes)).toBe(true);

    const pyScript = [
      "import json, sys",
      "from evalvcr import CassetteVCR, create_seeded_rng",
      "seeds = json.loads(sys.argv[1])",
      "rules = json.loads(sys.argv[2])",
      "cassette_path = sys.argv[3]",
      "fault_seed = int(sys.argv[4])",
      "rngs = {str(s): create_seeded_rng(s) for s in seeds}",
      "draws = {k: [r() for _ in range(25)] for k, r in rngs.items()}",
      "statuses = []",
      "with CassetteVCR('fault-parity', cassette_path=cassette_path, mode='strict', faults=rules, fault_seed=fault_seed) as vcr:",
      "    for _ in range(12):",
      "        res = vcr.interact('http.fetch', 'api.example.test', {'method': 'GET', 'target': 'https://api.example.test/v1/items'}, lambda: (_ for _ in ()).throw(AssertionError('no live')))",
      "        st = res['response'].get('status', 0)",
      "        statuses.append(st)",
      "        if st == 200: break",
      "    history = vcr.get_fault_history()",
      "print(json.dumps({'draws': draws, 'statuses': statuses, 'history': history}))",
    ].join("\n");

    const pyProc = runPython([
      "-c",
      pyScript,
      JSON.stringify(seeds),
      JSON.stringify(rules),
      cassettePath,
      String(faultSeed),
    ]);
    expect(pyProc.status, pyProc.stderr).toBe(0);
    const pyOut = JSON.parse(pyProc.stdout.trim()) as {
      draws: Record<string, number[]>;
      statuses: number[];
      history: unknown[];
    };
    expect(pyOut.draws).toEqual(tsDraws);
    expect(pyOut.statuses).toEqual(tsStatuses);
    expect(pyOut.history).toEqual(tsHistory);
    expect(readFileSync(cassettePath).equals(beforeBytes)).toBe(true);
  });

  it("produces byte-identical SARIF 2.1.0 across TS, Python, and Action for verify and report drift/miss", () => {
    const dir = makeTempDir();
    const dirtyPath = join(dir, "dirty.evalvcr.json");
    writeFileSync(
      dirtyPath,
      JSON.stringify({
        schemaVersion: "evalvcr.cassette.v1",
        id: "cas-sarif-parity",
        name: "sarif-parity",
        createdAt: "2026-12-14T00:00:00.000Z",
        updatedAt: "2026-12-14T00:00:00.000Z",
        runtime: { language: "typescript", sdkVersion: EVALVCR_VERSION },
        scrubbing: { enabled: true, redactedCount: 0, rulesApplied: [] },
        interactions: [
          {
            seq: 0,
            kind: "http.fetch",
            provider: "example.test",
            fingerprint: "0".repeat(64),
            timestamp: "2026-12-14T00:00:00.000Z",
            durationMs: 1,
            request: {
              method: "POST",
              target: "https://api.example.test/v1/chat",
              body: { token: "sk-proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2" },
            },
            response: { status: 200, body: { ok: true } },
          },
        ],
      }),
      "utf8"
    );

    const summary = verifyArtifacts([dirtyPath], repoRoot);
    const tsVerifySarif = JSON.stringify(verifySummaryToSarif(summary, EVALVCR_VERSION), null, 2);

    const reportFixture = {
      schemaVersion: "evalvcr.report.v1" as const,
      runId: "run-sarif-parity",
      createdAt: "2026-12-25T00:00:00.000Z",
      durationMs: 12,
      mode: "strict" as const,
      runtime: { language: "typescript" as const, version: "v24.0.0" },
      threshold: 0.7,
      status: "failed" as const,
      exitCode: 1,
      summary: {
        suitesTotal: 1,
        suitesPassed: 0,
        casesTotal: 2,
        casesPassed: 0,
        casesFailed: 2,
        trialsTotal: 2,
        averageScore: 0,
        passRate: 0,
        totalDurationMs: 12,
        totalTokens: 0,
        totalCostUsd: 0,
        findingsCount: 1,
        findingsBySeverity: { error: 1, warning: 0, info: 0 },
      },
      suites: [
        {
          id: "s1",
          name: "Parity Suite",
          file: "evals/parity.eval.ts",
          threshold: 0.7,
          averageScore: 0,
          passed: false,
          durationMs: 12,
          cases: [
            {
              id: "c1",
              name: "drift-case",
              input: "hello",
              averageScore: 0,
              passed: false,
              durationMs: 6,
              cassettePath: ".evalvcr/cassettes/parity.evalvcr.json",
              trials: [
                {
                  trialIndex: 0,
                  score: 0,
                  passed: false,
                  durationMs: 6,
                  output: null,
                  error: "Cassette strict drift at seq 1",
                  drift: {
                    cassette: "parity.evalvcr.json",
                    seq: 1,
                    firstDiffPath: "request.body.prompt",
                  },
                  scores: [],
                  traces: [],
                },
              ],
            },
            {
              id: "c2",
              name: "miss-case",
              input: "world",
              averageScore: 0,
              passed: false,
              durationMs: 6,
              trials: [
                {
                  trialIndex: 0,
                  score: 0,
                  passed: false,
                  durationMs: 6,
                  output: null,
                  error: "Cassette replay miss",
                  drift: { cassette: "miss.evalvcr.json" },
                  scores: [],
                  traces: [],
                },
              ],
            },
          ],
        },
      ],
      findings: [
        {
          ruleId: "evalvcr/pii-leak",
          severity: "error" as const,
          message: "PII detected",
          file: "evals/parity.eval.ts",
          suite: "Parity Suite",
          caseName: "drift-case",
          remediation: "Scrub PII",
        },
      ],
    };

    const tsReportSarif = JSON.stringify(toSarif(reportFixture, EVALVCR_VERSION), null, 2);
    const actionReportSarif = JSON.stringify(reportToSarif(reportFixture, EVALVCR_VERSION), null, 2);
    expect(actionReportSarif).toBe(tsReportSarif);

    const pyScript = [
      "import json, sys",
      "from evalvcr import verify_artifacts, verify_summary_to_sarif, to_sarif",
      "summary = verify_artifacts([sys.argv[1]], sys.argv[2])",
      "report = json.loads(sys.argv[3])",
      "ver = sys.argv[4]",
      "print(json.dumps({",
      "  'verify_sarif': json.dumps(verify_summary_to_sarif(summary, ver), indent=2, ensure_ascii=False),",
      "  'report_sarif': json.dumps(to_sarif(report, version=ver), indent=2, ensure_ascii=False),",
      "}))",
    ].join("\n");

    const pyProc = runPython([
      "-c",
      pyScript,
      dirtyPath,
      repoRoot,
      JSON.stringify(reportFixture),
      EVALVCR_VERSION,
    ]);
    expect(pyProc.status, pyProc.stderr).toBe(0);
    const pyOut = JSON.parse(pyProc.stdout.trim()) as {
      verify_sarif: string;
      report_sarif: string;
    };
    expect(pyOut.verify_sarif).toBe(tsVerifySarif);
    expect(pyOut.report_sarif).toBe(tsReportSarif);
  });

  it("matches evalvcr doctor JSON, pretty, and SARIF outputs across TypeScript and Python", () => {
    const examplesTs = doctorCassettes([join(repoRoot, "examples")], { cwd: repoRoot });
    const pyExamplesRes = runPython(["-m", "evalvcr", "doctor", "examples", "--json"]);
    expect(pyExamplesRes.status, pyExamplesRes.stderr).toBe(0);
    expect(JSON.parse(pyExamplesRes.stdout)).toEqual(examplesTs);

    const dir = makeTempDir();
    const sharedPath = join(dir, "doctor-interop.evalvcr.json");
    const rawUuid = "11111111-2222-4333-8444-555555555555";
    const rawIso = "2026-12-14T10:20:30.123Z";
    const req = {
      method: "POST",
      target: `https://api.example.test/v1/runs/${rawUuid}`,
      body: {
        request_id: "req-xyz",
        sessionUuid: rawUuid,
        sentAt: rawIso,
        unixSec: 1797243330,
        token: "sk-proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2",
      },
    };
    const fp = computeFingerprint("http.fetch", "api.example.test", req);
    writeFileSync(
      sharedPath,
      JSON.stringify(
        {
          schemaVersion: "evalvcr.cassette.v1",
          id: "cas-doc-interop",
          name: "doc-interop",
          createdAt: "2026-12-01T00:00:00.000Z",
          updatedAt: "2026-12-01T00:00:00.000Z",
          runtime: { language: "typescript", sdkVersion: EVALVCR_VERSION },
          scrubbing: { enabled: false, redactedCount: 0, rulesApplied: [] },
          interactions: [
            {
              seq: 2,
              kind: "http.fetch",
              provider: "api.example.test",
              fingerprint: "0".repeat(64),
              timestamp: "2026-12-01T00:00:00.000Z",
              durationMs: 1,
              request: req,
              response: { status: 200 },
            },
            {
              seq: 1,
              kind: "http.fetch",
              provider: "api.example.test",
              fingerprint: fp,
              timestamp: "2026-12-01T00:00:01.000Z",
              durationMs: 1,
              request: req,
              response: { status: 200 },
            },
          ],
        },
        null,
        2
      ),
      "utf8"
    );

    const tsSummary = doctorCassettes([sharedPath], {
      failOn: "warning",
      maxBytes: 100,
      maxInteractions: 1,
      maxAgeDays: 10,
      now: "2026-12-25T00:00:00.000Z",
      cwd: repoRoot,
    });
    const tsJson = JSON.stringify(tsSummary, null, 2);
    const tsPretty = formatDoctorPretty(tsSummary);
    const tsSarif = JSON.stringify(doctorSummaryToSarif(tsSummary, EVALVCR_VERSION), null, 2);

    const pyScript = [
      "import json, sys",
      "from evalvcr import doctor_cassettes, format_doctor_pretty, doctor_summary_to_sarif",
      "summary = doctor_cassettes([sys.argv[1]], fail_on='warning', max_bytes=100, max_interactions=1, max_age_days=10, now='2026-12-25T00:00:00.000Z', cwd=sys.argv[2])",
      "print(json.dumps({",
      "  'json': json.dumps(summary, indent=2, ensure_ascii=False),",
      "  'pretty': format_doctor_pretty(summary),",
      "  'sarif': json.dumps(doctor_summary_to_sarif(summary, sys.argv[3]), indent=2, ensure_ascii=False),",
      "}))",
    ].join("\n");
    const pyRes = runPython(["-c", pyScript, sharedPath, repoRoot, EVALVCR_VERSION]);
    expect(pyRes.status, pyRes.stderr).toBe(0);
    const pyOut = JSON.parse(pyRes.stdout.trim()) as {
      json: string;
      pretty: string;
      sarif: string;
    };
    expect(pyOut.json).toBe(tsJson);
    expect(pyOut.pretty).toBe(tsPretty);
    expect(pyOut.sarif).toBe(tsSarif);
  });
});
