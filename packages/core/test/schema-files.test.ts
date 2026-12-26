// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT

import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { jsonSchema, type JsonSchemaNode } from "../../scorers/src/scorers/json-schema.js";
import { diffCassettes } from "../src/diff.js";
import { diffReports } from "../src/mcp-server.js";
import { clearRegisteredSuites, defineEval, runEvals } from "../src/runner.js";
import { verifyArtifacts } from "../src/verify.js";
import { findPython } from "./python-bin.js";
import { validateCassetteV1, validateReportV1 } from "../src/schemas.js";
import type { CassetteV1, ReportV1 } from "../src/types.js";

interface SchemaFile extends JsonSchemaNode {
  $schema: string;
  $defs: Record<string, JsonSchemaNode>;
}

const require = createRequire(import.meta.url);
const cassetteSchema = require("evalvcr/schemas/cassette.v1.json") as SchemaFile;
const reportSchema = require("evalvcr/schemas/report.v1.json") as SchemaFile;
const diffSchema = require("evalvcr/schemas/diff.v1.json") as SchemaFile;
const verifySchema = require("evalvcr/schemas/verify.v1.json") as SchemaFile;
const reportDiffSchema = require("evalvcr/schemas/report-diff.v1.json") as SchemaFile;
const schemas = [cassetteSchema, reportSchema, diffSchema, verifySchema, reportDiffSchema];
const examples = fileURLToPath(new URL("../../../examples/", import.meta.url));
const junit = fileURLToPath(new URL("./fixtures/junit/", import.meta.url));
const cassettes = readdirSync(examples, { recursive: true, encoding: "utf8" })
  .filter((file) => file.endsWith(".evalvcr.json"));
const reports = readdirSync(junit).filter((file) => file.endsWith("report.json"));

function readJson(path: string): unknown {
  return JSON.parse(readFileSync(path, "utf8"));
}

// The scorer resolves local JSON pointers (#/...) but not the bare root reference (#).
function typedSchema(root: SchemaFile, name: string): JsonSchemaNode & Pick<SchemaFile, "$defs"> {
  const typed = root.$defs[name];
  expect(typed.allOf).toEqual([{ $ref: "#" }]);
  return { ...typed, $defs: root.$defs, allOf: [root] };
}

async function check(schema: JsonSchemaNode, output: unknown, expected = true) {
  const result = await jsonSchema(schema, { parseJson: false }).score({ input: null, output });
  expect(result.passed, JSON.stringify(result.metadata)).toBe(expected);
}

describe("published Draft 2020-12 schemas", () => {
  it("ships all five schemas with the required v1 fields and enums", () => {
    expect(require("evalvcr/package.json").files).toContain("schemas");
    for (const schema of schemas) {
      expect(schema.$schema).toBe("https://json-schema.org/draft/2020-12/schema");
      expect(schema.type).toBe("object");
      for (const key of schema.required!) expect(schema.properties).toHaveProperty(key);
    }
    expect(cassetteSchema.required).toEqual([
      "schemaVersion", "id", "name", "createdAt", "updatedAt", "runtime", "scrubbing", "interactions",
    ]);
    expect(cassetteSchema.$defs.interaction.properties?.kind.enum).toEqual([
      "llm.chat", "llm.responses", "mcp.stdio", "mcp.http", "http.fetch", "agent.turn",
    ]);
    expect(reportSchema.required).toEqual([
      "schemaVersion", "runId", "createdAt", "durationMs", "mode", "runtime",
      "threshold", "status", "exitCode", "summary", "suites", "findings",
    ]);
    expect(reportSchema.properties?.mode.enum).toEqual(["record", "replay", "auto", "strict"]);
    expect(reportSchema.properties?.status.enum).toEqual(["passed", "failed", "error"]);
  });

  it("validates artifacts produced by both SDKs during an offline recording", async () => {
    const dir = mkdtempSync(join(tmpdir(), "evalvcr-schemas-"));
    try {
      const suite = defineEval("echo", {
        data: [{ input: "hello", cassette: "ts" }],
        async task(input, { vcr }) {
          await vcr.interact({
            kind: "agent.turn", provider: "demo", request: { target: "echo" },
            execute: () => ({ response: { body: input } }),
          });
          return input;
        },
      });
      const report = await runEvals({ suites: [suite], mode: "record", cassetteDir: dir, noPersist: true });
      const path = join(dir, "ts.evalvcr.json");
      const cassette = readJson(path) as CassetteV1;
      const diff = diffCassettes(cassette, cassette);
      const verification = verifyArtifacts([path]);
      const comparison = diffReports(report, report, { maxScoreDrop: 0 });
      const python = spawnSync(findPython()!, ["-c", `
import json, sys, evalvcr
from pathlib import Path

def echo(value, ctx):
    ctx.vcr.interact("agent.turn", "demo", {"target": "echo"},
                     lambda: {"response": {"body": value}})
    return value

suite = evalvcr.define_eval("echo", data=[{"input": "hello", "cassette": "py"}], task=echo)
report = evalvcr.run_evals([suite], mode="record", cassette_dir=sys.argv[1])
path = Path(sys.argv[1]) / "py.evalvcr.json"
cassette = json.loads(path.read_text(encoding="utf-8"))
print(json.dumps([cassette, report, evalvcr.diff_cassettes(cassette, cassette),
                  evalvcr.verify_artifacts([str(path)]),
                  evalvcr.diff_reports(report, report, max_score_drop=0)]))
`, dir], {
        encoding: "utf8",
        env: { ...process.env, PYTHONPATH: fileURLToPath(new URL("../../../python/evalvcr/src/", import.meta.url)) },
      });
      expect(python.status, python.stderr).toBe(0);
      const ts = [cassette, report, diff, verification, comparison];
      const py = JSON.parse(python.stdout);
      for (const [i, schema] of schemas.entries()) {
        await check(schema, ts[i]);
        await check(schema, py[i]);
        await check(schema, { ...py[i], futureField: true });
        await check(schema, { ...py[i], schemaVersion: "v2" }, false);
      }

      await check(diffSchema, { ...diff, entries: [{ ...diff.entries[0], status: "changed" }] }, false);
      await check(diffSchema, { ...diff, entries: [{ ...diff.entries[0], diffs: [{ path: "body" }] }] }, false);
      await check(verifySchema, { ...verification, checked: -1 }, false);
      await check(verifySchema, { ...verification, files: [{ ...verification.files[0], kind: "other" }] }, false);
      await check(reportDiffSchema, { ...comparison, budget: { passed: true } }, false);
      await check(reportDiffSchema, { ...comparison, deltas: { ...comparison.deltas, totalTokens: "1" } }, false);
      await check(reportDiffSchema, { ...comparison, newFindings: [{ severity: "high" }] }, false);
    } finally {
      clearRegisteredSuites();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it.each(cassettes)("accepts example %s", async (file) => {
    const data = readJson(join(examples, file));
    expect(validateCassetteV1(data).valid).toBe(true);
    await check(cassetteSchema, data);
    await check(typedSchema(cassetteSchema, "CassetteV1"), data);
  });

  it.each(reports)("accepts JUnit fixture %s at the runtime boundary", async (file) => {
    const data = readJson(join(junit, file));
    expect(validateReportV1(data).valid).toBe(true);
    await check(reportSchema, data);
    // These fixtures intentionally include wrong types inside suites, trials or findings.
    const malformed = file === "edge-report.json" || file === "drift-report.json";
    await check(typedSchema(reportSchema, "ReportV1"), data, !malformed);
  });

  it("rejects invalid cassettes and interactions just like validateCassetteV1", async () => {
    const data = readJson(join(examples, cassettes[0])) as CassetteV1;
    const interaction = data.interactions[0];
    const invalid = [
      null,
      { ...data, schemaVersion: "evalvcr.cassette.v2" },
      { ...data, id: "" },
      { ...data, runtime: { ...data.runtime, language: "rust" } },
      { ...data, scrubbing: { ...data.scrubbing, redactedCount: Number.MAX_SAFE_INTEGER + 1 } },
      { ...data, scrubbing: { ...data.scrubbing, redactedCount: -1 } },
      { ...data, scrubbing: { ...data.scrubbing, rulesApplied: "secret" } },
      ...[
        { seq: -1 }, { seq: 0.5 }, { kind: "unknown" }, { provider: "" },
        { fingerprint: "A".repeat(64) }, { fingerprint: "a".repeat(63) },
        { durationMs: -1 }, { request: {} }, { response: [] },
      ].map((patch) => ({ ...data, interactions: [{ ...interaction, ...patch }] })),
    ];
    for (const value of invalid) {
      expect(validateCassetteV1(value).valid).toBe(false);
      await check(cassetteSchema, value, false);
    }
  });

  it("leaves optional SDK details to the typed cassette definition", async () => {
    const data = readJson(join(examples, cassettes[0])) as CassetteV1;
    const item = data.interactions[0];
    const value = {
      ...data,
      scrubbing: { ...data.scrubbing, redactedCount: Number.MAX_SAFE_INTEGER },
      interactions: [{ ...item, request: { ...item.request, sdk: { adapter: "unknown" } } }],
    };
    expect(validateCassetteV1(value).valid).toBe(true);
    await check(cassetteSchema, value);
    await check(typedSchema(cassetteSchema, "CassetteV1"), value, false);
  });

  it("rejects invalid reports and summaries just like validateReportV1", async () => {
    const data = readJson(join(junit, "report.json")) as ReportV1;
    for (const patch of [
      { schemaVersion: "evalvcr.report.v2" }, { runId: "" }, { durationMs: -1 },
      { mode: "live" }, { runtime: { language: "python" } }, { threshold: false },
      { status: "ok" }, { exitCode: 3 }, { suites: {} }, { findings: null },
      { summary: { ...data.summary, totalTokens: "0" } },
      { summary: { ...data.summary, findingsBySeverity: [] } },
    ]) {
      const value = { ...data, ...patch };
      expect(validateReportV1(value).valid).toBe(false);
      await check(reportSchema, value, false);
    }
  });

  it("checks trial and finding shapes when the typed report definition is selected", async () => {
    const data = readJson(join(junit, "report.json")) as ReportV1;
    const typed = typedSchema(reportSchema, "ReportV1");
    const trial = data.suites[0].cases[0].trials[0];
    trial.scores[0].findings = data.findings;
    await check(typed, data);
    await check(typed, { ...data, findings: [{ ...data.findings[0], severity: "high" }] }, false);
    await check(typed, { ...data, findings: [{ ...data.findings[0], remediation: null }] }, false);
    Reflect.deleteProperty(trial, "scores");
    await check(typed, data, false);
  });
});
