// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/cli-inprocess.test.ts
// In-process behavioral tests for runCli(): every command, flag validation, output files,
// and the exit-code contract (0 ok, 1 evaluation/drift failure, 2 invalid usage).

import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { runCli } from "../src/cli.js";
import { clearRegisteredSuites } from "../src/runner.js";
import { validateCassetteV1 } from "../src/schemas.js";
import type { CassetteV1 } from "../src/types.js";
import { EVALVCR_VERSION } from "../src/version.js";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "../../..");
const cassetteA = join(
  repoRoot,
  "examples/ts-agent-eval/cassettes/support-agent-mcp--refund-lookup-and-reply.evalvcr.json"
);
const cassetteB = join(
  repoRoot,
  "examples/ts-agent-eval/cassettes/support-agent-mcp--general-policy-reply.evalvcr.json"
);
const reportFixture = join(here, "fixtures/junit/report.json");
const coreDistUrl = new URL("../dist/index.js", import.meta.url).href;

const tempDirs: string[] = [];
let stdout = "";
let stderr = "";

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-cli-inproc-"));
  tempDirs.push(dir);
  return dir;
}

async function cli(...args: string[]): Promise<{ code: number; out: string; err: string }> {
  stdout = "";
  stderr = "";
  const code = await runCli(args);
  return { code, out: stdout, err: stderr };
}

function loadCassette(path: string): CassetteV1 {
  const parsed = validateCassetteV1(JSON.parse(readFileSync(path, "utf8")));
  if (!parsed.valid) throw new Error(`fixture invalid: ${parsed.errors.join("; ")}`);
  return parsed.data;
}

function writeEvalFile(dir: string, name: string, body: string): string {
  const file = join(dir, name);
  writeFileSync(
    file,
    `import { defineEval, createScorer } from ${JSON.stringify(coreDistUrl)};\n${body}\n`,
    "utf8"
  );
  return file;
}

beforeEach(() => {
  clearRegisteredSuites();
  vi.spyOn(process.stdout, "write").mockImplementation((chunk: string | Uint8Array) => {
    stdout += String(chunk);
    return true;
  });
  vi.spyOn(process.stderr, "write").mockImplementation((chunk: string | Uint8Array) => {
    stderr += String(chunk);
    return true;
  });
});

afterEach(() => {
  vi.restoreAllMocks();
  clearRegisteredSuites();
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("runCli global behavior", () => {
  it("prints the version and help text with exit code 0", async () => {
    expect(await cli("--version")).toMatchObject({ code: 0, out: `evalvcr ${EVALVCR_VERSION}\n` });
    expect((await cli("-v")).out).toContain(EVALVCR_VERSION);

    const help = await cli("--help");
    expect(help.code).toBe(0);
    expect(help.out).toContain("Usage:");
    expect(help.out).toContain("Exit codes:");
    expect((await cli()).out).toBe(help.out);
    expect((await cli("inspect", "-h")).out).toBe(help.out);
  });

  it("rejects unknown commands and malformed flags with exit code 2 and no stack trace", async () => {
    const cases: Array<[string[], string]> = [
      [["launch"], 'Unknown command "launch"'],
      [["scrub", "x.json", "--write=yes"], "Option --write does not take a value"],
      [["run", "--colour=always"], "Unknown option: --colour"],
      [["run", "--format"], "Missing value for --format"],
      [["run", "--mode", "--json"], "Missing value for --mode"],
      [["inspect", "-x"], "Unknown option: -x"],
      [["scrub", "a.json", "--port", "1"], "Unknown option: --port"],
      [["verify", "--watch"], "Unknown option: --watch"],
    ];
    for (const [args, message] of cases) {
      const res = await cli(...args);
      expect(res.code, args.join(" ")).toBe(2);
      expect(res.err).toContain(`evalvcr: ${message}`);
      expect(res.err).not.toMatch(/\n\s+at /);
    }
  });

  it("treats everything after -- as positionals", async () => {
    const res = await cli("inspect", "--", "--not-a-flag.json");
    expect(res.code).toBe(2);
    expect(res.err).toContain("File not found: --not-a-flag.json");
  });
});

describe("run", () => {
  it("validates --format, --mode, --fail-on, and --threshold before running", async () => {
    const cases: Array<[string[], string]> = [
      [["run", "--format", "xml"], 'Invalid --format "xml"'],
      [["run", "--mode", "live"], 'Invalid --mode "live"'],
      [["run", "--fail-on", "fatal"], 'Invalid --fail-on "fatal"'],
      [["run", "--threshold=", "."], 'Invalid --threshold ""'],
      [["run", "--threshold", "1.5"], 'Invalid --threshold "1.5"'],
      [["run", "--threshold", "abc"], 'Invalid --threshold "abc"'],
    ];
    for (const [args, message] of cases) {
      const res = await cli(...args);
      expect(res.code, args.join(" ")).toBe(2);
      expect(res.err).toContain(message);
    }
  });

  it("runs an eval file, writes JSON output, and honors --filter and --threshold", async () => {
    const dir = makeTempDir();
    const evalFile = writeEvalFile(
      dir,
      "math.eval.mjs",
      `defineEval("cli-math", {
  data: [
    { name: "double-two", input: 2, expected: 4 },
    { name: "double-three", input: 3, expected: 6 },
  ],
  task: async (n) => n * 2,
  scorers: [createScorer("exact", ({ output, expected }) => (output === expected ? 1 : 0))],
});`
    );
    const outFile = join(dir, "out", "report.json");
    const storageDir = join(dir, "store");

    const pass = await cli(
      "run",
      evalFile,
      "--json",
      "--mode",
      "replay",
      "--threshold",
      "0.5",
      "--fail-on",
      "warning",
      "--cassette-dir",
      join(dir, "cassettes"),
      "--storage-dir",
      storageDir,
      "--no-persist",
      "--output",
      outFile
    );
    expect(pass.code).toBe(0);
    const report = JSON.parse(readFileSync(outFile, "utf8"));
    expect(report.status).toBe("passed");
    expect(report.threshold).toBe(0.5);
    expect(report.summary.casesTotal).toBe(2);
    expect(pass.out).toBe("");
    expect(existsSync(storageDir)).toBe(false);

    const filtered = await cli("run", evalFile, "--json", "--filter", "three", "--no-persist");
    expect(filtered.code).toBe(0);
    expect(JSON.parse(filtered.out).summary.casesTotal).toBe(1);

    const noMatch = await cli("run", evalFile, "--json", "--filter", "nope", "--no-persist");
    expect(noMatch.code).toBe(1);
    expect(JSON.parse(noMatch.out).status).toBe("failed");
  });

  it("fails with exit code 1 when a case misses the threshold and persists the run", async () => {
    const dir = makeTempDir();
    const evalFile = writeEvalFile(
      dir,
      "fail.eval.mjs",
      `defineEval("cli-fail", {
  data: [{ name: "wrong", input: 1, expected: 99 }],
  task: async (n) => n,
  scorers: [createScorer("exact", ({ output, expected }) => (output === expected ? 1 : 0))],
});`
    );
    const storageDir = join(dir, "store");
    const res = await cli("run", evalFile, "--format", "markdown", "--storage-dir", storageDir);
    expect(res.code).toBe(1);
    expect(res.out).toContain("cli-fail");
    expect(existsSync(storageDir)).toBe(true);
  });

  it("reports a missing eval path as invalid usage", async () => {
    const res = await cli("run", join(makeTempDir(), "missing-dir"));
    expect(res.code).toBe(2);
    expect(res.err).toContain("Path not found");
  });

  it("runs in --watch mode and exits with the last report code when interrupted", async () => {
    const dir = makeTempDir();
    const evalFile = writeEvalFile(
      dir,
      "watch.eval.mjs",
      `defineEval("cli-watch", { data: [{ input: "ok" }], task: async (s) => s });`
    );
    const before = new Set(process.listeners("SIGINT"));
    const pending = cli("run", evalFile, "--watch", "--json", "--no-persist");
    for (let i = 0; i < 200 && !stdout.includes('"status"'); i += 1) {
      await new Promise((r) => setTimeout(r, 10));
    }
    expect(stdout).toContain('"status": "passed"');
    const added = process.listeners("SIGINT").filter((l) => !before.has(l));
    expect(added.length).toBeGreaterThan(0);
    for (const listener of added) (listener as () => void)();
    const res = await pending;
    expect(res.code).toBe(0);
  });
});

describe("init and migrate-evalite", () => {
  it("scaffolds a project in pretty and JSON formats and reports skipped files", async () => {
    const dir = makeTempDir();
    const first = await cli("init", dir, "--ci");
    expect(first.code).toBe(0);
    expect(first.out).toContain("Initialized evalvcr in");
    expect(first.out).toContain("created");
    expect(first.out).toContain("Next steps:");
    expect(existsSync(join(dir, ".github", "workflows", "evalvcr.yml"))).toBe(true);

    const again = await cli("init", dir);
    expect(again.out).toContain("(already exists)");

    const json = await cli("init", "--dir", dir, "--force", "--format", "json");
    expect(json.code).toBe(0);
    const parsed = JSON.parse(json.out);
    expect(Array.isArray(parsed.nextSteps)).toBe(true);

    const bad = await cli("init", dir, "--format", "sarif");
    expect(bad.code).toBe(2);
    expect(bad.err).toContain('Invalid --format "sarif" for init');
  });

  it("previews and applies evalite migrations", async () => {
    const dir = makeTempDir();
    const file = join(dir, "sample.eval.ts");
    writeFileSync(
      file,
      `import { evalite } from "evalite";\nevalite("x", { data: [{ input: 1 }], task: async (i) => i });\n`,
      "utf8"
    );
    const dry = await cli("migrate-evalite", dir);
    expect(dry.code).toBe(0);
    expect(dry.out).toContain("(dry-run): scanned 1 file(s), 1 file(s) to update.");
    expect(readFileSync(file, "utf8")).toContain('from "evalite"');

    const json = await cli("migrate-evalite", dir, "--format", "json");
    expect(JSON.parse(json.out).filesChanged).toBe(1);

    const forcedDry = await cli("migrate-evalite", dir, "--write", "--dry-run");
    expect(forcedDry.out).toContain("(dry-run)");

    const written = await cli("migrate-evalite", dir, "--write");
    expect(written.out).toContain("(write): scanned 1 file(s), 1 file(s) updated.");
    expect(readFileSync(file, "utf8")).toContain("evalvcr/evalite-compat");

    const bad = await cli("migrate-evalite", dir, "--format", "junit");
    expect(bad.code).toBe(2);
    expect(bad.err).toContain("for migrate-evalite");
  });
});

describe("inspect", () => {
  it("renders cassettes and reports in pretty and JSON formats", async () => {
    const pretty = await cli("inspect", cassetteA);
    expect(pretty.code).toBe(0);
    expect(pretty.out).toContain("Cassette: ");
    expect(pretty.out).toMatch(/Interactions \(\d+\):/);
    expect(pretty.out).toMatch(/#0 \[/);

    const json = await cli("inspect", cassetteA, "--json");
    expect(JSON.parse(json.out).schemaVersion).toBe("evalvcr.cassette.v1");

    const report = await cli("inspect", reportFixture, "--format", "json");
    expect(report.code).toBe(0);
    expect(JSON.parse(report.out).schemaVersion).toBe("evalvcr.report.v1");

    const dir = makeTempDir();
    const outFile = join(dir, "nested", "inspect.txt");
    const reportPretty = await cli("inspect", reportFixture, "--output", outFile);
    expect(reportPretty.code).toBe(0);
    expect(reportPretty.out).toBe("");
    expect(readFileSync(outFile, "utf8")).toContain("evalvcr");
  });

  it("rejects missing, malformed, unknown-schema, and self-overwriting inputs", async () => {
    const dir = makeTempDir();
    const malformed = join(dir, "bad.json");
    writeFileSync(malformed, "{nope", "utf8");
    const unknown = join(dir, "unknown.json");
    writeFileSync(unknown, JSON.stringify({ hello: "world" }), "utf8");
    const copy = join(dir, "copy.evalvcr.json");
    copyFileSync(cassetteA, copy);

    const cases: Array<[string[], string]> = [
      [["inspect"], "Missing file argument"],
      [["inspect", cassetteA, "--format", "markdown"], 'Invalid --format "markdown" for inspect'],
      [["inspect", dir], "Expected a file but got directory"],
      [["inspect", malformed], "Malformed JSON in"],
      [["inspect", unknown], "is neither a valid evalvcr Cassette v1 nor Report v1 JSON"],
      [["inspect", copy, "--output", copy], "Refusing to overwrite input file"],
      [["inspect", copy, "--output="], 'Invalid output path: ""'],
    ];
    for (const [args, message] of cases) {
      const res = await cli(...args);
      expect(res.code, args.join(" ")).toBe(2);
      expect(res.err).toContain(message);
    }
    expect(readFileSync(copy, "utf8")).toBe(readFileSync(cassetteA, "utf8"));
  });
});

describe("diff", () => {
  it("returns 0 for identical cassettes and 1 with rendered drift for different ones", async () => {
    const same = await cli("diff", cassetteA, cassetteA);
    expect(same.code).toBe(0);

    const drift = await cli("diff", cassetteA, cassetteB, "--json");
    expect(drift.code).toBe(1);
    expect(JSON.parse(drift.out).hasDrift).toBe(true);

    const dir = makeTempDir();
    const outFile = join(dir, "drift.md");
    const md = await cli("diff", cassetteA, cassetteB, "--format", "markdown", "--ignore-response", "--output", outFile);
    expect(md.code).toBe(1);
    expect(readFileSync(outFile, "utf8").length).toBeGreaterThan(0);
  });

  it("validates arguments, format, and both cassette payloads", async () => {
    const dir = makeTempDir();
    const notCassette = join(dir, "report.json");
    copyFileSync(reportFixture, notCassette);
    const cases: Array<[string[], string]> = [
      [["diff", cassetteA], "Expected 2 cassette paths"],
      [["diff", cassetteA, cassetteB, "--format", "sarif"], 'Invalid --format "sarif" for diff'],
      [["diff", notCassette, cassetteA], "Invalid baseline Cassette v1"],
      [["diff", cassetteA, notCassette], "Invalid actual Cassette v1"],
    ];
    for (const [args, message] of cases) {
      const res = await cli(...args);
      expect(res.code, args.join(" ")).toBe(2);
      expect(res.err).toContain(message);
    }
  });
});

describe("scrub", () => {
  function dirtyCassette(dir: string, name: string): string {
    const cassette = loadCassette(cassetteA);
    const leaked = structuredClone(cassette);
    leaked.interactions[0]!.response.body = {
      note: "contact alice@example.com with Authorization: Bearer sk-live-abcdefghijklmnopqrstuvwx",
    };
    const file = join(dir, name);
    writeFileSync(file, JSON.stringify(leaked, null, 2), "utf8");
    return file;
  }

  it("scrubs a single cassette to stdout and rewrites it with --write", async () => {
    const dir = makeTempDir();
    const file = dirtyCassette(dir, "leak.evalvcr.json");
    const preview = await cli("scrub", file);
    expect(preview.code).toBe(0);
    expect(preview.out).not.toContain("alice@example.com");
    expect(readFileSync(file, "utf8")).toContain("alice@example.com");

    const write = await cli("scrub", file, "--write");
    expect(write.code).toBe(0);
    const rewritten = readFileSync(file, "utf8");
    expect(rewritten).not.toContain("alice@example.com");
    expect(validateCassetteV1(JSON.parse(rewritten)).valid).toBe(true);
  });

  it("checks directories, reports dirty cassettes, and rewrites them in bulk", async () => {
    const dir = makeTempDir();
    copyFileSync(cassetteA, join(dir, "clean.evalvcr.json"));
    mkdirSync(join(dir, "node_modules"));
    writeFileSync(join(dir, "node_modules", "ignored.evalvcr.json"), "{broken", "utf8");

    const clean = await cli("scrub", dir, "--check");
    expect(clean.code).toBe(0);
    expect(clean.out).toContain("1 cassette(s) already scrubbed.");

    mkdirSync(join(dir, "nested"));
    dirtyCassette(join(dir, "nested"), "dirty.evalvcr.json");
    const dirty = await cli("scrub", dir, "--check");
    expect(dirty.code).toBe(1);
    expect(dirty.out).toContain("1 cassette(s) still contain redactions:");
    expect(dirty.out).toContain("dirty.evalvcr.json");

    const json = await cli("scrub", dir, join(dir, "nested"), "--check", "--json");
    expect(json.code).toBe(1);
    const summary = JSON.parse(json.out);
    expect(summary.files).toHaveLength(2);
    expect(summary.changed).toHaveLength(1);

    const bulk = await cli("scrub", dir, "--write");
    expect(bulk.code).toBe(0);
    expect(bulk.out).toMatch(/changed\s+.*dirty\.evalvcr\.json/);
    expect(bulk.out).toMatch(/clean\s+.*clean\.evalvcr\.json/);
    expect((await cli("scrub", dir, "--check")).code).toBe(0);

    const bulkJson = await cli("scrub", dir, join(dir, "clean.evalvcr.json"), "--format", "json");
    expect(JSON.parse(bulkJson.out).files.every((f: { changed: boolean }) => !f.changed)).toBe(true);
  });

  it("rejects bad scrub invocations", async () => {
    const dir = makeTempDir();
    const malformedDir = join(dir, "malformed");
    mkdirSync(malformedDir);
    writeFileSync(join(malformedDir, "bad.evalvcr.json"), "{oops", "utf8");
    const invalidDir = join(dir, "invalid");
    mkdirSync(invalidDir);
    writeFileSync(join(invalidDir, "x.evalvcr.json"), JSON.stringify({ schemaVersion: "nope" }), "utf8");
    const reportCopy = join(dir, "report.json");
    copyFileSync(reportFixture, reportCopy);

    const cases: Array<[string[], string]> = [
      [["scrub"], "Missing cassette path"],
      [["scrub", dir, "--check", "--write"], "Cannot combine --check with --write."],
      [["scrub", dir, "--format", "markdown"], 'Invalid --format "markdown" for scrub'],
      [["scrub", join(dir, "missing.json")], "Path not found"],
      [["scrub", reportCopy], "Invalid Cassette v1 file"],
      [["scrub", malformedDir, "--check"], "Malformed JSON in"],
      [["scrub", invalidDir, "--check"], "Invalid Cassette v1 file"],
      [["scrub", join(dir, "missing-dir"), "--check"], "Path not found"],
    ];
    for (const [args, message] of cases) {
      const res = await cli(...args);
      expect(res.code, args.join(" ")).toBe(2);
      expect(res.err).toContain(message);
    }
  });
});

describe("verify and export", () => {
  it("verifies cassette directories and flags tampered fingerprints", async () => {
    const dir = makeTempDir();
    copyFileSync(cassetteA, join(dir, "a.evalvcr.json"));
    const ok = await cli("verify", dir);
    expect(ok.code).toBe(0);

    const okJson = await cli("verify", dir, "--json");
    const summary = JSON.parse(okJson.out);
    expect(summary).toMatchObject({ schemaVersion: "evalvcr.verify.v1", ok: true, checked: 1 });

    const tampered = loadCassette(cassetteA);
    tampered.interactions[0]!.fingerprint = "0".repeat(64);
    writeFileSync(join(dir, "b.evalvcr.json"), JSON.stringify(tampered), "utf8");
    const bad = await cli("verify", dir, "--format", "json");
    expect(bad.code).toBe(1);
    const failed = JSON.parse(bad.out);
    expect(failed.ok).toBe(false);
    expect(failed.failed).toBe(1);

    const sarifRes = await cli("verify", dir, "--format", "sarif");
    expect(sarifRes.code).toBe(1);
    expect(JSON.parse(sarifRes.out).version).toBe("2.1.0");

    const fmt = await cli("verify", dir, "--format", "xml");
    expect(fmt.code).toBe(2);
    expect(fmt.err).toContain('Invalid --format "xml" for verify');
  });

  it("exports reports to SARIF, Markdown, JUnit, and JSON", async () => {
    const dir = makeTempDir();
    const sarif = await cli("export", reportFixture);
    expect(sarif.code).toBe(0);
    expect(JSON.parse(sarif.out).version).toBe("2.1.0");

    const md = await cli("export", reportFixture, "--format", "markdown");
    expect(md.out).toContain("|");

    const junitFile = join(dir, "junit.xml");
    const junit = await cli("export", reportFixture, "--format", "junit", "--output", junitFile);
    expect(junit.code).toBe(0);
    expect(readFileSync(junitFile, "utf8")).toContain("<testsuites");

    const json = await cli("export", reportFixture, "--json");
    expect(JSON.parse(json.out).schemaVersion).toBe("evalvcr.report.v1");
  });

  it("rejects invalid export requests", async () => {
    const cases: Array<[string[], string]> = [
      [["export"], "Missing report file argument"],
      [["export", reportFixture, "--format", "pretty"], 'Invalid --format "pretty" for export'],
      [["export", cassetteA], "Invalid Report v1 file"],
    ];
    for (const [args, message] of cases) {
      const res = await cli(...args);
      expect(res.code, args.join(" ")).toBe(2);
      expect(res.err).toContain(message);
    }
  });
});

describe("serve", () => {
  it("validates --port values", async () => {
    for (const port of ["--port=", "--port=70000", "--port=1.5", "--port=abc"]) {
      const res = await cli("serve", port);
      expect(res.code, port).toBe(2);
      expect(res.err).toContain("Invalid --port");
    }
  });

  it("starts the local web UI on an ephemeral port and shuts down on SIGINT", async () => {
    const dir = makeTempDir();
    const before = new Set(process.listeners("SIGINT"));
    const pending = cli("serve", "--port", "0", "--dir", dir);
    for (let i = 0; i < 200 && !stdout.includes("listening at"); i += 1) {
      await new Promise((r) => setTimeout(r, 10));
    }
    const match = stdout.match(/listening at (http:\/\/127\.0\.0\.1:\d+)/);
    expect(match).not.toBeNull();
    const res = await fetch(`${match![1]}/`, { headers: { host: new URL(match![1]).host } });
    expect(res.status).toBe(200);
    expect(res.headers.get("x-frame-options")).toBe("DENY");
    await res.arrayBuffer();

    const added = process.listeners("SIGINT").filter((l) => !before.has(l));
    expect(added).toHaveLength(1);
    (added[0] as () => void)();
    expect((await pending).code).toBe(0);
    expect(process.listeners("SIGINT").filter((l) => !before.has(l))).toHaveLength(0);
  });
});
