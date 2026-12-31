// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/init.test.ts
// language: TypeScript | runtime: Vitest | unit & E2E tests for `evalvcr init`

import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { initProject } from "../src/init.js";
import { EvalVCRInputError } from "../src/runner.js";
import { validateCassetteV1 } from "../src/schemas.js";
import { EVALVCR_VERSION } from "../src/version.js";

const here = dirname(fileURLToPath(import.meta.url));
const cliPath = resolve(here, "../dist/cli.js");
const coreDistUrl = new URL("../dist/index.js", import.meta.url).href;

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-init-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("evalvcr init", () => {
  it("scaffolds starter eval, cassette directory, .gitignore, and optional CI workflow idempotently", () => {
    const dir = makeTempDir();
    writeFileSync(join(dir, ".gitignore"), "node_modules/\n", "utf8");

    const first = initProject({ dir, ci: true });
    expect(first.runtime).toBe("typescript");
    expect(first.created).toEqual([
      "evals/agent.eval.mjs",
      ".evalvcr/cassettes/.gitkeep",
      ".github/workflows/evalvcr.yml",
    ]);
    expect(first.updated).toEqual([".gitignore"]);
    expect(first.skipped).toEqual([]);

    const gitignore = readFileSync(join(dir, ".gitignore"), "utf8");
    expect(gitignore).toContain("node_modules/");
    expect(gitignore).toContain(".evalvcr/*.db");
    expect(gitignore).toContain(".evalvcr/history.json");

    const workflow = readFileSync(
      join(dir, ".github/workflows/evalvcr.yml"),
      "utf8"
    );
    expect(workflow).toContain(`evalvcr/evalvcr@v${EVALVCR_VERSION}`);
    expect(workflow).toContain("mode: strict");

    // Re-running without --force preserves user modifications
    writeFileSync(join(dir, "evals/agent.eval.mjs"), "// custom\n", "utf8");
    const second = initProject({ dir, ci: true });
    expect(second.created).toEqual([]);
    expect(second.updated).toEqual([]);
    expect(second.skipped).toEqual([
      "evals/agent.eval.mjs",
      ".evalvcr/cassettes/.gitkeep",
      ".gitignore",
      ".github/workflows/evalvcr.yml",
    ]);
    expect(readFileSync(join(dir, "evals/agent.eval.mjs"), "utf8")).toBe(
      "// custom\n"
    );

    // Re-running with --force updates templates while keeping existing .gitignore intact
    const forced = initProject({ dir, ci: true, force: true });
    expect(forced.updated).toContain("evals/agent.eval.mjs");
    expect(forced.skipped).toContain(".gitignore");
    expect(readFileSync(join(dir, ".gitignore"), "utf8")).toContain(
      "node_modules/"
    );
    expect(readFileSync(join(dir, "evals/agent.eval.mjs"), "utf8")).toContain(
      'defineEval("starter-agent"'
    );
  });

  it("throws EvalVCRInputError when target path is a file", () => {
    const dir = makeTempDir();
    const fileTarget = join(dir, "not-a-dir.txt");
    writeFileSync(fileTarget, "hello", "utf8");

    expect(() => initProject({ dir: fileTarget })).toThrow(EvalVCRInputError);
  });

  it("runs end-to-end via CLI: init -> auto record -> strict replay, and exits 2 on invalid target", () => {
    const dir = makeTempDir();
    const initProc = spawnSync(
      process.execPath,
      [cliPath, "init", dir, "--ci", "--json"],
      { encoding: "utf8" }
    );
    expect(initProc.status, initProc.stderr).toBe(0);
    const parsed = JSON.parse(initProc.stdout) as {
      runtime: string;
      created: string[];
    };
    expect(parsed.runtime).toBe("typescript");
    expect(parsed.created).toContain("evals/agent.eval.mjs");
    expect(parsed.created).toContain(".github/workflows/evalvcr.yml");

    // Syntax-check generated ESM starter file directly
    const starterPath = join(dir, "evals/agent.eval.mjs");
    const syntax = spawnSync(process.execPath, ["--check", starterPath], {
      encoding: "utf8",
    });
    expect(syntax.status, syntax.stderr).toBe(0);

    // Point bare `"evalvcr"` import to local built dist so E2E works inside isolated tmpdir
    const rawStarter = readFileSync(starterPath, "utf8");
    expect(rawStarter).not.toMatch(/\bmode\s*:\s*["']auto["']/);
    writeFileSync(
      starterPath,
      rawStarter.replace('from "evalvcr"', `from ${JSON.stringify(coreDistUrl)}`),
      "utf8"
    );

    const cassetteDir = join(dir, ".evalvcr/cassettes");
    const storageDir = join(dir, ".evalvcr");

    // 1. Record via --mode auto
    const autoRun = spawnSync(
      process.execPath,
      [
        cliPath,
        "run",
        join(dir, "evals"),
        "--mode",
        "auto",
        "--cassette-dir",
        cassetteDir,
        "--storage-dir",
        storageDir,
      ],
      { encoding: "utf8" }
    );
    expect(autoRun.status, autoRun.stderr).toBe(0);

    const recordedCassette = join(
      cassetteDir,
      "starter-agent--refund-eligibility.evalvcr.json"
    );
    expect(existsSync(recordedCassette)).toBe(true);
    expect(
      validateCassetteV1(JSON.parse(readFileSync(recordedCassette, "utf8"))).valid
    ).toBe(true);

    // 2. Replay strictly via --mode strict
    const strictRun = spawnSync(
      process.execPath,
      [
        cliPath,
        "run",
        join(dir, "evals"),
        "--mode",
        "strict",
        "--cassette-dir",
        cassetteDir,
        "--storage-dir",
        storageDir,
      ],
      { encoding: "utf8" }
    );
    expect(strictRun.status, strictRun.stderr).toBe(0);

    // 3. Passing a file path to `evalvcr init` fails cleanly with exit 2 and no stack trace
    const fileTarget = join(dir, "existing.txt");
    writeFileSync(fileTarget, "x", "utf8");
    const badInit = spawnSync(process.execPath, [cliPath, "init", fileTarget], {
      encoding: "utf8",
    });
    expect(badInit.status).toBe(2);
    expect(badInit.stderr).toContain("evalvcr:");
    expect(badInit.stderr).not.toMatch(/^\s+at\s+/m);
  }, 15_000);
});
