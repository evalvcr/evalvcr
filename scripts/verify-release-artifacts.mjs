#!/usr/bin/env node
// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// scripts/verify-release-artifacts.mjs
// language: JavaScript (ESM) | runtime: Node >= 20 | zero-dep packed npm + isolated Python release smoke verifier

import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseJsonHelpFlags } from "./cli-flags.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "..");

const NPM_PACKAGES = [
  { name: "evalvcr", dir: "packages/core" },
  { name: "@evalvcr/scorers", dir: "packages/scorers" },
  { name: "@evalvcr/storage-neon", dir: "packages/storage-neon" },
];

const HELP = `evalvcr verify-release-artifacts: verify packed npm tarballs and isolated Python package

Usage:
  node scripts/verify-release-artifacts.mjs [--json]
  node scripts/verify-release-artifacts.mjs --help

Performs an end-to-end release artifact check in an isolated temporary directory:
  1. Packs evalvcr, @evalvcr/scorers, and @evalvcr/storage-neon via pnpm pack.
  2. Installs all three local .tgz archives into an isolated temp workspace using
     npm install --ignore-scripts --no-audit --no-fund (offline with local overrides).
  3. Smoke-tests the installed CLI (--version) and ESM imports:
     evalvcr, evalvcr/scrub, evalvcr/storage, @evalvcr/scorers, @evalvcr/storage-neon.
  4. Verifies isolated Python evalvcr import and CLI (--version) from outside repo root.
`;

const parseArgs = (argv) =>
  parseJsonHelpFlags(argv, HELP, "evalvcr verify:artifacts");

function resolveNodeCliBin(cmd) {
  if (cmd === "pnpm" && process.env.npm_execpath && existsSync(process.env.npm_execpath)) {
    return { bin: process.execPath, prefixArgs: [process.env.npm_execpath] };
  }
  const nodeDir = dirname(process.execPath);
  const candidates =
    cmd === "npm"
      ? [
          join(nodeDir, "node_modules", "npm", "bin", "npm-cli.js"),
          join(nodeDir, "..", "lib", "node_modules", "npm", "bin", "npm-cli.js"),
        ]
      : [
          join(nodeDir, "node_modules", "pnpm", "bin", "pnpm.cjs"),
          join(nodeDir, "node_modules", "corepack", "dist", "pnpm.js"),
        ];
  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      return { bin: process.execPath, prefixArgs: [candidate] };
    }
  }
  return { bin: cmd, prefixArgs: [] };
}

function runCommand(cmd, args, options = {}) {
  let bin = cmd;
  let fullArgs = args;
  if (process.platform === "win32" && (cmd === "pnpm" || cmd === "npm")) {
    const resolved = resolveNodeCliBin(cmd);
    bin = resolved.bin;
    fullArgs = [...resolved.prefixArgs, ...args];
  }
  const res = spawnSync(bin, fullArgs, {
    cwd: options.cwd ?? repoRoot,
    env: options.env ?? process.env,
    encoding: "utf8",
    shell: false,
  });
  if (res.error) {
    throw res.error;
  }
  if (res.status !== 0) {
    throw new Error(
      `Command failed (${cmd} ${args.join(" ")}), exit ${res.status}:\n${res.stderr || res.stdout}`
    );
  }
  return res.stdout;
}

function findPython() {
  const candidates = [];
  if (process.env.PYTHON) {
    candidates.push(process.env.PYTHON);
  }
  if (process.platform === "win32") {
    candidates.push("python", "python3");
  } else {
    candidates.push("python3", "python");
  }
  for (const candidate of candidates) {
    const probe = spawnSync(candidate, ["--version"], { encoding: "utf8" });
    if (!probe.error && probe.status === 0) {
      return candidate;
    }
  }
  throw new Error(
    "No Python 3 interpreter found on PATH for isolated Python release verification"
  );
}

function ensureBuilt() {
  const allBuilt = NPM_PACKAGES.every((pkg) =>
    existsSync(resolve(repoRoot, pkg.dir, "dist", "index.js"))
  );
  if (!allBuilt) {
    runCommand("pnpm", ["build"], { cwd: repoRoot });
  }
}

function packNpmTarballs(tarballsDir) {
  const packed = {};
  for (const pkg of NPM_PACKAGES) {
    const subDir = join(
      tarballsDir,
      pkg.name.replace(/^@/, "").replace(/\//g, "__")
    );
    mkdirSync(subDir, { recursive: true });
    runCommand(
      "pnpm",
      ["--filter", pkg.name, "pack", "--pack-destination", subDir],
      { cwd: repoRoot }
    );
    const tgzFiles = readdirSync(subDir)
      .filter((name) => name.endsWith(".tgz"))
      .sort();
    if (tgzFiles.length !== 1) {
      throw new Error(
        `Expected 1 packed .tgz for ${pkg.name}, found ${tgzFiles.length}`
      );
    }
    const relFromInstall = `./tarballs/${pkg.name.replace(/^@/, "").replace(/\//g, "__")}/${tgzFiles[0]}`;
    packed[pkg.name] = {
      tarball: tgzFiles[0],
      absPath: join(subDir, tgzFiles[0]),
      relPath: relFromInstall,
    };
  }
  return packed;
}

function verifyNpmArtifacts(installDir) {
  const tarballsDir = join(installDir, "tarballs");
  const cacheDir = join(installDir, ".npm-cache");
  mkdirSync(tarballsDir, { recursive: true });
  mkdirSync(cacheDir, { recursive: true });

  const packed = packNpmTarballs(tarballsDir);
  writeFileSync(
    join(installDir, "package.json"),
    `${JSON.stringify(
      {
        name: "evalvcr-release-artifact-smoke",
        private: true,
        type: "module",
        dependencies: {
          evalvcr: `file:${packed.evalvcr.relPath}`,
          "@evalvcr/scorers": `file:${packed["@evalvcr/scorers"].relPath}`,
          "@evalvcr/storage-neon": `file:${packed["@evalvcr/storage-neon"].relPath}`,
        },
        overrides: {
          evalvcr: "$evalvcr",
        },
      },
      null,
      2
    )}\n`,
    "utf8"
  );

  runCommand(
    "npm",
    [
      "install",
      "--offline",
      "--ignore-scripts",
      "--no-audit",
      "--no-fund",
      "--cache",
      cacheDir,
    ],
    { cwd: installDir }
  );

  const cliVersionOut = runCommand(
    process.execPath,
    [join(installDir, "node_modules", "evalvcr", "dist", "cli.js"), "--version"],
    { cwd: installDir }
  ).trim();
  if (!/^evalvcr \d+\.\d+\.\d+/.test(cliVersionOut)) {
    throw new Error(`Unexpected packed CLI --version output: "${cliVersionOut}"`);
  }

  const smokeScript = `
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { resolve } from "node:path";
import * as core from "evalvcr";
import * as scrub from "evalvcr/scrub";
import * as storage from "evalvcr/storage";
import * as scorers from "@evalvcr/scorers";
import * as neon from "@evalvcr/storage-neon";

assert.equal(typeof core.withVCR, "function");
assert.equal(typeof core.defineEval, "function");
assert.equal(typeof core.runEvals, "function");
assert.equal(typeof core.createMcpServer, "function");
assert.equal(typeof core.startServer, "function");
assert.equal(typeof core.VCREngine, "function");
assert.equal(typeof core.VCREngine.prototype.withUnorderedGroup, "function");

assert.equal(typeof scrub.scrubText, "function");
const sampleSecret = "sk-proj-" + "ArtifactSmokeSecret1234567890";
const scrubbed = scrub.scrubText("token=" + sampleSecret);
assert.equal(scrubbed.includes(sampleSecret), false);
assert.equal(scrubbed.includes("[REDACTED:SECRET]"), true);

assert.equal(typeof storage.createLocalStorage, "function");
assert.equal(typeof storage.atomicWriteFile, "function");
assert.equal(typeof storage.withFileLock, "function");

assert.equal(typeof scorers.llmJudge, "function");
assert.equal(typeof scorers.secretLeakGuard, "function");
assert.equal(typeof scorers.exactMatch, "function");

assert.equal(typeof neon.NeonStorageAdapter, "function");
assert.equal(typeof neon.resolveBranchContext, "function");
assert.equal(typeof neon.NEON_SCHEMA_SQL, "string");

const schemaPath = resolve(
  process.cwd(),
  "node_modules",
  "evalvcr",
  "schemas",
  "evalvcr.cassette.v1.schema.json"
);
assert.equal(existsSync(schemaPath), true, "Missing bundled cassette schema in tarball");

console.log(JSON.stringify({
  imports: [
    "evalvcr",
    "evalvcr/scrub",
    "evalvcr/storage",
    "@evalvcr/scorers",
    "@evalvcr/storage-neon",
  ],
  schemaBundled: true,
}));
`;

  const smokePath = join(installDir, "smoke.mjs");
  writeFileSync(smokePath, smokeScript, "utf8");
  const smokeOut = runCommand(process.execPath, [smokePath], {
    cwd: installDir,
  }).trim();
  const smokeParsed = JSON.parse(smokeOut);

  return {
    ok: true,
    cliVersion: cliVersionOut,
    tarballs: Object.fromEntries(
      NPM_PACKAGES.map((pkg) => [pkg.name, packed[pkg.name].tarball])
    ),
    imports: smokeParsed.imports,
    schemaBundled: smokeParsed.schemaBundled,
  };
}

function verifyPythonArtifact(isolatedCwd) {
  const pythonBin = findPython();
  const pySrcDir = resolve(repoRoot, "python", "evalvcr", "src");
  const pyEnv = {
    ...process.env,
    PYTHONPATH: pySrcDir,
  };

  const pyImportScript = `
import json, pathlib, sys
import evalvcr

src_root = pathlib.Path(sys.argv[1]).resolve()
mod_path = pathlib.Path(evalvcr.__file__).resolve()
if src_root not in mod_path.parents:
    raise SystemExit(f"evalvcr imported from unexpected path: {mod_path}")

for attr in ("__version__", "with_vcr", "CassetteVCR", "scrub_text", "llm_judge", "create_mcp_server"):
    if not hasattr(evalvcr, attr):
        raise SystemExit(f"Missing expected Python export: {attr}")

sample_secret = "sk-proj-" + "PyArtifactSmokeSecret1234567890"
redacted = evalvcr.scrub_text(f"token={sample_secret}")
if sample_secret in redacted or "[REDACTED:SECRET]" not in redacted:
    raise SystemExit(f"Unexpected scrub_text result: {redacted}")

print(json.dumps({
    "version": evalvcr.__version__,
    "moduleFile": str(mod_path),
}))
`;

  const importOut = runCommand(
    pythonBin,
    ["-c", pyImportScript, pySrcDir],
    { cwd: isolatedCwd, env: pyEnv }
  ).trim();
  const importInfo = JSON.parse(importOut);

  const pyCliVersion = runCommand(
    pythonBin,
    ["-m", "evalvcr", "--version"],
    { cwd: isolatedCwd, env: pyEnv }
  ).trim();
  if (!/^evalvcr \d+\.\d+\.\d+/.test(pyCliVersion)) {
    throw new Error(
      `Unexpected isolated Python CLI --version output: "${pyCliVersion}"`
    );
  }

  return {
    ok: true,
    pythonBin,
    version: importInfo.version,
    cliVersion: pyCliVersion,
  };
}

function main() {
  const { jsonOutput } = parseArgs(process.argv.slice(2));
  ensureBuilt();

  const workDir = mkdtempSync(join(tmpdir(), "evalvcr-release-artifacts-"));
  try {
    const npmDir = join(workDir, "npm-install");
    const pyDir = join(workDir, "py-isolated");
    mkdirSync(npmDir, { recursive: true });
    mkdirSync(pyDir, { recursive: true });

    const npm = verifyNpmArtifacts(npmDir);
    const python = verifyPythonArtifact(pyDir);

    const summary = {
      ok: npm.ok && python.ok,
      npm,
      python,
    };

    if (jsonOutput) {
      process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
    } else {
      process.stdout.write(
        `evalvcr verify:artifacts OK\n` +
          `  npm CLI: ${npm.cliVersion}\n` +
          `  npm imports: ${npm.imports.join(", ")}\n` +
          `  python CLI: ${python.cliVersion}\n`
      );
    }
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
}

try {
  main();
} catch (err) {
  process.stderr.write(
    `evalvcr verify:artifacts failed: ${err instanceof Error ? err.message : String(err)}\n`
  );
  process.exit(1);
}
