#!/usr/bin/env node
// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
import { parseJsonHelpFlags } from "./cli-flags.mjs";
// scripts/lint-check.mjs
// language: JavaScript (ESM) | runtime: Node >= 20 | zero-dep enforced coding standards & hygiene linter

import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, extname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "..");

const HELP = `evalvcr lint-check: enforced coding standards and zero-dependency hygiene gate

Usage:
  node scripts/lint-check.mjs [--json]
  node scripts/lint-check.mjs --help

Checks:
  - SPDX-License-Identifier: MIT and Copyright header in source files
  - No trailing whitespace or leading tab indentation in TS/JS/Python source files
  - No stray console.log() calls in core library modules outside CLI/action/scripts
  - No unguarded TLS verification bypass patterns
  - Valid JSON syntax across manifests, tsconfig files, docs.json, schemas, and example cassettes
  - Zero third-party runtime dependencies contract across publishable packages
`;

const SOURCE_ROOTS = [
  "packages/core/src",
  "packages/core/test",
  "packages/scorers/src",
  "packages/scorers/test",
  "packages/storage-neon/src",
  "packages/storage-neon/test",
  "apps/playground/src",
  "apps/playground/test",
  "action",
  "python/evalvcr/src",
  "python/evalvcr/tests",
  "examples",
  "scripts",
];

const SOURCE_EXTS = new Set([".ts", ".mts", ".js", ".mjs", ".py"]);

const NO_CONSOLE_LOG_ROOTS = [
  "packages/core/src",
  "packages/scorers/src",
  "packages/storage-neon/src",
  "apps/playground/src",
];

const NO_CONSOLE_LOG_ALLOWLIST = new Set([
  "packages/core/src/cli.ts",
]);

const JSON_FILES = [
  "package.json",
  "server.json",
  "glama.json",
  "tsconfig.base.json",
  "packages/core/package.json",
  "packages/core/tsconfig.json",
  "packages/core/schemas/evalvcr.cassette.v1.schema.json",
  "packages/core/schemas/evalvcr.report.v1.schema.json",
  "packages/core/schemas/evalvcr.diff.v1.schema.json",
  "packages/core/schemas/evalvcr.verify.v1.schema.json",
  "packages/core/schemas/evalvcr.report-diff.v1.schema.json",
  "packages/scorers/package.json",
  "packages/scorers/tsconfig.json",
  "packages/storage-neon/package.json",
  "packages/storage-neon/tsconfig.json",
  "apps/playground/package.json",
  "apps/playground/tsconfig.json",
  "docs/docs.json",
];

// Build regex patterns from fragments so this script cleanly passes its own scan.
const TLS_PATTERNS = [
  {
    name: "rejectUnauthorized-false",
    re: new RegExp("reject" + "Unauthorized\\s*:\\s*false"),
  },
  {
    name: "python-verify-false",
    re: new RegExp("\\bverify\\s*=\\s*" + "False\\b"),
  },
  {
    name: "ssl-cert-none",
    re: new RegExp("CERT_" + "NONE"),
  },
  {
    name: "node-tls-reject-zero",
    re: new RegExp("NODE_TLS_REJECT_" + "UNAUTHORIZED\\s*=\\s*[\"']?0"),
  },
];

const parseArgs = (argv) => parseJsonHelpFlags(argv, HELP, "evalvcr lint");

function toPosix(p) {
  return p.replace(/\\/g, "/");
}

function walkFiles(dirPath, filterFn, out = []) {
  if (!existsSync(dirPath)) return out;
  const entries = readdirSync(dirPath, { withFileTypes: true }).sort((a, b) =>
    a.name < b.name ? -1 : a.name > b.name ? 1 : 0
  );
  for (const entry of entries) {
    if (
      entry.name === "node_modules" ||
      entry.name === "dist" ||
      entry.name === "__pycache__" ||
      entry.name === ".git"
    ) {
      continue;
    }
    const full = join(dirPath, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, filterFn, out);
    } else if (entry.isFile() && filterFn(full)) {
      out.push(full);
    }
  }
  return out;
}

function hasTrailingWhitespace(line) {
  return line.endsWith(" ") || line.endsWith("\t");
}

function lintSourceFile(absPath, issues) {
  const rel = toPosix(relative(repoRoot, absPath));
  const raw = readFileSync(absPath, "utf8");
  const lines = raw.split(/\r?\n/);

  const headerWindow = lines.slice(0, 6).join("\n");
  if (!headerWindow.includes("SPDX-License-Identifier: MIT")) {
    issues.push({
      file: rel,
      line: 1,
      rule: "spdx-license-header",
      message: 'Missing "SPDX-License-Identifier: MIT" header in top lines',
    });
  }
  if (!headerWindow.includes("Copyright")) {
    issues.push({
      file: rel,
      line: 1,
      rule: "copyright-header",
      message: 'Missing "Copyright" header in top lines',
    });
  }

  const checkConsoleLog =
    NO_CONSOLE_LOG_ROOTS.some((root) => rel.startsWith(`${root}/`)) &&
    !NO_CONSOLE_LOG_ALLOWLIST.has(rel);

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const lineNo = i + 1;

    if (hasTrailingWhitespace(line)) {
      issues.push({
        file: rel,
        line: lineNo,
        rule: "no-trailing-whitespace",
        message: "Trailing whitespace is disallowed",
      });
    }

    if (/^\t/.test(line)) {
      issues.push({
        file: rel,
        line: lineNo,
        rule: "no-tab-indentation",
        message: "Use spaces instead of leading tabs for indentation",
      });
    }

    if (checkConsoleLog && /\bconsole\.log\s*\(/.test(line)) {
      issues.push({
        file: rel,
        line: lineNo,
        rule: "no-console-log",
        message: "Stray console.log() in core library module",
      });
    }

    for (const pat of TLS_PATTERNS) {
      if (pat.re.test(line)) {
        issues.push({
          file: rel,
          line: lineNo,
          rule: "no-tls-bypass",
          message: `Unguarded TLS bypass pattern (${pat.name})`,
        });
      }
    }
  }
}

function lintJsonFile(absPath, issues) {
  const rel = toPosix(relative(repoRoot, absPath));
  if (!existsSync(absPath) || !statSync(absPath).isFile()) {
    issues.push({
      file: rel,
      line: 1,
      rule: "valid-json",
      message: "Expected JSON file is missing",
    });
    return;
  }
  try {
    JSON.parse(readFileSync(absPath, "utf8"));
  } catch (err) {
    issues.push({
      file: rel,
      line: 1,
      rule: "valid-json",
      message: `Invalid JSON: ${err instanceof Error ? err.message : String(err)}`,
    });
  }
}

function checkZeroRuntimeDeps(issues) {
  const pkgSpecs = [
    { path: "packages/core/package.json", allowed: new Set() },
    { path: "packages/scorers/package.json", allowed: new Set(["evalvcr"]) },
    { path: "packages/storage-neon/package.json", allowed: new Set(["evalvcr"]) },
    { path: "apps/playground/package.json", allowed: new Set() },
  ];

  for (const spec of pkgSpecs) {
    const abs = resolve(repoRoot, spec.path);
    if (!existsSync(abs)) continue;
    const pkg = JSON.parse(readFileSync(abs, "utf8"));
    const deps = Object.keys(pkg.dependencies ?? {});
    for (const dep of deps) {
      if (!spec.allowed.has(dep)) {
        issues.push({
          file: spec.path,
          line: 1,
          rule: "zero-runtime-deps",
          message: `Unexpected third-party runtime dependency "${dep}"`,
        });
      }
    }
  }

  const pyProjectRel = "python/evalvcr/pyproject.toml";
  const pyProjectAbs = resolve(repoRoot, pyProjectRel);
  if (existsSync(pyProjectAbs)) {
    const content = readFileSync(pyProjectAbs, "utf8");
    if (!/^dependencies\s*=\s*\[\s*\]\s*$/m.test(content)) {
      issues.push({
        file: pyProjectRel,
        line: 1,
        rule: "zero-runtime-deps",
        message: 'Expected "dependencies = []" in python/evalvcr/pyproject.toml',
      });
    }
  }
}

function main() {
  const { jsonOutput } = parseArgs(process.argv.slice(2));
  const issues = [];

  const sourceFiles = [];
  for (const root of SOURCE_ROOTS) {
    walkFiles(
      resolve(repoRoot, root),
      (p) => SOURCE_EXTS.has(extname(p)),
      sourceFiles
    );
  }
  for (const file of sourceFiles) {
    lintSourceFile(file, issues);
  }

  const cassetteFiles = walkFiles(resolve(repoRoot, "examples"), (p) =>
    p.endsWith(".evalvcr.json")
  );
  const allJsonFiles = [
    ...JSON_FILES.map((rel) => resolve(repoRoot, rel)),
    ...cassetteFiles,
  ];
  for (const file of allJsonFiles) {
    lintJsonFile(file, issues);
  }

  checkZeroRuntimeDeps(issues);

  const summary = {
    ok: issues.length === 0,
    checkedSourceFiles: sourceFiles.length,
    checkedJsonFiles: allJsonFiles.length,
    issuesCount: issues.length,
    issues,
  };

  if (jsonOutput) {
    process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
  } else if (issues.length === 0) {
    process.stdout.write(
      `evalvcr lint: PASS (${sourceFiles.length} source files, ${allJsonFiles.length} JSON files, 0 issues)\n`
    );
  } else {
    for (const issue of issues) {
      process.stderr.write(
        `${issue.file}:${issue.line} [${issue.rule}] ${issue.message}\n`
      );
    }
    process.stderr.write(
      `evalvcr lint: FAIL (${issues.length} issue(s) across ${sourceFiles.length} source files and ${allJsonFiles.length} JSON files)\n`
    );
  }

  if (issues.length > 0) {
    process.exit(1);
  }
}

main();
