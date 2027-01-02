#!/usr/bin/env node
// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/cli.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | evalvcr CLI entrypoint

import { existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  diffCassettes,
  diffReports,
  type ReportDiffBudgetOptions,
  formatCassetteDiff,
  formatReportDiff,
  type CassetteDiffFormat,
} from "./diff.js";
import { initProject } from "./init.js";
import { startMcpStdioServer } from "./mcp-server.js";
import { migrateEvalite } from "./migrate-evalite.js";
import { cassetteToOtlp, formatReport, type ReportFormat } from "./reporters/index.js";
import { EvalVCRInputError, runEvals, startEvalWatch } from "./runner.js";
import { validateCassetteV1, validateReportV1 } from "./schemas.js";
import { scrubCassette, scrubText } from "./scrub.js";
import { startServer } from "./server.js";
import type { CassetteV1, EvalProfile, FailOnLevel, ReportV1, VCRMode } from "./types.js";
import {
  discoverVerifyTargets,
  formatVerifyPretty,
  verifyArtifacts,
  verifySummaryToSarif,
} from "./verify.js";
import {
  doctorCassettes,
  doctorSummaryToSarif,
  formatDoctorPretty,
} from "./doctor.js";
import { EVALVCR_VERSION } from "./version.js";

const VALID_FORMATS = new Set<ReportFormat>([
  "pretty",
  "json",
  "sarif",
  "markdown",
  "junit",
  "otlp",
]);
const VALID_MODES = new Set<VCRMode>(["record", "replay", "auto", "strict"]);
const VALID_PROFILES = new Set<EvalProfile>(["standard", "strict"]);
const VALID_FAIL_ON = new Set<FailOnLevel>(["error", "warning", "off"]);

const HELP_TEXT = `evalvcr — Local-first AI-agent & MCP evaluation and deterministic VCR cassette CLI

Usage:
  evalvcr init [dir] [--ci] [--force] [--format pretty|json] [--json]
  evalvcr run [paths...] [options]
  evalvcr migrate-evalite [dir] [--dry-run | --write] [--native]
  evalvcr serve [--host 127.0.0.1] [--port 4310] [--dir .evalvcr] [--allow-remote] [--auth-token <token>]
  evalvcr mcp [--root <dir>]
  evalvcr inspect <file.json> [--format pretty|json] [--json] [--output <file>]
  evalvcr diff <baseline.json> <actual.json> [--format pretty|json|markdown] [--json] [--compact] [--ignore-response] [--max-score-drop <0..1>] [--max-latency-increase-pct <num>] [--max-token-increase-pct <num>] [--max-cost-increase-usd <num>] [--fail-on-new-finding <error|warning|info|off>] [--output <file>]
  evalvcr scrub <cassette.json> [--write]
  evalvcr scrub <path...> [--check] [--format pretty|json]
  evalvcr verify [paths...] [--format pretty|json|sarif] [--json] [--output <file>]
  evalvcr doctor [paths...] [--format pretty|json|sarif] [--json] [--fail-on error|warning|off] [--max-bytes <n>] [--max-interactions <n>] [--max-age-days <n>] [--output <file>]
  evalvcr export <report-or-cassette.json> --format sarif|markdown|json|junit|otlp [--include-content] [--json] [--output <file>]

Options:
  --format <fmt>        Output format: pretty | json | sarif | markdown | junit | otlp
  --json                Alias for --format json
  --mode <mode>         VCR mode: record | replay | auto | strict (default: replay)
  --profile <profile>   Eval profile: standard | strict (default: standard)
  --threshold <num>     Score threshold 0..1 (default: 0.7)
  --require-all-scorers Treat every scorer in the run as a non-compensable gate
  --fail-on <level>     Finding failure level: error | warning | off (default: error)
  --cassette-dir <dir>  Cassette directory (default: .evalvcr/cassettes)
  --storage-dir <dir>   Storage directory (default: .evalvcr, or EVALVCR_STORAGE_DIR)
  --filter <pattern>    Run suites/cases whose name contains pattern (case-insensitive)
  --no-persist          Do not write the run to local storage
  --watch               Watch eval files and re-run on change
  --output <file>       Write formatted output to file
  --include-content     Include scrubbed request/response content in OTLP exports
  --ci                  Also generate .github/workflows/evalvcr.yml (init)
  --force               Overwrite existing scaffolded files (init)
  --compact                     Show only totals and regressed, newly failing, or drifted cases (diff)
  --ignore-response             Compare request envelopes & fingerprints only (diff cassettes)
  --max-score-drop <num>        Max allowed averageScore drop 0..1 before failing (diff reports)
  --max-latency-increase-pct <num>  Maximum total duration increase (%) for report diffs
  --max-token-increase-pct <num>    Maximum total token increase (%) for report diffs
  --max-cost-increase-usd <num> Max allowed totalCostUsd increase >= 0 before failing (diff reports)
  --fail-on-new-finding <lvl>   New finding gate: error | warning | info | off (diff reports)
  --max-bytes <n>               Max cassette file size in bytes (doctor, default: 524288)
  --max-interactions <n>        Max interactions per cassette (doctor, default: 100)
  --max-age-days <n>            Max cassette age in days based on updatedAt (doctor)
  --write               Apply modifications in-place (migrate-evalite, scrub)
  --dry-run             Preview migration changes without writing (default)
  --root <dir>          Workspace root directory for MCP stdio server (default: cwd)
  --allow-remote        Allow evalvcr serve to bind non-loopback hosts (requires auth token)
  --auth-token <token>  Auth token for evalvcr serve API (or EVALVCR_SERVE_TOKEN, min 16 chars)
  -h, --help            Show help
  -v, --version         Show version

Exit codes:
  0  Passed / completed successfully
  1  Evaluation failed (threshold missed, cassette drift/miss, finding breach, or trial error)
  2  Invalid usage, missing path, malformed input, or unsupported runtime
`;

interface ParsedArgs {
  command?: string;
  positionals: string[];
  flags: Map<string, string | boolean>;
}

const ALL_BOOLEAN_FLAGS = new Set([
  "help",
  "version",
  "watch",
  "write",
  "dry-run",
  "native",
  "ci",
  "force",
  "ignore-response",
  "compact",
  "no-persist",
  "require-all-scorers",
  "check",
  "include-content",
  "allow-remote",
]);

const ALL_VALUE_FLAGS = new Set([
  "format",
  "mode",
  "profile",
  "threshold",
  "fail-on",
  "cassette-dir",
  "storage-dir",
  "output",
  "host",
  "port",
  "dir",
  "filter",
  "root",
  "auth-token",
  "max-score-drop",
  "max-latency-increase-pct",
  "max-token-increase-pct",
  "max-cost-increase-usd",
  "fail-on-new-finding",
  "max-bytes",
  "max-interactions",
  "max-age-days",
]);

const COMMAND_ALLOWED_FLAGS: Record<string, ReadonlySet<string>> = {
  init: new Set(["help", "version", "dir", "ci", "force", "format"]),
  run: new Set([
    "help",
    "version",
    "format",
    "mode",
    "profile",
    "threshold",
    "require-all-scorers",
    "fail-on",
    "cassette-dir",
    "storage-dir",
    "watch",
    "output",
    "filter",
    "no-persist",
  ]),
  "migrate-evalite": new Set([
    "help",
    "version",
    "format",
    "dry-run",
    "write",
    "native",
  ]),
  serve: new Set([
    "help",
    "version",
    "host",
    "port",
    "dir",
    "cassette-dir",
    "storage-dir",
    "allow-remote",
    "auth-token",
  ]),
  mcp: new Set(["help", "version", "root"]),
  inspect: new Set(["help", "version", "format", "output"]),
  diff: new Set([
    "help",
    "version",
    "format",
    "compact",
    "ignore-response",
    "max-score-drop",
    "max-latency-increase-pct",
    "max-token-increase-pct",
    "max-cost-increase-usd",
    "fail-on-new-finding",
    "output",
  ]),
  scrub: new Set(["help", "version", "write", "format", "check"]),
  verify: new Set(["help", "version", "format", "output"]),
  doctor: new Set([
    "help",
    "version",
    "format",
    "fail-on",
    "max-bytes",
    "max-interactions",
    "max-age-days",
    "output",
  ]),
  export: new Set(["help", "version", "format", "output", "include-content"]),
};

function parseCliArgs(argv: string[]): ParsedArgs {
  const positionals: string[] = [];
  const flags = new Map<string, string | boolean>();

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--") {
      positionals.push(...argv.slice(i + 1));
      break;
    }
    if (arg === "-h" || arg === "--help") {
      flags.set("help", true);
      continue;
    }
    if (arg === "-v" || arg === "--version") {
      flags.set("version", true);
      continue;
    }
    if (arg === "--json") {
      flags.set("format", "json");
      continue;
    }
    if (arg.startsWith("--")) {
      const eqIdx = arg.indexOf("=");
      if (eqIdx > 2) {
        const key = arg.slice(2, eqIdx);
        const val = arg.slice(eqIdx + 1);
        if (ALL_BOOLEAN_FLAGS.has(key)) {
          throw new EvalVCRInputError(
            `Option --${key} does not take a value`
          );
        }
        if (!ALL_VALUE_FLAGS.has(key)) {
          throw new EvalVCRInputError(`Unknown option: --${key}`);
        }
        flags.set(key, val);
        continue;
      }
      const key = arg.slice(2);
      if (ALL_BOOLEAN_FLAGS.has(key)) {
        flags.set(key, true);
        continue;
      }
      if (!ALL_VALUE_FLAGS.has(key)) {
        throw new EvalVCRInputError(`Unknown option: --${key}`);
      }
      const next = argv[i + 1];
      const isNegativeNumber =
        typeof next === "string" && /^-(?:\d+(?:\.\d+)?|\.\d+)$/.test(next);
      const isNegativeBudget =
        typeof next === "string" &&
        /^-(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/.test(next);
      if (
        next === undefined ||
        (next.startsWith("-") &&
          !(
            isNegativeNumber &&
            (key === "threshold" ||
              key === "port" ||
              key === "max-bytes" ||
              key === "max-interactions" ||
              key === "max-age-days")
          ) &&
          !(
            isNegativeBudget &&
            (key === "max-score-drop" ||
              key === "max-latency-increase-pct" ||
              key === "max-token-increase-pct" ||
              key === "max-cost-increase-usd")
          ))
      ) {
        throw new EvalVCRInputError(`Missing value for --${key}`);
      }
      flags.set(key, next);
      i += 1;
      continue;
    }
    if (arg.startsWith("-")) {
      throw new EvalVCRInputError(`Unknown option: ${arg}`);
    }
    positionals.push(arg);
  }

  const [command, ...rest] = positionals;
  if (command && Object.prototype.hasOwnProperty.call(COMMAND_ALLOWED_FLAGS, command)) {
    const allowed = COMMAND_ALLOWED_FLAGS[command];
    for (const key of flags.keys()) {
      if (!allowed.has(key)) {
        throw new EvalVCRInputError(`Unknown option: --${key}`);
      }
    }
  }
  return { command, positionals: rest, flags };
}

function getStringFlag(
  flags: Map<string, string | boolean>,
  key: string
): string | undefined {
  const v = flags.get(key);
  return typeof v === "string" ? v : undefined;
}

function stripTrailingDotsAndSpaces(segment: string): string {
  let end = segment.length;
  while (end > 0) {
    const ch = segment[end - 1];
    if (ch !== "." && ch !== " ") {
      break;
    }
    end -= 1;
  }
  return end === segment.length ? segment : segment.slice(0, end);
}

function normalizeComparablePath(filePath: string): string {
  if (process.platform !== "win32") {
    return filePath;
  }
  const normalized = filePath
    .split(/[\\/]+/)
    .map((segment, idx) => {
      if (idx === 0 && /^[a-zA-Z]:$/.test(segment)) {
        return segment;
      }
      if (segment === "" || segment === "." || segment === "..") {
        return segment;
      }
      return stripTrailingDotsAndSpaces(segment);
    })
    .join("\\");
  return normalized.toLowerCase();
}

function isSameTargetFile(sourcePath: string, outputPath: string): boolean {
  const srcResolved = resolveReal(sourcePath);
  const outResolved = resolveReal(outputPath);
  const samePath =
    normalizeComparablePath(srcResolved) === normalizeComparablePath(outResolved) ||
    normalizeComparablePath(resolve(sourcePath)) === normalizeComparablePath(resolve(outputPath));
  if (samePath) {
    return true;
  }
  try {
    if (existsSync(srcResolved) && existsSync(outResolved)) {
      const s1 = statSync(srcResolved);
      const s2 = statSync(outResolved);
      if (s1.ino !== 0 && s1.dev === s2.dev && s1.ino === s2.ino) {
        return true;
      }
    }
  } catch {
    // Fall back to path comparison when stat is unavailable.
  }
  return false;
}

function writeOutput(
  text: string,
  outputPath?: string,
  sourcePaths: readonly string[] = []
): void {
  if (outputPath !== undefined) {
    if (outputPath.trim().length === 0 || outputPath.includes("\0")) {
      throw new EvalVCRInputError(`Invalid output path: "${outputPath}"`);
    }
    for (const sourcePath of sourcePaths) {
      if (isSameTargetFile(sourcePath, outputPath)) {
        throw new EvalVCRInputError(
          `Refusing to overwrite input file "${sourcePath}" with --output "${outputPath}".`
        );
      }
    }
    const abs = resolve(outputPath);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, text, "utf8");
    return;
  }
  process.stdout.write(text.endsWith("\n") ? text : `${text}\n`);
}

function readUtf8Strict(absPath: string, rawPath: string): string {
  try {
    return new TextDecoder("utf-8", { fatal: true })
      .decode(readFileSync(absPath))
      .replace(/^\uFEFF/, "");
  } catch (err) {
    throw new EvalVCRInputError(
      `Failed to read UTF-8 file "${rawPath}": ${err instanceof Error ? err.message : String(err)}`
    );
  }
}

function readJsonFileStrict(rawPath: string): unknown {
  const abs = resolve(rawPath);
  if (!existsSync(abs)) {
    throw new EvalVCRInputError(`File not found: ${rawPath}`);
  }
  if (statSync(abs).isDirectory()) {
    throw new EvalVCRInputError(`Expected a file but got directory: ${rawPath}`);
  }
  const content = readUtf8Strict(abs, rawPath);
  try {
    return JSON.parse(content) as unknown;
  } catch (err) {
    throw new EvalVCRInputError(
      `Malformed JSON in "${rawPath}": ${err instanceof Error ? err.message : String(err)}`
    );
  }
}

function formatCassettePretty(cassette: CassetteV1): string {
  const lines = [
    `Cassette: ${cassette.name} (${cassette.schemaVersion})`,
    `Runtime: ${cassette.runtime.language} ${cassette.runtime.sdkVersion}`,
    `Scrubbing: enabled=${cassette.scrubbing.enabled}, redacted=${cassette.scrubbing.redactedCount}, rules=[${cassette.scrubbing.rulesApplied.join(", ")}]`,
    `Interactions (${cassette.interactions.length}):`,
  ];
  for (const ix of cassette.interactions) {
    lines.push(
      `  #${ix.seq} [${ix.kind}] ${ix.provider} -> ${ix.request.target} (${ix.durationMs}ms) fp=${ix.fingerprint.slice(0, 12)}...`
    );
  }
  return lines.join("\n");
}

async function handleRun(
  positionals: string[],
  flags: Map<string, string | boolean>
): Promise<number> {
  const fmtRaw = getStringFlag(flags, "format") ?? "pretty";
  if (!VALID_FORMATS.has(fmtRaw as ReportFormat)) {
    throw new EvalVCRInputError(
      `Invalid --format "${fmtRaw}". Expected pretty|json|sarif|markdown|junit|otlp.`
    );
  }
  const format = fmtRaw as ReportFormat;

  const modeRaw = getStringFlag(flags, "mode") ?? "replay";
  if (!VALID_MODES.has(modeRaw as VCRMode)) {
    throw new EvalVCRInputError(
      `Invalid --mode "${modeRaw}". Expected record|replay|auto|strict.`
    );
  }
  const mode = modeRaw as VCRMode;

  const profileRaw = getStringFlag(flags, "profile") ?? "standard";
  if (!VALID_PROFILES.has(profileRaw as EvalProfile)) {
    throw new EvalVCRInputError(
      `Invalid --profile "${profileRaw}". Expected standard|strict.`
    );
  }
  const profile = profileRaw as EvalProfile;

  const failOnRaw = getStringFlag(flags, "fail-on") ?? "error";
  if (!VALID_FAIL_ON.has(failOnRaw as FailOnLevel)) {
    throw new EvalVCRInputError(
      `Invalid --fail-on "${failOnRaw}". Expected error|warning|off.`
    );
  }
  const failOn = failOnRaw as FailOnLevel;

  const thresholdStr = getStringFlag(flags, "threshold");
  let threshold: number | undefined;
  if (thresholdStr !== undefined) {
    if (thresholdStr.trim().length === 0) {
      throw new EvalVCRInputError(
        `Invalid --threshold "${thresholdStr}". Expected a number between 0 and 1.`
      );
    }
    threshold = Number(thresholdStr);
    if (!Number.isFinite(threshold) || threshold < 0 || threshold > 1) {
      throw new EvalVCRInputError(
        `Invalid --threshold "${thresholdStr}". Expected a number between 0 and 1.`
      );
    }
  }

  const cassetteDir = getStringFlag(flags, "cassette-dir");
  const storageDir =
    getStringFlag(flags, "storage-dir") ??
    process.env.EVALVCR_STORAGE_DIR ??
    ".evalvcr";
  const outputPath = getStringFlag(flags, "output");
  const filter = getStringFlag(flags, "filter");
  const isWatch = flags.get("watch") === true;
  const persist = flags.get("no-persist") !== true;
  const requireAllScorers = flags.get("require-all-scorers") === true;
  const runOptions = {
    mode,
    modeExplicit: flags.has("mode"),
    profile,
    ...(threshold !== undefined ? { threshold } : {}),
    requireAllScorers,
    failOn,
    ...(cassetteDir !== undefined ? { cassetteDir } : {}),
    cassetteDirExplicit: flags.has("cassette-dir"),
    storageDir,
    persist,
    noPersist: !persist,
    ...(filter !== undefined && filter.length > 0 ? { filter } : {}),
  };

  if (isWatch) {
    let lastCode = 0;
    const handle = startEvalWatch({
      paths: positionals.length > 0 ? positionals : ["."],
      ...runOptions,
      onReport(report) {
        lastCode = report.exitCode;
        writeOutput(formatReport(report, format, { color: outputPath ? false : undefined }), outputPath);
      },
      onError(err) {
        const msg = err instanceof Error ? err.message : String(err);
        process.stderr.write(`evalvcr: ${msg}\n`);
        lastCode = 2;
      },
    });
    await handle.done;
    return lastCode;
  }

  const report = await runEvals({
    ...(positionals.length > 0 ? { paths: positionals } : {}),
    ...runOptions,
  });

  writeOutput(formatReport(report, format, { color: outputPath ? false : undefined }), outputPath);
  return report.exitCode;
}

function handleInit(
  positionals: string[],
  flags: Map<string, string | boolean>
): number {
  if (positionals.length > 1) {
    throw new EvalVCRInputError(
      `Unexpected argument "${positionals[1]}" for init. Usage: evalvcr init [dir]`
    );
  }
  const fmtRaw = getStringFlag(flags, "format") ?? "pretty";
  if (fmtRaw !== "pretty" && fmtRaw !== "json") {
    throw new EvalVCRInputError(
      `Invalid --format "${fmtRaw}" for init. Expected pretty|json.`
    );
  }
  const dir = positionals[0] ?? getStringFlag(flags, "dir") ?? ".";
  const result = initProject({
    dir,
    ci: flags.get("ci") === true,
    force: flags.get("force") === true,
  });

  if (fmtRaw === "json") {
    writeOutput(JSON.stringify(result, null, 2));
    return 0;
  }

  const lines = [`Initialized evalvcr in ${result.rootDir}`];
  for (const file of result.created) {
    lines.push(`  created  ${file}`);
  }
  for (const file of result.updated) {
    lines.push(`  updated  ${file}`);
  }
  for (const file of result.skipped) {
    lines.push(`  skipped  ${file} (already exists)`);
  }
  lines.push("", "Next steps:");
  for (const step of result.nextSteps) {
    lines.push(`  ${step}`);
  }
  writeOutput(lines.join("\n"));
  return 0;
}

function handleMigrateEvalite(
  positionals: string[],
  flags: Map<string, string | boolean>
): number {
  if (positionals.length > 1) {
    throw new EvalVCRInputError(
      `Unexpected argument "${positionals[1]}" for migrate-evalite. Usage: evalvcr migrate-evalite [dir]`
    );
  }
  const dir = positionals[0] ?? ".";
  const write = flags.get("write") === true && flags.get("dry-run") !== true;
  const native = flags.get("native") === true;
  const fmtRaw = getStringFlag(flags, "format");
  if (fmtRaw !== undefined && fmtRaw !== "json" && fmtRaw !== "pretty") {
    throw new EvalVCRInputError(
      `Invalid --format "${fmtRaw}" for migrate-evalite. Expected pretty|json.`
    );
  }
  const result = migrateEvalite(dir, { write, native });

  if (getStringFlag(flags, "format") === "json") {
    writeOutput(JSON.stringify(result, null, 2));
    return 0;
  }

  const lines = [
    `evalvcr migrate-evalite (${write ? "write" : "dry-run"}): scanned ${result.filesScanned} file(s), ${result.filesChanged} file(s) ${write ? "updated" : "to update"}.`,
  ];
  for (const f of result.files) {
    lines.push(`- ${f.file}: ${f.changes.join("; ")}`);
    if (f.diff) {
      lines.push(f.diff);
    }
  }
  writeOutput(lines.join("\n"));
  return 0;
}

async function handleServe(flags: Map<string, string | boolean>): Promise<number> {
  const host = getStringFlag(flags, "host") ?? "127.0.0.1";
  const portStr = getStringFlag(flags, "port") ?? "4310";
  if (portStr.trim().length === 0) {
    throw new EvalVCRInputError(
      `Invalid --port "${portStr}". Expected integer 0..65535.`
    );
  }
  const port = Number(portStr);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new EvalVCRInputError(
      `Invalid --port "${portStr}". Expected integer 0..65535.`
    );
  }
  const dir = getStringFlag(flags, "dir") ?? ".evalvcr";
  const storageDir =
    getStringFlag(flags, "storage-dir") ??
    process.env.EVALVCR_STORAGE_DIR ??
    dir;
  const allowRemote = flags.get("allow-remote") === true;
  const authToken =
    getStringFlag(flags, "auth-token") ?? process.env.EVALVCR_SERVE_TOKEN;
  const handle = await startServer({
    host,
    port,
    storageDir,
    cassetteDir: getStringFlag(flags, "cassette-dir") ?? join(dir, "cassettes"),
    allowRemote,
    ...(authToken !== undefined ? { authToken } : {}),
  });
  process.stdout.write(`evalvcr web UI listening at ${handle.url}\n`);

  await new Promise<void>((resolveWait) => {
    const shutdown = async () => {
      process.off("SIGINT", shutdown);
      process.off("SIGTERM", shutdown);
      await handle.close();
      resolveWait();
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
  });

  return 0;
}

async function handleMcp(
  positionals: string[],
  flags: Map<string, string | boolean>
): Promise<number> {
  if (positionals.length > 0) {
    throw new EvalVCRInputError(
      "Unexpected argument for mcp. Usage: evalvcr mcp [--root <dir>]"
    );
  }
  const rootFlag = getStringFlag(flags, "root");
  let rootDir = process.cwd();
  if (rootFlag !== undefined) {
    if (rootFlag.trim().length === 0 || rootFlag.includes("\0")) {
      throw new EvalVCRInputError(`Invalid --root path: "${rootFlag}"`);
    }
    const absRoot = resolve(rootFlag);
    if (!existsSync(absRoot)) {
      throw new EvalVCRInputError(`Root directory not found: ${rootFlag}`);
    }
    if (!statSync(absRoot).isDirectory()) {
      throw new EvalVCRInputError(
        `Expected a directory for --root but got: ${rootFlag}`
      );
    }
    rootDir = absRoot;
  }

  const handle = startMcpStdioServer({ rootDir });
  const shutdown = () => {
    process.off("SIGINT", shutdown);
    process.off("SIGTERM", shutdown);
    handle.close();
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);

  try {
    await handle.done;
  } finally {
    process.off("SIGINT", shutdown);
    process.off("SIGTERM", shutdown);
  }

  return 0;
}

function handleInspect(
  positionals: string[],
  flags: Map<string, string | boolean>
): number {
  if (positionals.length > 1) {
    throw new EvalVCRInputError(
      `Unexpected argument "${positionals[1]}" for inspect. Usage: evalvcr inspect <file.json>`
    );
  }
  const target = positionals[0];
  if (!target) {
    throw new EvalVCRInputError(
      "Missing file argument. Usage: evalvcr inspect <file.json>"
    );
  }
  const fmtRaw = getStringFlag(flags, "format") ?? "pretty";
  if (fmtRaw !== "pretty" && fmtRaw !== "json") {
    throw new EvalVCRInputError(
      `Invalid --format "${fmtRaw}" for inspect. Expected pretty|json.`
    );
  }

  const outputPath = getStringFlag(flags, "output");
  const parsed = readJsonFileStrict(target);
  const cassetteCheck = validateCassetteV1(parsed);
  if (cassetteCheck.valid) {
    const output =
      fmtRaw === "json"
        ? JSON.stringify(cassetteCheck.data, null, 2)
        : formatCassettePretty(cassetteCheck.data);
    writeOutput(output, outputPath, [target]);
    return 0;
  }

  const reportCheck = validateReportV1(parsed);
  if (reportCheck.valid) {
    const output = formatReport(reportCheck.data, fmtRaw, {
      color: outputPath !== undefined ? false : undefined,
    });
    writeOutput(output, outputPath, [target]);
    return 0;
  }

  throw new EvalVCRInputError(
    `File "${target}" is neither a valid evalvcr Cassette v1 nor Report v1 JSON.`
  );
}

function handleDiff(
  positionals: string[],
  flags: Map<string, string | boolean>
): number {
  if (positionals.length !== 2) {
    throw new EvalVCRInputError(
      "Expected 2 cassette paths. Usage: evalvcr diff <baseline.json> <actual.json>"
    );
  }
  const [baselinePath, actualPath] = positionals;
  const fmtRaw = getStringFlag(flags, "format") ?? "pretty";
  if (fmtRaw !== "pretty" && fmtRaw !== "json" && fmtRaw !== "markdown") {
    throw new EvalVCRInputError(
      `Invalid --format "${fmtRaw}" for diff. Expected pretty|json|markdown.`
    );
  }
  const compact = flags.get("compact") === true;
  const budgetOptions: ReportDiffBudgetOptions = {};
  for (const [flag, key] of [
    ["max-score-drop", "maxScoreDrop"],
    ["max-latency-increase-pct", "maxLatencyIncreasePct"],
    ["max-token-increase-pct", "maxTokenIncreasePct"],
    ["max-cost-increase-usd", "maxCostIncreaseUsd"],
  ] as const) {
    const raw = getStringFlag(flags, flag);
    if (raw === undefined) continue;
    const value = Number(raw);
    const decimal = /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/;
    if (!decimal.test(raw.trim()) || !Number.isFinite(value) || value < 0 || (key === "maxScoreDrop" && value > 1)) {
      const bounds = key === "maxScoreDrop" ? "in 0..1" : ">= 0";
      throw new EvalVCRInputError(`Invalid --${flag}. Expected finite number ${bounds}.`);
    }
    budgetOptions[key] = value;
  }
  const gate = getStringFlag(flags, "fail-on-new-finding")?.toLowerCase();
  if (gate !== undefined) {
    if (gate !== "error" && gate !== "warning" && gate !== "info" && gate !== "off") {
      throw new EvalVCRInputError("Invalid --fail-on-new-finding. Expected error|warning|info|off.");
    }
    budgetOptions.failOnNewFinding = gate;
  }
  const hasBudgetFlags = Object.keys(budgetOptions).length > 0;

  const baselineParsed = readJsonFileStrict(baselinePath);
  const actualParsed = readJsonFileStrict(actualPath);

  const baselineCassette = validateCassetteV1(baselineParsed);
  const actualCassette = validateCassetteV1(actualParsed);
  if (baselineCassette.valid && actualCassette.valid) {
    if (hasBudgetFlags) {
      throw new EvalVCRInputError(
        "Regression budget flags apply only to Report v1 diffs."
      );
    }
    const diffReport = diffCassettes(baselineCassette.data, actualCassette.data, {
      ignoreResponse: flags.get("ignore-response") === true,
    });
    const rendered = formatCassetteDiff(diffReport, fmtRaw as CassetteDiffFormat, {
      compact,
    });
    writeOutput(rendered, getStringFlag(flags, "output"), [baselinePath, actualPath]);
    return diffReport.hasDrift ? 1 : 0;
  }

  const baselineReport = validateReportV1(baselineParsed);
  const actualReport = validateReportV1(actualParsed);
  if (baselineReport.valid && actualReport.valid) {
    if (flags.get("ignore-response") === true) {
      throw new EvalVCRInputError(
        "Option --ignore-response applies only to Cassette v1 diffs."
      );
    }
    const reportDiff = diffReports(
      baselineReport.data,
      actualReport.data,
      budgetOptions
    );
    const rendered = formatReportDiff(reportDiff, fmtRaw as CassetteDiffFormat, {
      compact,
    });
    writeOutput(rendered, getStringFlag(flags, "output"), [baselinePath, actualPath]);
    return reportDiff.hasRegression ? 1 : 0;
  }

  if (!baselineCassette.valid && actualCassette.valid) {
    throw new EvalVCRInputError(
      `Invalid baseline Cassette v1 "${baselinePath}": ${baselineCassette.errors.join("; ")}`
    );
  }
  if (baselineCassette.valid && !actualCassette.valid) {
    throw new EvalVCRInputError(
      `Invalid actual Cassette v1 "${actualPath}": ${actualCassette.errors.join("; ")}`
    );
  }
  if (!baselineCassette.valid && !baselineReport.valid) {
    throw new EvalVCRInputError(
      `Invalid baseline Cassette v1 or Report v1 "${baselinePath}": ${baselineCassette.errors.join("; ")}`
    );
  }
  throw new EvalVCRInputError(
    `Invalid actual Cassette v1 or Report v1 "${actualPath}": ${actualCassette.errors.join("; ")}`
  );
}

function collectCassetteFiles(rawPath: string): string[] {
  const abs = resolve(rawPath);
  if (!existsSync(abs)) {
    throw new EvalVCRInputError(`Path not found: ${rawPath}`);
  }
  const st = statSync(abs);
  if (st.isFile()) {
    return [abs];
  }
  if (!st.isDirectory()) {
    throw new EvalVCRInputError(`Unsupported path type: ${rawPath}`);
  }
  const out: string[] = [];
  const seen = new Set<string>();
  const skipDirs = new Set([
    "node_modules",
    ".git",
    "dist",
    ".venv",
    "venv",
    "__pycache__",
    "build",
    "coverage",
  ]);
  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name)
    )) {
      if (entry.isDirectory()) {
        const skipKey =
          process.platform === "win32" ? entry.name.toLowerCase() : entry.name;
        if (!skipDirs.has(skipKey)) {
          walk(join(dir, entry.name));
        }
      } else if (entry.isFile() && entry.name.endsWith(".evalvcr.json")) {
        const full = join(dir, entry.name);
        const real = resolveReal(full);
        if (!seen.has(real)) {
          seen.add(real);
          out.push(full);
        }
      }
    }
  };
  walk(abs);
  return out;
}

function handleScrub(
  positionals: string[],
  flags: Map<string, string | boolean>
): number {
  if (positionals.length === 0) {
    throw new EvalVCRInputError(
      "Missing cassette path. Usage: evalvcr scrub <cassette.json> [--write] | evalvcr scrub <path...> [--check]"
    );
  }
  const check = flags.get("check") === true;
  const write = flags.get("write") === true;
  if (check && write) {
    throw new EvalVCRInputError("Cannot combine --check with --write.");
  }
  const fmtRaw = getStringFlag(flags, "format") ?? "pretty";
  if (fmtRaw !== "pretty" && fmtRaw !== "json") {
    throw new EvalVCRInputError(
      `Invalid --format "${fmtRaw}" for scrub. Expected pretty|json.`
    );
  }

  if (!check && positionals.length === 1) {
    const target = positionals[0];
    const absTarget = resolve(target);
    let targetIsFile = false;
    try {
      targetIsFile = statSync(absTarget).isFile();
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "ENOENT") {
        throw new EvalVCRInputError(`Path not found: ${target}`);
      }
      throw new EvalVCRInputError(
        `Cannot read path "${target}": ${err instanceof Error ? err.message : String(err)}`
      );
    }
    if (targetIsFile) {
      const parsed = readJsonFileStrict(target);
      const validated = validateCassetteV1(parsed);
      if (!validated.valid) {
        throw new EvalVCRInputError(
          `Invalid Cassette v1 file "${target}": ${validated.errors.join("; ")}`
        );
      }
      const scrubbed = scrubCassette(validated.data);
      const serialized = `${JSON.stringify(scrubbed, null, 2)}\n`;
      if (write) {
        writeFileSync(resolve(target), serialized, "utf8");
      }
      writeOutput(serialized);
      return 0;
    }
  }

  const seenInput = new Set<string>();
  const files = positionals
    .flatMap((p) => collectCassetteFiles(p))
    .filter((f) => {
      const real = resolveReal(f);
      if (seenInput.has(real)) return false;
      seenInput.add(real);
      return true;
    });
  const dirty: string[] = [];
  const results: Array<{ file: string; changed: boolean; redactedCount: number }> = [];
  const pendingWrites: Array<{ file: string; serialized: string }> = [];
  for (const file of files) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(readUtf8Strict(file, file)) as unknown;
    } catch (err) {
      if (err instanceof EvalVCRInputError) {
        throw err;
      }
      throw new EvalVCRInputError(
        `Malformed JSON in "${file}": ${err instanceof Error ? err.message : String(err)}`
      );
    }
    const validated = validateCassetteV1(parsed);
    if (!validated.valid) {
      throw new EvalVCRInputError(
        `Invalid Cassette v1 file "${file}": ${validated.errors.join("; ")}`
      );
    }
    const original = `${JSON.stringify(validated.data, null, 2)}\n`;
    const scrubbed = scrubCassette(validated.data);
    const serialized = `${JSON.stringify(scrubbed, null, 2)}\n`;
    const changed = serialized !== original;
    if (changed) {
      dirty.push(relative(process.cwd(), file).replace(/\\/g, "/") || file);
    }
    results.push({
      file,
      changed,
      redactedCount: scrubbed.scrubbing.redactedCount,
    });
    if (!check && write && changed) {
      pendingWrites.push({ file, serialized });
    }
  }
  for (const item of pendingWrites) {
    writeFileSync(item.file, item.serialized, "utf8");
  }

  if (check) {
    if (fmtRaw === "json") {
      writeOutput(JSON.stringify({ changed: dirty, files: results }, null, 2));
    } else if (dirty.length === 0) {
      writeOutput(`evalvcr scrub --check: ${files.length} cassette(s) already scrubbed.`);
    } else {
      const lines = [
        `evalvcr scrub --check: ${dirty.length} cassette(s) still contain redactions:`,
        ...dirty.map((f) => `  ${f}`),
      ];
      writeOutput(lines.join("\n"));
    }
    return dirty.length === 0 ? 0 : 1;
  }

  if (fmtRaw === "json") {
    writeOutput(JSON.stringify({ files: results }, null, 2));
  } else {
    writeOutput(
      results
        .map((r) => `${r.changed ? "changed" : "clean"}  ${r.file}`)
        .join("\n")
    );
  }
  return 0;
}

function handleVerify(
  positionals: string[],
  flags: Map<string, string | boolean>
): number {
  const fmtRaw = getStringFlag(flags, "format") ?? "pretty";
  if (fmtRaw !== "pretty" && fmtRaw !== "json" && fmtRaw !== "sarif") {
    throw new EvalVCRInputError(
      `Invalid --format "${fmtRaw}" for verify. Expected pretty|json|sarif.`
    );
  }
  const outputPath = getStringFlag(flags, "output");
  const targets = discoverVerifyTargets(positionals);
  const summary = verifyArtifacts(positionals, process.cwd(), targets);
  const out =
    fmtRaw === "json"
      ? `${JSON.stringify(summary, null, 2)}\n`
      : fmtRaw === "sarif"
        ? `${JSON.stringify(verifySummaryToSarif(summary), null, 2)}\n`
        : formatVerifyPretty(summary);
  writeOutput(out, outputPath, targets);
  return summary.ok ? 0 : 1;
}

function parsePositiveIntFlag(
  raw: string | undefined,
  flag: string
): number | undefined {
  if (raw === undefined) {
    return undefined;
  }
  if (!/^[0-9]+$/.test(raw)) {
    throw new EvalVCRInputError(
      `Invalid ${flag} "${raw}". Expected a positive finite integer.`
    );
  }
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new EvalVCRInputError(
      `Invalid ${flag} "${raw}". Expected a positive finite integer.`
    );
  }
  return value;
}

function handleDoctor(
  positionals: string[],
  flags: Map<string, string | boolean>
): number {
  const fmtRaw = getStringFlag(flags, "format") ?? "pretty";
  if (fmtRaw !== "pretty" && fmtRaw !== "json" && fmtRaw !== "sarif") {
    throw new EvalVCRInputError(
      `Invalid --format "${fmtRaw}" for doctor. Expected pretty|json|sarif.`
    );
  }
  const failOnRaw = getStringFlag(flags, "fail-on") ?? "error";
  if (!VALID_FAIL_ON.has(failOnRaw as FailOnLevel)) {
    throw new EvalVCRInputError(
      `Invalid --fail-on "${failOnRaw}" for doctor. Expected error|warning|off.`
    );
  }
  const maxBytes = parsePositiveIntFlag(
    getStringFlag(flags, "max-bytes"),
    "--max-bytes"
  );
  const maxInteractions = parsePositiveIntFlag(
    getStringFlag(flags, "max-interactions"),
    "--max-interactions"
  );
  const maxAgeDays = parsePositiveIntFlag(
    getStringFlag(flags, "max-age-days"),
    "--max-age-days"
  );
  const outputPath = getStringFlag(flags, "output");
  const targets = discoverVerifyTargets(positionals);
  const summary = doctorCassettes(
    positionals,
    {
      failOn: failOnRaw as FailOnLevel,
      ...(maxBytes !== undefined ? { maxBytes } : {}),
      ...(maxInteractions !== undefined ? { maxInteractions } : {}),
      ...(maxAgeDays !== undefined ? { maxAgeDays } : {}),
      cwd: process.cwd(),
    },
    targets
  );
  const out =
    fmtRaw === "json"
      ? `${JSON.stringify(summary, null, 2)}\n`
      : fmtRaw === "sarif"
        ? `${JSON.stringify(doctorSummaryToSarif(summary), null, 2)}\n`
        : formatDoctorPretty(summary);
  writeOutput(out, outputPath, targets);
  return summary.ok ? 0 : 1;
}

function handleExport(
  positionals: string[],
  flags: Map<string, string | boolean>
): number {
  if (positionals.length > 1) {
    throw new EvalVCRInputError(
      `Unexpected argument "${positionals[1]}" for export. Usage: evalvcr export <report-or-cassette.json> --format sarif|markdown|json|junit|otlp`
    );
  }
  const target = positionals[0];
  if (!target) {
    throw new EvalVCRInputError(
      "Missing report file argument. Usage: evalvcr export <report-or-cassette.json> --format sarif|markdown|json|junit|otlp"
    );
  }
  const fmtRaw = getStringFlag(flags, "format") ?? "sarif";
  if (
    fmtRaw !== "sarif" &&
    fmtRaw !== "markdown" &&
    fmtRaw !== "json" &&
    fmtRaw !== "junit" &&
    fmtRaw !== "otlp"
  ) {
    throw new EvalVCRInputError(
      `Invalid --format "${fmtRaw}" for export. Expected sarif|markdown|json|junit|otlp.`
    );
  }
  const parsed = readJsonFileStrict(target);
  const includeContent = flags.get("include-content") === true;
  if (
    fmtRaw === "otlp" &&
    parsed !== null &&
    typeof parsed === "object" &&
    !Array.isArray(parsed) &&
    (parsed as { schemaVersion?: unknown }).schemaVersion === "evalvcr.cassette.v1"
  ) {
    const cassetteCheck = validateCassetteV1(parsed);
    if (!cassetteCheck.valid) {
      throw new EvalVCRInputError(
        `Invalid Cassette v1 file "${target}": ${cassetteCheck.errors.join("; ")}`
      );
    }
    const out = `${JSON.stringify(cassetteToOtlp(cassetteCheck.data, { includeContent }), null, 2)}\n`;
    writeOutput(out, getStringFlag(flags, "output"), [target]);
    return 0;
  }

  const validated = validateReportV1(parsed);
  if (!validated.valid) {
    throw new EvalVCRInputError(
      `Invalid Report v1 file "${target}": ${validated.errors.join("; ")}`
    );
  }
  const report: ReportV1 = validated.data;
  const out = formatReport(report, fmtRaw, {
    color: getStringFlag(flags, "output") ? false : undefined,
    includeContent,
  });
  writeOutput(out, getStringFlag(flags, "output"), [target]);
  return 0;
}

export async function runCli(argv: string[]): Promise<number> {
  try {
    const { command, positionals, flags } = parseCliArgs(argv);

    if (flags.get("version") === true) {
      process.stdout.write(`evalvcr ${EVALVCR_VERSION}\n`);
      return 0;
    }

    if (flags.get("help") === true || !command) {
      process.stdout.write(HELP_TEXT);
      return 0;
    }

    switch (command) {
      case "init":
        return handleInit(positionals, flags);
      case "run":
        return await handleRun(positionals, flags);
      case "migrate-evalite":
        return handleMigrateEvalite(positionals, flags);
      case "serve":
        return await handleServe(flags);
      case "mcp":
        return await handleMcp(positionals, flags);
      case "inspect":
        return handleInspect(positionals, flags);
      case "diff":
        return handleDiff(positionals, flags);
      case "scrub":
        return handleScrub(positionals, flags);
      case "verify":
        return handleVerify(positionals, flags);
      case "doctor":
        return handleDoctor(positionals, flags);
      case "export":
        return handleExport(positionals, flags);
      default:
        throw new EvalVCRInputError(
          `Unknown command "${command}". Run "evalvcr --help" for usage.`
        );
    }
  } catch (err) {
    if (err instanceof EvalVCRInputError) {
      process.stderr.write(`evalvcr: ${scrubText(err.message)}\n`);
      return 2;
    }
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`evalvcr: ${scrubText(msg)}\n`);
    return 2;
  }
}

function resolveReal(filePath: string): string {
  try {
    return realpathSync(filePath);
  } catch {
    return resolve(filePath);
  }
}

const isMainEntry =
  process.argv[1] !== undefined &&
  resolveReal(process.argv[1]) === resolveReal(fileURLToPath(import.meta.url));

if (isMainEntry) {
  const code = await runCli(process.argv.slice(2));
  process.exitCode = code;
}
