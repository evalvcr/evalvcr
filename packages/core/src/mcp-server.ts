// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT

// packages/core/src/mcp-server.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | zero-dependency read-only MCP stdio server

import {
  existsSync,
  lstatSync,
  readdirSync,
  readFileSync,
  realpathSync,
  statSync,
} from "node:fs";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { StringDecoder } from "node:string_decoder";
import {
  computeCassetteIntegrityDigest,
  validateCassetteV1,
  validateReportV1,
} from "./schemas.js";
import { scrubCassetteDetailed, scrubText } from "./scrub.js";
import type {
  CassetteV1,
  InteractionKind,
  ReportStatus,
  ReportV1,
  SecurityFindingV1,
  VCRMode,
} from "./types.js";
import { EVALVCR_VERSION } from "./version.js";

export const MCP_PROTOCOL_VERSION = "2025-11-25";

export const SUPPORTED_MCP_PROTOCOL_VERSIONS: readonly string[] = [
  "2025-11-25",
  "2025-06-18",
  "2025-03-26",
  "2024-11-05",
];

const JSONRPC_PARSE_ERROR = -32700;
const JSONRPC_INVALID_REQUEST = -32600;
const JSONRPC_METHOD_NOT_FOUND = -32601;
const JSONRPC_INVALID_PARAMS = -32602;
const JSONRPC_INTERNAL_ERROR = -32603;

const DEFAULT_MAX_FILE_BYTES = 50 * 1024 * 1024;
const DEFAULT_MAX_MESSAGE_BYTES = 4 * 1024 * 1024;
const MAX_PATH_LENGTH = 4096;

const PRUNE_DIRS = new Set([
  ".git",
  "node_modules",
  ".venv",
  "venv",
  "__pycache__",
  "dist",
  "build",
  "coverage",
  ".tox",
  ".mypy_cache",
  ".pytest_cache",
  "site-packages",
]);

export type McpJsonRpcId = string | number | null;

export interface McpJsonRpcRequest {
  jsonrpc: "2.0";
  id?: McpJsonRpcId;
  method: string;
  params?: unknown;
}

export interface McpJsonRpcError {
  code: number;
  message: string;
  data?: unknown;
}

export interface McpJsonRpcResponse {
  jsonrpc: "2.0";
  id: McpJsonRpcId;
  result?: unknown;
  error?: McpJsonRpcError;
}

export interface McpToolAnnotations {
  readOnlyHint: boolean;
  destructiveHint: boolean;
  idempotentHint: boolean;
  openWorldHint: boolean;
}

export interface McpToolDefinition {
  name: string;
  title: string;
  description: string;
  inputSchema: {
    type: "object";
    properties: Record<string, { type: "string"; description: string }>;
    required: string[];
    additionalProperties: false;
  };
  annotations: McpToolAnnotations;
}

export interface McpToolCallResult {
  content: Array<{ type: "text"; text: string }>;
  structuredContent?: Record<string, unknown>;
  isError: boolean;
}

export interface InspectCassetteInteractionSummary {
  seq: number;
  kind: InteractionKind;
  provider: string;
  target: string;
  fingerprint: string;
  durationMs: number;
}

export interface InspectCassetteResult {
  path: string;
  schemaVersion: "evalvcr.cassette.v1";
  id: string;
  name: string;
  createdAt: string;
  updatedAt: string;
  runtime: {
    language: "typescript" | "python";
    sdkVersion: string;
    nodeVersion?: string;
    pythonVersion?: string;
  };
  interactionCount: number;
  kinds: Record<string, number>;
  providers: string[];
  fingerprints: string[];
  interactions: InspectCassetteInteractionSummary[];
  scrubbing: {
    enabled: boolean;
    redactedCount: number;
    rulesApplied: string[];
    clean: boolean;
    unscrubbedCount: number;
  };
}

export interface VerifyCassetteFingerprintMismatch {
  index: number;
  seq: number;
  recorded: string;
  expected: string;
}

export interface VerifyCassetteResult {
  path: string;
  schemaVersion: string | null;
  valid: boolean;
  schemaValid: boolean;
  fingerprintsValid: boolean;
  scrubbedClean: boolean;
  interactionCount: number;
  unscrubbedCount: number;
  mismatchedFingerprints: VerifyCassetteFingerprintMismatch[];
  issues: string[];
}

export interface ScrubCheckFileResult {
  file: string;
  clean: boolean;
  changed: boolean;
  newRedactions: number;
  totalRedactedCount: number;
  rulesApplied: string[];
  error?: string;
}

export interface ScrubCheckResult {
  path: string;
  clean: boolean;
  checkedFiles: number;
  dirtyFiles: number;
  issueCount: number;
  files: ScrubCheckFileResult[];
}

export interface ReportCaseDiffItem {
  suite: string;
  caseName: string;
  baselinePassed: boolean;
  currentPassed: boolean;
  baselineScore: number;
  currentScore: number;
  scoreDelta: number;
  statusChanged: boolean;
}

export interface ReportCasePresenceItem {
  suite: string;
  caseName: string;
  passed: boolean;
  score: number;
}

export interface ReportFindingDiffItem {
  ruleId: string;
  severity: "error" | "warning" | "info";
  message: string;
  file?: string;
  suite?: string;
  caseName?: string;
  evidence?: string;
  remediation: string;
}

export interface ReportDiffSideSummary {
  runId: string;
  createdAt: string;
  mode: VCRMode;
  status: ReportStatus;
  averageScore: number;
  passRate: number;
  casesTotal: number;
  casesPassed: number;
  casesFailed: number;
  findingsCount: number;
}

export type ReportDiffFindingGate = "error" | "warning" | "info" | "off";

export interface ReportDiffBudgetOptions {
  maxScoreDrop?: number;
  maxCostIncreaseUsd?: number;
  failOnNewFinding?: ReportDiffFindingGate;
}

export interface ReportDiffBudgetResult {
  passed: boolean;
  breaches: string[];
  maxScoreDrop?: number;
  maxCostIncreaseUsd?: number;
  failOnNewFinding?: ReportDiffFindingGate;
}

export interface ReportDiffV1 {
  schemaVersion: "evalvcr.report-diff.v1";
  hasRegression: boolean;
  budget?: ReportDiffBudgetResult;
  baseline: ReportDiffSideSummary;
  current: ReportDiffSideSummary;
  deltas: {
    averageScore: number;
    passRate: number;
    casesPassed: number;
    casesFailed: number;
    findingsCount: number;
    findingsBySeverity: {
      error: number;
      warning: number;
      info: number;
    };
    totalDurationMs: number;
    totalTokens: number;
    totalCostUsd: number;
  };
  counts: {
    regressedCases: number;
    improvedCases: number;
    unchangedCases: number;
    addedCases: number;
    removedCases: number;
    newFindings: number;
    resolvedFindings: number;
  };
  regressions: ReportCaseDiffItem[];
  improvements: ReportCaseDiffItem[];
  addedCases: ReportCasePresenceItem[];
  removedCases: ReportCasePresenceItem[];
  newFindings: ReportFindingDiffItem[];
  resolvedFindings: ReportFindingDiffItem[];
}

export interface McpServerOptions {
  rootDir?: string;
  maxFileBytes?: number;
}

export interface McpServer {
  readonly rootDir: string;
  getTools(): readonly McpToolDefinition[];
  handleMessage(message: unknown): Promise<McpJsonRpcResponse | null>;
  handleLine(line: string): Promise<string | null>;
}

export interface McpStdioServerOptions extends McpServerOptions {
  input?: NodeJS.ReadableStream;
  output?: NodeJS.WritableStream;
  maxMessageBytes?: number;
}

export interface McpStdioServerHandle {
  done: Promise<void>;
  close: () => void;
}

const READ_ONLY_ANNOTATIONS: McpToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

function singlePathInputSchema(pathDescription: string): McpToolDefinition["inputSchema"] {
  return {
    type: "object",
    properties: {
      path: {
        type: "string",
        description: pathDescription,
      },
    },
    required: ["path"],
    additionalProperties: false,
  };
}

export const EVALVCR_MCP_TOOLS: readonly McpToolDefinition[] = [
  {
    name: "evalvcr_inspect_cassette",
    title: "Inspect Cassette",
    description:
      "Read a single local evalvcr Cassette v1 (.evalvcr.json) file and return its schema metadata, runtime info, interaction summaries, SHA-256 fingerprints, and scrubbing status. Use this to explore what interactions a cassette contains; use evalvcr_verify_cassette to validate integrity/schema compliance or evalvcr_scrub_check to scan directories for leaks. Read-only, makes no network calls, and only reads files inside the configured workspace root.",
    inputSchema: singlePathInputSchema(
      "Relative or workspace-contained path to a single local Cassette v1 (.evalvcr.json) file."
    ),
    annotations: READ_ONLY_ANNOTATIONS,
  },
  {
    name: "evalvcr_verify_cassette",
    title: "Verify Cassette",
    description:
      "Verify a single local evalvcr Cassette v1 (.evalvcr.json) file against Cassette v1 schema rules, RFC 8785 canonical SHA-256 fingerprint integrity, and secret/PII scrubbing status, returning structured pass/fail diagnostics. Use this before trusting or replaying a cassette in CI; use evalvcr_inspect_cassette for metadata summaries or evalvcr_scrub_check to audit an entire directory. Read-only, makes no network calls, and rejects paths outside the configured workspace root.",
    inputSchema: singlePathInputSchema(
      "Relative or workspace-contained path to a single local Cassette v1 (.evalvcr.json) file to validate."
    ),
    annotations: READ_ONLY_ANNOTATIONS,
  },
  {
    name: "evalvcr_scrub_check",
    title: "Scrub Check",
    description:
      "Audit a local Cassette v1 file or recursively scan a directory of .evalvcr.json cassettes for unscrubbed secrets, PII, or unnormalized redactions without modifying any file on disk. Use this for pre-commit or PR secret-hygiene audits across cassette folders; use evalvcr_verify_cassette to check schema and SHA-256 fingerprint integrity on a single file. Read-only, makes no network calls, and skips symlinks or paths outside the configured workspace root.",
    inputSchema: singlePathInputSchema(
      "Relative or workspace-contained path to a local Cassette v1 file or directory containing .evalvcr.json cassettes."
    ),
    annotations: READ_ONLY_ANNOTATIONS,
  },
  {
    name: "evalvcr_diff_reports",
    title: "Diff Reports",
    description:
      "Compare a baseline and current evalvcr Report v1 JSON file and return a deterministic regression diff covering pass rate, average score, per-case regressions/improvements, and new or resolved security findings. Use this to evaluate CI evaluation runs after code or prompt changes; use the cassette tools for raw .evalvcr.json recordings. Read-only, makes no network calls, and only reads files inside the configured workspace root.",
    inputSchema: {
      type: "object",
      properties: {
        baselinePath: {
          type: "string",
          description:
            "Relative or workspace-contained path to the baseline evalvcr Report v1 JSON file.",
        },
        currentPath: {
          type: "string",
          description:
            "Relative or workspace-contained path to the current evalvcr Report v1 JSON file to compare against baselinePath.",
        },
      },
      required: ["baselinePath", "currentPath"],
      additionalProperties: false,
    },
    annotations: READ_ONLY_ANNOTATIONS,
  },
];

class McpRpcError extends Error {
  readonly code: number;

  constructor(code: number, message: string) {
    super(scrubText(message));
    this.name = "McpRpcError";
    this.code = code;
  }
}

class McpToolExecutionError extends Error {
  constructor(message: string) {
    super(scrubText(message));
    this.name = "McpToolExecutionError";
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function compareOrdinal(a: string, b: string): number {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

function roundDelta(value: number): number {
  const rounded = Math.round(value * 1_000_000) / 1_000_000;
  return Object.is(rounded, -0) ? 0 : rounded;
}

function isValidRpcId(value: unknown): value is McpJsonRpcId {
  return (
    value === null ||
    typeof value === "string" ||
    (typeof value === "number" && Number.isFinite(value))
  );
}

function makeRpcError(
  id: McpJsonRpcId,
  code: number,
  message: string
): McpJsonRpcResponse {
  return {
    jsonrpc: "2.0",
    id,
    error: {
      code,
      message: scrubText(message),
    },
  };
}

function makeRpcResult(id: McpJsonRpcId, result: unknown): McpJsonRpcResponse {
  return {
    jsonrpc: "2.0",
    id,
    result,
  };
}

function safeRealpath(targetPath: string): string {
  try {
    return realpathSync(targetPath);
  } catch {
    return resolve(targetPath);
  }
}

function isWithinRoot(rootReal: string, targetReal: string): boolean {
  const normRoot =
    process.platform === "win32" ? rootReal.toLowerCase() : rootReal;
  const normTarget =
    process.platform === "win32" ? targetReal.toLowerCase() : targetReal;
  if (normTarget === normRoot) {
    return true;
  }
  const rel = relative(normRoot, normTarget);
  if (rel === "" || rel === "..") {
    return false;
  }
  if (rel.startsWith(`..${sep}`) || rel.startsWith("../") || rel.startsWith("..\\")) {
    return false;
  }
  return !isAbsolute(rel);
}

function nearestExistingRealpath(absPath: string): string {
  let cursor = absPath;
  while (true) {
    if (existsSync(cursor)) {
      return safeRealpath(cursor);
    }
    const parent = dirname(cursor);
    if (parent === cursor) {
      return cursor;
    }
    cursor = parent;
  }
}

function displayRelativePath(rootReal: string, absPath: string): string {
  const rel = relative(rootReal, absPath);
  if (rel === "") {
    return ".";
  }
  if (
    rel !== ".." &&
    !rel.startsWith(`..${sep}`) &&
    !rel.startsWith("../") &&
    !isAbsolute(rel)
  ) {
    return scrubText(rel.replace(/\\/g, "/"));
  }
  return scrubText(absPath.replace(/\\/g, "/"));
}

function validateAndResolvePath(
  rawValue: unknown,
  fieldName: string,
  rootReal: string
): string {
  if (typeof rawValue !== "string") {
    throw new McpRpcError(
      JSONRPC_INVALID_PARAMS,
      `Invalid parameter "${fieldName}": expected a non-empty string path.`
    );
  }
  if (rawValue.length === 0 || rawValue.trim().length === 0) {
    throw new McpRpcError(
      JSONRPC_INVALID_PARAMS,
      `Invalid parameter "${fieldName}": path must not be empty.`
    );
  }
  if (rawValue.length > MAX_PATH_LENGTH) {
    throw new McpRpcError(
      JSONRPC_INVALID_PARAMS,
      `Invalid parameter "${fieldName}": path exceeds maximum length of ${MAX_PATH_LENGTH} characters.`
    );
  }
  if (/[\x00-\x1f\x7f]/.test(rawValue)) {
    throw new McpRpcError(
      JSONRPC_INVALID_PARAMS,
      `Invalid parameter "${fieldName}": null bytes and control characters are not allowed.`
    );
  }

  const trimmed = rawValue.trim();

  if (/^(?:\\\\|\/\/)/.test(trimmed)) {
    throw new McpRpcError(
      JSONRPC_INVALID_PARAMS,
      `Invalid parameter "${fieldName}": UNC and network paths are not allowed.`
    );
  }

  const hasWindowsDrive = /^[a-zA-Z]:/.test(trimmed);
  if (hasWindowsDrive && !/^[a-zA-Z]:[\\/]/.test(trimmed)) {
    throw new McpRpcError(
      JSONRPC_INVALID_PARAMS,
      `Invalid parameter "${fieldName}": drive-relative paths are not allowed.`
    );
  }
  if (!hasWindowsDrive && /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)) {
    throw new McpRpcError(
      JSONRPC_INVALID_PARAMS,
      `Invalid parameter "${fieldName}": URI schemes are not allowed.`
    );
  }
  if (hasWindowsDrive && process.platform !== "win32") {
    throw new McpRpcError(
      JSONRPC_INVALID_PARAMS,
      `Invalid parameter "${fieldName}": path escapes workspace root.`
    );
  }
  if (
    process.platform === "win32" &&
    trimmed.slice(hasWindowsDrive ? 2 : 0).includes(":")
  ) {
    throw new McpRpcError(
      JSONRPC_INVALID_PARAMS,
      `Invalid parameter "${fieldName}": colon characters outside a Windows drive prefix are not allowed.`
    );
  }

  const segments = trimmed.split(/[\\/]/);
  if (segments.includes("..")) {
    throw new McpRpcError(
      JSONRPC_INVALID_PARAMS,
      `Invalid parameter "${fieldName}": path traversal ("..") is not allowed.`
    );
  }
  if (process.platform === "win32") {
    const rawSegments = rawValue.split(/[\\/]/);
    for (let idx = 0; idx < rawSegments.length; idx += 1) {
      const seg = rawSegments[idx] ?? "";
      if (idx === 0 && hasWindowsDrive) continue;
      if (seg === "" || seg === "." || seg === "..") continue;
      if (seg.endsWith(".") || seg.endsWith(" ")) {
        throw new McpRpcError(
          JSONRPC_INVALID_PARAMS,
          `Invalid parameter "${fieldName}": trailing dots or spaces in path segments are not allowed on Windows.`
        );
      }
    }
    const winDeviceRe = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i;
    for (let idx = 0; idx < segments.length; idx += 1) {
      const seg = segments[idx] ?? "";
      if (idx === 0 && hasWindowsDrive) continue;
      if (seg === "" || seg === ".") continue;
      if (winDeviceRe.test(seg)) {
        throw new McpRpcError(
          JSONRPC_INVALID_PARAMS,
          `Invalid parameter "${fieldName}": Windows reserved device names are not allowed.`
        );
      }
    }
  }

  const resolved = isAbsolute(trimmed)
    ? resolve(trimmed)
    : resolve(rootReal, trimmed);

  if (!isWithinRoot(rootReal, resolved)) {
    throw new McpRpcError(
      JSONRPC_INVALID_PARAMS,
      `Invalid parameter "${fieldName}": path escapes workspace root.`
    );
  }

  const realTarget = existsSync(resolved)
    ? safeRealpath(resolved)
    : nearestExistingRealpath(resolved);
  if (!isWithinRoot(rootReal, realTarget)) {
    throw new McpRpcError(
      JSONRPC_INVALID_PARAMS,
      `Invalid parameter "${fieldName}": resolved symlink target escapes workspace root.`
    );
  }

  return existsSync(resolved) ? realTarget : resolved;
}

function assertAllowedKeys(
  args: Record<string, unknown>,
  allowed: readonly string[]
): void {
  const allowedSet = new Set(allowed);
  const unexpected = Object.keys(args).filter((k) => !allowedSet.has(k));
  if (unexpected.length > 0) {
    throw new McpRpcError(
      JSONRPC_INVALID_PARAMS,
      `Unexpected argument(s): ${unexpected.sort(compareOrdinal).join(", ")}`
    );
  }
}

function readLocalTextFile(
  absPath: string,
  displayPath: string,
  maxFileBytes: number
): string {
  if (!existsSync(absPath)) {
    throw new McpToolExecutionError(`File not found: ${displayPath}`);
  }
  let st;
  try {
    st = statSync(absPath);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new McpToolExecutionError(`Cannot stat file "${displayPath}": ${msg}`);
  }
  if (st.isDirectory()) {
    throw new McpToolExecutionError(
      `Expected a file but got directory: ${displayPath}`
    );
  }
  if (!st.isFile()) {
    throw new McpToolExecutionError(`Unsupported path type: ${displayPath}`);
  }
  if (st.size > maxFileBytes) {
    throw new McpToolExecutionError(
      `File "${displayPath}" exceeds maximum allowed size (${maxFileBytes} bytes).`
    );
  }
  try {
    const rawBuf = readFileSync(absPath);
    if (rawBuf.byteLength > maxFileBytes) {
      throw new McpToolExecutionError(
        `File "${displayPath}" exceeds maximum allowed size (${maxFileBytes} bytes).`
      );
    }
    const decoded = new TextDecoder("utf-8", { fatal: true }).decode(rawBuf);
    return decoded.replace(/^\uFEFF/, "");
  } catch (err) {
    if (err instanceof McpToolExecutionError) {
      throw err;
    }
    const msg = err instanceof Error ? err.message : String(err);
    throw new McpToolExecutionError(`Unable to read file "${displayPath}": ${msg}`);
  }
}

function readLocalJsonFile(
  absPath: string,
  displayPath: string,
  maxFileBytes: number
): unknown {
  const raw = readLocalTextFile(absPath, displayPath, maxFileBytes);
  try {
    return JSON.parse(raw) as unknown;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new McpToolExecutionError(`Malformed JSON in "${displayPath}": ${msg}`);
  }
}

function collectScrubTargets(
  targetPath: string,
  displayPath: string,
  rootReal: string
): string[] {
  if (!existsSync(targetPath)) {
    throw new McpToolExecutionError(`Path not found: ${displayPath}`);
  }
  const st = statSync(targetPath);
  if (st.isFile()) {
    return [targetPath];
  }
  if (!st.isDirectory()) {
    throw new McpToolExecutionError(`Unsupported path type: ${displayPath}`);
  }

  const out: string[] = [];
  const visitedDirs = new Set<string>();
  const seenFiles = new Set<string>();

  const walk = (dir: string): void => {
    const realDir = safeRealpath(dir);
    if (!isWithinRoot(rootReal, realDir) || visitedDirs.has(realDir)) {
      return;
    }
    visitedDirs.add(realDir);

    let entries;
    try {
      entries = readdirSync(realDir, { withFileTypes: true }).sort((a, b) =>
        compareOrdinal(a.name, b.name)
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new McpToolExecutionError(
        `Unable to read directory "${displayRelativePath(rootReal, realDir)}": ${msg}`
      );
    }

    for (const entry of entries) {
      const pruneKey =
        process.platform === "win32" ? entry.name.toLowerCase() : entry.name;
      if (PRUNE_DIRS.has(pruneKey)) {
        continue;
      }
      const full = join(realDir, entry.name);
      let lst;
      try {
        lst = lstatSync(full);
      } catch {
        continue;
      }
      const realFull = safeRealpath(full);
      if (!isWithinRoot(rootReal, realFull)) {
        continue;
      }
      let targetStat;
      try {
        targetStat = lst.isSymbolicLink() ? statSync(realFull) : lst;
      } catch {
        continue;
      }
      if (targetStat.isDirectory()) {
        walk(realFull);
      } else if (targetStat.isFile() && entry.name.endsWith(".evalvcr.json")) {
        if (!seenFiles.has(realFull)) {
          seenFiles.add(realFull);
          out.push(realFull);
        }
      }
    }
  };

  walk(targetPath);
  out.sort(compareOrdinal);
  return out;
}

function inspectCassetteFile(
  absPath: string,
  rootReal: string,
  maxFileBytes: number
): InspectCassetteResult {
  const display = displayRelativePath(rootReal, absPath);
  const parsed = readLocalJsonFile(absPath, display, maxFileBytes);
  const validated = validateCassetteV1(parsed);
  if (!validated.valid) {
    throw new McpToolExecutionError(
      `Invalid Cassette v1 "${display}": ${validated.errors.join("; ")}`
    );
  }

  const cassette: CassetteV1 = validated.data;
  const { cassette: scrubbed, deltaRedacted } = scrubCassetteDetailed(cassette);

  const kindCounts = new Map<string, number>();
  const providerSet = new Set<string>();
  const fingerprints: string[] = [];
  const interactions: InspectCassetteInteractionSummary[] = [];

  for (let i = 0; i < cassette.interactions.length; i += 1) {
    const ix = cassette.interactions[i];
    const scrubbedIx = scrubbed.interactions[i] ?? ix;
    kindCounts.set(ix.kind, (kindCounts.get(ix.kind) ?? 0) + 1);
    const safeProvider = scrubText(ix.provider);
    providerSet.add(safeProvider);
    fingerprints.push(ix.fingerprint);
    interactions.push({
      seq: ix.seq,
      kind: ix.kind,
      provider: safeProvider,
      target: scrubText(scrubbedIx.request.target),
      fingerprint: ix.fingerprint,
      durationMs: ix.durationMs,
    });
  }

  const kinds: Record<string, number> = {};
  for (const key of Array.from(kindCounts.keys()).sort(compareOrdinal)) {
    kinds[key] = kindCounts.get(key) ?? 0;
  }

  const runtime: InspectCassetteResult["runtime"] = {
    language: cassette.runtime.language,
    sdkVersion: scrubText(cassette.runtime.sdkVersion),
    ...(cassette.runtime.nodeVersion !== undefined
      ? { nodeVersion: scrubText(cassette.runtime.nodeVersion) }
      : {}),
    ...(cassette.runtime.pythonVersion !== undefined
      ? { pythonVersion: scrubText(cassette.runtime.pythonVersion) }
      : {}),
  };

  return {
    path: display,
    schemaVersion: cassette.schemaVersion,
    id: scrubText(cassette.id),
    name: scrubText(scrubbed.name),
    createdAt: scrubText(cassette.createdAt),
    updatedAt: scrubText(cassette.updatedAt),
    runtime,
    interactionCount: cassette.interactions.length,
    kinds,
    providers: Array.from(providerSet).sort(compareOrdinal),
    fingerprints,
    interactions,
    scrubbing: {
      enabled: cassette.scrubbing.enabled,
      redactedCount: cassette.scrubbing.redactedCount,
      rulesApplied: cassette.scrubbing.rulesApplied.map((r) => scrubText(String(r))),
      clean: deltaRedacted === 0 && cassette.scrubbing.enabled,
      unscrubbedCount: deltaRedacted,
    },
  };
}

function verifyCassetteFile(
  absPath: string,
  rootReal: string,
  maxFileBytes: number
): VerifyCassetteResult {
  const display = displayRelativePath(rootReal, absPath);
  let rawText: string;
  try {
    rawText = readLocalTextFile(absPath, display, maxFileBytes);
  } catch (err) {
    if (
      err instanceof McpToolExecutionError &&
      err.message.startsWith(`Unable to read file "${display}":`)
    ) {
      return {
        path: display,
        schemaVersion: null,
        valid: false,
        schemaValid: false,
        fingerprintsValid: false,
        scrubbedClean: false,
        interactionCount: 0,
        unscrubbedCount: 0,
        mismatchedFingerprints: [],
        issues: [scrubText(err.message)],
      };
    }
    throw err;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      path: display,
      schemaVersion: null,
      valid: false,
      schemaValid: false,
      fingerprintsValid: false,
      scrubbedClean: false,
      interactionCount: 0,
      unscrubbedCount: 0,
      mismatchedFingerprints: [],
      issues: [scrubText(`Invalid JSON: ${msg}`)],
    };
  }

  const schemaVersion =
    isPlainObject(parsed) && typeof parsed.schemaVersion === "string"
      ? scrubText(parsed.schemaVersion)
      : null;

  const validated = validateCassetteV1(parsed);
  if (!validated.valid) {
    const interactionCount =
      isPlainObject(parsed) && Array.isArray(parsed.interactions)
        ? parsed.interactions.length
        : 0;
    return {
      path: display,
      schemaVersion,
      valid: false,
      schemaValid: false,
      fingerprintsValid: false,
      scrubbedClean: false,
      interactionCount,
      unscrubbedCount: 0,
      mismatchedFingerprints: [],
      issues: validated.errors.map((e) => scrubText(e)),
    };
  }

  const cassette = validated.data;
  const { cassette: scrubbed, deltaRedacted } = scrubCassetteDetailed(cassette);
  const issues: string[] = [];
  const mismatchedFingerprints: VerifyCassetteFingerprintMismatch[] = [];

  if (!cassette.scrubbing.enabled) {
    issues.push(
      "Cassette scrubbing is disabled (scrubbing.enabled is false); run 'evalvcr scrub <path> --write'"
    );
  }

  if (deltaRedacted > 0) {
    issues.push(
      `Unscrubbed secret or PII detected (${deltaRedacted} new redaction(s)); run 'evalvcr scrub <path> --write'`
    );
  }

  let prevSeq = -1;
  for (let i = 0; i < cassette.interactions.length; i += 1) {
    const actual = cassette.interactions[i];
    const expected = scrubbed.interactions[i];
    if (actual && actual.seq <= prevSeq) {
      issues.push(
        `interactions[${i}].seq (${actual.seq}) must be strictly monotonic (previous seq=${prevSeq})`
      );
    }
    if (actual) {
      prevSeq = actual.seq;
    }
    if (actual && expected && actual.fingerprint !== expected.fingerprint) {
      mismatchedFingerprints.push({
        index: i,
        seq: actual.seq,
        recorded: actual.fingerprint,
        expected: expected.fingerprint,
      });
      issues.push(
        `interactions[${i}].fingerprint does not match canonical request envelope; run 'evalvcr scrub <path> --write'`
      );
    }
  }

  const rawIntegrity = isPlainObject(parsed) ? parsed.integrity : undefined;
  if (rawIntegrity !== undefined) {
    const intObj = isPlainObject(rawIntegrity) ? rawIntegrity : null;
    const alg = intObj?.algorithm;
    const digest = intObj?.digest;
    if (
      !intObj ||
      alg !== "sha256" ||
      typeof digest !== "string" ||
      !/^[0-9a-f]{64}$/.test(digest)
    ) {
      issues.push(
        'integrity must be an object with algorithm "sha256" and 64-char hex digest'
      );
    } else if (digest !== computeCassetteIntegrityDigest(cassette)) {
      issues.push(
        "Cassette integrity digest mismatch (cassette content may have been tampered)"
      );
    }
  }

  const fingerprintsValid = mismatchedFingerprints.length === 0;
  const scrubbedClean = deltaRedacted === 0 && cassette.scrubbing.enabled;
  const valid = fingerprintsValid && scrubbedClean && issues.length === 0;

  return {
    path: display,
    schemaVersion: cassette.schemaVersion,
    valid,
    schemaValid: true,
    fingerprintsValid,
    scrubbedClean,
    interactionCount: cassette.interactions.length,
    unscrubbedCount: deltaRedacted,
    mismatchedFingerprints,
    issues,
  };
}

function runScrubCheck(
  absPath: string,
  rootReal: string,
  maxFileBytes: number
): ScrubCheckResult {
  const display = displayRelativePath(rootReal, absPath);
  const isDirectoryTarget = existsSync(absPath) && statSync(absPath).isDirectory();
  const targets = collectScrubTargets(absPath, display, rootReal);
  const files: ScrubCheckFileResult[] = [];
  let dirtyFiles = 0;
  let issueCount = 0;

  for (const filePath of targets) {
    const rel = displayRelativePath(rootReal, filePath);
    let parsed: unknown;
    try {
      parsed = readLocalJsonFile(filePath, rel, maxFileBytes);
    } catch (err) {
      if (!isDirectoryTarget) {
        throw err;
      }
      const msg = err instanceof Error ? err.message : String(err);
      dirtyFiles += 1;
      issueCount += 1;
      files.push({
        file: rel,
        clean: false,
        changed: false,
        newRedactions: 0,
        totalRedactedCount: 0,
        rulesApplied: [],
        error: scrubText(msg),
      });
      continue;
    }
    const validated = validateCassetteV1(parsed);
    if (!validated.valid) {
      const msg = `Invalid Cassette v1 "${rel}": ${validated.errors.join("; ")}`;
      if (!isDirectoryTarget) {
        throw new McpToolExecutionError(msg);
      }
      dirtyFiles += 1;
      issueCount += 1;
      files.push({
        file: rel,
        clean: false,
        changed: false,
        newRedactions: 0,
        totalRedactedCount: 0,
        rulesApplied: [],
        error: scrubText(msg),
      });
      continue;
    }
    const original = `${JSON.stringify(validated.data, null, 2)}\n`;
    const { cassette: scrubbed, deltaRedacted } = scrubCassetteDetailed(
      validated.data
    );
    const serialized = `${JSON.stringify(scrubbed, null, 2)}\n`;
    const changed = serialized !== original || deltaRedacted > 0;
    const fileClean = !changed && deltaRedacted === 0;
    if (!fileClean) {
      dirtyFiles += 1;
      issueCount += deltaRedacted > 0 ? deltaRedacted : 1;
    }
    files.push({
      file: rel,
      clean: fileClean,
      changed,
      newRedactions: deltaRedacted,
      totalRedactedCount: scrubbed.scrubbing.redactedCount,
      rulesApplied: scrubbed.scrubbing.rulesApplied.map((r) => scrubText(r)),
    });
  }

  return {
    path: display,
    clean: dirtyFiles === 0 && issueCount === 0,
    checkedFiles: files.length,
    dirtyFiles,
    issueCount,
    files,
  };
}

function statusSeverityRank(status: ReportStatus): number {
  if (status === "passed") return 0;
  if (status === "failed") return 1;
  return 2;
}

function severityCount(report: ReportV1, sev: "error" | "warning" | "info"): number {
  const bySev = report.summary.findingsBySeverity;
  if (bySev && typeof bySev[sev] === "number" && Number.isFinite(bySev[sev])) {
    return bySev[sev];
  }
  return report.findings.filter((f) => f.severity === sev).length;
}

interface NormalizedCaseRecord {
  key: string;
  suite: string;
  caseName: string;
  passed: boolean;
  score: number;
}

function indexReportCases(report: ReportV1): Map<string, NormalizedCaseRecord> {
  const out = new Map<string, NormalizedCaseRecord>();
  const suites = Array.isArray(report.suites) ? report.suites : [];
  for (let sIdx = 0; sIdx < suites.length; sIdx += 1) {
    const suite = suites[sIdx];
    if (!suite || typeof suite !== "object") continue;
    const suiteId =
      typeof suite.id === "string" && suite.id.length > 0
        ? suite.id
        : typeof suite.name === "string" && suite.name.length > 0
          ? suite.name
          : `suite-${sIdx}`;
    const suiteDisplay = scrubText(
      typeof suite.name === "string" && suite.name.length > 0 ? suite.name : suiteId
    );
    const cases = Array.isArray(suite.cases) ? suite.cases : [];
    for (let cIdx = 0; cIdx < cases.length; cIdx += 1) {
      const tc = cases[cIdx];
      if (!tc || typeof tc !== "object") continue;
      const caseId =
        typeof tc.id === "string" && tc.id.length > 0
          ? tc.id
          : typeof tc.name === "string" && tc.name.length > 0
            ? tc.name
            : `case-${cIdx}`;
      const caseDisplay = scrubText(
        typeof tc.name === "string" && tc.name.length > 0 ? tc.name : caseId
      );
      const baseKey = `${suiteId}\0${caseId}`;
      let uniqueKey = baseKey;
      let dup = 1;
      while (out.has(uniqueKey)) {
        uniqueKey = `${baseKey}#${dup}`;
        dup += 1;
      }
      out.set(uniqueKey, {
        key: uniqueKey,
        suite: suiteDisplay,
        caseName: caseDisplay,
        passed: Boolean(tc.passed),
        score:
          typeof tc.averageScore === "number" && Number.isFinite(tc.averageScore)
            ? tc.averageScore
            : 0,
      });
    }
  }
  return out;
}

function normalizeFinding(finding: SecurityFindingV1): ReportFindingDiffItem {
  const severity: "error" | "warning" | "info" =
    finding.severity === "error" ||
    finding.severity === "warning" ||
    finding.severity === "info"
      ? finding.severity
      : "info";
  return {
    ruleId: scrubText(String(finding.ruleId ?? "evalvcr/finding")),
    severity,
    message: scrubText(String(finding.message ?? "")),
    ...(typeof finding.file === "string" ? { file: scrubText(finding.file) } : {}),
    ...(typeof finding.suite === "string" ? { suite: scrubText(finding.suite) } : {}),
    ...(typeof finding.caseName === "string"
      ? { caseName: scrubText(finding.caseName) }
      : {}),
    ...(typeof finding.evidence === "string"
      ? { evidence: scrubText(finding.evidence) }
      : {}),
    remediation: scrubText(String(finding.remediation ?? "")),
  };
}

function findingIdentityKey(item: ReportFindingDiffItem): string {
  return [
    item.ruleId,
    item.severity,
    item.file ?? "",
    item.suite ?? "",
    item.caseName ?? "",
    item.message,
  ].join("\0");
}

function compareFindingItems(
  a: ReportFindingDiffItem,
  b: ReportFindingDiffItem
): number {
  return compareOrdinal(findingIdentityKey(a), findingIdentityKey(b));
}

function summarizeReportSide(report: ReportV1): ReportDiffSideSummary {
  return {
    runId: scrubText(report.runId),
    createdAt: scrubText(report.createdAt),
    mode: report.mode,
    status: report.status,
    averageScore: report.summary.averageScore,
    passRate: report.summary.passRate,
    casesTotal: report.summary.casesTotal,
    casesPassed: report.summary.casesPassed,
    casesFailed: report.summary.casesFailed,
    findingsCount: report.summary.findingsCount,
  };
}

export function diffReports(
  baseline: ReportV1,
  current: ReportV1,
  budgetOptions?: ReportDiffBudgetOptions
): ReportDiffV1 {
  let normalizedFindingGate: ReportDiffFindingGate | undefined;
  if (budgetOptions !== undefined) {
    if (budgetOptions.maxScoreDrop !== undefined) {
      if (
        typeof budgetOptions.maxScoreDrop !== "number" ||
        !Number.isFinite(budgetOptions.maxScoreDrop) ||
        budgetOptions.maxScoreDrop < 0 ||
        budgetOptions.maxScoreDrop > 1
      ) {
        throw new RangeError(
          `Invalid maxScoreDrop: expected finite number in 0..1, got ${String(budgetOptions.maxScoreDrop)}`
        );
      }
    }
    if (budgetOptions.maxCostIncreaseUsd !== undefined) {
      if (
        typeof budgetOptions.maxCostIncreaseUsd !== "number" ||
        !Number.isFinite(budgetOptions.maxCostIncreaseUsd) ||
        budgetOptions.maxCostIncreaseUsd < 0
      ) {
        throw new RangeError(
          `Invalid maxCostIncreaseUsd: expected finite number >= 0, got ${String(budgetOptions.maxCostIncreaseUsd)}`
        );
      }
    }
    if (budgetOptions.failOnNewFinding !== undefined) {
      const rawGate =
        typeof budgetOptions.failOnNewFinding === "string"
          ? budgetOptions.failOnNewFinding.toLowerCase()
          : "";
      if (
        rawGate !== "error" &&
        rawGate !== "warning" &&
        rawGate !== "info" &&
        rawGate !== "off"
      ) {
        throw new RangeError(
          `Invalid failOnNewFinding: expected error|warning|info|off, got ${String(budgetOptions.failOnNewFinding)}`
        );
      }
      normalizedFindingGate = rawGate;
    }
  }

  const baseCases = indexReportCases(baseline);
  const currCases = indexReportCases(current);

  const allCaseKeys = Array.from(
    new Set([...baseCases.keys(), ...currCases.keys()])
  ).sort(compareOrdinal);

  const regressions: ReportCaseDiffItem[] = [];
  const improvements: ReportCaseDiffItem[] = [];
  const addedCases: ReportCasePresenceItem[] = [];
  const removedCases: ReportCasePresenceItem[] = [];
  let unchangedCases = 0;

  for (const key of allCaseKeys) {
    const base = baseCases.get(key);
    const curr = currCases.get(key);

    if (base && !curr) {
      removedCases.push({
        suite: base.suite,
        caseName: base.caseName,
        passed: base.passed,
        score: base.score,
      });
      continue;
    }

    if (!base && curr) {
      addedCases.push({
        suite: curr.suite,
        caseName: curr.caseName,
        passed: curr.passed,
        score: curr.score,
      });
      continue;
    }

    if (base && curr) {
      const scoreDelta = roundDelta(curr.score - base.score);
      const statusChanged = base.passed !== curr.passed;
      const item: ReportCaseDiffItem = {
        suite: curr.suite,
        caseName: curr.caseName,
        baselinePassed: base.passed,
        currentPassed: curr.passed,
        baselineScore: base.score,
        currentScore: curr.score,
        scoreDelta,
        statusChanged,
      };
      if ((base.passed && !curr.passed) || scoreDelta < 0) {
        regressions.push(item);
      } else if ((!base.passed && curr.passed) || scoreDelta > 0) {
        improvements.push(item);
      } else {
        unchangedCases += 1;
      }
    }
  }

  const baseFindings = (Array.isArray(baseline.findings) ? baseline.findings : []).map(
    normalizeFinding
  );
  const currFindings = (Array.isArray(current.findings) ? current.findings : []).map(
    normalizeFinding
  );

  const baseFindingCounts = new Map<string, number>();
  for (const item of baseFindings) {
    const key = findingIdentityKey(item);
    baseFindingCounts.set(key, (baseFindingCounts.get(key) ?? 0) + 1);
  }
  const currFindingCounts = new Map<string, number>();
  for (const item of currFindings) {
    const key = findingIdentityKey(item);
    currFindingCounts.set(key, (currFindingCounts.get(key) ?? 0) + 1);
  }

  const newFindings: ReportFindingDiffItem[] = [];
  const remainingBase = new Map(baseFindingCounts);
  for (const item of currFindings) {
    const key = findingIdentityKey(item);
    const left = remainingBase.get(key) ?? 0;
    if (left > 0) {
      remainingBase.set(key, left - 1);
    } else {
      newFindings.push(item);
    }
  }

  const resolvedFindings: ReportFindingDiffItem[] = [];
  const remainingCurr = new Map(currFindingCounts);
  for (const item of baseFindings) {
    const key = findingIdentityKey(item);
    const left = remainingCurr.get(key) ?? 0;
    if (left > 0) {
      remainingCurr.set(key, left - 1);
    } else {
      resolvedFindings.push(item);
    }
  }

  newFindings.sort(compareFindingItems);
  resolvedFindings.sort(compareFindingItems);

  const averageScoreDelta = roundDelta(
    current.summary.averageScore - baseline.summary.averageScore
  );
  const passRateDelta = roundDelta(
    current.summary.passRate - baseline.summary.passRate
  );
  const casesPassedDelta =
    current.summary.casesPassed - baseline.summary.casesPassed;
  const casesFailedDelta =
    current.summary.casesFailed - baseline.summary.casesFailed;
  const findingsCountDelta =
    current.summary.findingsCount - baseline.summary.findingsCount;
  const findingsBySeverityDelta = {
    error: severityCount(current, "error") - severityCount(baseline, "error"),
    warning: severityCount(current, "warning") - severityCount(baseline, "warning"),
    info: severityCount(current, "info") - severityCount(baseline, "info"),
  };
  const totalDurationMsDelta = roundDelta(
    current.summary.totalDurationMs - baseline.summary.totalDurationMs
  );
  const totalTokensDelta =
    current.summary.totalTokens - baseline.summary.totalTokens;
  const totalCostUsdDelta = roundDelta(
    current.summary.totalCostUsd - baseline.summary.totalCostUsd
  );

  const hasBudget =
    budgetOptions !== undefined &&
    (budgetOptions.maxScoreDrop !== undefined ||
      budgetOptions.maxCostIncreaseUsd !== undefined ||
      budgetOptions.failOnNewFinding !== undefined);

  let hasRegression =
    statusSeverityRank(current.status) > statusSeverityRank(baseline.status) ||
    averageScoreDelta < 0 ||
    passRateDelta < 0 ||
    regressions.length > 0 ||
    findingsBySeverityDelta.error > 0 ||
    newFindings.some(
      (f) => f.severity === "error" || f.severity === "warning"
    );

  let budget: ReportDiffBudgetResult | undefined;
  if (hasBudget && budgetOptions) {
    const breaches: string[] = [];
    if (budgetOptions.maxScoreDrop !== undefined) {
      const scoreDrop = roundDelta(
        baseline.summary.averageScore - current.summary.averageScore
      );
      if (scoreDrop > budgetOptions.maxScoreDrop) {
        breaches.push(
          `Average score dropped by ${scoreDrop.toFixed(4)} (max allowed: ${budgetOptions.maxScoreDrop.toFixed(4)})`
        );
      }
      if (current.status === "error" && baseline.status !== "error") {
        breaches.push(`Run status degraded from ${baseline.status} to error`);
      }
    } else {
      if (statusSeverityRank(current.status) > statusSeverityRank(baseline.status)) {
        breaches.push(
          `Run status degraded from ${baseline.status} to ${current.status}`
        );
      }
      if (averageScoreDelta < 0) {
        breaches.push(
          `Average score regressed by ${Math.abs(averageScoreDelta).toFixed(4)}`
        );
      }
      if (passRateDelta < 0) {
        breaches.push(
          `Pass rate regressed by ${(Math.abs(passRateDelta) * 100).toFixed(1)}%`
        );
      }
      if (regressions.length > 0) {
        breaches.push(`${regressions.length} regressed case(s) detected`);
      }
    }

    if (budgetOptions.maxCostIncreaseUsd !== undefined) {
      if (totalCostUsdDelta > budgetOptions.maxCostIncreaseUsd) {
        breaches.push(
          `Total cost increased by $${totalCostUsdDelta.toFixed(4)} (max allowed: $${budgetOptions.maxCostIncreaseUsd.toFixed(4)})`
        );
      }
    }

    const findingGate: ReportDiffFindingGate =
      normalizedFindingGate ?? "warning";
    if (findingGate !== "off") {
      const matchingNew = newFindings.filter((f) => {
        if (findingGate === "error") return f.severity === "error";
        if (findingGate === "warning") {
          return f.severity === "error" || f.severity === "warning";
        }
        return true;
      });
      if (matchingNew.length > 0) {
        breaches.push(
          `${matchingNew.length} new finding(s) at severity >= ${findingGate}`
        );
      } else if (findingsBySeverityDelta.error > 0) {
        breaches.push(
          `Error finding count increased by ${findingsBySeverityDelta.error}`
        );
      }
    }

    budget = {
      passed: breaches.length === 0,
      breaches,
      ...(budgetOptions.maxScoreDrop !== undefined
        ? { maxScoreDrop: budgetOptions.maxScoreDrop }
        : {}),
      ...(budgetOptions.maxCostIncreaseUsd !== undefined
        ? { maxCostIncreaseUsd: budgetOptions.maxCostIncreaseUsd }
        : {}),
      ...(normalizedFindingGate !== undefined
        ? { failOnNewFinding: normalizedFindingGate }
        : {}),
    };
    hasRegression = !budget.passed;
  }

  return {
    schemaVersion: "evalvcr.report-diff.v1",
    hasRegression,
    ...(budget !== undefined ? { budget } : {}),
    baseline: summarizeReportSide(baseline),
    current: summarizeReportSide(current),
    deltas: {
      averageScore: averageScoreDelta,
      passRate: passRateDelta,
      casesPassed: casesPassedDelta,
      casesFailed: casesFailedDelta,
      findingsCount: findingsCountDelta,
      findingsBySeverity: findingsBySeverityDelta,
      totalDurationMs: totalDurationMsDelta,
      totalTokens: totalTokensDelta,
      totalCostUsd: totalCostUsdDelta,
    },
    counts: {
      regressedCases: regressions.length,
      improvedCases: improvements.length,
      unchangedCases,
      addedCases: addedCases.length,
      removedCases: removedCases.length,
      newFindings: newFindings.length,
      resolvedFindings: resolvedFindings.length,
    },
    regressions,
    improvements,
    addedCases,
    removedCases,
    newFindings,
    resolvedFindings,
  };
}

function diffReportFiles(
  baselineAbsPath: string,
  currentAbsPath: string,
  rootReal: string,
  maxFileBytes: number
): ReportDiffV1 {
  const baselineDisplay = displayRelativePath(rootReal, baselineAbsPath);
  const currentDisplay = displayRelativePath(rootReal, currentAbsPath);

  const baselineParsed = readLocalJsonFile(
    baselineAbsPath,
    baselineDisplay,
    maxFileBytes
  );
  const baselineChecked = validateReportV1(baselineParsed);
  if (!baselineChecked.valid) {
    throw new McpToolExecutionError(
      `Invalid baseline Report v1 "${baselineDisplay}": ${baselineChecked.errors.join("; ")}`
    );
  }

  const currentParsed = readLocalJsonFile(
    currentAbsPath,
    currentDisplay,
    maxFileBytes
  );
  const currentChecked = validateReportV1(currentParsed);
  if (!currentChecked.valid) {
    throw new McpToolExecutionError(
      `Invalid current Report v1 "${currentDisplay}": ${currentChecked.errors.join("; ")}`
    );
  }

  return diffReports(baselineChecked.data, currentChecked.data);
}

function formatToolSuccess(payload: Record<string, unknown>): McpToolCallResult {
  return {
    content: [
      {
        type: "text",
        text: JSON.stringify(payload, null, 2),
      },
    ],
    structuredContent: payload,
    isError: false,
  };
}

function formatToolError(message: string): McpToolCallResult {
  return {
    content: [
      {
        type: "text",
        text: scrubText(message),
      },
    ],
    isError: true,
  };
}

export function handleEvalvcrInspectCassette(
  args: Record<string, unknown>,
  rootReal: string,
  maxFileBytes: number
): McpToolCallResult {
  assertAllowedKeys(args, ["path"]);
  const absPath = validateAndResolvePath(args.path, "path", rootReal);
  const result = inspectCassetteFile(absPath, rootReal, maxFileBytes);
  return formatToolSuccess(result as unknown as Record<string, unknown>);
}

export function handleEvalvcrVerifyCassette(
  args: Record<string, unknown>,
  rootReal: string,
  maxFileBytes: number
): McpToolCallResult {
  assertAllowedKeys(args, ["path"]);
  const absPath = validateAndResolvePath(args.path, "path", rootReal);
  const result = verifyCassetteFile(absPath, rootReal, maxFileBytes);
  return formatToolSuccess(result as unknown as Record<string, unknown>);
}

export function handleEvalvcrScrubCheck(
  args: Record<string, unknown>,
  rootReal: string,
  maxFileBytes: number
): McpToolCallResult {
  assertAllowedKeys(args, ["path"]);
  const absPath = validateAndResolvePath(args.path, "path", rootReal);
  const result = runScrubCheck(absPath, rootReal, maxFileBytes);
  return formatToolSuccess(result as unknown as Record<string, unknown>);
}

export function handleEvalvcrDiffReports(
  args: Record<string, unknown>,
  rootReal: string,
  maxFileBytes: number
): McpToolCallResult {
  assertAllowedKeys(args, ["baselinePath", "currentPath"]);
  const baselineAbs = validateAndResolvePath(
    args.baselinePath,
    "baselinePath",
    rootReal
  );
  const currentAbs = validateAndResolvePath(
    args.currentPath,
    "currentPath",
    rootReal
  );
  const result = diffReportFiles(
    baselineAbs,
    currentAbs,
    rootReal,
    maxFileBytes
  );
  return formatToolSuccess(result as unknown as Record<string, unknown>);
}

export function createMcpServer(options: McpServerOptions = {}): McpServer {
  const rootReal = safeRealpath(resolve(options.rootDir ?? process.cwd()));
  const maxFileBytes = options.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;

  const handleMessage = async (
    raw: unknown
  ): Promise<McpJsonRpcResponse | null> => {
    if (!isPlainObject(raw)) {
      return makeRpcError(
        null,
        JSONRPC_INVALID_REQUEST,
        "Invalid Request: JSON-RPC message must be an object."
      );
    }

    const hasId =
      Object.prototype.hasOwnProperty.call(raw, "id") && raw.id !== undefined;
    if (hasId && !isValidRpcId(raw.id)) {
      return makeRpcError(
        null,
        JSONRPC_INVALID_REQUEST,
        "Invalid Request: id must be a string, finite number, or null."
      );
    }
    const id: McpJsonRpcId = hasId ? (raw.id as McpJsonRpcId) : null;

    if (
      raw.jsonrpc !== "2.0" ||
      typeof raw.method !== "string" ||
      raw.method.length === 0
    ) {
      return makeRpcError(
        id,
        JSONRPC_INVALID_REQUEST,
        "Invalid Request: expected jsonrpc '2.0' and non-empty string method."
      );
    }

    const method = raw.method;
    const params = raw.params;

    if (!hasId) {
      if (
        method === "notifications/initialized" ||
        method === "notifications/cancelled" ||
        method.startsWith("notifications/")
      ) {
        return null;
      }
      return null;
    }

    try {
      if (method === "initialize") {
        if (params !== undefined && !isPlainObject(params)) {
          throw new McpRpcError(
            JSONRPC_INVALID_PARAMS,
            "Invalid params for initialize: expected an object."
          );
        }
        const requestedVersion = params?.protocolVersion;
        if (
          requestedVersion !== undefined &&
          typeof requestedVersion !== "string"
        ) {
          throw new McpRpcError(
            JSONRPC_INVALID_PARAMS,
            'Invalid params for initialize: "protocolVersion" must be a string.'
          );
        }
        const negotiatedVersion =
          typeof requestedVersion === "string" &&
          SUPPORTED_MCP_PROTOCOL_VERSIONS.includes(requestedVersion)
            ? requestedVersion
            : MCP_PROTOCOL_VERSION;

        return makeRpcResult(id, {
          protocolVersion: negotiatedVersion,
          capabilities: {
            tools: {
              listChanged: false,
            },
          },
          serverInfo: {
            name: "evalvcr",
            title: "evalvcr",
            version: EVALVCR_VERSION,
          },
          instructions:
            "Read-only local MCP server for inspecting, verifying, and scrub-checking evalvcr Cassette v1 files and diffing Report v1 evaluation reports.",
        });
      }

      if (method === "notifications/initialized") {
        return makeRpcResult(id, {});
      }

      if (method === "ping") {
        return makeRpcResult(id, {});
      }

      if (method === "tools/list") {
        if (params !== undefined) {
          if (!isPlainObject(params)) {
            throw new McpRpcError(
              JSONRPC_INVALID_PARAMS,
              "Invalid params for tools/list: expected an object."
            );
          }
          if (
            params.cursor !== undefined &&
            typeof params.cursor !== "string"
          ) {
            throw new McpRpcError(
              JSONRPC_INVALID_PARAMS,
              'Invalid params for tools/list: "cursor" must be a string.'
            );
          }
        }
        return makeRpcResult(id, {
          tools: EVALVCR_MCP_TOOLS,
        });
      }

      if (method === "tools/call") {
        if (!isPlainObject(params)) {
          throw new McpRpcError(
            JSONRPC_INVALID_PARAMS,
            "Invalid params for tools/call: expected an object."
          );
        }
        const toolName = params.name;
        if (typeof toolName !== "string" || toolName.length === 0) {
          throw new McpRpcError(
            JSONRPC_INVALID_PARAMS,
            'Invalid params for tools/call: "name" must be a non-empty string.'
          );
        }
        if (
          toolName !== "evalvcr_inspect_cassette" &&
          toolName !== "evalvcr_verify_cassette" &&
          toolName !== "evalvcr_scrub_check" &&
          toolName !== "evalvcr_diff_reports"
        ) {
          throw new McpRpcError(
            JSONRPC_INVALID_PARAMS,
            `Unknown tool: ${toolName}`
          );
        }
        const rawArgs = params.arguments;
        if (rawArgs !== undefined && !isPlainObject(rawArgs)) {
          throw new McpRpcError(
            JSONRPC_INVALID_PARAMS,
            'Invalid params for tools/call: "arguments" must be an object.'
          );
        }
        const toolArgs = (rawArgs ?? {}) as Record<string, unknown>;
        try {
          let toolResult: McpToolCallResult;
          switch (toolName) {
            case "evalvcr_inspect_cassette":
              toolResult = handleEvalvcrInspectCassette(
                toolArgs,
                rootReal,
                maxFileBytes
              );
              break;
            case "evalvcr_verify_cassette":
              toolResult = handleEvalvcrVerifyCassette(
                toolArgs,
                rootReal,
                maxFileBytes
              );
              break;
            case "evalvcr_scrub_check":
              toolResult = handleEvalvcrScrubCheck(
                toolArgs,
                rootReal,
                maxFileBytes
              );
              break;
            case "evalvcr_diff_reports":
              toolResult = handleEvalvcrDiffReports(
                toolArgs,
                rootReal,
                maxFileBytes
              );
              break;
          }
          return makeRpcResult(id, toolResult);
        } catch (err) {
          if (err instanceof McpRpcError) {
            throw err;
          }
          if (err instanceof McpToolExecutionError) {
            return makeRpcResult(id, formatToolError(err.message));
          }
          const msg = err instanceof Error ? err.message : String(err);
          return makeRpcResult(id, formatToolError(msg));
        }
      }

      return makeRpcError(
        id,
        JSONRPC_METHOD_NOT_FOUND,
        `Method not found: ${method}`
      );
    } catch (err) {
      if (err instanceof McpRpcError) {
        return makeRpcError(id, err.code, err.message);
      }
      const msg = err instanceof Error ? err.message : String(err);
      return makeRpcError(id, JSONRPC_INTERNAL_ERROR, `Internal error: ${msg}`);
    }
  };

  const handleLine = async (line: string): Promise<string | null> => {
    const trimmed = line.trim();
    if (trimmed.length === 0) {
      return null;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed) as unknown;
    } catch {
      return JSON.stringify(
        makeRpcError(null, JSONRPC_PARSE_ERROR, "Parse error: invalid JSON.")
      );
    }
    const resp = await handleMessage(parsed);
    if (resp === null) {
      return null;
    }
    return JSON.stringify(resp);
  };

  return {
    rootDir: rootReal,
    getTools: () => EVALVCR_MCP_TOOLS,
    handleMessage,
    handleLine,
  };
}

export function startMcpStdioServer(
  options: McpStdioServerOptions = {}
): McpStdioServerHandle {
  const input: NodeJS.ReadableStream = options.input ?? process.stdin;
  const output: NodeJS.WritableStream = options.output ?? process.stdout;
  const maxMessageBytes = options.maxMessageBytes ?? DEFAULT_MAX_MESSAGE_BYTES;
  const server = createMcpServer(options);

  const decoder = new StringDecoder("utf8");
  let pending = "";
  let pendingBytes = 0;
  let discardingOversized = false;
  let finishing = false;
  let closed = false;
  let queue: Promise<void> = Promise.resolve();

  let resolveDone: (() => void) | null = null;
  const done = new Promise<void>((resolvePromise) => {
    resolveDone = resolvePromise;
  });

  const writeLine = (serialized: string): void => {
    if (closed) return;
    try {
      output.write(`${serialized}\n`);
    } catch {
      // Ignore write failures after downstream pipe disconnect.
    }
  };

  const QUEUE_HIGH_WATER = 64;
  const MAX_QUEUED_MESSAGES = 256;
  let queuedCount = 0;
  let pausedForBackpressure = false;

  const enqueueTask = (task: () => Promise<void> | void): void => {
    if (closed) return;
    if (queuedCount >= MAX_QUEUED_MESSAGES) {
      writeLine(
        JSON.stringify(
          makeRpcError(
            null,
            JSONRPC_INTERNAL_ERROR,
            "Server overloaded: maximum pending request queue exceeded."
          )
        )
      );
      return;
    }
    queuedCount += 1;
    if (
      !pausedForBackpressure &&
      queuedCount >= QUEUE_HIGH_WATER &&
      typeof input.pause === "function"
    ) {
      pausedForBackpressure = true;
      input.pause();
    }
    queue = queue.then(async () => {
      try {
        if (closed) return;
        await task();
      } finally {
        queuedCount = Math.max(0, queuedCount - 1);
        if (
          pausedForBackpressure &&
          !closed &&
          !finishing &&
          queuedCount < QUEUE_HIGH_WATER / 2 &&
          typeof input.resume === "function"
        ) {
          pausedForBackpressure = false;
          input.resume();
        }
      }
    });
  };

  const enqueueLine = (line: string): void => {
    enqueueTask(async () => {
      const serialized = await server.handleLine(line);
      if (serialized !== null) {
        writeLine(serialized);
      }
    });
  };

  const enqueueOversizedError = (): void => {
    enqueueTask(() => {
      const errResp = makeRpcError(
        null,
        JSONRPC_INVALID_REQUEST,
        `Invalid Request: message exceeds maximum size of ${maxMessageBytes} bytes.`
      );
      writeLine(JSON.stringify(errResp));
    });
  };

  const processDecodedText = (text: string): void => {
    let start = 0;
    for (let i = 0; i < text.length; i += 1) {
      if (text.charCodeAt(i) !== 10) {
        continue;
      }
      const segment = text.slice(start, i);
      start = i + 1;

      if (discardingOversized) {
        discardingOversized = false;
        pending = "";
        pendingBytes = 0;
        enqueueOversizedError();
        continue;
      }

      const segmentBytes = Buffer.byteLength(segment, "utf8");
      if (pendingBytes + segmentBytes > maxMessageBytes) {
        pending = "";
        pendingBytes = 0;
        enqueueOversizedError();
        continue;
      }

      const fullLine = pending.length > 0 ? pending + segment : segment;
      pending = "";
      pendingBytes = 0;
      enqueueLine(fullLine);
    }

    if (start < text.length) {
      const tail = text.slice(start);
      if (!discardingOversized) {
        const tailBytes = Buffer.byteLength(tail, "utf8");
        if (pendingBytes + tailBytes > maxMessageBytes) {
          discardingOversized = true;
          pending = "";
          pendingBytes = 0;
        } else {
          pending += tail;
          pendingBytes += tailBytes;
        }
      }
    }
  };

  const cleanupListeners = (): void => {
    input.off("data", onData);
    input.off("end", onEnd);
    input.off("close", onClose);
    input.off("error", onError);
  };

  const finish = (): void => {
    if (finishing || closed) return;
    finishing = true;
    cleanupListeners();
    const trailing = decoder.end();
    if (trailing.length > 0) {
      processDecodedText(trailing);
    }
    if (discardingOversized) {
      discardingOversized = false;
      enqueueOversizedError();
    } else if (pending.trim().length > 0) {
      const remainder = pending;
      pending = "";
      pendingBytes = 0;
      enqueueLine(remainder);
    }
    void queue.finally(() => {
      closed = true;
      resolveDone?.();
    });
  };

  const onData = (chunk: Buffer | string): void => {
    if (closed) return;
    const text =
      typeof chunk === "string" ? chunk : decoder.write(chunk);
    if (text.length > 0) {
      processDecodedText(text);
    }
  };

  const onEnd = (): void => {
    finish();
  };

  const onClose = (): void => {
    finish();
  };

  const onError = (): void => {
    finish();
  };

  input.on("data", onData);
  input.on("end", onEnd);
  input.on("close", onClose);
  input.on("error", onError);
  input.resume();

  const close = (): void => {
    if (closed) return;
    closed = true;
    cleanupListeners();
    if (typeof input.pause === "function") {
      input.pause();
    }
    resolveDone?.();
  };

  return { done, close };
}
