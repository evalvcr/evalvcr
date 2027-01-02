// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/runner.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | eval suite registry, runner, traces & watch mode

import { AsyncLocalStorage } from "node:async_hooks";
import { randomUUID } from "node:crypto";
import { existsSync, readdirSync, statSync, watch, type FSWatcher } from "node:fs";
import { dirname, extname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  CassetteDriftError,
  CassetteMissError,
  sanitizeCassetteName,
  VCREngine,
} from "./cassette.js";
import {
  createSeededRng,
  getAppliedFaultMeta,
  getFaultEventFromError,
  validateFaultRules,
  type FaultEvent,
} from "./faults.js";
import { sanitizeReportForPersistence, scrubText } from "./scrub.js";
import { createLocalStorage } from "./storage/index.js";
import type {
  CassetteInteractionUsageV1,
  CassetteInteractionV1,
  EvalCaseData,
  EvalContext,
  EvalOptions,
  EvalProfile,
  EvaluationState,
  FailOnLevel,
  RegisteredEvalSuite,
  ReportCaseV1,
  ReportStatus,
  ReportSuiteV1,
  ReportTrialDriftV1,
  ReportTrialV1,
  ReportV1,
  ScorerResultV1,
  SecurityFindingV1,
  TraceSpanV1,
  VCRController,
  VCRInteractionInput,
  VCRMode,
} from "./types.js";

export class EvalVCRInputError extends Error {
  readonly exitCode = 2 as const;

  constructor(message: string) {
    super(message);
    this.name = "EvalVCRInputError";
  }
}

interface ActiveTraceContext {
  spans: TraceSpanV1[];
  startMs: number;
}

const REGISTRY_KEY = Symbol.for("evalvcr.registryState");

interface RegistryState {
  suites: RegisteredEvalSuite[];
  currentLoadingFile?: string;
  watchRunSeq: number;
  traceStorage: AsyncLocalStorage<ActiveTraceContext>;
}

const g = globalThis as Record<symbol, RegistryState | undefined>;
if (!g[REGISTRY_KEY]) {
  g[REGISTRY_KEY] = {
    suites: [],
    watchRunSeq: 0,
    traceStorage: new AsyncLocalStorage<ActiveTraceContext>(),
  };
}
const registryState = g[REGISTRY_KEY]!;
const traceStorage = registryState.traceStorage;
let resolveHookRegistered = false;

async function ensureResolveHook(): Promise<void> {
  if (resolveHookRegistered) {
    return;
  }
  resolveHookRegistered = true;
  try {
    const nodeMod = (await import("node:module")) as {
      register?: (specifier: string | URL, parentURL?: string | URL) => void;
    };
    if (typeof nodeMod.register !== "function") {
      return;
    }
    nodeMod.register(
      new URL("./resolve-hook.js", import.meta.url),
      import.meta.url
    );
  } catch {
    // Hook registration is best-effort; dynamic import still proceeds.
  }
}

function round4(n: number): number {
  if (!Number.isFinite(n)) {
    return 0;
  }
  return Math.round(n * 10000) / 10000;
}

export function clearRegisteredSuites(): void {
  registryState.suites.length = 0;
}

export function getRegisteredSuites(): RegisteredEvalSuite[] {
  return [...registryState.suites];
}

export function reportTrace(
  span: Omit<TraceSpanV1, "spanId"> & { spanId?: string }
): void {
  const ctx = traceStorage.getStore();
  if (!ctx) {
    return;
  }
  ctx.spans.push({
    ...span,
    spanId: span.spanId ?? randomUUID(),
  });
}

function registerSuite<TInput, TOutput, TExpected>(
  name: string,
  options: EvalOptions<TInput, TOutput, TExpected>
): RegisteredEvalSuite {
  if (options.faults !== undefined) {
    validateFaultRules(options.faults);
  }
  if (options.faultSeed !== undefined) {
    createSeededRng(options.faultSeed);
  }
  const suite: RegisteredEvalSuite = {
    id: sanitizeCassetteName(`${name}-${registryState.suites.length + 1}`),
    name,
    ...(registryState.currentLoadingFile !== undefined
      ? { file: registryState.currentLoadingFile }
      : {}),
    options: options as EvalOptions<unknown, unknown, unknown>,
  };
  registryState.suites.push(suite);
  return suite;
}

type UnwrapEachInput<TRow> = TRow extends { input: infer TIn } ? TIn : TRow;
type UnwrapEachExpected<TRow, TDefault> = TRow extends {
  expected?: infer TExp;
}
  ? Exclude<TExp, undefined>
  : TDefault;

function normalizeEachRows<TRow>(
  rows: readonly TRow[]
): Array<EvalCaseData<unknown, unknown>> {
  return rows.map((row, idx) => {
    if (
      typeof row === "object" &&
      row !== null &&
      "input" in row
    ) {
      const rec = row as EvalCaseData<unknown, unknown>;
      return {
        ...rec,
        ...(rec.name !== undefined ? { name: rec.name } : { name: `case-${idx + 1}` }),
      };
    }
    return {
      name: `case-${idx + 1}`,
      input: row,
    };
  });
}

export interface DefineEvalFn {
  <TInput = unknown, TOutput = unknown, TExpected = unknown>(
    name: string,
    options: EvalOptions<TInput, TOutput, TExpected>
  ): RegisteredEvalSuite;
  only: <TInput = unknown, TOutput = unknown, TExpected = unknown>(
    name: string,
    options: EvalOptions<TInput, TOutput, TExpected>
  ) => RegisteredEvalSuite;
  skip: <TInput = unknown, TOutput = unknown, TExpected = unknown>(
    name: string,
    options: EvalOptions<TInput, TOutput, TExpected>
  ) => RegisteredEvalSuite;
  each: <TRow = unknown>(
    rows: readonly TRow[]
  ) => <
    TOutput = unknown,
    TExpected = UnwrapEachExpected<TRow, unknown>,
  >(
    name: string,
    options: Omit<
      EvalOptions<UnwrapEachInput<TRow>, TOutput, TExpected>,
      "data"
    > & {
      data?: EvalOptions<UnwrapEachInput<TRow>, TOutput, TExpected>["data"];
    }
  ) => RegisteredEvalSuite;
}

const defineEvalImpl = (<TInput = unknown, TOutput = unknown, TExpected = unknown>(
  name: string,
  options: EvalOptions<TInput, TOutput, TExpected>
): RegisteredEvalSuite => {
  return registerSuite(name, options);
}) as DefineEvalFn;

defineEvalImpl.only = <TInput = unknown, TOutput = unknown, TExpected = unknown>(
  name: string,
  options: EvalOptions<TInput, TOutput, TExpected>
): RegisteredEvalSuite => {
  return registerSuite(name, { ...options, only: true });
};

defineEvalImpl.skip = <TInput = unknown, TOutput = unknown, TExpected = unknown>(
  name: string,
  options: EvalOptions<TInput, TOutput, TExpected>
): RegisteredEvalSuite => {
  return registerSuite(name, { ...options, skip: true });
};

defineEvalImpl.each = <TRow = unknown>(rows: readonly TRow[]) => {
  return <
    TOutput = unknown,
    TExpected = UnwrapEachExpected<TRow, unknown>,
  >(
    name: string,
    options: Omit<
      EvalOptions<UnwrapEachInput<TRow>, TOutput, TExpected>,
      "data"
    > & {
      data?: EvalOptions<UnwrapEachInput<TRow>, TOutput, TExpected>["data"];
    }
  ): RegisteredEvalSuite => {
    const fallbackData = normalizeEachRows(rows) as Array<
      EvalCaseData<UnwrapEachInput<TRow>, TExpected>
    >;
    return registerSuite(name, {
      ...options,
      data: options.data ?? fallbackData,
    } as EvalOptions<UnwrapEachInput<TRow>, TOutput, TExpected>);
  };
};

export const defineEval: DefineEvalFn = defineEvalImpl;

const EVAL_FILE_RE = /\.evals?\.(?:ts|mts|js|mjs)$/i;
const IGNORED_DIRS = new Set(["node_modules", "dist", ".git", ".evalvcr"]);

function discoverEvalFilesInDir(dirPath: string): string[] {
  const results: string[] = [];
  const entries = readdirSync(dirPath, { withFileTypes: true }).sort((a, b) =>
    a.name.localeCompare(b.name)
  );
  for (const entry of entries) {
    if (IGNORED_DIRS.has(entry.name)) {
      continue;
    }
    const full = join(dirPath, entry.name);
    if (entry.isDirectory()) {
      results.push(...discoverEvalFilesInDir(full));
    } else if (entry.isFile() && EVAL_FILE_RE.test(entry.name)) {
      results.push(full);
    }
  }
  return results;
}

export function resolveEvalFiles(paths: string[]): string[] {
  const files: string[] = [];
  for (const rawPath of paths) {
    const abs = resolve(rawPath);
    if (!existsSync(abs)) {
      throw new EvalVCRInputError(`Path not found: ${rawPath}`);
    }
    const st = statSync(abs);
    if (st.isDirectory()) {
      files.push(...discoverEvalFilesInDir(abs));
    } else if (st.isFile()) {
      files.push(abs);
    } else {
      throw new EvalVCRInputError(`Unsupported path type: ${rawPath}`);
    }
  }
  return Array.from(new Set(files));
}

async function importEvalFile(absPath: string, seq: number): Promise<void> {
  const ext = extname(absPath).toLowerCase();
  if (![".ts", ".mts", ".js", ".mjs"].includes(ext)) {
    throw new EvalVCRInputError(
      `Unsupported eval file extension "${ext}" for "${absPath}". Expected .ts, .mts, .js, or .mjs.`
    );
  }
  const url = `${pathToFileURL(absPath).href}?t=${seq}_${Date.now()}`;
  registryState.currentLoadingFile = absPath;
  await ensureResolveHook();
  try {
    await import(url);
  } catch (err) {
    const code =
      typeof err === "object" && err !== null && "code" in err
        ? String((err as { code?: unknown }).code)
        : "";
    if (
      (ext === ".ts" || ext === ".mts") &&
      (code === "ERR_UNKNOWN_FILE_EXTENSION" ||
        code === "ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX" ||
        (err instanceof Error &&
          err.message.includes("Unknown file extension")))
    ) {
      // Attempt tsx fallback on Node 20 if available
      try {
        const tsxName = "tsx/esm/api";
        const tsxMod = (await import(tsxName)) as {
          tsImport?: (specifier: string, parentUrl: string) => Promise<unknown>;
        };
        if (typeof tsxMod.tsImport === "function") {
          await tsxMod.tsImport(url, import.meta.url);
          return;
        }
      } catch {
        // Fall through to clean diagnostic
      }
      throw new EvalVCRInputError(
        `Cannot load TypeScript eval file "${absPath}" on Node ${process.version}. Use Node >= 22.6 (native type stripping), install "tsx", or run compiled .js/.mjs files.`
      );
    }
    throw err;
  } finally {
    registryState.currentLoadingFile = undefined;
  }
}

function spanKindForInteraction(kind: string): TraceSpanV1["kind"] {
  if (kind.startsWith("mcp.")) {
    return "mcp";
  }
  if (kind.startsWith("llm.")) {
    return "llm";
  }
  if (kind.startsWith("tool.")) {
    return "tool";
  }
  return "custom";
}

function definedAttributes(
  entries: Record<string, unknown>
): Record<string, unknown> | undefined {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(entries)) {
    if (value !== undefined) {
      out[key] = value;
    }
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function faultSpanAttributes(event: FaultEvent): Record<string, unknown> {
  return {
    "evalvcr.fault.injected": true,
    "evalvcr.fault.type": event.faultType,
    "evalvcr.fault.id": event.ruleId,
    "evalvcr.fault.attempt": event.attempt,
    "evalvcr.fault.consumedInteraction": event.consumedInteraction,
  };
}

function recordInteractionUsageAndTrace(
  interaction: CassetteInteractionV1,
  totals: {
    inputTokens: number;
    outputTokens: number;
    totalTokens: number;
    costUsd: number;
    hasUsage: boolean;
  },
  activeTrace: ActiveTraceContext | undefined,
  spanStart: number
): void {
  const faultMeta = getAppliedFaultMeta(interaction);
  const u: CassetteInteractionUsageV1 | undefined = interaction.usage;
  if (u) {
    totals.hasUsage = true;
    totals.inputTokens += u.inputTokens ?? 0;
    totals.outputTokens += u.outputTokens ?? 0;
    totals.totalTokens +=
      u.totalTokens ?? (u.inputTokens ?? 0) + (u.outputTokens ?? 0);
    totals.costUsd += u.costUsd ?? 0;
  }
  if (!activeTrace) {
    return;
  }
  const mcpParams =
    interaction.request.mcp?.params &&
    typeof interaction.request.mcp.params === "object" &&
    !Array.isArray(interaction.request.mcp.params)
      ? (interaction.request.mcp.params as Record<string, unknown>)
      : undefined;
  const isToolCall = interaction.request.mcp?.method === "tools/call";
  const attributes = definedAttributes({
    provider: interaction.provider,
    target: interaction.request.target,
    vcrSeq: interaction.seq,
    model: interaction.request.sdk?.model,
    finishReason: interaction.response.sdk?.finishReason,
    ...(isToolCall
      ? {
          toolName:
            typeof mcpParams?.name === "string" ? mcpParams.name : undefined,
          arguments: mcpParams?.arguments,
        }
      : {}),
    mcpMethod: interaction.request.mcp?.method,
    totalTokens: u?.totalTokens,
    costUsd: u?.costUsd,
    streamChunkCount: Array.isArray(interaction.response.sdk?.chunks)
      ? interaction.response.sdk.chunks.length
      : undefined,
    ...(faultMeta ? faultSpanAttributes(faultMeta.event) : {}),
  });
  const httpStatus = interaction.response.status;
  const spanStatus =
    faultMeta ||
    interaction.response.error ||
    interaction.response.mcp?.error ||
    (typeof httpStatus === "number" && httpStatus >= 400)
      ? "error"
      : "ok";
  activeTrace.spans.push({
    spanId: randomUUID(),
    name: `${interaction.kind} ${interaction.provider}`,
    kind: spanKindForInteraction(interaction.kind),
    startMs: Math.max(0, spanStart - activeTrace.startMs),
    durationMs: interaction.durationMs,
    status: spanStatus,
    ...(attributes ? { attributes } : {}),
  });
}

function wrapVcrWithUsage(
  vcr: VCREngine,
  totals: {
    inputTokens: number;
    outputTokens: number;
    totalTokens: number;
    costUsd: number;
    hasUsage: boolean;
  }
): VCRController {
  return {
    get name() {
      return vcr.name;
    },
    get mode() {
      return vcr.mode;
    },
    get cassettePath() {
      return vcr.cassettePath;
    },
    getProfile() {
      return vcr.getProfile();
    },
    isRecordingMode() {
      return vcr.isRecordingMode();
    },
    beginRecordInteraction(input: Omit<VCRInteractionInput, "execute">) {
      const spanStart = performance.now();
      const capturedTrace = traceStorage.getStore();
      const inner = vcr.beginRecordInteraction(input);
      return {
        commit(result) {
          const interaction = inner.commit(result);
          recordInteractionUsageAndTrace(
            interaction,
            totals,
            capturedTrace ?? traceStorage.getStore(),
            spanStart
          );
          return interaction;
        },
        abort() {
          inner.abort();
        },
      };
    },
    getFaultHistory() {
      return vcr.getFaultHistory();
    },
    getScrubCollisions() {
      return vcr.getScrubCollisions();
    },
    getFallbackMatches() {
      return vcr.getFallbackMatches();
    },
    withUnorderedGroup<T>(
      fn: () => Promise<T> | T,
      options?: { size?: number }
    ): Promise<T> {
      return vcr.withUnorderedGroup(fn, options);
    },
    async interact(input: VCRInteractionInput) {
      const spanStart = performance.now();
      let interaction;
      try {
        interaction = await vcr.interact(input);
      } catch (err) {
        const activeTrace = traceStorage.getStore();
        const faultEvent = getFaultEventFromError(err);
        if (activeTrace && faultEvent) {
          const attributes = definedAttributes({
            provider: faultEvent.provider,
            target: faultEvent.target,
            ...faultSpanAttributes(faultEvent),
          });
          activeTrace.spans.push({
            spanId: randomUUID(),
            name: `${faultEvent.kind} ${faultEvent.provider}`,
            kind: spanKindForInteraction(faultEvent.kind),
            startMs: Math.max(0, spanStart - activeTrace.startMs),
            durationMs: Math.max(0, round4(performance.now() - spanStart)),
            status: "error",
            ...(attributes ? { attributes } : {}),
          });
        }
        throw err;
      }
      recordInteractionUsageAndTrace(
        interaction,
        totals,
        traceStorage.getStore(),
        spanStart
      );
      return interaction;
    },
    verifyComplete() {
      vcr.verifyComplete();
    },
    save() {
      return vcr.save();
    },
    close() {
      return vcr.close();
    },
  };
}

function isFindingBreach(
  findings: SecurityFindingV1[],
  failOn: FailOnLevel
): boolean {
  if (failOn === "off") {
    return false;
  }
  if (failOn === "error") {
    return findings.some((f) => f.severity === "error");
  }
  return findings.some((f) => f.severity === "error" || f.severity === "warning");
}

export interface RunEvalsOptions {
  paths?: string[];
  suites?: RegisteredEvalSuite[];
  mode?: VCRMode;
  modeExplicit?: boolean;
  profile?: EvalProfile;
  threshold?: number;
  requireAllScorers?: boolean;
  allowEmpty?: boolean;
  failOn?: FailOnLevel;
  cassetteDir?: string;
  cassetteDirExplicit?: boolean;
  storageDir?: string;
  persist?: boolean;
  noPersist?: boolean;
  sanitizeReport?: boolean;
  filter?: string;
  signal?: AbortSignal;
}

export async function runEvals(
  options: RunEvalsOptions = {}
): Promise<ReportV1> {
  const mode: VCRMode = options.mode ?? "replay";
  const profile: EvalProfile = options.profile ?? "standard";
  if (profile !== "standard" && profile !== "strict") {
    throw new EvalVCRInputError(
      `Invalid eval profile "${String(profile)}". Expected standard|strict.`
    );
  }
  const strictProfile = profile === "strict";
  const allowEmpty = options.allowEmpty ?? !strictProfile;
  const emptyPolicyLabel = strictProfile
    ? "under strict profile"
    : "with allowEmpty=false";
  const emptyPolicyRemediationTail = strictProfile
    ? "or run with --profile standard."
    : "or set allowEmpty: true.";
  const defaultThreshold = options.threshold ?? 0.7;
  const failOn: FailOnLevel = options.failOn ?? "error";
  const cassetteDir = options.cassetteDir ?? ".evalvcr/cassettes";
  const filter = options.filter?.trim().toLowerCase() ?? "";
  const persist = options.noPersist === true ? false : options.persist;

  let suitesToRun: RegisteredEvalSuite[];
  if (options.suites) {
    suitesToRun = [...options.suites];
  } else if (options.paths && options.paths.length > 0) {
    const resolvedFiles = resolveEvalFiles(options.paths);
    if (resolvedFiles.length === 0) {
      throw new EvalVCRInputError(
        `No *.eval.{ts,mts,js,mjs} files found in: ${options.paths.join(", ")}`
      );
    }
    clearRegisteredSuites();
    registryState.watchRunSeq += 1;
    for (const file of resolvedFiles) {
      await importEvalFile(file, registryState.watchRunSeq);
    }
    suitesToRun = getRegisteredSuites();
  } else {
    const alreadyRegistered = getRegisteredSuites();
    if (alreadyRegistered.length > 0) {
      suitesToRun = alreadyRegistered;
    } else {
      const discovered = resolveEvalFiles(["."]);
      if (discovered.length === 0) {
        throw new EvalVCRInputError(
          "No *.eval.{ts,mts,js,mjs} files found in current directory."
        );
      }
      clearRegisteredSuites();
      registryState.watchRunSeq += 1;
      for (const file of discovered) {
        await importEvalFile(file, registryState.watchRunSeq);
      }
      suitesToRun = getRegisteredSuites();
    }
  }

  const runStart = performance.now();
  const nonSkippedSuites = suitesToRun.filter((s) => !s.options.skip);
  const hasOnlySuite = nonSkippedSuites.some((s) => s.options.only === true);
  const onlySuites = hasOnlySuite
    ? nonSkippedSuites.filter((s) => s.options.only === true)
    : nonSkippedSuites;
  const loadedCases = new Map<string, Array<EvalCaseData<unknown, unknown>>>();
  const selectedSuites: RegisteredEvalSuite[] = [];
  for (const suite of onlySuites) {
    const rawCases =
      typeof suite.options.data === "function"
        ? await suite.options.data()
        : suite.options.data;
    loadedCases.set(suite.id, rawCases);
    if (!filter) {
      selectedSuites.push(suite);
      continue;
    }
    if (
      suite.name.toLowerCase().includes(filter) ||
      rawCases.some((c) => (c.name ?? "").toLowerCase().includes(filter))
    ) {
      selectedSuites.push(suite);
    }
  }

  const reportSuites: ReportSuiteV1[] = [];
  const allFindings: SecurityFindingV1[] = [];
  let hasUnhandledException = false;
  let hasCassetteFailure = false;
  let hasNotEvaluatedFailure = false;
  let totalTokens = 0;
  let totalCostUsd = 0;
  let trialsTotal = 0;

  const preparedSuites: Array<{
    suite: RegisteredEvalSuite;
    suiteThreshold: number;
    suiteMode: VCRMode;
    suiteCassetteDir: string;
    trialCount: number;
    suiteFile: string;
    rawCasesLength: number;
    selectedCases: Array<{ tc: EvalCaseData<unknown, unknown>; rawIndex: number; caseName: string }>;
  }> = [];

  const seenCassettePaths = new Map<
    string,
    { suite: string; caseName: string; explicit: boolean; mode: VCRMode }
  >();

  for (const suite of selectedSuites) {
    const suiteThreshold =
      options.threshold ?? suite.options.scoreThreshold ?? defaultThreshold;
    const suiteMode = options.modeExplicit ? mode : (suite.options.mode ?? mode);
    const suiteCassetteDir = options.cassetteDirExplicit
      ? cassetteDir
      : (suite.options.cassetteDir ?? cassetteDir);
    const trialCount = Math.max(1, Math.floor(suite.options.trialCount ?? 1));
    const suiteFile = suite.file ?? "inline";
    const rawCases = loadedCases.get(suite.id) ?? [];

    const indexedCases = rawCases.map((tc, rawIndex) => ({ tc, rawIndex }));
    const nonSkippedCases = indexedCases.filter(({ tc }) => !tc.skip);
    const hasOnlyCase = nonSkippedCases.some(({ tc }) => tc.only === true);
    const onlyCases = hasOnlyCase
      ? nonSkippedCases.filter(({ tc }) => tc.only === true)
      : nonSkippedCases;
    const filteredCases = filter
      ? onlyCases.filter(
          ({ tc }) =>
            suite.name.toLowerCase().includes(filter) ||
            (tc.name ?? "").toLowerCase().includes(filter)
        )
      : onlyCases;

    const seenCaseNames = new Set<string>();
    const selectedCases = filteredCases.map(({ tc, rawIndex }) => {
      const caseName = tc.name ?? `case-${rawIndex + 1}`;
      if (seenCaseNames.has(caseName)) {
        throw new EvalVCRInputError(
          `Duplicate eval case name "${caseName}" in suite "${suite.name}". Case names must be unique to avoid cassette collisions.`
        );
      }
      seenCaseNames.add(caseName);

      const caseNamePart = sanitizeCassetteName(caseName);
      let cassetteBase =
        tc.cassette ??
        suite.options.cassette ??
        `${suite.name}--${caseName}`;
      if (!tc.cassette && !suite.options.cassette && rawCases.length > 1) {
        cassetteBase = `${suite.name}--${caseNamePart}`;
      } else if (!tc.cassette && suite.options.cassette && rawCases.length > 1) {
        cassetteBase = `${suite.options.cassette}--${caseNamePart}`;
      }
      const explicit = typeof tc.cassette === "string" && tc.cassette.length > 0;
      for (let trialIndex = 0; trialIndex < trialCount; trialIndex += 1) {
        const cassetteName =
          trialCount > 1
            ? `${cassetteBase}-trial-${trialIndex + 1}`
            : cassetteBase;
        const sanitized = sanitizeCassetteName(cassetteName);
        const resolvedPath = resolve(suiteCassetteDir, `${sanitized}.evalvcr.json`);
        const pathKey =
          process.platform === "win32" ? resolvedPath.toLowerCase() : resolvedPath;
        const prev = seenCassettePaths.get(pathKey);
        if (prev) {
          const allowSharedReadOnly =
            prev.explicit &&
            explicit &&
            prev.mode !== "record" &&
            prev.mode !== "auto" &&
            suiteMode !== "record" &&
            suiteMode !== "auto";
          if (!allowSharedReadOnly) {
            throw new EvalVCRInputError(
              `Colliding cassette path "${sanitized}.evalvcr.json" between "${prev.suite} / ${prev.caseName}" and "${suite.name} / ${caseName}". Use distinct case or cassette names.`
            );
          }
        } else {
          seenCassettePaths.set(pathKey, {
            suite: suite.name,
            caseName,
            explicit,
            mode: suiteMode,
          });
        }
      }
      return { tc, rawIndex, caseName };
    });

    preparedSuites.push({
      suite,
      suiteThreshold,
      suiteMode,
      suiteCassetteDir,
      trialCount,
      suiteFile,
      rawCasesLength: rawCases.length,
      selectedCases,
    });
  }

  for (const prepared of preparedSuites) {
    const {
      suite,
      suiteThreshold,
      suiteMode,
      suiteCassetteDir,
      trialCount,
      suiteFile,
      rawCasesLength,
      selectedCases,
    } = prepared;
    const suiteStart = performance.now();

    const reportCases: ReportCaseV1[] = [];

    for (let caseIdx = 0; caseIdx < selectedCases.length; caseIdx += 1) {
      const { tc, rawIndex, caseName } = selectedCases[caseIdx];
      const caseId = sanitizeCassetteName(`${suite.id}-${caseName}-${rawIndex + 1}`);
      const caseStart = performance.now();
      const trials: ReportTrialV1[] = [];
      let caseCassettePath: string | undefined;

      for (let trialIndex = 0; trialIndex < trialCount; trialIndex += 1) {
        trialsTotal += 1;
        const trialStart = performance.now();
        const caseNamePart = sanitizeCassetteName(caseName);
        let cassetteBase =
          tc.cassette ??
          suite.options.cassette ??
          `${suite.name}--${caseName}`;
        if (
          !tc.cassette &&
          !suite.options.cassette &&
          rawCasesLength > 1
        ) {
          cassetteBase = `${suite.name}--${caseNamePart}`;
        } else if (
          !tc.cassette &&
          suite.options.cassette &&
          rawCasesLength > 1
        ) {
          cassetteBase = `${suite.options.cassette}--${caseNamePart}`;
        }
        const cassetteName =
          trialCount > 1
            ? `${cassetteBase}-trial-${trialIndex + 1}`
            : cassetteBase;
        const vcr = new VCREngine({
          name: cassetteName,
          cassetteDir: suiteCassetteDir,
          mode: suiteMode,
          profile,
          ...(suite.options.requestNormalizers
            ? { requestNormalizers: suite.options.requestNormalizers }
            : {}),
          ...(suite.options.faults !== undefined
            ? { faults: suite.options.faults }
            : {}),
          ...(suite.options.faultSeed !== undefined
            ? { faultSeed: suite.options.faultSeed }
            : {}),
        });
        caseCassettePath = vcr.cassettePath;

        const usageTracker = {
          inputTokens: 0,
          outputTokens: 0,
          totalTokens: 0,
          costUsd: 0,
          hasUsage: false,
        };
        const wrappedVcr = wrapVcrWithUsage(vcr, usageTracker);
        const spans: TraceSpanV1[] = [];
        const activeTrace: ActiveTraceContext = {
          spans,
          startMs: performance.now(),
        };

        let output: unknown = undefined;
        let trialError: string | undefined;
        let trialDrift: ReportTrialDriftV1 | undefined;
        let isCassetteErr = false;
        const scorerResults: ScorerResultV1[] = [];

        try {
          const timeoutMs = suite.options.timeoutMs;
          const hasTimeout =
            typeof timeoutMs === "number" &&
            Number.isFinite(timeoutMs) &&
            timeoutMs > 0;
          output = await traceStorage.run(activeTrace, async () => {
            const abortController = new AbortController();
            const onAbort = () => abortController.abort(options.signal?.reason);
            if (options.signal) {
              if (options.signal.aborted) {
                abortController.abort(options.signal.reason);
              } else {
                options.signal.addEventListener("abort", onAbort, { once: true });
              }
            }
            let timer: ReturnType<typeof setTimeout> | undefined;
            const timeoutError = () =>
              new Error(`Eval trial timed out after ${timeoutMs}ms`);
            try {
              const taskPromise = Promise.resolve(
                suite.options.task(tc.input, {
                  vcr: wrappedVcr,
                  reportTrace: (span) => {
                    spans.push({
                      ...span,
                      spanId: span.spanId ?? randomUUID(),
                    });
                  },
                  trialIndex,
                  ...((hasTimeout || options.signal)
                    ? { signal: abortController.signal }
                    : {}),
                })
              );
              const result = hasTimeout
                ? await Promise.race([
                    taskPromise,
                    new Promise<never>((_resolve, reject) => {
                      timer = setTimeout(() => {
                        const err = timeoutError();
                        abortController.abort(err);
                        reject(err);
                      }, timeoutMs);
                    }),
                  ])
                : await taskPromise;
              await vcr.saveIfDirty();
              vcr.verifyComplete();
              return result;
            } finally {
              if (timer) {
                clearTimeout(timer);
              }
              options.signal?.removeEventListener("abort", onAbort);
              vcr.clearEphemeralState();
            }
          });
        } catch (err) {
          if (
            err instanceof CassetteMissError ||
            err instanceof CassetteDriftError
          ) {
            isCassetteErr = true;
            hasCassetteFailure = true;
            const drift: ReportTrialDriftV1 = {};
            const cleanCassette = scrubText(err.cassetteName);
            if (cleanCassette) {
              drift.cassette = cleanCassette;
            }
            if (
              err instanceof CassetteDriftError &&
              typeof err.seq === "number" &&
              Number.isSafeInteger(err.seq) &&
              err.seq >= 0
            ) {
              drift.seq = err.seq;
            }
            const rawFirstPath = err.diffs?.[0]?.path;
            if (typeof rawFirstPath === "string" && rawFirstPath.length > 0) {
              const cleanPath = scrubText(rawFirstPath);
              if (cleanPath) {
                drift.firstDiffPath = cleanPath;
              }
            }
            if (Object.keys(drift).length > 0) {
              trialDrift = drift;
            }
          } else {
            hasUnhandledException = true;
          }
          trialError = scrubText(err instanceof Error ? err.message : String(err));
        }

        const trialDurationMs = round4(
          Math.max(0, performance.now() - trialStart)
        );
        if (usageTracker.hasUsage) {
          totalTokens += usageTracker.totalTokens;
          totalCostUsd += usageTracker.costUsd;
        }

        let trialScore = 0;
        const effectiveRequireAll = Boolean(
          options.requireAllScorers || suite.options.requireAllScorers
        );
        const failedGates: string[] = [];
        let trialEvaluationState: EvaluationState | undefined;
        if (trialError === undefined) {
          const scorers = suite.options.scorers ?? [];
          if (scorers.length === 0) {
            trialEvaluationState = "NOT_EVALUATED";
            if (!allowEmpty) {
              trialScore = 0;
              hasNotEvaluatedFailure = true;
              allFindings.push({
                ruleId: "evalvcr/not-evaluated",
                severity: "error",
                message: `NOT_EVALUATED: trial ran with 0 scorers ${emptyPolicyLabel}.`,
                file: suiteFile,
                suite: suite.name,
                caseName,
                remediation:
                  `Attach at least one scorer to the suite ${emptyPolicyRemediationTail}`,
              });
            } else {
              trialScore = 1.0;
            }
          } else {
            try {
              for (const scorer of scorers) {
                const res = await scorer.score({
                  input: tc.input,
                  output,
                  ...(tc.expected !== undefined ? { expected: tc.expected } : {}),
                  traces: spans,
                  ...(usageTracker.hasUsage
                    ? {
                        usage: {
                          inputTokens: usageTracker.inputTokens,
                          outputTokens: usageTracker.outputTokens,
                          totalTokens: usageTracker.totalTokens,
                          costUsd: usageTracker.costUsd,
                        },
                      }
                    : {}),
                  durationMs: trialDurationMs,
                  ...(tc.metadata ? { metadata: tc.metadata } : {}),
                  file: suiteFile,
                  suite: suite.name,
                  caseName,
                });
                const enrichedFindings = res.findings?.map((f) => ({
                  ...f,
                  file: f.file ?? suiteFile,
                  suite: f.suite ?? suite.name,
                  caseName: f.caseName ?? caseName,
                  ...(f.evidence !== undefined
                    ? { evidence: scrubText(f.evidence) }
                    : {}),
                }));
                const validScore =
                  typeof res.score === "number" && Number.isFinite(res.score);
                const clampedScore = validScore
                  ? Math.min(1, Math.max(0, res.score))
                  : 0;
                const isRequired =
                  res.required === true ||
                  (res.required !== false && scorer.required === true);
                const isGate = isRequired || effectiveRequireAll;
                const normalizedPassed = !validScore
                  ? false
                  : res.passed !== undefined
                    ? Boolean(res.passed)
                    : undefined;
                const scorerPassed = !validScore
                  ? false
                  : normalizedPassed !== undefined
                    ? normalizedPassed
                    : clampedScore >= suiteThreshold;
                const normalizedRes: ScorerResultV1 = {
                  ...res,
                  score: clampedScore,
                  ...(normalizedPassed !== undefined
                    ? { passed: normalizedPassed }
                    : {}),
                  ...(isGate ? { required: true } : {}),
                  ...(enrichedFindings !== undefined
                    ? { findings: enrichedFindings }
                    : {}),
                };
                if (isGate && !scorerPassed) {
                  failedGates.push(normalizedRes.name);
                }
                scorerResults.push(normalizedRes);
                if (enrichedFindings) {
                  allFindings.push(...enrichedFindings);
                }
              }
              const sum = scorerResults.reduce((acc, s) => acc + s.score, 0);
              trialScore = round4(sum / scorerResults.length);
            } catch (err) {
              hasUnhandledException = true;
              trialError = scrubText(err instanceof Error ? err.message : String(err));
              trialScore = 0;
            }
          }
        } else if (isCassetteErr) {
          trialScore = 0;
        }

        const trialPassed =
          trialError === undefined &&
          !(trialEvaluationState === "NOT_EVALUATED" && !allowEmpty) &&
          failedGates.length === 0 &&
          trialScore >= suiteThreshold;

        trials.push({
          trialIndex,
          score: trialScore,
          passed: trialPassed,
          durationMs: trialDurationMs,
          output,
          ...(trialError !== undefined ? { error: trialError } : {}),
          ...(trialDrift !== undefined ? { drift: trialDrift } : {}),
          ...(failedGates.length > 0 ? { failedGates } : {}),
          ...(trialEvaluationState !== undefined
            ? { evaluationState: trialEvaluationState }
            : {}),
          scores: scorerResults,
          traces: spans,
          ...(usageTracker.hasUsage
            ? {
                usage: {
                  inputTokens: usageTracker.inputTokens,
                  outputTokens: usageTracker.outputTokens,
                  totalTokens: usageTracker.totalTokens,
                  costUsd: round4(usageTracker.costUsd),
                },
              }
            : {}),
        });
      }

      const caseDurationMs = round4(Math.max(0, performance.now() - caseStart));
      let caseEvaluationState: EvaluationState | undefined;
      let caseAverageScore: number;
      let casePassed: boolean;
      if (trials.length === 0) {
        caseAverageScore = allowEmpty ? 1.0 : 0;
        casePassed = allowEmpty;
        caseEvaluationState = "NOT_EVALUATED";
        if (!allowEmpty) {
          hasNotEvaluatedFailure = true;
        }
      } else {
        caseAverageScore = round4(
          trials.reduce((acc, t) => acc + t.score, 0) / trials.length
        );
        casePassed =
          trials.every((t) => t.passed) && caseAverageScore >= suiteThreshold;
        if (trials.every((t) => t.evaluationState === "NOT_EVALUATED")) {
          caseEvaluationState = "NOT_EVALUATED";
        }
      }
      const lastTrial = trials[trials.length - 1];

      let columns: Array<{ label: string; value: unknown }> | undefined;
      if (suite.options.columns && lastTrial) {
        try {
          columns = suite.options.columns({
            input: tc.input,
            output: lastTrial.output,
            ...(tc.expected !== undefined ? { expected: tc.expected } : {}),
            scores: lastTrial.scores,
          });
        } catch {
          columns = undefined;
        }
      }

      reportCases.push({
        id: caseId,
        name: caseName,
        input: tc.input,
        ...(tc.expected !== undefined ? { expected: tc.expected } : {}),
        ...(lastTrial !== undefined ? { output: lastTrial.output } : {}),
        averageScore: caseAverageScore,
        passed: casePassed,
        ...(caseEvaluationState !== undefined
          ? { evaluationState: caseEvaluationState }
          : {}),
        durationMs: caseDurationMs,
        ...(caseCassettePath !== undefined
          ? { cassettePath: caseCassettePath }
          : {}),
        ...(columns !== undefined ? { columns } : {}),
        trials,
      });
    }

    const suiteDurationMs = round4(Math.max(0, performance.now() - suiteStart));
    let suiteEvaluationState: EvaluationState | undefined;
    let suiteAverageScore: number;
    let suitePassed: boolean;
    if (reportCases.length === 0) {
      suiteEvaluationState = "NOT_EVALUATED";
      if (!allowEmpty) {
        suiteAverageScore = 0;
        suitePassed = false;
        hasNotEvaluatedFailure = true;
        allFindings.push({
          ruleId: "evalvcr/not-evaluated",
          severity: "error",
          message: `NOT_EVALUATED: suite "${suite.name}" ran 0 cases ${emptyPolicyLabel}.`,
          file: suiteFile,
          suite: suite.name,
          remediation:
            `Provide at least one non-skipped eval case ${emptyPolicyRemediationTail}`,
        });
      } else {
        suiteAverageScore = 1.0;
        suitePassed = true;
      }
    } else {
      suiteAverageScore = round4(
        reportCases.reduce((acc, c) => acc + c.averageScore, 0) /
          reportCases.length
      );
      suitePassed =
        reportCases.every((c) => c.passed) && suiteAverageScore >= suiteThreshold;
      if (reportCases.every((c) => c.evaluationState === "NOT_EVALUATED")) {
        suiteEvaluationState = "NOT_EVALUATED";
      }
    }

    reportSuites.push({
      id: suite.id,
      name: suite.name,
      file: suiteFile,
      threshold: suiteThreshold,
      averageScore: suiteAverageScore,
      passed: suitePassed,
      ...(suiteEvaluationState !== undefined
        ? { evaluationState: suiteEvaluationState }
        : {}),
      durationMs: suiteDurationMs,
      cases: reportCases,
    });
  }

  const durationMs = round4(Math.max(0, performance.now() - runStart));
  const suitesTotal = reportSuites.length;
  const suitesPassed = reportSuites.filter((s) => s.passed).length;
  const casesTotal = reportSuites.reduce((acc, s) => acc + s.cases.length, 0);
  const casesPassed = reportSuites.reduce(
    (acc, s) => acc + s.cases.filter((c) => c.passed).length,
    0
  );
  const casesFailed = casesTotal - casesPassed;

  let reportEvaluationState: EvaluationState | undefined;
  let notEvaluatedReason: string | undefined;
  let averageScore: number;
  let passRate: number;
  if (casesTotal === 0) {
    averageScore = allowEmpty ? 1.0 : 0;
    passRate = allowEmpty ? 1.0 : 0;
    reportEvaluationState = "NOT_EVALUATED";
    if (!allowEmpty) {
      hasNotEvaluatedFailure = true;
      notEvaluatedReason = `NOT_EVALUATED: 0 cases evaluated ${emptyPolicyLabel}`;
      if (!allFindings.some((f) => f.ruleId === "evalvcr/not-evaluated")) {
        allFindings.push({
          ruleId: "evalvcr/not-evaluated",
          severity: "error",
          message: `NOT_EVALUATED: run executed 0 suites/cases ${emptyPolicyLabel}.`,
          remediation:
            `Ensure at least one non-skipped eval suite with cases and scorers is discovered, ${emptyPolicyRemediationTail}`,
        });
      }
    }
  } else {
    averageScore = round4(
      reportSuites.reduce(
        (acc, s) => acc + s.cases.reduce((a, c) => a + c.averageScore, 0),
        0
      ) / casesTotal
    );
    passRate = round4(casesPassed / casesTotal);
    if (
      reportSuites.length > 0 &&
      reportSuites.every((s) => s.evaluationState === "NOT_EVALUATED")
    ) {
      reportEvaluationState = "NOT_EVALUATED";
      if (!allowEmpty) {
        notEvaluatedReason =
          `NOT_EVALUATED: all evaluated suites/trials lacked scorers ${emptyPolicyLabel}`;
      }
    } else if (hasNotEvaluatedFailure) {
      notEvaluatedReason =
        `NOT_EVALUATED: one or more suites/trials ran with 0 cases or 0 scorers ${emptyPolicyLabel}`;
    }
  }

  const findingsBySeverity = {
    error: allFindings.filter((f) => f.severity === "error").length,
    warning: allFindings.filter((f) => f.severity === "warning").length,
    info: allFindings.filter((f) => f.severity === "info").length,
  };

  const findingBreached = isFindingBreach(allFindings, failOn);

  let status: ReportStatus;
  let exitCode: 0 | 1 | 2;
  if (hasUnhandledException) {
    status = "error";
    exitCode = 1;
  } else if (
    hasCassetteFailure ||
    hasNotEvaluatedFailure ||
    casesFailed > 0 ||
    suitesPassed < suitesTotal ||
    findingBreached ||
    (filter.length > 0 && casesTotal === 0)
  ) {
    status = "failed";
    exitCode = 1;
  } else {
    status = "passed";
    exitCode = 0;
  }

  const report: ReportV1 = {
    schemaVersion: "evalvcr.report.v1",
    runId: randomUUID(),
    createdAt: new Date().toISOString(),
    durationMs,
    mode,
    runtime: {
      language: "typescript",
      version: process.version,
      ...(process.env.EVALVCR_BRANCH || process.env.GITHUB_HEAD_REF || process.env.GITHUB_REF_NAME
        ? {
            branch:
              process.env.EVALVCR_BRANCH ||
              process.env.GITHUB_HEAD_REF ||
              process.env.GITHUB_REF_NAME,
          }
        : {}),
      ...(process.env.GITHUB_SHA ? { gitSha: process.env.GITHUB_SHA } : {}),
    },
    threshold: defaultThreshold,
    ...(profile !== "standard" ? { profile } : {}),
    ...(reportEvaluationState !== undefined
      ? { evaluationState: reportEvaluationState }
      : {}),
    ...(notEvaluatedReason !== undefined ? { notEvaluatedReason } : {}),
    status,
    exitCode,
    summary: {
      suitesTotal,
      suitesPassed,
      casesTotal,
      casesPassed,
      casesFailed,
      trialsTotal,
      averageScore,
      passRate,
      totalDurationMs: durationMs,
      totalTokens,
      totalCostUsd: round4(totalCostUsd),
      findingsCount: allFindings.length,
      findingsBySeverity,
    },
    suites: reportSuites,
    findings: allFindings,
  };

  const sanitize = options.sanitizeReport !== false;
  const sanitizedReport =
    persist || sanitize ? sanitizeReportForPersistence(report) : report;
  if (persist) {
    const storage = await createLocalStorage(options.storageDir ?? ".evalvcr");
    try {
      await storage.saveRun(sanitizedReport);
    } finally {
      await storage.close();
    }
  }

  return sanitize ? sanitizedReport : report;
}

export interface WatchHandle {
  close: () => void;
  done: Promise<void>;
}

export function startEvalWatch(
  options: RunEvalsOptions & {
    debounceMs?: number;
    onReport: (report: ReportV1) => void | Promise<void>;
    onError?: (err: unknown) => void;
  }
): WatchHandle {
  const targetPaths = options.paths && options.paths.length > 0 ? options.paths : ["."];
  const watchTargets = Array.from(
    new Set(
      targetPaths.map((p) => {
        const abs = resolve(p);
        if (!existsSync(abs)) {
          throw new EvalVCRInputError(`Path not found: ${p}`);
        }
        return statSync(abs).isDirectory() ? abs : dirname(abs);
      })
    )
  );

  const debounceMs = options.debounceMs ?? 150;
  const watchers: FSWatcher[] = [];
  let timer: NodeJS.Timeout | null = null;
  let running = false;
  let pending = false;
  let closed = false;
  let resolveDone!: () => void;
  const done = new Promise<void>((r) => {
    resolveDone = r;
  });

  const triggerRun = async (): Promise<void> => {
    if (closed) {
      return;
    }
    if (running) {
      pending = true;
      return;
    }
    running = true;
    try {
      const report = await runEvals(options);
      await options.onReport(report);
    } catch (err) {
      options.onError?.(err);
    } finally {
      running = false;
      if (pending && !closed) {
        pending = false;
        void triggerRun();
      }
    }
  };

  const scheduleRun = (): void => {
    if (closed) {
      return;
    }
    if (timer) {
      clearTimeout(timer);
    }
    timer = setTimeout(() => {
      timer = null;
      void triggerRun();
    }, debounceMs);
  };

  const close = (): void => {
    if (closed) {
      return;
    }
    closed = true;
    if (timer) {
      clearTimeout(timer);
      timer = null;
    }
    for (const w of watchers) {
      try {
        w.close();
      } catch {
        // Ignore close errors
      }
    }
    process.off("SIGINT", onSig);
    process.off("SIGTERM", onSig);
    options.signal?.removeEventListener("abort", close);
    resolveDone();
  };

  const onSig = (): void => {
    close();
  };

  for (const dir of watchTargets) {
    try {
      const w = watch(dir, { recursive: true }, (_event, filename) => {
        if (!filename) {
          scheduleRun();
          return;
        }
        const normalized = String(filename).replace(/\\/g, "/");
        if (
          normalized.includes(".evalvcr/") ||
          normalized.includes("node_modules/") ||
          normalized.includes("dist/") ||
          normalized.includes(".git/") ||
          normalized.split("/").some((part) =>
            part === "cassettes" || part === "storage" || part === "output"
          )
        ) {
          return;
        }
        scheduleRun();
      });
      watchers.push(w);
    } catch {
      // Fallback non-recursive watch if platform rejects recursive option
      const w = watch(dir, () => scheduleRun());
      watchers.push(w);
    }
  }

  process.on("SIGINT", onSig);
  process.on("SIGTERM", onSig);
  if (options.signal) {
    if (options.signal.aborted) {
      close();
    } else {
      options.signal.addEventListener("abort", close, { once: true });
    }
  }

  // Initial run
  void triggerRun();

  return { close, done };
}
