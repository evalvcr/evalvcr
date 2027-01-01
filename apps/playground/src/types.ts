// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/src/types.ts
// language: TypeScript | runtime: Browser SPA (ES2022) | evalvcr Cassette v1 & Report v1 contracts

export type VCRMode = "record" | "replay" | "auto" | "strict";

export type InteractionKind =
  | "llm.chat"
  | "llm.responses"
  | "mcp.stdio"
  | "mcp.http"
  | "http.fetch"
  | "agent.turn";

export type SDKAdapterName =
  | "vercel-ai"
  | "anthropic"
  | "claude-agent"
  | "openai"
  | "google-genai"
  | "custom";

export interface CassetteRuntimeInfo {
  language: "typescript" | "python";
  sdkVersion: string;
  nodeVersion?: string;
  pythonVersion?: string;
}

export interface CassetteScrubbingInfo {
  enabled: boolean;
  redactedCount: number;
  rulesApplied: string[];
}

export interface CassetteMCPToolDef {
  name: string;
  description?: string;
  inputSchema?: unknown;
}

export interface CassetteMCPRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: unknown;
  transport: "stdio" | "streamable-http";
}

export interface CassetteSDKRequest {
  adapter: SDKAdapterName;
  model?: string;
  operation?: string;
  tools?: CassetteMCPToolDef[];
}

export interface CassetteInteractionRequestV1 {
  method?: string;
  target: string;
  headers?: Record<string, string>;
  body?: unknown;
  mcp?: CassetteMCPRequest;
  sdk?: CassetteSDKRequest;
}

export interface CassetteMCPResponse {
  jsonrpc: "2.0";
  id?: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

export interface CassetteToolCall {
  id?: string;
  name: string;
  args: unknown;
}

export interface CassetteSDKResponse {
  text?: string;
  toolCalls?: CassetteToolCall[];
  finishReason?: string;
  chunks?: unknown[];
}

export interface CassetteInteractionResponseV1 {
  status?: number;
  headers?: Record<string, string>;
  body?: unknown;
  mcp?: CassetteMCPResponse;
  sdk?: CassetteSDKResponse;
  error?: {
    name: string;
    message: string;
    code?: string;
  };
}

export interface CassetteInteractionUsageV1 {
  inputTokens?: number;
  outputTokens?: number;
  totalTokens?: number;
  costUsd?: number;
}

export interface CassetteInteractionV1 {
  seq: number;
  kind: InteractionKind;
  provider: string;
  fingerprint: string;
  timestamp: string;
  durationMs: number;
  request: CassetteInteractionRequestV1;
  response: CassetteInteractionResponseV1;
  usage?: CassetteInteractionUsageV1;
  scrubbedFields?: string[];
}

export interface CassetteV1 {
  schemaVersion: "evalvcr.cassette.v1";
  id: string;
  name: string;
  createdAt: string;
  updatedAt: string;
  runtime: CassetteRuntimeInfo;
  scrubbing: CassetteScrubbingInfo;
  matching?: {
    semanticHeaderAllowlist?: string[];
  };
  metadata?: Record<string, unknown>;
  interactions: CassetteInteractionV1[];
}

export type ReportStatus = "passed" | "failed" | "error";
export type FindingSeverity = "error" | "warning" | "info";

export interface SecurityFindingV1 {
  ruleId: string;
  severity: FindingSeverity;
  message: string;
  file?: string;
  suite?: string;
  caseName?: string;
  evidence?: string;
  remediation: string;
}

export interface ScorerResultV1 {
  name: string;
  score: number;
  passed?: boolean;
  metadata?: Record<string, unknown>;
  findings?: SecurityFindingV1[];
}

export interface TraceSpanV1 {
  spanId: string;
  parentSpanId?: string;
  name: string;
  kind: "llm" | "tool" | "mcp" | "eval" | "custom";
  startMs: number;
  durationMs: number;
  status: "ok" | "error";
  attributes?: Record<string, unknown>;
}

export interface ReportTrialV1 {
  trialIndex: number;
  score: number;
  passed: boolean;
  durationMs: number;
  output: unknown;
  error?: string;
  scores: ScorerResultV1[];
  traces: TraceSpanV1[];
  usage?: {
    inputTokens: number;
    outputTokens: number;
    totalTokens: number;
    costUsd: number;
  };
  drift?: {
    cassette?: string;
    seq?: number;
    firstDiffPath?: string;
  };
}

export interface ReportCaseV1 {
  id: string;
  name: string;
  input: unknown;
  expected?: unknown;
  output?: unknown;
  averageScore: number;
  passed: boolean;
  durationMs: number;
  cassettePath?: string;
  columns?: Array<{ label: string; value: unknown }>;
  trials: ReportTrialV1[];
}

export interface ReportSuiteV1 {
  id: string;
  name: string;
  file: string;
  threshold: number;
  averageScore: number;
  passed: boolean;
  durationMs: number;
  cases: ReportCaseV1[];
}

export interface ReportV1 {
  schemaVersion: "evalvcr.report.v1";
  runId: string;
  createdAt: string;
  durationMs: number;
  mode: VCRMode;
  runtime: {
    language: "typescript" | "python";
    version: string;
    gitSha?: string;
    branch?: string;
  };
  threshold: number;
  status: ReportStatus;
  exitCode: 0 | 1 | 2;
  summary: {
    suitesTotal: number;
    suitesPassed: number;
    casesTotal: number;
    casesPassed: number;
    casesFailed: number;
    trialsTotal: number;
    averageScore: number;
    passRate: number;
    totalDurationMs: number;
    totalTokens: number;
    totalCostUsd: number;
    findingsCount: number;
    findingsBySeverity: {
      error: number;
      warning: number;
      info: number;
    };
  };
  suites: ReportSuiteV1[];
  findings: SecurityFindingV1[];
}

export interface DriftDiffItem {
  path: string;
  expected: unknown;
  actual: unknown;
}

export interface InteractionDriftEntry {
  seq: number;
  status: "match" | "drifted" | "missing" | "extra";
  expectedFingerprint?: string;
  actualFingerprint?: string;
  expectedKind?: string;
  actualKind?: string;
  expectedTarget?: string;
  actualTarget?: string;
  diffs: DriftDiffItem[];
}

export interface CassetteDriftReport {
  hasDrift: boolean;
  matchedCount: number;
  driftedCount: number;
  missingCount: number;
  extraCount: number;
  entries: InteractionDriftEntry[];
}

export interface EvalVcrDiffV1 {
  schemaVersion: "evalvcr.diff.v1";
  hasDrift: boolean;
  ignoreResponse: boolean;
  baseline: {
    name: string;
    language: string;
    sdkVersion: string;
    interactions: number;
  };
  actual: {
    name: string;
    language: string;
    sdkVersion: string;
    interactions: number;
  };
  summary: {
    baselineInteractions: number;
    actualInteractions: number;
    matchedCount: number;
    driftedCount: number;
    missingCount: number;
    extraCount: number;
    totalDiffs: number;
  };
  entries: InteractionDriftEntry[];
}

export interface DriftPairPayload {
  schemaVersion: "evalvcr.drift-pair.v1";
  name: string;
  expected: CassetteV1;
  actual: CassetteV1;
}

export interface VerifyFileResult {
  file: string;
  kind: "cassette" | "report" | "unknown";
  ok: boolean;
  interactions?: number;
  issues: string[];
}

export interface VerifySummaryV1 {
  schemaVersion: "evalvcr.verify.v1";
  ok: boolean;
  checked: number;
  passed: number;
  failed: number;
  files: VerifyFileResult[];
}

export interface DoctorFindingV1 {
  ruleId: string;
  severity: FindingSeverity;
  file: string;
  interactionSeq?: number;
  path?: string;
  message: string;
  remediation: string;
  suggestedNormalizer?: string;
}

export interface DoctorSummaryV1 {
  schemaVersion: "evalvcr.doctor.v1";
  ok: boolean;
  checked: number;
  counts: {
    error: number;
    warning: number;
    info: number;
  };
  findings: DoctorFindingV1[];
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
  severity: FindingSeverity;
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
  maxLatencyIncreasePct?: number;
  maxTokenIncreasePct?: number;
  maxCostIncreaseUsd?: number;
  failOnNewFinding?: ReportDiffFindingGate;
}

export interface ReportDiffBudgetResult extends ReportDiffBudgetOptions {
  passed: boolean;
  breaches: string[];
}

export interface ReportBudgetCheck {
  metric:
    | "scoreDrop"
    | "latencyIncreasePct"
    | "tokenIncreasePct"
    | "costIncreaseUsd"
    | "newFindings";
  passed: boolean;
  baseline: number;
  current: number;
  delta: number;
  pctChange?: number | null;
  limit: number | ReportDiffFindingGate;
  message: string;
}

export interface ReportDiffV1 {
  schemaVersion: "evalvcr.report-diff.v1";
  hasRegression: boolean;
  budget?: ReportDiffBudgetResult;
  budgetPassed?: boolean;
  budgetChecks?: ReportBudgetCheck[];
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

export interface ReportDiffPairPayload {
  schemaVersion: "evalvcr.report-diff-pair.v1";
  name: string;
  baseline: ReportV1;
  current: ReportV1;
  budget?: ReportDiffBudgetOptions;
}

export type LoadedArtifact =
  | { kind: "report"; report: ReportV1; label: string }
  | { kind: "cassette"; cassette: CassetteV1; label: string }
  | {
      kind: "drift-pair";
      name: string;
      expected: CassetteV1;
      actual: CassetteV1;
      label: string;
    }
  | { kind: "diff"; diff: EvalVcrDiffV1; label: string }
  | { kind: "doctor"; doctor: DoctorSummaryV1; label: string }
  | { kind: "verify"; verify: VerifySummaryV1; label: string }
  | {
      kind: "report-diff";
      reportDiff: ReportDiffV1;
      baseline?: ReportV1;
      current?: ReportV1;
      label: string;
    };

export interface TimelineEntry {
  id: string;
  label: string;
  sublabel: string;
  kind: "llm" | "tool" | "mcp" | "eval" | "custom" | "http";
  depth: number;
  startMs: number;
  durationMs: number;
  status: "ok" | "error";
  tokens?: number;
  costUsd?: number;
  scrubbedCount?: number;
  detail: unknown;
}
