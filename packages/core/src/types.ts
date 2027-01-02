// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/types.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | shared contracts for evalvcr

import type { FaultEvent, FaultRule } from "./faults.js";

export type VCRMode = "record" | "replay" | "auto" | "strict";
export type VCRProfile = "standard" | "strict";
export type VerifyIntegrityMode = "if-present" | "strict" | "off";
export type ConcurrentWritePolicy = "error" | "merge" | "overwrite";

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

export interface CassetteMatchingInfo {
  semanticHeaderAllowlist?: string[];
}

export interface CassetteIntegrityInfo {
  algorithm: "sha256";
  digest: string;
}

export interface CassetteV1 {
  schemaVersion: "evalvcr.cassette.v1";
  id: string;
  name: string;
  createdAt: string;
  updatedAt: string;
  runtime: CassetteRuntimeInfo;
  scrubbing: CassetteScrubbingInfo;
  matching?: CassetteMatchingInfo;
  integrity?: CassetteIntegrityInfo;
  metadata?: Record<string, unknown>;
  interactions: CassetteInteractionV1[];
}

export type ReportStatus = "passed" | "failed" | "error";
export type EvalProfile = "standard" | "strict";
export type EvaluationState = "EVALUATED" | "NOT_EVALUATED";
export type FindingSeverity = "error" | "warning" | "info";
export type FailOnLevel = "error" | "warning" | "off";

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
  required?: boolean;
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

export interface ReportTrialDriftV1 {
  cassette?: string;
  seq?: number;
  firstDiffPath?: string;
}

export interface ReportTrialV1 {
  trialIndex: number;
  score: number;
  passed: boolean;
  durationMs: number;
  output: unknown;
  error?: string;
  drift?: ReportTrialDriftV1;
  failedGates?: string[];
  evaluationState?: EvaluationState;
  scores: ScorerResultV1[];
  traces: TraceSpanV1[];
  usage?: {
    inputTokens: number;
    outputTokens: number;
    totalTokens: number;
    costUsd: number;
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
  evaluationState?: EvaluationState;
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
  evaluationState?: EvaluationState;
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
  profile?: EvalProfile;
  evaluationState?: EvaluationState;
  notEvaluatedReason?: string;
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

export interface ScorerInput<
  TInput = unknown,
  TOutput = unknown,
  TExpected = unknown,
> {
  input: TInput;
  output: TOutput;
  expected?: TExpected;
  traces?: TraceSpanV1[];
  usage?: CassetteInteractionUsageV1;
  durationMs?: number;
  metadata?: Record<string, unknown>;
  file?: string;
  suite?: string;
  caseName?: string;
}

export type ScorerRawOutput =
  | number
  | {
      score: number;
      passed?: boolean;
      required?: boolean;
      metadata?: Record<string, unknown>;
      findings?: SecurityFindingV1[];
    };

export interface Scorer<
  TInput = unknown,
  TOutput = unknown,
  TExpected = unknown,
> {
  name: string;
  description?: string;
  required?: boolean;
  score: (
    ctx: ScorerInput<TInput, TOutput, TExpected>
  ) => ScorerResultV1 | Promise<ScorerResultV1>;
}

export interface CreateScorerOptions<
  TInput = unknown,
  TOutput = unknown,
  TExpected = unknown,
> {
  name: string;
  description?: string;
  required?: boolean;
  scorer: (
    ctx: ScorerInput<TInput, TOutput, TExpected>
  ) => ScorerRawOutput | Promise<ScorerRawOutput>;
}

export interface DriftDiffItem {
  path: string;
  expected: unknown;
  actual: unknown;
}

export interface RequestNormalizerContext {
  kind: InteractionKind;
  provider: string;
}

export interface ValueNormalizerContext {
  propertyKey?: string | undefined;
  kind: InteractionKind;
  provider: string;
  path: string;
}

export type RequestNormalizer = (
  request: CassetteInteractionRequestV1,
  context: RequestNormalizerContext
) => CassetteInteractionRequestV1;

export type ValueNormalizer = (
  value: unknown,
  context: ValueNormalizerContext
) => unknown;

export interface VCRInteractionInput {
  kind: InteractionKind;
  provider: string;
  request: CassetteInteractionRequestV1;
  execute: () =>
    | Promise<{
        response: CassetteInteractionResponseV1;
        usage?: CassetteInteractionUsageV1;
      }>
    | {
        response: CassetteInteractionResponseV1;
        usage?: CassetteInteractionUsageV1;
      };
}

export interface ScrubCollisionEvent {
  seq: number;
  firstSeq: number;
  kind: InteractionKind;
  provider: string;
  target: string;
  fingerprint: string;
  scrubbedFields: string[];
}

export interface FallbackMatchEvent {
  seq: number;
  matchedIndex: number;
  kind: InteractionKind;
  provider: string;
  recordedProvider: string;
  target: string;
  fingerprint: string;
  recordedFingerprint: string;
  degraded: true;
  reason: "kind-and-target-fallback";
}

export interface VCRStreamRecordHandle {
  commit(result: {
    response: CassetteInteractionResponseV1;
    usage?: CassetteInteractionUsageV1;
  }): CassetteInteractionV1;
  abort(): void;
}

export interface VCRController {
  readonly name: string;
  readonly mode: VCRMode;
  readonly cassettePath: string;
  interact(input: VCRInteractionInput): Promise<CassetteInteractionV1>;
  withUnorderedGroup<T>(
    fn: () => Promise<T> | T,
    options?: { size?: number }
  ): Promise<T>;
  isRecordingMode?(): boolean;
  beginRecordInteraction?(
    input: Omit<VCRInteractionInput, "execute">
  ): VCRStreamRecordHandle;
  getProfile?(): VCRProfile;
  getFaultHistory?(): FaultEvent[];
  getScrubCollisions?(): ScrubCollisionEvent[];
  getFallbackMatches?(): FallbackMatchEvent[];
  verifyComplete(): void;
  save(): Promise<string>;
  close(): Promise<void>;
}

export interface EvalContext {
  vcr: VCRController;
  reportTrace: (
    span: Omit<TraceSpanV1, "spanId"> & { spanId?: string }
  ) => void;
  trialIndex: number;
  signal?: AbortSignal;
}

export interface EvalCaseData<TInput = unknown, TExpected = unknown> {
  input: TInput;
  expected?: TExpected;
  name?: string;
  only?: boolean;
  skip?: boolean;
  cassette?: string;
  metadata?: Record<string, unknown>;
}

export interface EvalColumnContext<
  TInput = unknown,
  TOutput = unknown,
  TExpected = unknown,
> {
  input: TInput;
  output: TOutput;
  expected?: TExpected;
  scores: ScorerResultV1[];
}

export interface EvalOptions<
  TInput = unknown,
  TOutput = unknown,
  TExpected = unknown,
> {
  data:
    | Array<EvalCaseData<TInput, TExpected>>
    | (() =>
        | Array<EvalCaseData<TInput, TExpected>>
        | Promise<Array<EvalCaseData<TInput, TExpected>>>);
  task: (input: TInput, ctx: EvalContext) => TOutput | Promise<TOutput>;
  scorers?: Array<Scorer<TInput, TOutput, TExpected>>;
  trialCount?: number;
  scoreThreshold?: number;
  requireAllScorers?: boolean;
  only?: boolean;
  skip?: boolean;
  cassette?: string;
  cassetteDir?: string;
  mode?: VCRMode;
  requestNormalizers?: RequestNormalizer[];
  faults?: readonly FaultRule[];
  faultSeed?: number;
  columns?: (
    ctx: EvalColumnContext<TInput, TOutput, TExpected>
  ) => Array<{ label: string; value: unknown }>;
  timeoutMs?: number;
}

export interface RegisteredEvalSuite {
  id: string;
  name: string;
  file?: string;
  options: EvalOptions<any, any, any>;
}

export interface RunSummaryRecord {
  runId: string;
  createdAt: string;
  status: ReportStatus;
  mode: VCRMode;
  averageScore: number;
  passRate: number;
  durationMs: number;
  casesTotal: number;
  casesPassed: number;
  findingsCount: number;
  branch?: string;
  gitSha?: string;
}

export interface EvalStorage {
  init(): Promise<void>;
  saveRun(report: ReportV1): Promise<void>;
  getRun(runId: string): Promise<ReportV1 | null>;
  listRuns(opts?: { limit?: number; branch?: string }): Promise<RunSummaryRecord[]>;
  close(): Promise<void>;
}
