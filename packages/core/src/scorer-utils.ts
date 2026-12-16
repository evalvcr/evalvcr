// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/scorer-utils.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | scorer factory & score clamping

import { scrubText } from "./scrub.js";
import type {
  CreateScorerOptions,
  Scorer,
  ScorerInput,
  ScorerRawOutput,
  ScorerResultV1,
  SecurityFindingV1,
} from "./types.js";

export function clampScore(value: number): number {
  if (!Number.isFinite(value)) {
    return 0;
  }
  if (value <= 0) {
    return 0;
  }
  if (value >= 1) {
    return 1;
  }
  return Math.round(value * 10000) / 10000;
}

function sanitizeFindings(
  findings: SecurityFindingV1[] | undefined
): SecurityFindingV1[] | undefined {
  if (!findings || findings.length === 0) {
    return undefined;
  }
  return findings.map((f) => ({
    ...f,
    ...(f.evidence !== undefined ? { evidence: scrubText(f.evidence) } : {}),
  }));
}

export function normalizeScore(
  name: string,
  raw: ScorerRawOutput
): ScorerResultV1 {
  if (typeof raw === "number") {
    return {
      name,
      score: clampScore(raw),
    };
  }

  const score = clampScore(raw.score);
  const findings = sanitizeFindings(raw.findings);
  return {
    name,
    score,
    ...(raw.passed !== undefined ? { passed: raw.passed } : {}),
    ...(raw.metadata !== undefined ? { metadata: raw.metadata } : {}),
    ...(findings !== undefined ? { findings } : {}),
  };
}

export function createScorer<
  TInput = unknown,
  TOutput = unknown,
  TExpected = unknown,
>(
  options: CreateScorerOptions<TInput, TOutput, TExpected>
): Scorer<TInput, TOutput, TExpected>;
export function createScorer<
  TInput = unknown,
  TOutput = unknown,
  TExpected = unknown,
>(
  name: string,
  scorer: (
    ctx: ScorerInput<TInput, TOutput, TExpected>
  ) => ScorerRawOutput | Promise<ScorerRawOutput>,
  description?: string
): Scorer<TInput, TOutput, TExpected>;
export function createScorer<
  TInput = unknown,
  TOutput = unknown,
  TExpected = unknown,
>(
  nameOrOptions: string | CreateScorerOptions<TInput, TOutput, TExpected>,
  fnArg?: (
    ctx: ScorerInput<TInput, TOutput, TExpected>
  ) => ScorerRawOutput | Promise<ScorerRawOutput>,
  descriptionArg?: string
): Scorer<TInput, TOutput, TExpected> {
  const opts: CreateScorerOptions<TInput, TOutput, TExpected> =
    typeof nameOrOptions === "string"
      ? {
          name: nameOrOptions,
          description: descriptionArg,
          scorer: fnArg!,
        }
      : nameOrOptions;

  return {
    name: opts.name,
    ...(opts.description !== undefined ? { description: opts.description } : {}),
    async score(
      ctx: ScorerInput<TInput, TOutput, TExpected>
    ): Promise<ScorerResultV1> {
      const raw = await opts.scorer(ctx);
      return normalizeScore(opts.name, raw);
    },
  };
}
