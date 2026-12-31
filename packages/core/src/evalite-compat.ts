// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/evalite-compat.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | drop-in evalite compatibility layer

import {
  clearRegisteredSuites,
  defineEval,
  type DefineEvalFn,
  getRegisteredSuites,
  reportTrace,
} from "./runner.js";
import { createScorer, requireScorer } from "./scorer-utils.js";
import type {
  EvalCaseData,
  EvalColumnContext,
  EvalContext,
  EvalOptions,
  RegisteredEvalSuite,
  Scorer,
  ScorerInput,
  ScorerResultV1,
  VCRMode,
} from "./types.js";

export {
  createScorer,
  requireScorer,
  reportTrace,
  clearRegisteredSuites,
  getRegisteredSuites,
};

export namespace Evalite {
  export type DataItem<TInput = unknown, TExpected = unknown> = EvalCaseData<
    TInput,
    TExpected
  >;
  export type Task<TInput = unknown, TOutput = unknown> = (
    input: TInput,
    ctx: EvalContext
  ) => TOutput | Promise<TOutput>;
  export type RunnerScorer<
    TInput = unknown,
    TOutput = unknown,
    TExpected = unknown,
  > = Scorer<TInput, TOutput, TExpected>;
  export type ScoreContext<
    TInput = unknown,
    TOutput = unknown,
    TExpected = unknown,
  > = ScorerInput<TInput, TOutput, TExpected>;
  export type ColumnContext<
    TInput = unknown,
    TOutput = unknown,
    TExpected = unknown,
  > = EvalColumnContext<TInput, TOutput, TExpected>;
  export type ScoreResult = ScorerResultV1;
  export type Mode = VCRMode;
}

export interface EvaliteCompatOptions<
  TInput = unknown,
  TOutput = unknown,
  TExpected = unknown,
> extends EvalOptions<TInput, TOutput, TExpected> {}

export interface EvaliteFn {
  <TInput = unknown, TOutput = unknown, TExpected = unknown>(
    name: string,
    options: EvaliteCompatOptions<TInput, TOutput, TExpected>
  ): RegisteredEvalSuite;
  only: <TInput = unknown, TOutput = unknown, TExpected = unknown>(
    name: string,
    options: EvaliteCompatOptions<TInput, TOutput, TExpected>
  ) => RegisteredEvalSuite;
  skip: <TInput = unknown, TOutput = unknown, TExpected = unknown>(
    name: string,
    options: EvaliteCompatOptions<TInput, TOutput, TExpected>
  ) => RegisteredEvalSuite;
  each: DefineEvalFn["each"];
}

const evaliteImpl = (<TInput = unknown, TOutput = unknown, TExpected = unknown>(
  name: string,
  options: EvaliteCompatOptions<TInput, TOutput, TExpected>
): RegisteredEvalSuite => {
  return defineEval(name, options);
}) as EvaliteFn;

evaliteImpl.only = <TInput = unknown, TOutput = unknown, TExpected = unknown>(
  name: string,
  options: EvaliteCompatOptions<TInput, TOutput, TExpected>
): RegisteredEvalSuite => {
  return defineEval.only(name, options);
};

evaliteImpl.skip = <TInput = unknown, TOutput = unknown, TExpected = unknown>(
  name: string,
  options: EvaliteCompatOptions<TInput, TOutput, TExpected>
): RegisteredEvalSuite => {
  return defineEval.skip(name, options);
};

evaliteImpl.each = <TRow = unknown>(rows: readonly TRow[]) => {
  return defineEval.each(rows);
};

export const evalite: EvaliteFn = evaliteImpl;
