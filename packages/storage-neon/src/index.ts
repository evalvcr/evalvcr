// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/storage-neon/src/index.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | barrel exports for @evalvcr/storage-neon

export { NEON_RUNS_TABLE, NEON_SCHEMA_SQL } from "./schema.js";
export {
  normalizeBranchName,
  resolveBranchContext,
  type BranchContext,
  type BranchContextOptions,
} from "./branch.js";
export {
  NeonStorageAdapter,
  createHttpSqlExecutor,
  type NeonHttpExecutorOptions,
  type NeonStorageAdapterOptions,
  type SqlExecutor,
  type SqlQueryResult,
} from "./adapter.js";
