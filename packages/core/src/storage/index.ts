// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/storage/index.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | storage factory with node:sqlite + JSON fallback

import type { EvalStorage } from "../types.js";
import { JsonFileStorage } from "./json-file.js";
import { SqliteStorage } from "./sqlite.js";

export { atomicWriteFile, withFileLock } from "../file-lock.js";
export { JsonFileStorage } from "./json-file.js";
export { SqliteStorage } from "./sqlite.js";

export async function createLocalStorage(dir = ".evalvcr"): Promise<EvalStorage> {
  try {
    const sqlite = new SqliteStorage(dir);
    await sqlite.init();
    return sqlite;
  } catch {
    const jsonStore = new JsonFileStorage(dir);
    await jsonStore.init();
    return jsonStore;
  }
}
