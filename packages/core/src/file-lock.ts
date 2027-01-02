// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/file-lock.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | cross-process advisory file locks & fsync atomic writes

import { randomBytes } from "node:crypto";
import {
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname } from "node:path";

export const DEFAULT_FILE_LOCK_TIMEOUT_MS = 10_000;
export const DEFAULT_FILE_LOCK_STALE_MS = 30_000;
export const DEFAULT_FILE_LOCK_RETRY_MS = 10;
const MAX_FILE_LOCK_RETRY_MS = 100;

export interface FileLockOptions {
  timeoutMs?: number;
  staleMs?: number;
  retryDelayMs?: number;
}

interface LockFilePayload {
  pid: number;
  token: string;
  createdAt: string;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isTransientWindowsFsError(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException | null)?.code;
  return code === "EPERM" || code === "EACCES" || code === "EBUSY";
}

function safeUnlinkSync(filePath: string): void {
  try {
    unlinkSync(filePath);
  } catch {
    // Ignore missing or already-removed files during cleanup.
  }
}

export function isProcessAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) {
    return false;
  }
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | null)?.code;
    if (code === "EPERM") {
      return true;
    }
    return false;
  }
}

function tryRecoverStaleLock(lockPath: string, staleMs: number): boolean {
  let ageMs: number;
  try {
    const st = statSync(lockPath);
    ageMs = Date.now() - st.mtimeMs;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | null)?.code;
    return code === "ENOENT";
  }

  if (ageMs <= staleMs) {
    return false;
  }

  let parsed: Partial<LockFilePayload> | null = null;
  try {
    const raw = readFileSync(lockPath, "utf8");
    const candidate: unknown = JSON.parse(raw);
    if (candidate && typeof candidate === "object" && !Array.isArray(candidate)) {
      parsed = candidate as Partial<LockFilePayload>;
    }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | null)?.code;
    if (code === "ENOENT") {
      return true;
    }
    parsed = null;
  }

  if (
    parsed &&
    typeof parsed.pid === "number" &&
    isProcessAlive(parsed.pid)
  ) {
    return false;
  }

  try {
    unlinkSync(lockPath);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | null)?.code;
    return code === "ENOENT";
  }
}

async function releaseOwnedLock(lockPath: string, token: string): Promise<void> {
  for (let attempt = 0; attempt < 6; attempt += 1) {
    let raw: string;
    try {
      raw = readFileSync(lockPath, "utf8");
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | null)?.code;
      if (code === "ENOENT") {
        return;
      }
      if (isTransientWindowsFsError(err) && attempt < 5) {
        await sleep(10 + attempt * 5);
        continue;
      }
      return;
    }

    let currentToken: unknown;
    try {
      const parsed: unknown = JSON.parse(raw);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        currentToken = (parsed as { token?: unknown }).token;
      }
    } catch {
      return;
    }

    if (currentToken !== token) {
      return;
    }

    try {
      unlinkSync(lockPath);
      return;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | null)?.code;
      if (code === "ENOENT") {
        return;
      }
      if (isTransientWindowsFsError(err) && attempt < 5) {
        await sleep(10 + attempt * 5);
        continue;
      }
      return;
    }
  }
}

export async function withFileLock<T>(
  targetPath: string,
  fn: () => Promise<T> | T,
  options: FileLockOptions = {}
): Promise<T> {
  const timeoutMs = options.timeoutMs ?? DEFAULT_FILE_LOCK_TIMEOUT_MS;
  const staleMs = options.staleMs ?? DEFAULT_FILE_LOCK_STALE_MS;
  const initialRetryMs = options.retryDelayMs ?? DEFAULT_FILE_LOCK_RETRY_MS;

  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new RangeError(
      `Invalid file lock timeoutMs: ${String(timeoutMs)} (expected positive finite number)`
    );
  }
  if (!Number.isFinite(staleMs) || staleMs <= 0) {
    throw new RangeError(
      `Invalid file lock staleMs: ${String(staleMs)} (expected positive finite number)`
    );
  }
  if (!Number.isFinite(initialRetryMs) || initialRetryMs <= 0) {
    throw new RangeError(
      `Invalid file lock retryDelayMs: ${String(initialRetryMs)} (expected positive finite number)`
    );
  }

  const lockPath = `${targetPath}.lock`;
  const lockDir = dirname(lockPath);
  const token = randomBytes(16).toString("hex");
  const deadline = Date.now() + timeoutMs;
  let retryDelay = Math.min(MAX_FILE_LOCK_RETRY_MS, initialRetryMs);
  let acquired = false;

  mkdirSync(lockDir, { recursive: true });

  while (!acquired) {
    let fd: number | undefined;
    try {
      fd = openSync(lockPath, "wx", 0o600);
      const payload: LockFilePayload = {
        pid: process.pid,
        token,
        createdAt: new Date().toISOString(),
      };
      writeFileSync(fd, JSON.stringify(payload), "utf8");
      acquired = true;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | null)?.code;
      if (code === "ENOENT") {
        if (!existsSync(lockDir)) {
          mkdirSync(lockDir, { recursive: true });
        } else {
          throw err;
        }
      } else if (code !== "EEXIST" && !isTransientWindowsFsError(err)) {
        throw err;
      } else if (tryRecoverStaleLock(lockPath, staleMs)) {
        continue;
      }

      if (Date.now() >= deadline) {
        throw new Error(
          `Timed out after ${timeoutMs}ms waiting for file lock "${lockPath}"`
        );
      }

      const jitter = Math.floor(Math.random() * 10);
      const remaining = Math.max(1, deadline - Date.now());
      await sleep(Math.min(remaining, retryDelay + jitter));
      retryDelay = Math.min(
        MAX_FILE_LOCK_RETRY_MS,
        Math.max(retryDelay + 5, Math.round(retryDelay * 1.5))
      );
    } finally {
      if (fd !== undefined) {
        try {
          closeSync(fd);
        } catch {
          // Descriptor may already be closed.
        }
      }
    }
  }

  try {
    return await fn();
  } finally {
    await releaseOwnedLock(lockPath, token);
  }
}

export async function atomicWriteFile(
  targetPath: string,
  content: string
): Promise<void> {
  mkdirSync(dirname(targetPath), { recursive: true });
  const tmpPath = `${targetPath}.tmp-${process.pid}-${Date.now()}-${randomBytes(6).toString("hex")}`;

  let fd: number | undefined;
  try {
    fd = openSync(tmpPath, "wx", 0o600);
    writeFileSync(fd, content, "utf8");
    fsyncSync(fd);
    closeSync(fd);
    fd = undefined;

    const maxRenameAttempts = 12;
    for (let attempt = 0; attempt < maxRenameAttempts; attempt += 1) {
      try {
        renameSync(tmpPath, targetPath);
        return;
      } catch (err) {
        if (
          isTransientWindowsFsError(err) &&
          attempt + 1 < maxRenameAttempts
        ) {
          await sleep(10 + Math.min(20, attempt * 3));
          continue;
        }
        throw err;
      }
    }
  } catch (err) {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close errors while cleaning up failed write.
      }
    }
    safeUnlinkSync(tmpPath);
    throw err;
  }
}

export async function readFileTextWithRetry(
  targetPath: string,
  maxAttempts = 8
): Promise<string | null> {
  let enoentRetries = 0;
  for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
    try {
      return readFileSync(targetPath, "utf8");
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | null)?.code;
      if (code === "ENOENT") {
        if (enoentRetries === 0 && existsSync(dirname(targetPath))) {
          enoentRetries += 1;
          await sleep(10);
          continue;
        }
        return null;
      }
      if (isTransientWindowsFsError(err) && attempt + 1 < maxAttempts) {
        await sleep(10 + Math.min(20, attempt * 3));
        continue;
      }
      throw err;
    }
  }
  return null;
}
