// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/interceptors/stream-utils.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | shared async-stream capture & replay helpers

import { createFaultError, getAppliedFaultMeta } from "../faults.js";

export function isAsyncIterable(value: unknown): value is AsyncIterable<unknown> {
  return (
    typeof value === "object" &&
    value !== null &&
    Symbol.asyncIterator in value &&
    typeof (value as Record<symbol, unknown>)[Symbol.asyncIterator] === "function"
  );
}

function isSyncIterable(value: unknown): value is Iterable<unknown> {
  return (
    typeof value === "object" &&
    value !== null &&
    Symbol.iterator in value &&
    typeof (value as Record<symbol, unknown>)[Symbol.iterator] === "function"
  );
}

export function cloneReplayValue<T>(value: T): T {
  try {
    return structuredClone(value);
  } catch {
    return value;
  }
}

export async function collectAsyncChunks(raw: unknown): Promise<unknown[]> {
  const chunks: unknown[] = [];
  if (isAsyncIterable(raw)) {
    for await (const chunk of raw) {
      chunks.push(chunk);
    }
    return chunks;
  }
  if (isSyncIterable(raw)) {
    for (const chunk of raw) {
      chunks.push(chunk);
    }
    return chunks;
  }
  throw new TypeError("Expected an async iterable or iterable stream");
}

export async function* replayAsyncChunks<T = unknown>(
  chunks: ReadonlyArray<unknown>,
  truncationError?: Error
): AsyncIterable<T> {
  for (const chunk of chunks) {
    yield cloneReplayValue(chunk) as T;
  }
  if (truncationError !== undefined) {
    throw truncationError;
  }
}

export function createTruncatedReadableStream<T = unknown>(
  chunks: ReadonlyArray<unknown>,
  truncationError?: Error
): ReadableStream<T> {
  let index = 0;
  let cancelled = false;
  let remaining: ReadonlyArray<unknown> = chunks;
  let pendingError = truncationError;
  return new ReadableStream<T>({
    pull(controller) {
      if (cancelled) {
        return;
      }
      if (index < remaining.length) {
        controller.enqueue(cloneReplayValue(remaining[index]) as T);
        index += 1;
        return;
      }
      const err = pendingError;
      pendingError = undefined;
      remaining = [];
      if (err !== undefined) {
        controller.error(err);
      } else {
        controller.close();
      }
    },
    cancel() {
      cancelled = true;
      remaining = [];
      pendingError = undefined;
    },
  }, { highWaterMark: 0 });
}

export function shouldReplayAsSdkStream(
  interaction: { response: { sdk?: { chunks?: unknown[] } } },
  isStream: boolean
): boolean {
  if (isStream) {
    return true;
  }
  if (getAppliedFaultMeta(interaction)) {
    return false;
  }
  return Array.isArray(interaction.response.sdk?.chunks);
}

export function assertNoNonStreamSdkFault(interaction: unknown): void {
  const faultMeta = getAppliedFaultMeta(interaction);
  if (faultMeta) {
    throw createFaultError(faultMeta);
  }
}

export function getStreamFaultError(interaction: unknown): Error | undefined {
  const faultMeta = getAppliedFaultMeta(interaction);
  if (!faultMeta) {
    return undefined;
  }
  if (faultMeta.action.type === "truncated_stream") {
    return createFaultError(faultMeta);
  }
  throw createFaultError(faultMeta);
}

export function getRecordedStreamChunks(interaction: {
  response: { body?: unknown; sdk?: { chunks?: unknown[] } };
}): ReadonlyArray<unknown> {
  if (Array.isArray(interaction.response.sdk?.chunks)) {
    return interaction.response.sdk.chunks;
  }
  if (Array.isArray(interaction.response.body)) {
    return interaction.response.body;
  }
  return [];
}

export function parseToolArgsJson(rawArgs: unknown): unknown {
  if (typeof rawArgs !== "string") return rawArgs ?? {};
  const trimmed = rawArgs.trim();
  if (trimmed.length === 0) return {};
  try {
    return JSON.parse(trimmed);
  } catch {
    return rawArgs;
  }
}

export function rejectUninterceptedMethod(
  wrapperName: string,
  mode: string,
  path: string,
  hint?: string
): () => never {
  const suffix = hint ? ` Use ${hint} instead.` : "";
  return () => {
    throw new Error(
      `evalvcr ${wrapperName}: ${path} is not intercepted in ${mode} mode.${suffix}`
    );
  };
}

const PASSTHROUGH_PROXY_PROPS = new Set([
  "then",
  "toJSON",
  "constructor",
  "prototype",
  "valueOf",
]);

export function wrapUninterceptedNamespace<T extends object>(
  target: T,
  mode: string,
  wrapperName: string,
  namespace: string,
  hint?: string
): T {
  if (mode !== "replay" && mode !== "strict") {
    return target;
  }
  return new Proxy(target, {
    get(obj, prop, receiver) {
      return getInterceptedOrFailClosed(obj, prop, receiver, mode, wrapperName, namespace, hint);
    },
  });
}

export function getInterceptedOrFailClosed(
  targetObj: object,
  prop: string | symbol,
  receiver: unknown,
  mode: string,
  wrapperName: string,
  namespace: string,
  hint?: string
): unknown {
  const value = Reflect.get(targetObj, prop, receiver);
  if (
    (mode === "replay" || mode === "strict") &&
    typeof prop === "string" &&
    !PASSTHROUGH_PROXY_PROPS.has(prop)
  ) {
    const memberPath = namespace ? `${namespace}.${prop}` : prop;
    if (typeof value === "function") {
      return rejectUninterceptedMethod(wrapperName, mode, memberPath, hint);
    }
    if (value && typeof value === "object") {
      return wrapUninterceptedNamespace(
        value as object,
        mode,
        wrapperName,
        memberPath,
        hint
      );
    }
  }
  return typeof value === "function" ? value.bind(targetObj) : value;
}
