// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/interceptors/stream-utils.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | shared async-stream capture & replay helpers

import { createFaultError, getAppliedFaultMeta } from "../faults.js";
import type {
  CassetteInteractionResponseV1,
  CassetteInteractionUsageV1,
  CassetteInteractionV1,
  VCRController,
  VCRInteractionInput,
  VCRStreamRecordHandle,
} from "../types.js";

export const DEFAULT_MAX_STREAM_CHUNKS = 10_000;
export const DEFAULT_MAX_CAPTURE_BYTES = 10 * 1024 * 1024;

export interface StreamCaptureOptions {
  maxStreamChunks?: number;
  maxCaptureBytes?: number;
}

export interface ResolvedStreamCaptureBounds {
  maxStreamChunks: number;
  maxCaptureBytes: number;
}

export interface RecordingStreamFinalizeResult {
  response: CassetteInteractionResponseV1;
  usage?: CassetteInteractionUsageV1;
}

export interface RecordingAsyncStreamParams<T, TRecorded = T> {
  upstream: AsyncIterable<T> | Iterable<T>;
  handle: VCRStreamRecordHandle;
  finalize: (chunks: TRecorded[]) => RecordingStreamFinalizeResult;
  options?: StreamCaptureOptions;
  transformChunk?: (chunk: T) => TRecorded;
  onCommitted?: (interaction: CassetteInteractionV1) => void;
  onAborted?: (error?: unknown) => void;
}

export interface RecordingReadableStreamParams<T, TRecorded = T> {
  upstream: ReadableStream<T>;
  handle: VCRStreamRecordHandle;
  finalize: (chunks: TRecorded[]) => RecordingStreamFinalizeResult;
  options?: StreamCaptureOptions;
  transformChunk?: (chunk: T) => TRecorded;
}

function validatePositiveSafeInt(value: unknown, fieldName: string): number {
  if (
    typeof value !== "number" ||
    !Number.isSafeInteger(value) ||
    value <= 0
  ) {
    throw new RangeError(
      `Invalid ${fieldName}: ${String(value)} (expected a positive safe integer)`
    );
  }
  return value;
}

export function resolveStreamCaptureBounds(
  options?: StreamCaptureOptions
): ResolvedStreamCaptureBounds {
  return {
    maxStreamChunks:
      options?.maxStreamChunks !== undefined
        ? validatePositiveSafeInt(options.maxStreamChunks, "maxStreamChunks")
        : DEFAULT_MAX_STREAM_CHUNKS,
    maxCaptureBytes:
      options?.maxCaptureBytes !== undefined
        ? validatePositiveSafeInt(options.maxCaptureBytes, "maxCaptureBytes")
        : DEFAULT_MAX_CAPTURE_BYTES,
  };
}

export function estimateChunkBytes(chunk: unknown): number {
  if (typeof chunk === "string") {
    return Buffer.byteLength(chunk, "utf8");
  }
  if (ArrayBuffer.isView(chunk)) {
    return chunk.byteLength;
  }
  if (chunk instanceof ArrayBuffer) {
    return chunk.byteLength;
  }
  try {
    const serialized = JSON.stringify(chunk);
    return Buffer.byteLength(serialized ?? "null", "utf8");
  } catch {
    return Buffer.byteLength(String(chunk), "utf8");
  }
}

export function resolveEffectiveInterceptorMode(vcr: VCRController): string {
  if (vcr.mode === "auto" && vcr.isRecordingMode?.() === false) {
    return "replay";
  }
  return vcr.mode;
}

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

export function isStreamIterable(
  value: unknown
): value is AsyncIterable<unknown> | Iterable<unknown> {
  return (
    isAsyncIterable(value) ||
    (typeof value !== "string" && isSyncIterable(value))
  );
}

export async function collectAsyncChunks<TRecorded = unknown>(
  raw: unknown,
  options?: StreamCaptureOptions,
  transformChunk?: (chunk: unknown) => TRecorded
): Promise<TRecorded[]> {
  const bounds = options ? resolveStreamCaptureBounds(options) : undefined;
  const chunks: TRecorded[] = [];
  let capturedBytes = 0;
  const pushBounded = (chunk: unknown): void => {
    const recorded = transformChunk
      ? transformChunk(chunk)
      : (chunk as TRecorded);
    if (bounds) {
      const chunkBytes = estimateChunkBytes(recorded);
      const limitErr = checkStreamCaptureBounds(
        chunks.length + 1,
        capturedBytes + chunkBytes,
        bounds
      );
      if (limitErr) {
        throw limitErr;
      }
      capturedBytes += chunkBytes;
    }
    chunks.push(recorded);
  };
  if (isAsyncIterable(raw)) {
    for await (const chunk of raw) {
      pushBounded(chunk);
    }
    return chunks;
  }
  if (typeof raw !== "string" && isSyncIterable(raw)) {
    for (const chunk of raw) {
      pushBounded(chunk);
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

function checkStreamCaptureBounds(
  nextChunkCount: number,
  nextByteCount: number,
  bounds: ResolvedStreamCaptureBounds
): Error | undefined {
  if (nextChunkCount > bounds.maxStreamChunks) {
    return new Error(
      `evalvcr stream capture exceeded maxStreamChunks (${bounds.maxStreamChunks})`
    );
  }
  if (nextByteCount > bounds.maxCaptureBytes) {
    return new Error(
      `evalvcr stream capture exceeded maxCaptureBytes (${bounds.maxCaptureBytes})`
    );
  }
  return undefined;
}

async function closeUpstreamIterator(
  iter: AsyncIterator<unknown> | Iterator<unknown> | undefined
): Promise<void> {
  if (!iter || typeof iter.return !== "function") {
    return;
  }
  try {
    await iter.return();
  } catch {
    // Preserve primary abort/error path.
  }
}

export function createRecordingAsyncStream<T, TRecorded = T>(
  params: RecordingAsyncStreamParams<T, TRecorded>
): AsyncIterable<T> {
  const bounds = resolveStreamCaptureBounds(params.options);
  const transform =
    params.transformChunk ??
    ((chunk: T) => cloneReplayValue(chunk) as unknown as TRecorded);
  let consumed = false;

  return {
    [Symbol.asyncIterator](): AsyncIterator<T> {
      if (consumed) {
        throw new Error("evalvcr: recording stream can only be iterated once");
      }
      consumed = true;
      const recordedChunks: TRecorded[] = [];
      let capturedBytes = 0;
      let cancelled = false;
      let settled = false;
      let closedUpstream = false;

      const abortOnce = (err?: unknown): void => {
        if (settled) return;
        settled = true;
        params.handle.abort();
        params.onAborted?.(err);
      };

      const commitOnce = (): void => {
        if (settled) return;
        settled = true;
        try {
          const interaction = params.handle.commit(
            params.finalize(recordedChunks)
          );
          params.onCommitted?.(interaction);
        } catch (err) {
          params.onAborted?.(err);
          throw err;
        }
      };

      let upstreamIter: AsyncIterator<T> | Iterator<T>;
      try {
        if (isAsyncIterable(params.upstream)) {
          upstreamIter = (params.upstream as AsyncIterable<T>)[
            Symbol.asyncIterator
          ]();
        } else if (isSyncIterable(params.upstream)) {
          upstreamIter = (params.upstream as Iterable<T>)[Symbol.iterator]();
        } else {
          throw new TypeError("Expected an async iterable or iterable stream");
        }
      } catch (err) {
        cancelled = true;
        abortOnce(err);
        throw err;
      }

      const closeOnce = async (): Promise<void> => {
        if (closedUpstream) return;
        closedUpstream = true;
        await closeUpstreamIterator(upstreamIter);
      };

      let nextQueue: Promise<unknown> = Promise.resolve();

      const stepNext = async (): Promise<IteratorResult<T, void>> => {
        if (cancelled || settled) {
          return { value: undefined, done: true };
        }
        try {
          const step = await upstreamIter.next();
          if (cancelled || settled) {
            return { value: undefined, done: true };
          }
          if (step.done) {
            closedUpstream = true;
            commitOnce();
            return { value: undefined, done: true };
          }
          const rawChunk = step.value;
          const recorded = transform(rawChunk);
          const chunkBytes = estimateChunkBytes(recorded);
          const limitErr = checkStreamCaptureBounds(
            recordedChunks.length + 1,
            capturedBytes + chunkBytes,
            bounds
          );
          if (limitErr) {
            throw limitErr;
          }
          recordedChunks.push(recorded);
          capturedBytes += chunkBytes;
          return { value: rawChunk, done: false };
        } catch (err) {
          cancelled = true;
          abortOnce(err);
          await closeOnce();
          throw err;
        }
      };

      return {
        next(): Promise<IteratorResult<T, void>> {
          const op = nextQueue.then(stepNext);
          nextQueue = op.then(
            () => undefined,
            () => undefined
          );
          return op;
        },
        async return(value?: unknown): Promise<IteratorResult<T, void>> {
          cancelled = true;
          abortOnce();
          await closeOnce();
          return { value: value as void, done: true };
        },
        async throw(err?: unknown): Promise<IteratorResult<T, void>> {
          cancelled = true;
          abortOnce(err);
          await closeOnce();
          throw err;
        },
      };
    },
  };
}

export async function beginRecordingAsyncStream<T, TRecorded = T>(params: {
  vcr: VCRController;
  input: Omit<VCRInteractionInput, "execute">;
  invoke: () => PromiseLike<unknown> | unknown;
  finalize: (chunks: TRecorded[]) => RecordingStreamFinalizeResult;
  options?: StreamCaptureOptions;
  transformChunk?: (chunk: T) => TRecorded;
  onCommitted?: (interaction: CassetteInteractionV1) => void;
  onAborted?: (error?: unknown) => void;
}): Promise<AsyncIterable<T>> {
  const handle = params.vcr.beginRecordInteraction!(params.input);
  let raw: unknown;
  try {
    raw = await params.invoke();
  } catch (err) {
    handle.abort();
    params.onAborted?.(err);
    throw err;
  }
  if (!isStreamIterable(raw)) {
    const err = new TypeError("Expected an async iterable or iterable stream");
    handle.abort();
    params.onAborted?.(err);
    throw err;
  }
  return createRecordingAsyncStream<T, TRecorded>({
    upstream: raw as AsyncIterable<T>,
    handle,
    finalize: params.finalize,
    options: params.options,
    transformChunk: params.transformChunk,
    onCommitted: params.onCommitted,
    onAborted: params.onAborted,
  });
}

export function createRecordingReadableStream<T, TRecorded = T>(
  params: RecordingReadableStreamParams<T, TRecorded>
): ReadableStream<T> {
  const bounds = resolveStreamCaptureBounds(params.options);
  const transform =
    params.transformChunk ??
    ((chunk: T) => cloneReplayValue(chunk) as unknown as TRecorded);
  const recordedChunks: TRecorded[] = [];
  let capturedBytes = 0;
  let reader: ReadableStreamDefaultReader<T> | undefined;
  let cancelled = false;
  let settled = false;

  const getReader = (): ReadableStreamDefaultReader<T> => {
    reader ??= params.upstream.getReader();
    return reader;
  };

  const releaseReader = (): void => {
    if (!reader) return;
    const current = reader;
    reader = undefined;
    try {
      current.releaseLock();
    } catch {
      // Lock may already be released.
    }
  };

  const cancelAndReleaseReader = async (reason?: unknown): Promise<void> => {
    if (!reader) return;
    const current = reader;
    reader = undefined;
    try {
      await current.cancel(reason);
    } catch {
      // Preserve primary abort/error path.
    } finally {
      try {
        current.releaseLock();
      } catch {
        // Lock may already be released.
      }
    }
  };

  const fireCancelAndReleaseReader = (reason?: unknown): void => {
    if (!reader) return;
    const current = reader;
    reader = undefined;
    void current
      .cancel(reason)
      .catch(() => {})
      .finally(() => {
        try {
          current.releaseLock();
        } catch {
          // Lock may already be released.
        }
      });
    try {
      current.releaseLock();
    } catch {
      // Lock may already be released.
    }
  };

  const abortOnce = (): void => {
    if (settled) return;
    settled = true;
    params.handle.abort();
  };

  return new ReadableStream<T>(
    {
      async pull(controller) {
        if (cancelled || settled) {
          releaseReader();
          return;
        }
        try {
          const activeReader = getReader();
          const { done, value } = await activeReader.read();
          if (cancelled || settled) {
            releaseReader();
            return;
          }
          if (done) {
            releaseReader();
            if (!settled) {
              settled = true;
              params.handle.commit(params.finalize(recordedChunks));
            }
            controller.close();
            return;
          }
          const recorded = transform(value);
          const chunkBytes = estimateChunkBytes(recorded);
          const limitErr = checkStreamCaptureBounds(
            recordedChunks.length + 1,
            capturedBytes + chunkBytes,
            bounds
          );
          if (limitErr) {
            cancelled = true;
            abortOnce();
            fireCancelAndReleaseReader(limitErr);
            controller.error(limitErr);
            return;
          }
          recordedChunks.push(recorded);
          capturedBytes += chunkBytes;
          controller.enqueue(value);
        } catch (err) {
          cancelled = true;
          abortOnce();
          fireCancelAndReleaseReader(err);
          controller.error(err);
        }
      },
      async cancel(reason) {
        cancelled = true;
        abortOnce();
        if (!reader) {
          try {
            reader = params.upstream.getReader();
          } catch {
            // Upstream already locked or closed.
          }
        }
        await cancelAndReleaseReader(reason);
      },
    },
    { highWaterMark: 0 }
  );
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
