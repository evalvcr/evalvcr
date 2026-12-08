// packages/core/src/interceptors/stream-utils.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | shared async-stream capture & replay helpers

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
  chunks: ReadonlyArray<unknown>
): AsyncIterable<T> {
  for (const chunk of chunks) {
    yield cloneReplayValue(chunk) as T;
  }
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
