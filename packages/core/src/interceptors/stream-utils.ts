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

export async function collectAsyncChunks(raw: unknown): Promise<unknown[]> {
  const chunks: unknown[] = [];
  if (isAsyncIterable(raw)) {
    for await (const chunk of raw) {
      chunks.push(chunk);
    }
  }
  return chunks;
}

export async function* replayAsyncChunks<T = unknown>(
  chunks: ReadonlyArray<unknown>
): AsyncIterable<T> {
  for (const chunk of chunks) {
    yield chunk as T;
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
