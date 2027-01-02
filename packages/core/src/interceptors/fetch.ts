// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/interceptors/fetch.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | generic Web fetch VCR interceptor

import {
  createFaultError,
  getAppliedFaultMeta,
  type AppliedFaultMeta,
} from "../faults.js";
import { scrubText } from "../scrub.js";
import type { CassetteInteractionV1, VCRController } from "../types.js";
import { createTruncatedReadableStream } from "./stream-utils.js";

export const DEFAULT_MAX_FETCH_RESPONSE_BYTES = 10 * 1024 * 1024;

export interface CreateVCRFetchOptions {
  maxResponseBytes?: number;
  allowBinaryCapture?: boolean;
}

function resolveMaxResponseBytes(value: number | undefined): number {
  if (value === undefined) {
    return DEFAULT_MAX_FETCH_RESPONSE_BYTES;
  }
  if (
    typeof value !== "number" ||
    !Number.isFinite(value) ||
    !Number.isSafeInteger(value) ||
    value <= 0
  ) {
    throw new RangeError(
      "createVCRFetch: maxResponseBytes must be a positive finite safe integer"
    );
  }
  return value;
}

function parseContentLength(headerValue: string | null): number | undefined {
  if (!headerValue) return undefined;
  const trimmed = headerValue.trim();
  if (!/^\d+$/.test(trimmed)) return undefined;
  return Number(trimmed);
}

async function readBoundedResponseBuffer(
  resp: Response,
  maxResponseBytes: number,
  method: string
): Promise<Buffer> {
  const isBodyless =
    method.toUpperCase() === "HEAD" || isNullBodyHttpStatus(resp.status);
  if (!isBodyless) {
    const declaredLength = parseContentLength(resp.headers.get("content-length"));
    if (declaredLength !== undefined && declaredLength > maxResponseBytes) {
      try {
        void resp.body?.cancel().catch(() => {});
      } catch {
        // ignore cancel errors
      }
      throw new Error(
        `evalvcr createVCRFetch: response Content-Length (${declaredLength} bytes) exceeds maxResponseBytes (${maxResponseBytes})`
      );
    }
  }
  if (resp.body === null) {
    const buf = Buffer.from(await resp.arrayBuffer());
    if (buf.length > maxResponseBytes) {
      throw new Error(
        `evalvcr createVCRFetch: response body (${buf.length} bytes) exceeds maxResponseBytes (${maxResponseBytes})`
      );
    }
    return buf;
  }
  const reader = resp.body.getReader();
  const parts: Uint8Array[] = [];
  let totalBytes = 0;
  let cancelled = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      totalBytes += value.byteLength;
      if (totalBytes > maxResponseBytes) {
        cancelled = true;
        try {
          void reader.cancel().catch(() => {});
        } catch {
          // ignore cancel errors
        }
        throw new Error(
          `evalvcr createVCRFetch: response body exceeded maxResponseBytes (${maxResponseBytes} bytes)`
        );
      }
      parts.push(value);
    }
  } catch (err) {
    if (!cancelled) {
      try {
        void reader.cancel().catch(() => {});
      } catch {
        // ignore secondary cancel error
      }
    }
    throw err;
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // Lock may already be released.
    }
  }
  return parts.length === 0 ? Buffer.alloc(0) : Buffer.concat(parts, totalBytes);
}

function headersToRecord(
  headers: HeadersInit | undefined
): Record<string, string> | undefined {
  if (!headers) {
    return undefined;
  }
  const out: Record<string, string> = {};
  if (headers instanceof Headers) {
    headers.forEach((v, k) => {
      out[k] = v;
    });
    return Object.keys(out).length > 0 ? out : undefined;
  }
  if (Array.isArray(headers)) {
    for (const [k, v] of headers) {
      out[k] = v;
    }
    return Object.keys(out).length > 0 ? out : undefined;
  }
  for (const [k, v] of Object.entries(headers)) {
    if (typeof v === "string") {
      out[k] = v;
    }
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

const HOP_BY_HOP = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "content-encoding",
  "content-length",
]);

function isHopByHop(name: string): boolean {
  return HOP_BY_HOP.has(name.toLowerCase());
}

function stripHopByHop(headers: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    if (!isHopByHop(key)) out[key] = value;
  }
  return out;
}

async function serializeRequestBody(body: unknown): Promise<unknown> {
  if (body === undefined || body === null) return undefined;
  if (typeof body === "string") return parseBodyMaybeJson(body);
  if (body instanceof URLSearchParams) return parseBodyMaybeJson(body.toString());
  if (typeof FormData !== "undefined" && body instanceof FormData) {
    const fields: Record<string, string> = {};
    body.forEach((value, key) => {
      fields[key] = typeof value === "string" ? value : `[file:${value.name}]`;
    });
    return fields;
  }
  if (body instanceof ArrayBuffer) {
    return parseBodyMaybeJson(Buffer.from(body).toString("utf8"));
  }
  if (ArrayBuffer.isView(body)) {
    return parseBodyMaybeJson(Buffer.from(body.buffer, body.byteOffset, body.byteLength).toString("utf8"));
  }
  if (typeof Blob !== "undefined" && body instanceof Blob) {
    return parseBodyMaybeJson(await body.text());
  }
  return String(body);
}

const BINARY_MIME_TYPES = new Set([
  "application/octet-stream",
  "application/pdf",
  "application/zip",
  "application/gzip",
  "application/x-gzip",
  "application/wasm",
  "application/protobuf",
  "application/x-protobuf",
  "application/grpc",
  "application/msgpack",
  "application/cbor",
]);

function isBinaryContentType(contentType: string | undefined): boolean {
  if (!contentType) return false;
  const mime = contentType.split(";")[0]!.trim().toLowerCase();
  if (mime === "image/svg+xml") return false;
  if (
    mime.startsWith("image/") ||
    mime.startsWith("audio/") ||
    mime.startsWith("video/") ||
    mime.startsWith("font/")
  ) {
    return true;
  }
  return BINARY_MIME_TYPES.has(mime);
}

function isJsonContentType(contentType: string | undefined): boolean {
  return contentType !== undefined && contentType.toLowerCase().includes("json");
}

function getHeaderCaseInsensitive(
  headers: Record<string, string>,
  name: string
): string | undefined {
  const lower = name.toLowerCase();
  return Object.entries(headers).find(([k]) => k.toLowerCase() === lower)?.[1];
}

function decodeReplayChunks(
  chunks: readonly unknown[]
): Uint8Array<ArrayBuffer> | null {
  let hasBase64 = false;
  const buffers: Buffer[] = [];
  for (const item of chunks) {
    if (
      item &&
      typeof item === "object" &&
      !Array.isArray(item) &&
      (item as { encoding?: unknown }).encoding === "base64" &&
      typeof (item as { data?: unknown }).data === "string"
    ) {
      hasBase64 = true;
      buffers.push(Buffer.from((item as { data: string }).data, "base64"));
    } else if (typeof item === "string") {
      buffers.push(Buffer.from(item, "utf8"));
    } else {
      return null;
    }
  }
  if (!hasBase64 && buffers.length === 0) return null;
  const combined = Buffer.concat(buffers);
  const out = new Uint8Array(new ArrayBuffer(combined.byteLength));
  out.set(combined);
  return out;
}

function parseBodyMaybeJson(raw: string): unknown {
  if (raw.length === 0) {
    return undefined;
  }
  try {
    return JSON.parse(raw);
  } catch {
    return raw;
  }
}

function isNullBodyHttpStatus(status: number): boolean {
  return status < 200 || status === 204 || status === 205 || status === 304;
}

function encodeStreamChunkBytes(
  item: unknown,
  encoder: TextEncoder
): Uint8Array {
  if (
    item &&
    typeof item === "object" &&
    !Array.isArray(item) &&
    (item as { encoding?: unknown }).encoding === "base64" &&
    typeof (item as { data?: unknown }).data === "string"
  ) {
    const buf = Buffer.from((item as { data: string }).data, "base64");
    const copy = new Uint8Array(buf.byteLength);
    copy.set(buf);
    return copy;
  }
  if (typeof item === "string") {
    return encoder.encode(item);
  }
  return encoder.encode(JSON.stringify(item));
}

function buildTruncatedFetchResponse(
  interaction: CassetteInteractionV1,
  status: number,
  respHeaders: Record<string, string>,
  faultMeta: AppliedFaultMeta
): Response {
  const truncErr = createFaultError(faultMeta);
  if (isNullBodyHttpStatus(status)) {
    throw truncErr;
  }
  const encoder = new TextEncoder();
  const recordedChunks = interaction.response.sdk?.chunks;
  let streamChunks: Uint8Array[] = [];
  if (Array.isArray(recordedChunks)) {
    streamChunks = recordedChunks.map((item) => encodeStreamChunkBytes(item, encoder));
  } else if (
    interaction.response.body !== undefined &&
    interaction.response.body !== ""
  ) {
    const rawText =
      typeof interaction.response.body === "string"
        ? interaction.response.body
        : JSON.stringify(interaction.response.body);
    const keepChunks =
      faultMeta.action.type === "truncated_stream" ? faultMeta.action.keepChunks : 0;
    streamChunks = [encoder.encode(rawText)].slice(0, keepChunks);
  }
  const stream = createTruncatedReadableStream<Uint8Array>(streamChunks, truncErr);
  return new Response(stream, { status, headers: respHeaders });
}

export function createVCRFetch(
  vcr: VCRController,
  baseFetch: typeof fetch = globalThis.fetch,
  options: CreateVCRFetchOptions = {}
): typeof fetch {
  const maxResponseBytes = resolveMaxResponseBytes(options.maxResponseBytes);
  const allowBinaryCapture =
    options.allowBinaryCapture ??
    (vcr.getProfile?.() === "strict" ? false : true);

  return async (
    input: RequestInfo | URL,
    init?: RequestInit
  ): Promise<Response> => {
    const urlStr =
      typeof input === "string"
        ? input
        : input instanceof URL
          ? input.toString()
          : input.url;

    const method = (
      init?.method ??
      (input instanceof Request ? input.method : "GET")
    ).toUpperCase();

    const reqHeaders =
      headersToRecord(init?.headers) ??
      (input instanceof Request ? headersToRecord(input.headers) : undefined);

    let reqBody: unknown;
    if (init?.body !== undefined && init.body !== null) {
      reqBody = await serializeRequestBody(init.body);
    } else if (input instanceof Request && method !== "GET" && method !== "HEAD") {
      try {
        const cloned = input.clone();
        const text = await cloned.text();
        reqBody = parseBodyMaybeJson(text);
      } catch {
        reqBody = undefined;
      }
    }

    let provider = "http";
    try {
      provider = new URL(urlStr).hostname || "http";
    } catch {
      provider = "http";
    }

    const interaction = await vcr.interact({
      kind: "http.fetch",
      provider,
      request: {
        method,
        target: urlStr,
        ...(reqHeaders ? { headers: reqHeaders } : {}),
        ...(reqBody !== undefined ? { body: reqBody } : {}),
      },
      execute: async () => {
        if (typeof baseFetch !== "function") {
          throw new Error("No base fetch implementation available");
        }
        const resp = await baseFetch(input, init);
        const respHeaders: Record<string, string> = {};
        resp.headers.forEach((v, k) => {
          if (isHopByHop(k)) return;
          respHeaders[k] = v;
        });
        const rawBuf = await readBoundedResponseBuffer(resp, maxResponseBytes, method);
        const respContentType = getHeaderCaseInsensitive(respHeaders, "content-type");
        const asText = rawBuf.toString("utf8");
        const isValidUtf8 =
          rawBuf.length === 0 || Buffer.from(asText, "utf8").equals(rawBuf);

        if (
          rawBuf.length > 0 &&
          (!isValidUtf8 || isBinaryContentType(respContentType))
        ) {
          if (!allowBinaryCapture) {
            const ctLabel = respContentType
              ? ` (${scrubText(respContentType)})`
              : "";
            throw new Error(
              `evalvcr createVCRFetch: binary response${ctLabel} (${rawBuf.length} bytes) blocked by allowBinaryCapture=false policy (default in strict profile). Pass { allowBinaryCapture: true } only if opaque binary capture is explicitly intended.`
            );
          }
          const safeBytes =
            isValidUtf8 && scrubText(asText) !== asText
              ? Buffer.from(scrubText(asText), "utf8")
              : rawBuf;
          return {
            response: {
              status: resp.status,
              headers: respHeaders,
              body: isValidUtf8 ? asText : "",
              sdk: {
                chunks: [
                  {
                    encoding: "base64",
                    data: safeBytes.toString("base64"),
                    opaqueBinary: true,
                    byteLength: safeBytes.length,
                    ...(respContentType ? { contentType: respContentType } : {}),
                  },
                ],
              },
            },
          };
        }

        if (rawBuf.length === 0) {
          return {
            response: {
              status: resp.status,
              headers: respHeaders,
              ...(isJsonContentType(respContentType) ? {} : { body: "" }),
            },
          };
        }

        const parsedBody = parseBodyMaybeJson(asText);
        return {
          response: {
            status: resp.status,
            headers: respHeaders,
            body: parsedBody,
          },
        };
      },
    });

    const faultMeta = getAppliedFaultMeta(interaction);
    const status = interaction.response.status ?? 200;
    const respHeaders = stripHopByHop({ ...(interaction.response.headers ?? {}) });
    if (faultMeta?.action.type === "truncated_stream") {
      return buildTruncatedFetchResponse(interaction, status, respHeaders, faultMeta);
    }
    if (faultMeta?.action.type === "malformed_json") {
      const rawBody =
        typeof interaction.response.body === "string"
          ? interaction.response.body
          : String(interaction.response.body ?? "");
      return new Response(rawBody, { status, headers: respHeaders });
    }
    if (status < 200) {
      if (faultMeta) {
        throw createFaultError(faultMeta);
      }
      return new Response(null, { status: 200, headers: respHeaders });
    }
    if (status === 204 || status === 205 || status === 304) {
      return new Response(null, { status, headers: respHeaders });
    }
    const recordedChunks = interaction.response.sdk?.chunks;
    if (Array.isArray(recordedChunks) && recordedChunks.length > 0) {
      const binaryBytes = decodeReplayChunks(recordedChunks);
      if (binaryBytes !== null) {
        return new Response(binaryBytes, {
          status,
          headers: respHeaders,
        });
      }
    }
    const bodyVal = interaction.response.body;
    const contentType = getHeaderCaseInsensitive(respHeaders, "content-type");
    const isJsonCt = isJsonContentType(contentType);
    const payload =
      bodyVal === undefined
        ? ""
        : typeof bodyVal === "string"
          ? isJsonCt
            ? JSON.stringify(bodyVal)
            : bodyVal
          : JSON.stringify(bodyVal);

    return new Response(payload, {
      status,
      headers: respHeaders,
    });
  };
}
