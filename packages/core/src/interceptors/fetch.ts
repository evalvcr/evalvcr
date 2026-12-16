// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/interceptors/fetch.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | generic Web fetch VCR interceptor

import type { VCRController } from "../types.js";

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

export function createVCRFetch(
  vcr: VCRController,
  baseFetch: typeof fetch = globalThis.fetch
): typeof fetch {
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
        const text = await resp.text();
        const parsedBody = parseBodyMaybeJson(text);
        return {
          response: {
            status: resp.status,
            headers: respHeaders,
            ...(parsedBody !== undefined ? { body: parsedBody } : { body: "" }),
          },
        };
      },
    });

    const status = interaction.response.status ?? 200;
    const respHeaders = stripHopByHop({ ...(interaction.response.headers ?? {}) });
    if (status === 101 || status === 204 || status === 205 || status === 304) {
      return new Response(null, { status, headers: respHeaders });
    }
    const bodyVal = interaction.response.body;
    const contentType = Object.entries(respHeaders).find(
      ([k]) => k.toLowerCase() === "content-type"
    )?.[1];
    const payload =
      bodyVal === undefined || bodyVal === ""
        ? ""
        : typeof bodyVal === "string" &&
            contentType !== undefined &&
            contentType.toLowerCase().includes("json")
          ? JSON.stringify(bodyVal)
          : typeof bodyVal === "string"
            ? bodyVal
            : JSON.stringify(bodyVal);

    return new Response(payload, {
      status,
      headers: respHeaders,
    });
  };
}
