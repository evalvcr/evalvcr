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
      if (typeof init.body === "string") {
        reqBody = parseBodyMaybeJson(init.body);
      } else if (init.body instanceof URLSearchParams) {
        reqBody = parseBodyMaybeJson(init.body.toString());
      } else if (init.body instanceof ArrayBuffer) {
        reqBody = parseBodyMaybeJson(Buffer.from(init.body).toString("utf8"));
      } else if (init.body instanceof Uint8Array) {
        reqBody = parseBodyMaybeJson(Buffer.from(init.body).toString("utf8"));
      } else if (typeof Blob !== "undefined" && init.body instanceof Blob) {
        reqBody = parseBodyMaybeJson(await init.body.text());
      } else {
        reqBody = String(init.body);
      }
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
          const lower = k.toLowerCase();
          if (lower === "content-encoding" || lower === "content-length") {
            return;
          }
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
    const respHeaders = { ...(interaction.response.headers ?? {}) };
    delete respHeaders["content-encoding"];
    delete respHeaders["content-length"];
    delete respHeaders["Content-Encoding"];
    delete respHeaders["Content-Length"];
    if (status === 101 || status === 204 || status === 205 || status === 304) {
      return new Response(null, { status, headers: respHeaders });
    }
    const bodyVal = interaction.response.body;
    const contentType = Object.entries(respHeaders).find(
      ([k]) => k.toLowerCase() === "content-type"
    )?.[1];
    const payload =
      bodyVal === undefined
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
