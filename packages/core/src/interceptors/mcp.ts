// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/interceptors/mcp.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | MCP JSON-RPC 2.0 client/server/stdio/HTTP VCR interceptors

import { createFaultError, getAppliedFaultMeta } from "../faults.js";
import type {
  CassetteInteractionUsageV1,
  CassetteMCPResponse,
  VCRController,
} from "../types.js";
import {
  getInterceptedOrFailClosed,
  resolveEffectiveInterceptorMode,
} from "./stream-utils.js";

export interface JSONRPCRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: unknown;
}

export interface JSONRPCResponse {
  jsonrpc: "2.0";
  id?: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

export interface MCPClientLike {
  // Method syntax keeps parameter checking bivariant for real MCP SDK Client classes under strictFunctionTypes.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  request?(req: any, ...rest: any[]): PromiseLike<unknown>;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  callTool?(params: any, ...rest: any[]): PromiseLike<unknown>;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  listTools?(...rest: any[]): PromiseLike<unknown>;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  readResource?(params: any, ...rest: any[]): PromiseLike<unknown>;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  listResources?(...rest: any[]): PromiseLike<unknown>;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  getPrompt?(params: any, ...rest: any[]): PromiseLike<unknown>;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  listPrompts?(...rest: any[]): PromiseLike<unknown>;
}

export interface WrapMCPClientOptions {
  provider?: string;
  target?: string;
  transport?: "stdio" | "streamable-http";
}

function normalizeMcpError(err: unknown): {
  code: number;
  message: string;
  data?: unknown;
} {
  if (typeof err === "object" && err !== null) {
    const rec = err as Record<string, unknown>;
    if (typeof rec.code === "number" && typeof rec.message === "string") {
      return {
        code: rec.code,
        message: rec.message,
        ...(rec.data !== undefined ? { data: rec.data } : {}),
      };
    }
    if (typeof rec.message === "string") {
      return { code: -32603, message: rec.message };
    }
  }
  return { code: -32603, message: String(err) };
}

function cloneRecordedResult(value: unknown): unknown {
  if (value === undefined) {
    return value;
  }
  try {
    return structuredClone(value);
  } catch {
    try {
      return JSON.parse(JSON.stringify(value)) as unknown;
    } catch {
      return value;
    }
  }
}

export function wrapMCPClient<T extends MCPClientLike>(
  client: T,
  vcr: VCRController,
  options: WrapMCPClientOptions = {}
): T {
  const transport = options.transport ?? "stdio";
  const kind = transport === "streamable-http" ? "mcp.http" : "mcp.stdio";
  const provider = options.provider ?? "mcp";
  const target = options.target ?? `mcp://${provider}`;
  let rpcIdCounter = 1;

  const invokeRpc = async (
    method: string,
    params: unknown,
    liveCall: () => PromiseLike<unknown>
  ): Promise<unknown> => {
    const id = rpcIdCounter++;
    const interaction = await vcr.interact({
      kind,
      provider,
      request: {
        method: "POST",
        target,
        mcp: {
          jsonrpc: "2.0",
          id,
          method,
          ...(params !== undefined ? { params } : {}),
          transport,
        },
      },
      execute: async () => {
        try {
          const result = await liveCall();
          const mcpResp: CassetteMCPResponse = {
            jsonrpc: "2.0",
            id,
            result,
          };
          return { response: { mcp: mcpResp } };
        } catch (err) {
          const mcpResp: CassetteMCPResponse = {
            jsonrpc: "2.0",
            id,
            error: normalizeMcpError(err),
          };
          return { response: { mcp: mcpResp } };
        }
      },
    });

    const faultMeta = getAppliedFaultMeta(interaction);
    const mcp = interaction.response.mcp;
    if (mcp?.error) {
      if (faultMeta) {
        throw createFaultError(faultMeta);
      }
      const error = new Error(mcp.error.message) as Error & {
        code?: number;
        data?: unknown;
      };
      error.code = mcp.error.code;
      error.data = mcp.error.data;
      throw error;
    }
    if (faultMeta) {
      throw createFaultError(faultMeta);
    }
    return cloneRecordedResult(
      mcp && Object.prototype.hasOwnProperty.call(mcp, "result")
        ? mcp.result
        : interaction.response.body
    );
  };

  return new Proxy(client, {
    get(targetObj, prop, receiver) {
      if (prop === "request" && typeof targetObj.request === "function") {
        const orig = targetObj.request.bind(targetObj);
        return (
          req: { method: string; params?: unknown },
          ...rest: unknown[]
        ) => invokeRpc(req.method, req.params, () => orig(req, ...rest));
      }
      if (prop === "callTool" && typeof targetObj.callTool === "function") {
        const orig = targetObj.callTool.bind(targetObj);
        return (
          params: { name: string; arguments?: Record<string, unknown> },
          ...rest: unknown[]
        ) => invokeRpc("tools/call", params, () => orig(params, ...rest));
      }
      if (prop === "listTools" && typeof targetObj.listTools === "function") {
        const orig = targetObj.listTools.bind(targetObj);
        return (...rest: unknown[]) =>
          invokeRpc("tools/list", rest[0] ?? {}, () => orig(...rest));
      }
      if (
        prop === "readResource" &&
        typeof targetObj.readResource === "function"
      ) {
        const orig = targetObj.readResource.bind(targetObj);
        return (params: { uri: string }, ...rest: unknown[]) =>
          invokeRpc("resources/read", params, () => orig(params, ...rest));
      }
      if (
        prop === "listResources" &&
        typeof targetObj.listResources === "function"
      ) {
        const orig = targetObj.listResources.bind(targetObj);
        return (...rest: unknown[]) =>
          invokeRpc("resources/list", rest[0] ?? {}, () => orig(...rest));
      }
      if (prop === "getPrompt" && typeof targetObj.getPrompt === "function") {
        const orig = targetObj.getPrompt.bind(targetObj);
        return (
          params: { name: string; arguments?: Record<string, unknown> },
          ...rest: unknown[]
        ) => invokeRpc("prompts/get", params, () => orig(params, ...rest));
      }
      if (
        prop === "listPrompts" &&
        typeof targetObj.listPrompts === "function"
      ) {
        const orig = targetObj.listPrompts.bind(targetObj);
        return (...rest: unknown[]) =>
          invokeRpc("prompts/list", rest[0] ?? {}, () => orig(...rest));
      }
      return getInterceptedOrFailClosed(
        targetObj,
        prop,
        receiver,
        resolveEffectiveInterceptorMode(vcr),
        "wrapMCPClient",
        "client",
        "request(), callTool(), listTools(), readResource(), listResources(), getPrompt(), or listPrompts()"
      );
    },
  });
}

export interface MCPServerProxyOptions {
  vcr: VCRController;
  provider?: string;
  target?: string;
  transport?: "stdio" | "streamable-http";
  forward: (req: JSONRPCRequest) => Promise<JSONRPCResponse>;
}

export function createMCPServerProxy(options: MCPServerProxyOptions): {
  handleRequest: (req: JSONRPCRequest) => Promise<JSONRPCResponse>;
} {
  const transport = options.transport ?? "stdio";
  const kind = transport === "streamable-http" ? "mcp.http" : "mcp.stdio";
  const provider = options.provider ?? "mcp-server";
  const target = options.target ?? `mcp://${provider}`;

  return {
    async handleRequest(req: JSONRPCRequest): Promise<JSONRPCResponse> {
      const interaction = await options.vcr.interact({
        kind,
        provider,
        request: {
          method: "POST",
          target,
          mcp: {
            jsonrpc: "2.0",
            id: req.id ?? null,
            method: req.method,
            ...(req.params !== undefined ? { params: req.params } : {}),
            transport,
          },
        },
        execute: async () => {
          const resp = await options.forward(req);
          const usage: CassetteInteractionUsageV1 | undefined = undefined;
          return {
            response: {
              mcp: {
                jsonrpc: "2.0",
                id: resp.id ?? req.id ?? null,
                ...(resp.result !== undefined ? { result: resp.result } : {}),
                ...(resp.error !== undefined ? { error: resp.error } : {}),
              },
            },
            ...(usage ? { usage } : {}),
          };
        },
      });

      const faultMeta = getAppliedFaultMeta(interaction);
      const recorded = interaction.response.mcp;
      if (faultMeta && faultMeta.action.type !== "mcp_error") {
        throw createFaultError(faultMeta);
      }
      if (recorded) {
        return {
          jsonrpc: "2.0",
          id: req.id ?? recorded.id ?? null,
          ...(recorded.result !== undefined
            ? { result: cloneRecordedResult(recorded.result) }
            : {}),
          ...(recorded.error !== undefined
            ? { error: cloneRecordedResult(recorded.error) as JSONRPCResponse["error"] }
            : {}),
        };
      }
      return {
        jsonrpc: "2.0",
        id: req.id ?? null,
        result: cloneRecordedResult(interaction.response.body),
      };
    },
  };
}

export function createStdioJSONRPCHandler(options: {
  vcr: VCRController;
  provider?: string;
  target?: string;
  forward?: (req: JSONRPCRequest) => Promise<JSONRPCResponse>;
}): {
  handleLine: (line: string) => Promise<string | null>;
  handleLines: (chunk: string) => Promise<string[]>;
} {
  const proxy = createMCPServerProxy({
    vcr: options.vcr,
    provider: options.provider ?? "mcp-stdio",
    target: options.target ?? "stdio://mcp",
    transport: "stdio",
    forward:
      options.forward ??
      (async (req) => ({
        jsonrpc: "2.0",
        id: req.id ?? null,
        error: {
          code: -32601,
          message: `No live upstream forwarder configured for method "${req.method}"`,
        },
      })),
  });

  const handleLine = async (line: string): Promise<string | null> => {
    const trimmed = line.trim();
    if (!trimmed) {
      return null;
    }
    let parsed: JSONRPCRequest;
    try {
      parsed = JSON.parse(trimmed) as JSONRPCRequest;
    } catch {
      const errResp: JSONRPCResponse = {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: "Parse error: invalid JSON" },
      };
      return JSON.stringify(errResp);
    }

    if (
      typeof parsed !== "object" ||
      parsed === null ||
      parsed.jsonrpc !== "2.0" ||
      typeof parsed.method !== "string"
    ) {
      const errResp: JSONRPCResponse = {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "Invalid Request" },
      };
      return JSON.stringify(errResp);
    }

    const resp = await proxy.handleRequest(parsed);
    // Notifications have no id; still recorded/replayed, return null for notifications unless error
    if (parsed.id === undefined && !resp.error) {
      return null;
    }
    return JSON.stringify(resp);
  };

  const handleLines = async (chunk: string): Promise<string[]> => {
    const out: string[] = [];
    for (const line of chunk.split(/\r?\n/)) {
      const res = await handleLine(line);
      if (res !== null) {
        out.push(res);
      }
    }
    return out;
  };

  return { handleLine, handleLines };
}

export function createStreamableHTTPHandler(options: {
  vcr: VCRController;
  provider?: string;
  target?: string;
  forward?: (req: JSONRPCRequest, httpReq: Request) => Promise<JSONRPCResponse>;
}): (request: Request) => Promise<Response> {
  const provider = options.provider ?? "mcp-http";

  return async (request: Request): Promise<Response> => {
    if (request.method.toUpperCase() !== "POST") {
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32600, message: "Method Not Allowed: expected POST" },
        }),
        {
          status: 405,
          headers: { "content-type": "application/json" },
        }
      );
    }

    let rpcReq: JSONRPCRequest;
    try {
      rpcReq = (await request.json()) as JSONRPCRequest;
    } catch {
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "Parse error: invalid JSON" },
        }),
        {
          status: 400,
          headers: { "content-type": "application/json" },
        }
      );
    }

    if (
      typeof rpcReq !== "object" ||
      rpcReq === null ||
      rpcReq.jsonrpc !== "2.0" ||
      typeof rpcReq.method !== "string"
    ) {
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32600, message: "Invalid JSON-RPC 2.0 Request" },
        }),
        {
          status: 400,
          headers: { "content-type": "application/json" },
        }
      );
    }

    const proxy = createMCPServerProxy({
      vcr: options.vcr,
      provider,
      target: options.target ?? request.url,
      transport: "streamable-http",
      forward: async (r) => {
        if (!options.forward) {
          return {
            jsonrpc: "2.0",
            id: r.id ?? null,
            error: {
              code: -32601,
              message: `No live upstream forwarder configured for method "${r.method}"`,
            },
          };
        }
        return options.forward(r, request);
      },
    });

    const rpcResp = await proxy.handleRequest(rpcReq);
    if (rpcReq.id === undefined && !rpcResp.error) {
      return new Response(null, {
        status: 202,
        headers: {
          "x-evalvcr-transport": "streamable-http",
        },
      });
    }
    return new Response(JSON.stringify(rpcResp), {
      status: 200,
      headers: {
        "content-type": "application/json",
        "x-evalvcr-transport": "streamable-http",
      },
    });
  };
}
