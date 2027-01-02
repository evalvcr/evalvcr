// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/interceptors/index.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | interceptors barrel export

export {
  wrapMCPClient,
  createMCPServerProxy,
  createStdioJSONRPCHandler,
  createStreamableHTTPHandler,
  type JSONRPCRequest,
  type JSONRPCResponse,
  type MCPClientLike,
  type WrapMCPClientOptions,
  type MCPServerProxyOptions,
} from "./mcp.js";

export { wrapAISDKModel, type AISDKModelLike } from "./ai-sdk.js";

export {
  wrapAnthropic,
  wrapClaudeAgent,
  type AnthropicClientLike,
  type ClaudeAgentRunnerLike,
} from "./anthropic.js";

export { wrapOpenAI, type OpenAIClientLike } from "./openai.js";

export {
  wrapGoogleGenAI,
  type GoogleGenAIClientLike,
  type GoogleGenAIModelsLike,
} from "./gemini.js";

export {
  createVCRFetch,
  DEFAULT_MAX_FETCH_RESPONSE_BYTES,
  type CreateVCRFetchOptions,
} from "./fetch.js";

export {
  DEFAULT_MAX_STREAM_CHUNKS,
  DEFAULT_MAX_CAPTURE_BYTES,
  type StreamCaptureOptions,
} from "./stream-utils.js";
