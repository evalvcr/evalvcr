# Runnable `evalvcr` Examples

Self-contained examples that run 100% offline with zero API keys.

## 1. TypeScript MCP + LLM Strict Replay Demo

From the repository root:

```bash
pnpm install
pnpm build
pnpm demo
```

This runs `examples/ts-agent-eval/agent.eval.mjs` in `--mode strict` against the checked-in `.evalvcr.json` cassettes under `examples/ts-agent-eval/cassettes/` (writing local run history to `.evalvcr/demo`), verifying exact JCS SHA-256 fingerprints, `toolCallAccuracy`, `toolCallOrder`, `secretLeakGuard`, `piiLeakGuard`, and `latencyBudget`.

To re-record the demo cassettes locally:

```bash
node packages/core/dist/cli.js run examples/ts-agent-eval --mode record --cassette-dir examples/ts-agent-eval/cassettes --storage-dir .evalvcr/demo
```

## 2. Python Offline & Cross-Language Replay Demo

Includes both a standalone stdlib replay test and a `pytest` test that strictly replays the TypeScript MCP + LLM cassette (`support-agent-mcp--refund-lookup-and-reply.evalvcr.json`):

**macOS / Linux (bash / zsh):**

```bash
PYTHONPATH=python/evalvcr/src python examples/python-pytest/test_support_agent.py
PYTHONPATH=python/evalvcr/src pytest -p evalvcr.pytest_plugin examples/python-pytest/test_support_agent.py -v
```

**Windows (PowerShell):**

```powershell
$env:PYTHONPATH = "python/evalvcr/src"
python examples/python-pytest/test_support_agent.py
pytest -p evalvcr.pytest_plugin examples/python-pytest/test_support_agent.py -v
```

*(When installed via `pip install "evalvcr[pytest]"` or `pip install -e "./python/evalvcr[pytest]"`, pytest auto-loads the `evalvcr` plugin without `-p evalvcr.pytest_plugin`.)*

## 3. Ollama local REST replay

`examples/ollama-local-rest` records one Ollama `/api/chat` tool-calling turn and replays it with no Ollama process and no GPU:

```bash
pnpm build
node packages/core/dist/cli.js run examples/ollama-local-rest --mode strict --cassette-dir examples/ollama-local-rest/cassettes --no-persist
```

## 4. OpenAI-compatible local server replay

`examples/openai-compatible-local` records one `POST /chat/completions` tool-calling turn against a local OpenAI-compatible server (vLLM, llama.cpp, or LM Studio) and replays it with no server and no GPU:

```bash
pnpm build
node packages/core/dist/cli.js run examples/openai-compatible-local --mode strict --cassette-dir examples/openai-compatible-local/cassettes --no-persist
```

## 5. Azure OpenAI replay

`examples/azure-openai` records one Azure OpenAI `chat/completions` tool-calling turn (deployment in the URL path, `api-version` query parameter, `api-key` header) and replays it with no Azure credentials and no network:

```bash
pnpm build
node packages/core/dist/cli.js run examples/azure-openai --mode strict --cassette-dir examples/azure-openai/cassettes --no-persist
```

## 6. AWS Bedrock Converse replay

`examples/aws-bedrock` records one AWS Bedrock Converse `toolUse` turn (model ID in the URL path, Bedrock API key or SigV4 signed with `node:crypto`, no `@aws-sdk/*`) and replays it with no AWS credentials and no network:

```bash
pnpm build
node packages/core/dist/cli.js run examples/aws-bedrock --mode strict --cassette-dir examples/aws-bedrock/cassettes --no-persist
```

## 7. Anthropic Messages replay

`examples/anthropic-messages` records one Anthropic `POST /v1/messages` `tool_use` turn through `createVCRFetch` (`x-api-key` header redacted to `[REDACTED:SECRET]`, no `@anthropic-ai/sdk` dependency) and replays it with no Anthropic credentials and no network:

```bash
pnpm build
node packages/core/dist/cli.js run examples/anthropic-messages --mode strict --cassette-dir examples/anthropic-messages/cassettes --no-persist
```

## 8. Offline CI Speed & Determinism Benchmark

`examples/benchmark-ci-replay` replays a 25-turn agent + MCP eval suite (`50` recorded VCR interactions, `25` scrubbed `x-api-key` headers) across 3 consecutive strict offline runs, verifying zero network calls, identical SHA-256 output digests, and real p50/p95/total replay latency vs a disclosed simulated live-API reference baseline:

```bash
pnpm build
node examples/benchmark-ci-replay/run-benchmark.mjs
```

## 9. Python async `httpx` SSE streaming replay

[`examples/python-async-httpx`](python-async-httpx/README.md) records and strictly replays one streaming `POST /chat/completions` SSE turn through `wrap_async_http_client` (`Authorization` header redacted to `[REDACTED:SECRET]`, zero required third-party dependencies offline, optional `httpx` and `pytest` support):

**macOS / Linux (bash / zsh):**

```bash
PYTHONPATH=python/evalvcr/src python -B examples/python-async-httpx/stream_chat.py
PYTHONPATH=python/evalvcr/src python -B -m unittest examples/python-async-httpx/test_stream_chat.py -v
PYTHONPATH=python/evalvcr/src python -B -m evalvcr scrub examples/python-async-httpx/cassettes --check
```

**Windows (PowerShell):**

```powershell
$env:PYTHONPATH = "python/evalvcr/src"
python -B examples/python-async-httpx/stream_chat.py
python -B -m unittest examples/python-async-httpx/test_stream_chat.py -v
python -B -m evalvcr scrub examples/python-async-httpx/cassettes --check
```

## 10. Google Gemini offline VCR recipe

[`examples/google-gemini`](google-gemini/README.md) records one Google Gemini `POST /v1beta/models/{model}:generateContent` `functionCall` turn through `createVCRFetch` (`x-goog-api-key` header redacted to `[REDACTED:SECRET]`, no `@google/genai` dependency) and replays it with no Gemini credentials and no network:

```bash
pnpm build
node packages/core/dist/cli.js run examples/google-gemini --mode strict --cassette-dir examples/google-gemini/cassettes --no-persist
```

## 11. OpenAI Agents SDK with pytest

[Run the offline weather agent](openai-agents-sdk-pytest/README.md) to replay
two Chat Completions requests, execute a local tool and check its argument
and the final answer. The recipe also shows how to record a fresh synthetic
cassette without an API key.

## 12. LangGraph tool call with pytest

[Replay the inventory graph](langgraph-offline-vcr/README.md) to run a local
stock lookup between two recorded model turns. The example normalizes the
graph run ID and shows how strict replay catches a changed question.

## 13. Claude Agent SDK with MCP stdio

[Replay a library lookup](claude-agent-sdk-stdio/README.md) to check a tool
name, its arguments and the returned shelf. The second test records a call
to a local Claude Agent SDK tool over stdio and checks for argument drift.

## 14. Vercel AI SDK tool calls

[`examples/vercel-ai-sdk-vcr`](vercel-ai-sdk-vcr/README.md) records a two-turn
Vercel AI SDK `doGenerate` tool-call loop through `wrapAISDKModel`, executes
the local invoice lookup between turns, and replays strictly offline with zero
API keys or network calls:

```bash
pnpm build
node packages/core/dist/cli.js run examples/vercel-ai-sdk-vcr --mode strict --cassette-dir examples/vercel-ai-sdk-vcr/cassettes --no-persist
```

## 15. PydanticAI-style example with pytest

[Replay the structured order-status flow](pydantic-ai-offline-vcr/README.md) to
run a local tool call between two synthetic model turns and assert the structured
`OrderStatusResult` with zero external dependencies or API keys:

```bash
PYTHONPATH=python/evalvcr/src pytest -p evalvcr.pytest_plugin examples/pydantic-ai-offline-vcr/ -v
```

## 16. Multi-agent handoff with pytest

[Replay a CrewAI-style handoff](multi-agent-offline-vcr/README.md) from a
researcher to a reviewer. Check the order and count of local tool calls and
see how strict replay catches a change to the reviewer's instructions.

## 17. Offline OTLP/JSON trace export

[Export a synthetic redacted cassette](otlp-export/README.md) with both
the TypeScript and Python CLIs, compare byte-identical default and opt-in
content exports, and inspect trace metadata without contacting a collector.
