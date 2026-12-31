<div align="center">

# evalvcr

**Local-first AI-agent & MCP evaluation and deterministic VCR cassette testing suite.**

Record LLM, Claude Agent SDK, OpenAI, Vercel AI SDK, and MCP (`stdio` + Streamable HTTP) interactions once, scrub secrets and PII automatically before disk writes, and replay deterministically (with optional chaos fault injection) in TypeScript, Python (`pytest`), Docker, or GitHub Actions, with **zero** third-party runtime dependencies and **zero** telemetry.

[![CI](https://github.com/evalvcr/evalvcr/actions/workflows/ci.yml/badge.svg)](https://github.com/evalvcr/evalvcr/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/evalvcr?color=10b981)](https://www.npmjs.com/package/evalvcr)
[![PyPI](https://img.shields.io/pypi/v/evalvcr?color=3776ab)](https://pypi.org/project/evalvcr/)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17957/badge)](https://www.bestpractices.dev/projects/17957)
[![M8ven Verified](https://m8ven.ai/badge/mcp/evalvcr-evalvcr-2a9w6j?v=de8d15cbf537463a3e2723b5f6ee75c1&variant=verified)](https://m8ven.ai/mcp/evalvcr-evalvcr-2a9w6j?s=readme)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)

**[Documentation](https://evalvcr.mintlify.site)** · **[Interactive Playground](https://evalvcr.vercel.app)** · **[GitHub Marketplace](https://github.com/marketplace/actions/evalvcr-agent-mcp-eval)** · **[npm](https://www.npmjs.com/package/evalvcr)** · **[PyPI](https://pypi.org/project/evalvcr/)** · **[Docker Hub](https://hub.docker.com/r/evalvcr/evalvcr)** · **[Glama](https://glama.ai/mcp/servers/evalvcr/evalvcr)** · **[Good First Issues](https://github.com/evalvcr/evalvcr/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22)**

</div>

---

![evalvcr architecture diagram](docs/assets/evalvcr-architecture.svg)

## Why `evalvcr`?

Testing AI agents and Model Context Protocol (MCP) servers in CI breaks down when suites call live model APIs: runs turn flaky, slow, expensive, and unsafe to execute on untrusted pull requests.

`evalvcr` solves this with **open, deterministic VCR cassettes (`evalvcr.cassette.v1`)** and **structured evaluation reports (`evalvcr.report.v1`)** shared identically across TypeScript and Python:

- **Zero External Runtime Dependencies:** `evalvcr`, `@evalvcr/scorers`, `@evalvcr/storage-neon`, `@evalvcr/playground`, and Python `evalvcr` run on Node `>= 20` and Python `>= 3.10` standard libraries alone.
- **Pre-Disk Secret & PII Scrubbing:** A deterministic 7-step ASCII scrubber redacts sensitive headers, PEM keys, database/URL passwords (including `@` inside passwords), query secrets, API/Bearer/JWT tokens (including `\u00xx` unicode-escaped tokens and secrets inside object keys), US SSNs, Luhn-validated payment cards, and email addresses *before* writing cassettes and *before* hashing fingerprints.
- **Strict Drift Detection & Opt-In Normalizers:** `strict` mode enforces exact `seq` ordering and canonical JSON (JCS-aligned) SHA-256 fingerprints, emitting field-level diffs when prompts, tools, or MCP parameters drift, structured JUnit `<properties>` (`evalvcr.cassette`, `evalvcr.seq`, `evalvcr.firstDiffPath`), and opt-in shape-preserving request normalizers (`uuidNormalizer`, `iso8601Normalizer`, `unixTimestampNormalizer`, `patternNormalizer`, `fieldNormalizer`) across TypeScript and Python.
- **Deterministic Fault Injection & Chaos Replay:** Inject repeatable HTTP 429/503s, timeouts (bounded by `maxTotalDelayMs`), truncated SSE/SDK streams, malformed JSON bodies, and MCP JSON-RPC tool errors during replay without mutating cassettes on disk, using the exact same Mulberry32 PRNG sequence across TypeScript and Python.
- **Read-Only Verification & CI Regression Budget Gates:** `evalvcr verify` validates Cassette v1 and Report v1 schemas, scrubbing status, canonical SHA-256 fingerprints, and finding evidence without mutating disk. `evalvcr diff` compares cassettes or Report v1 runs in both TypeScript and Python with `--max-score-drop`, `--max-latency-increase-pct`, `--max-token-increase-pct`, `--max-cost-increase-usd`, and `--fail-on-new-finding` gates.
- **MCP + Multi-SDK Native:** Intercepts MCP Client & Server (`stdio` and Streamable HTTP JSON-RPC 2.0), Vercel AI SDK (`wrapAISDKModel`), Anthropic / Claude Agent SDK (`wrapAnthropic`, `wrapClaudeAgent`), OpenAI (`wrapOpenAI`), Google Gemini (`wrapGoogleGenAI`), and `fetch` (`createVCRFetch`), including streaming replay.
- **24 Atomic Scorers (24/24 TS & Python Parity):** 14 quality, tool, and budget scorers (including `allowedToolsOnly` / `allowed_tools_only` and `forbiddenTools` / `forbidden_tools`), 9 SARIF-compatible security/integrity guards, and SHA-256 cached `llmJudge` / `llm_judge`.
- **Smooth `evalite` Migration:** Ships `evalvcr/evalite-compat` and `evalvcr migrate-evalite` (`--dry-run` / `--write`) for teams moving off the archived `evalite` package.

---

## Deterministic Fault Injection & Chaos Replay

Agents rarely fail on happy-path mocks; they fail when an upstream returns HTTP 429 mid-loop, drops an SSE stream halfway through a tool call, returns malformed JSON, or an MCP tool errors out. `evalvcr` injects deterministic faults on top of recorded cassettes offline, never firing in `record` mode and never modifying `.evalvcr.json` files on disk.

```ts
import {
  VCREngine,
  malformedJsonFault,
  mcpToolErrorFault,
  rateLimitFault,
  timeoutFault,
  truncatedStreamFault,
} from "evalvcr";

const vcr = new VCREngine({
  name: "retry-resilience",
  mode: "strict",
  faultSeed: 42, // Identical Mulberry32 PRNG sequence across TypeScript and Python
  faults: [
    rateLimitFault({ seq: 0, provider: "openai" }, { id: "rl-once" }),
    truncatedStreamFault({ provider: "anthropic" }, 2),
    mcpToolErrorFault({ mcpMethod: "tools/call", mcpToolName: "lookup_order" }, "Tool offline"),
    timeoutFault({ kind: "http.fetch", httpMethod: "POST" }, { delayMs: 0 }),
    malformedJsonFault({ targetIncludes: "/v1/orders" }),
  ],
});

// Transient faults leave consumeInteraction=false by default, so retry attempt 2
// replays the recorded 200 interaction and passes vcr.verifyComplete() cleanly.
const audit = vcr.getFaultHistory();
```

See [VCR Cassettes & Chaos Replay](https://evalvcr.mintlify.site/vcr-cassettes#deterministic-fault-injection--chaos-replay-opt-in) and [Python Companion](https://evalvcr.mintlify.site/python#deterministic-fault-injection--chaos-replay) for the identical Python API (`rate_limit_fault`, `truncated_stream_fault`, `mcp_tool_error_fault`, `timeout_fault`, `malformed_json_fault`).

---

## Interactive Playground

Inspect `.evalvcr.json` cassettes, trace waterfalls, strict replay drift diffs, deterministic chaos fault simulation, cassette doctor hygiene checks, 2-report regression budget gates, SARIF 2.1.0 diagnostics, OTLP/JSON GenAI trace exports, CSV/Markdown/JSON exports, and SVG badges directly in your browser at **[evalvcr.vercel.app](https://evalvcr.vercel.app)** (`connect-src 'none'`: files never leave your machine):

[![evalvcr Playground: Passing Run trace waterfall across MCP, LLM, and tool spans](docs/assets/playground-passing.png)](https://evalvcr.vercel.app)

*Split-pane trace waterfall (`Passing Run`) showing nested `eval -> mcp -> llm -> tool` spans, token/latency telemetry, syntax-highlighted JSON payload inspection, and one-click CSV export.*

[![evalvcr Playground: Strict Replay Drift diff catching model, temperature, and tool-argument mutations](docs/assets/playground-drift.png)](https://evalvcr.vercel.app)

*Cross-language (`typescript -> python`) strict replay drift viewer pinpointing canonical JCS SHA-256 mismatches, mutated tool arguments (`amountUsd: 49 -> 490`), and unexpected HTTP calls.*

---

## How `evalvcr` Compares (2026)

Every evaluation tool makes different architectural trade-offs. Here is where `evalvcr` fits alongside the tools teams actually run in 2026:

| Capability | `evalvcr` | `promptfoo` | `pydantic-evals` | `inspect-ai` | `vcrpy` / `MSW` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Primary strength** | Offline CI replay, MCP/SDK drift detection, chaos replay | Prompt/model matrices, red-teaming & guardrails | Typed Python evals with PydanticAI, OTel & Logfire | Sandboxed Docker/VM agent benchmarks & safety evals | General-purpose single-language HTTP recording/mocking |
| **Cross-language VCR cassettes (JCS / SHA-256)** | Yes (TS <-> Python byte parity) | Response cache (not strict VCR) | No | Eval log replay (Python) | Single-language HTTP only |
| **MCP `stdio` + Streamable HTTP replay** | Yes (JSON-RPC 2.0) | Live MCP targets | Live via PydanticAI | Live MCP inside sandboxes | HTTP only (no `stdio`) |
| **Pre-disk secret & PII scrubbing** | Built-in 7-step scrubber before hash/write | Manual / custom redaction | OTel span processors | Manual | Custom filter hooks |
| **Deterministic chaos / fault replay** | Built-in (429, SSE truncation, MCP errors, Mulberry32) | No | Custom mocks | Custom solvers | Custom handlers |
| **Runtime dependencies** | Zero (Node `>= 20` / Python `>= 3.10` stdlib) | Node ecosystem | Pydantic & OTel stack | Python ML & container stack | Language-specific HTTP libs |
| **Where that tool wins** | Offline zero-key PR gates, TS+Py parity, chaos replay | Broadest provider matrix, adversarial red-teaming, comparison UI | Tight PydanticAI typing and Logfire observability | Full container/VM sandboxes for multi-step coding tasks | Drop-in mocking for general REST/web apps outside LLM/MCP |

*Migrating from `evalite`? `evalite` is archived/deprecated; `evalvcr` includes `evalvcr/evalite-compat` and `evalvcr migrate-evalite` (`--dry-run` / `--write`) to migrate existing suites.*

---

## Quick Start (TypeScript)

```bash
npm install -D evalvcr @evalvcr/scorers
```

Or clone this repository and run the offline MCP + LLM demo right away (no API keys required):

```bash
git clone https://github.com/evalvcr/evalvcr.git
cd evalvcr && pnpm install && pnpm build && pnpm demo
```

```text
evalvcr PASSED (mode=strict, threshold=0.7, duration=10.4ms)
Suites: 1/1 passed | Cases: 2/2 passed | Avg Score: 100.0% | Pass Rate: 100.0%

  [PASS] support-agent-mcp (examples/ts-agent-eval/agent.eval.mjs, avg=100.0%)
    ✓ refund-lookup-and-reply - score 100.0%
    ✓ general-policy-reply - score 100.0%
```

See [`examples/`](examples/) for runnable TypeScript and Python (`pytest`) demos.

Create `evals/support-agent.eval.mjs` (or `.ts` on Node `>= 22.6`). This example wraps a real OpenAI client with `wrapOpenAI`, injects a deterministic HTTP 429 rate-limit fault on attempt 1 to prove retry logic works offline, and enforces tool allowlist + secret-leak guards. Leave `mode` unset inside `defineEval` so `--mode auto` records locally and `--mode strict` catches prompt, model, or tool-argument drift in CI:

```js
import OpenAI from "openai";
import { defineEval, rateLimitFault, wrapOpenAI } from "evalvcr";
import { allowedToolsOnly, secretLeakGuard, toolCallAccuracy } from "@evalvcr/scorers";

const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY ?? "replay-only" });

async function runWithRetry(client, prompt) {
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      return await client.chat.completions.create({
        model: "gpt-4o-mini",
        temperature: 0,
        messages: [{ role: "user", content: prompt }],
        tools: [
          {
            type: "function",
            function: {
              name: "lookup_order",
              parameters: { type: "object", properties: { orderId: { type: "string" } } },
            },
          },
        ],
      });
    } catch (err) {
      if (err?.status === 429 && attempt === 0) continue;
      throw err;
    }
  }
}

defineEval("support-agent-chaos", {
  scoreThreshold: 0.9,
  faultSeed: 42,
  faults: [rateLimitFault({ seq: 0, provider: "openai" }, { id: "rl-once" })],
  data: [
    {
      name: "retries-429-and-calls-lookup-order",
      input: "Check refund eligibility for order ORD-94821",
      expected: { toolCalls: [{ name: "lookup_order", args: { orderId: "ORD-94821" } }] },
    },
  ],
  scorers: [allowedToolsOnly(["lookup_order"]), toolCallAccuracy(), secretLeakGuard()],
  async task(input, ctx) {
    const client = wrapOpenAI(openai, ctx.vcr);
    const res = await runWithRetry(client, input);
    const msg = res.choices[0]?.message;
    const toolCalls = (msg?.tool_calls ?? []).map((tc) => ({
      name: tc.function.name,
      args: JSON.parse(tc.function.arguments || "{}"),
    }));
    return { text: msg?.content ?? "", toolCalls };
  },
});
```

If anyone later changes `model`, `temperature`, system instructions, or tool schemas without updating the cassette, `--mode strict` fails immediately with `CassetteDriftError` showing the exact field path diff without making a single network call.

Run evaluations locally or in CI:

```bash
# Record on first run, replay on subsequent runs
npx evalvcr run ./evals --mode auto

# Enforce strict sequence + SHA-256 fingerprint matching in CI
npx evalvcr run ./evals --mode strict --threshold 0.9 --fail-on error

# Gate PR report regressions against baseline score, cost, and new findings
npx evalvcr diff baseline-report.json actual-report.json --max-score-drop 0.02 --max-latency-increase-pct 15 --max-token-increase-pct 5 --max-cost-increase-usd 0.05 --fail-on-new-finding warning

# Open the built-in local Web UI (SQLite on Node 22.5+, JSON fallback on Node 20)
npx evalvcr serve --host 127.0.0.1 --port 4310
```

---

## Quick Start (Python & `pytest`)

`python/evalvcr` requires only Python `>= 3.10` stdlib (`pytest` is optional) and ships 24/24 scorer parity (including `allowed_tools_only`), Chaos Replay, and Report v1 diff budget gates:

```bash
pip install "evalvcr[pytest]"
# Or pure stdlib without pytest:
pip install evalvcr
```

Omit `mode` from `@pytest.mark.evalvcr(...)` so `--evalvcr-mode=auto` records locally and `--evalvcr-mode=strict` enforces CI:

```python
import pytest
from evalvcr import CassetteVCR, allowed_tools_only, exact_match


@pytest.mark.evalvcr(cassette="weather-agent")
def test_agent_replay(evalvcr_cassette: CassetteVCR) -> None:
    interaction = evalvcr_cassette.interact(
        kind="llm.chat",
        provider="anthropic",
        request={"method": "POST", "target": "/v1/messages", "body": {"prompt": "hi"}},
        execute=lambda: {"response": {"status": 200, "sdk": {"text": "hello"}}},
    )
    res = exact_match()({"output": interaction["response"]["sdk"]["text"], "expected": "hello"})
    assert res["score"] == 1.0
    policy = allowed_tools_only(["lookup_order"])({"input": "hi", "output": ["lookup_order"]})
    assert policy["passed"] is True
```

Run via `pytest` (for `@pytest.mark.evalvcr` tests) or `python -m evalvcr run` (for `define_eval` suites):

```bash
# Record once locally, then enforce strict replay in CI
pytest --evalvcr-mode=auto --evalvcr-cassette-dir=.evalvcr/cassettes
pytest --evalvcr-mode=strict --evalvcr-cassette-dir=.evalvcr/cassettes

# Or execute define_eval() suites and diff Report v1 files via CLI
python -m evalvcr run ./evals --mode strict
python -m evalvcr diff baseline-report.json actual-report.json --max-score-drop 0.02 --fail-on-new-finding error
```

Cassettes recorded in TypeScript replay strictly in Python and vice versa with identical JCS canonical JSON + SHA-256 fingerprints.

---

## CLI & Docker

```text
evalvcr run [paths...] [options]
  --format <pretty|json|sarif|markdown|junit>   Output format (default: pretty)
  --json                                  Alias for --format json
  --mode <record|replay|auto|strict>      VCR mode (default: replay)
  --threshold <0..1>                      Pass threshold override (default: 0.7)
  --fail-on <error|warning|off>           Exit non-zero on findings (default: error)
  --cassette-dir <dir>                    Cassette directory (default: .evalvcr/cassettes)
  --storage-dir <dir>                     Local SQLite/JSON storage directory (default: .evalvcr)
  --filter <pattern>                      Run suites or cases whose name contains pattern
  --no-persist                            Do not write the run to local storage
  --watch                                 Watch files and re-run on changes
  --output <file>                         Write formatted output to a file

evalvcr init [dir] [--ci] [--force] [--format pretty|json] [--json]
evalvcr diff <baseline.json> <actual.json> [--format pretty|json|markdown] [--json] [--compact] [--ignore-response] [--max-score-drop <0..1>] [--max-latency-increase-pct <num>] [--max-token-increase-pct <num>] [--max-cost-increase-usd <num>] [--fail-on-new-finding <error|warning|info|off>] [--output <file>]
evalvcr migrate-evalite [dir] [--dry-run|--write] [--native] [--format json|--json]
evalvcr serve [--host 127.0.0.1] [--port 4310] [--dir .evalvcr] [--cassette-dir <dir>]
evalvcr mcp [--root <dir>]
evalvcr inspect <file.json> [--format pretty|json] [--json] [--output <file>]
evalvcr verify [paths...] [--format pretty|json|sarif] [--json] [--fail-on error|warning|off] [--output <file>]
evalvcr doctor [paths...] [--format pretty|json|sarif] [--json] [--fail-on error|warning|off] [--max-bytes <n>] [--max-interactions <n>] [--max-age-days <n>] [--output <file>]
evalvcr scrub <path...> [--write]
evalvcr scrub <path...> --check [--format pretty|json] [--json]
evalvcr export <report-or-cassette.json> --format <sarif|markdown|json|junit|otlp> [--include-content] [--json] [--output <file>]
evalvcr --version
```

For local OpenTelemetry OTLP/JSON, see the [offline export example](examples/otlp-export/README.md), including TypeScript/Python parity and optional scrubbed content.

`evalvcr diff` compares two `evalvcr.cassette.v1` files (emitting `evalvcr.diff.v1`, exiting `1` on drift) or two `evalvcr.report.v1` files (emitting `evalvcr.report-diff.v1`, exiting `1` on regression) in both TypeScript and Python. For Report v1 diffs, pass optional regression budget gates (`--max-score-drop <0..1>`, `--max-latency-increase-pct <num>`, `--max-token-increase-pct <num>`, `--max-cost-increase-usd <num>`, `--fail-on-new-finding <error|warning|info|off>`) to enforce explicit CI budgets (`budget.passed` / `budget.breaches`). Pass `--compact` to keep totals and show only drifted, missing, extra, or regressed entries. For MCP `tools/list` comparisons, `evalvcr diff` summarizes added and removed names and changes to `inputSchema`. Pretty and Markdown views show the summary alongside field differences. JSON v1 entries include an optional `toolSummary` string only when a change is detected. The summary is omitted with `--ignore-response` or when tool names are ambiguous.

`evalvcr mcp [--root <dir>]` starts the zero-dependency read-only local MCP `stdio` server (available in both TypeScript and Python) exposing `evalvcr_inspect_cassette`, `evalvcr_verify_cassette`, `evalvcr_scrub_check`, and `evalvcr_diff_reports` confined to `--root`.

Run via the official multi-arch (`linux/amd64`, `linux/arm64`) non-root container image on [Docker Hub](https://hub.docker.com/r/evalvcr/evalvcr) (also mirrored publicly on [GHCR](https://github.com/evalvcr/evalvcr/pkgs/container/evalvcr)):

```bash
docker run --rm -v "$(pwd):/workspace" evalvcr/evalvcr:latest run ./evals --mode strict
# Or from GitHub Container Registry:
docker run --rm -v "$(pwd):/workspace" ghcr.io/evalvcr/evalvcr:latest run ./evals --mode strict

# Build and run the dedicated read-only MCP stdio container image:
docker build -f Dockerfile.mcp -t evalvcr-mcp .
docker run -i --rm -v "$(pwd):/workspace:ro" evalvcr-mcp
```

Exit codes: `0` = passed, `1` = evaluation threshold / drift / regression / budget gate / `--fail-on` failure, `2` = invalid CLI usage, missing file, or malformed schema (concise error on `stderr`, no stack trace).

---

## Packages & Integrations

| Component | Package / Path | Registry / Link | Purpose |
| :--- | :--- | :--- | :--- |
| Core Engine & CLI | `evalvcr` (`packages/core`) | [npm](https://www.npmjs.com/package/evalvcr) | VCR engine, chaos fault injection, 7-step scrubber, runner, interceptors, storage, local Web UI, MCP server, CLI |
| Atomic Scorers | `@evalvcr/scorers` (`packages/scorers`) | [npm](https://www.npmjs.com/package/@evalvcr/scorers) | 24 scorers (14 quality/tool/budget, 9 SARIF security/integrity guards, cached `llmJudge`) |
| Neon Adapter | `@evalvcr/storage-neon` (`packages/storage-neon`) | [npm](https://www.npmjs.com/package/@evalvcr/storage-neon) | Optional [Neon](https://neon.com) Postgres PR-branch evaluation run history storage |
| Python SDK | `evalvcr` (`python/evalvcr`) | [PyPI](https://pypi.org/project/evalvcr/) | Pure-Python stdlib VCR engine, chaos replay, 24/24 scorers, Report v1 diff + budget gates, MCP server, CLI, and `pytest11` plugin |
| Playground | `@evalvcr/playground` (`apps/playground`) | [Live App](https://evalvcr.vercel.app) | Browser-isolated (`connect-src 'none'`) trace waterfall, chaos simulator, doctor linter, regression budget gates, SARIF 2.1.0 & OTLP/JSON studio |
| GitHub Action | `action.yml` (`action/`) | [Source](action.yml) | Composite action writing Step Summary, SARIF 2.1.0, outputs, and opt-in sticky PR comments |
| Container | `Dockerfile` | [Docker Hub](https://hub.docker.com/r/evalvcr/evalvcr) | Multi-arch `node:22-alpine` non-root CLI image |
| MCP Container | `Dockerfile.mcp` | [Source](Dockerfile.mcp) | Non-root `node:22-alpine` read-only MCP `stdio` server image (`mcp --root /workspace`) |

---

## GitHub Action

```yaml
name: AI Evals
on:
  pull_request:

permissions:
  contents: read
  pull-requests: write

jobs:
  evalvcr:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: evalvcr/evalvcr@v0.7.0
        with:
          paths: ./evals
          mode: strict
          threshold: "0.8"
          fail-on: error
          comment: "true"
```

---

## Documentation

Full guides are live at **[evalvcr.mintlify.site](https://evalvcr.mintlify.site)** and maintained under [`docs/`](docs/):

- [Introduction](https://evalvcr.mintlify.site/index)
- [Quickstart](https://evalvcr.mintlify.site/quickstart)
- [CLI Reference](https://evalvcr.mintlify.site/cli)
- [VCR Cassettes, Scrubbing & Chaos Replay](https://evalvcr.mintlify.site/vcr-cassettes)
- [MCP & SDK Interceptors](https://evalvcr.mintlify.site/mcp-and-sdks)
- [Scorers & Security Guards](https://evalvcr.mintlify.site/scorers)
- [Python & pytest Companion](https://evalvcr.mintlify.site/python)
- [GitHub Action & CI](https://evalvcr.mintlify.site/ci-and-action) (including [Self-Hosting Run History with Neon](https://evalvcr.mintlify.site/ci-and-action#optional-neon-pr-branch-storage))
- [Migrating from Evalite](https://evalvcr.mintlify.site/migration-evalite)
- [Privacy Policy](https://evalvcr.mintlify.site/privacy) ([PRIVACY.md](PRIVACY.md))

---

## JSON Schemas and SDK conformance

The `evalvcr` npm package exports [Draft 2020-12 schemas](packages/core/schemas) for the five v1 artifact formats. Use `evalvcr/schemas/cassette.v1.json`, `evalvcr/schemas/report.v1.json`, `evalvcr/schemas/diff.v1.json`, `evalvcr/schemas/verify.v1.json`, or `evalvcr/schemas/report-diff.v1.json` with a JSON Schema validator.

From a built checkout, run `pnpm run verify:conformance` to compare the TypeScript and Python SDKs offline. See [the conformance vectors](ARCHITECTURE.md#conformance-vectors) for the fixture format and JSON output.

## Contributing

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md) for local setup, coding standards, testing policy, writing new scorers, and maintaining TS/Python schema parity. Project direction is tracked in [ROADMAP.md](ROADMAP.md), maintainer roles and decision-making in [GOVERNANCE.md](GOVERNANCE.md), privacy guarantees in [PRIVACY.md](PRIVACY.md), security disclosures and release verification in [SECURITY.md](SECURITY.md), threat modeling in [ASSURANCE_CASE.md](ASSURANCE_CASE.md), and releases in [CHANGELOG.md](CHANGELOG.md).

## License

[MIT](LICENSE) © 2026 `evalvcr` contributors
