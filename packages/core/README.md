<div align="center">

# evalvcr

**Local-first AI-agent & MCP evaluation and deterministic VCR cassette testing suite.**

Record LLM, Claude Agent SDK, OpenAI, Vercel AI SDK, and MCP (`stdio` + Streamable HTTP) interactions once, scrub secrets and PII automatically before disk writes, and replay deterministically (with optional chaos fault injection) in TypeScript, Python (`pytest`), Docker, or GitHub Actions, with **zero** third-party runtime dependencies and **zero** telemetry.

[![CI](https://github.com/evalvcr/evalvcr/actions/workflows/ci.yml/badge.svg)](https://github.com/evalvcr/evalvcr/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/evalvcr?color=10b981)](https://www.npmjs.com/package/evalvcr)
[![PyPI](https://img.shields.io/pypi/v/evalvcr?color=3776ab)](https://pypi.org/project/evalvcr/)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17957/badge)](https://www.bestpractices.dev/projects/17957)
[![M8ven Verified](https://m8ven.ai/badge/mcp/evalvcr-evalvcr-2a9w6j?v=de8d15cbf537463a3e2723b5f6ee75c1&variant=verified)](https://m8ven.ai/mcp/evalvcr-evalvcr-2a9w6j?s=readme)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](https://github.com/evalvcr/evalvcr/blob/main/LICENSE)

**[Documentation](https://evalvcr.mintlify.site)** · **[Interactive Playground](https://evalvcr.vercel.app)** · **[npm](https://www.npmjs.com/package/evalvcr)** · **[PyPI](https://pypi.org/project/evalvcr/)** · **[Docker Hub](https://hub.docker.com/r/evalvcr/evalvcr)** · **[GitHub](https://github.com/evalvcr/evalvcr)**

</div>

---

![evalvcr architecture diagram](https://raw.githubusercontent.com/evalvcr/evalvcr/main/docs/assets/evalvcr-architecture.svg)

## Why `evalvcr`?

Testing AI agents and Model Context Protocol (MCP) servers in CI breaks down when suites call live model APIs: runs turn flaky, slow, expensive, and unsafe to execute on untrusted pull requests.

`evalvcr` solves this with **open, deterministic VCR cassettes (`evalvcr.cassette.v1`)** and **structured evaluation reports (`evalvcr.report.v1`)** shared identically across TypeScript and Python:

- **Zero External Runtime Dependencies:** `evalvcr`, `@evalvcr/scorers`, `@evalvcr/storage-neon`, `@evalvcr/playground`, and Python `evalvcr` run on Node `>= 20` and Python `>= 3.10` standard libraries alone.
- **Pre-Disk Secret & PII Scrubbing:** A deterministic 7-step ASCII scrubber redacts sensitive headers, PEM keys, database/URL passwords (including `@` in passwords), API/Bearer/JWT tokens (including `\u00xx` escapes and secret object keys), SSNs, Luhn-validated payment cards, and email addresses *before* writing cassettes and *before* hashing fingerprints.
- **Strict Drift Detection & Chaos Replay:** `strict` mode enforces exact `seq` ordering and canonical JSON (JCS-aligned) SHA-256 fingerprints with field-level diffs. Built-in chaos replay (`rateLimitFault`, `serviceUnavailableFault`, `timeoutFault`, `truncatedStreamFault`, `mcpToolErrorFault`, `malformedJsonFault`) injects repeatable offline faults using an identical Mulberry32 PRNG across TypeScript and Python without mutating cassettes on disk.
- **Read-Only Artifact Verification, Report Budget Gates & MCP Server:** `evalvcr verify` validates Cassette v1 and Report v1 artifacts read-only, `evalvcr diff` compares cassettes or reports with `--max-score-drop`, `--max-latency-increase-pct`, `--max-token-increase-pct`, `--max-cost-increase-usd`, and `--fail-on-new-finding` gates in both TypeScript and Python, and `evalvcr mcp [--root <dir>]` exposes read-only cassette/report inspection over local MCP `stdio`.
- **MCP + Multi-SDK Native:** Intercepts MCP Client & Server (`stdio` and Streamable HTTP JSON-RPC 2.0), Vercel AI SDK (`wrapAISDKModel`), Anthropic / Claude Agent SDK (`wrapAnthropic`, `wrapClaudeAgent`), OpenAI (`wrapOpenAI`), Google Gemini (`wrapGoogleGenAI`), and `fetch` (`createVCRFetch`), including streaming replay.
- **24 Atomic Scorers (24/24 TS & Python Parity):** 14 quality, tool, and budget scorers (including `allowedToolsOnly` / `allowed_tools_only`), 9 SARIF-compatible security/integrity guards, and SHA-256 cached `llmJudge`.
- **Smooth `evalite` Migration:** Ships `evalvcr/evalite-compat` and `evalvcr migrate-evalite` (`--dry-run` / `--write`) for teams migrating off the archived `evalite` package.

---

## Interactive Playground

Inspect `.evalvcr.json` cassettes, trace waterfalls, strict replay drift diffs, SARIF findings, CSV exports, and SVG badges locally in your browser at **[evalvcr.vercel.app](https://evalvcr.vercel.app)** (`connect-src 'none'`: files never leave your machine):

[![evalvcr Playground: Passing Run trace waterfall across MCP, LLM, and tool spans](https://raw.githubusercontent.com/evalvcr/evalvcr/main/docs/assets/playground-passing.png)](https://evalvcr.vercel.app)

[![evalvcr Playground: Strict Replay Drift diff catching model, temperature, and tool-argument mutations](https://raw.githubusercontent.com/evalvcr/evalvcr/main/docs/assets/playground-drift.png)](https://evalvcr.vercel.app)

---

## Quick Start (TypeScript)

```bash
npm install -D evalvcr @evalvcr/scorers
```

Create `evals/support-agent.eval.mjs` (or `.ts` on Node `>= 22.6`). Leave `mode` unset inside `defineEval` so `--mode auto` records locally and `--mode strict` enforces CI:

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

Run evaluations locally or in CI:

```bash
# Record on first run, replay on subsequent runs
npx evalvcr run ./evals --mode auto

# Enforce strict sequence + SHA-256 fingerprint matching in CI
npx evalvcr run ./evals --mode strict --threshold 0.9 --fail-on error

# Compare two Report v1 runs with explicit regression budget gates
npx evalvcr diff baseline-report.json actual-report.json --max-score-drop 0.02 --max-latency-increase-pct 15 --max-token-increase-pct 5 --max-cost-increase-usd 0.05 --fail-on-new-finding warning

# Open the built-in local Web UI (SQLite on Node 22.5+, JSON fallback on Node 20)
npx evalvcr serve --host 127.0.0.1 --port 4310
```

---

## Quick Start (Docker & Python)

Run the multi-arch (`linux/amd64`, `linux/arm64`) CLI container directly:

```bash
docker run --rm -v "$(pwd):/workspace" evalvcr/evalvcr:latest run ./evals --mode strict
# Also mirrored publicly on GitHub Container Registry:
docker run --rm -v "$(pwd):/workspace" ghcr.io/evalvcr/evalvcr:latest run ./evals --mode strict
```

Or install the pure-Python companion (`>= 3.10`, zero runtime dependencies, 24/24 scorer parity):

```bash
pip install "evalvcr[pytest]"
pytest --evalvcr-mode=strict --evalvcr-cassette-dir=.evalvcr/cassettes
```

---

## CLI Reference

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
evalvcr verify [paths...] [--format pretty|json] [--json]
evalvcr scrub <path...> [--write]
evalvcr scrub <path...> --check [--format pretty|json] [--json]
evalvcr export <report.json> --format <sarif|markdown|json|junit> [--json] [--output <file>]
evalvcr --version
```

`evalvcr diff` compares either two `evalvcr.cassette.v1` files or two `evalvcr.report.v1` files in both TypeScript and Python (`--compact` prints totals plus drifted or regressed entries only; `--max-score-drop`, `--max-latency-increase-pct`, `--max-token-increase-pct`, `--max-cost-increase-usd`, and `--fail-on-new-finding` enforce Report v1 CI regression gates). `evalvcr mcp [--root <dir>]` runs the read-only local MCP `stdio` server (`evalvcr_inspect_cassette`, `evalvcr_verify_cassette`, `evalvcr_scrub_check`, `evalvcr_diff_reports`).

Exit codes: `0` = passed, `1` = threshold / drift / regression / budget gate / verify / `--fail-on` failure, `2` = invalid CLI usage, missing file, or malformed schema.

---

## Documentation & Links

- **[Documentation (Mintlify)](https://evalvcr.mintlify.site):** [Quickstart](https://evalvcr.mintlify.site/quickstart) · [CLI](https://evalvcr.mintlify.site/cli) · [VCR Cassettes & Chaos Replay](https://evalvcr.mintlify.site/vcr-cassettes) · [MCP & SDKs](https://evalvcr.mintlify.site/mcp-and-sdks) · [Scorers](https://evalvcr.mintlify.site/scorers) · [Python](https://evalvcr.mintlify.site/python) · [GitHub Action & Neon Self-Hosting](https://evalvcr.mintlify.site/ci-and-action#optional-neon-pr-branch-storage) · [Privacy Policy](https://evalvcr.mintlify.site/privacy)
- **[Interactive Playground](https://evalvcr.vercel.app):** Inspect `.evalvcr.json` cassettes, trace waterfalls, drift diffs, and SARIF findings locally in your browser.
- **Companion Packages:** [`@evalvcr/scorers`](https://www.npmjs.com/package/@evalvcr/scorers) (24 atomic scorers & SARIF guards) · [`@evalvcr/storage-neon`](https://www.npmjs.com/package/@evalvcr/storage-neon) (self-hosted [Neon](https://neon.com) Serverless Postgres PR-branch run history)
- **[Runnable Examples](https://github.com/evalvcr/evalvcr/tree/main/examples)** · **[Contributing](https://github.com/evalvcr/evalvcr/blob/main/CONTRIBUTING.md)** · **[Privacy Policy](https://github.com/evalvcr/evalvcr/blob/main/PRIVACY.md)** · **[Security Policy](https://github.com/evalvcr/evalvcr/blob/main/SECURITY.md)** · **[Changelog](https://github.com/evalvcr/evalvcr/blob/main/CHANGELOG.md)**

## License

[MIT](https://github.com/evalvcr/evalvcr/blob/main/LICENSE) © 2026 `evalvcr` contributors
