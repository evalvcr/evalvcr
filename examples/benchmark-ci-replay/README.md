# Offline CI Speed & Determinism Benchmark

Measure real wall-clock speed, zero-network isolation, and 3-run byte-level
determinism for a **25-turn agent + MCP eval suite** (`50` recorded VCR
interactions: `25` MCP `tools/call` + `25` LLM `POST /v1/messages` turns)
replaying strictly from a checked-in scrubbed cassette, alongside a clearly
disclosed simulated live-API reference baseline.

## 1-Command Run

From the repository root, after `pnpm install` and `pnpm build`:

```bash
node examples/benchmark-ci-replay/run-benchmark.mjs
```

Machine-readable JSON output (`evalvcr.ci-benchmark.v1`) or custom run count:

```bash
node examples/benchmark-ci-replay/run-benchmark.mjs --json
node examples/benchmark-ci-replay/run-benchmark.mjs --runs 5
```

You can also run the underlying 25-turn eval suite directly through the `evalvcr`
CLI and verify its cassette integrity and scrubbing:

```bash
node packages/core/dist/cli.js run examples/benchmark-ci-replay --mode strict --cassette-dir examples/benchmark-ci-replay/cassettes --no-persist
node packages/core/dist/cli.js scrub examples/benchmark-ci-replay/cassettes --check
node packages/core/dist/cli.js verify examples/benchmark-ci-replay/cassettes
```

## Verified Run Results

Captured from `node examples/benchmark-ci-replay/run-benchmark.mjs` on Node
`v24.22.3` (`win32-x64`), `--mode strict --no-persist`, against
`examples/benchmark-ci-replay/cassettes/ci-replay-benchmark--25-turn-agent-mcp-workflow.evalvcr.json`:

| Metric | `evalvcr` Strict Replay (Measured) | Live API Reference (Simulated)* | Impact |
| --- | ---: | ---: | ---: |
| Per-turn latency (p50) | **0.214 ms** | 970.00 ms | **4,537x faster** |
| Per-turn latency (p95) | **0.514 ms** | 2.17 s (2,170 ms) | **4,223x faster** |
| 25-turn suite total (mean / run) | **11.31 ms** | 24.25 s (24,250 ms) | **2,144x faster** |
| 3-run cumulative total | **33.94 ms** | 72.75 s (72,750 ms) | **2,144x faster** |
| Live network calls (3 runs) | **0** | 150 (50/run) | **100% offline** |
| API spend (per run / 3 runs) | **$0.0000 / $0.0000** | $0.1011 / $0.3033 | **100% cost saved** |
| Projected CI spend (300 PR runs/mo) | **$0.00** | $30.33 | **$30.33/mo saved** |
| Consecutive run pass rate | **3/3 (100.0%)** | Variable (sampling / rate limits) | **Deterministic** |
| Output & score digest stability | **100% identical** (`177872d9c00c...`) | Non-deterministic | **Byte-stable** |

- **Per-run measured totals:** Run 1: `18.96 ms`, Run 2: `7.57 ms`, Run 3: `7.41 ms`
- **Scorers executed on every run:** `toolCallAccuracy`, `toolCallOrder`,
  `secretLeakGuard`, `piiLeakGuard`, and `latencyBudget` (average score `100.0%`)
- **Zero-network proof:** During strict replay, `globalThis.fetch`, the
  `createVCRFetch` base transport, and the live MCP client are all replaced with
  fail-closed guards that throw and increment counters if invoked.
- **Scrubbing proof:** All `25` recorded `x-api-key` headers are redacted to
  `[REDACTED:SECRET]` (`redactedCount: 25`, `rulesApplied: ["sensitive-header"]`),
  passing both `evalvcr scrub --check` and `evalvcr verify`.

*\*Simulated Live-API Reference Disclosure:* The Live API Reference column is an
explicit analytical model — **zero live API calls or synthetic sleeps are
executed**. Assumptions: `850 ms` p50 / `1,850 ms` p95 per LLM call + `120 ms`
p50 / `320 ms` p95 per MCP tool call (`970 ms` p50 / `2,170 ms` p95 per turn),
and `$3.00 / 1M` input + `$15.00 / 1M` output tokens applied to the cassette's
`19,200` input + `2,900` output tokens per 25-turn run.
