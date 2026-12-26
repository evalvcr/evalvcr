# Architecture

![evalvcr Deterministic AI-Agent and MCP Evaluation Pipeline](docs/assets/evalvcr-architecture.svg)

`evalvcr` is an MIT-licensed, local-first AI-agent and Model Context Protocol (MCP) evaluation and deterministic VCR cassette testing suite. Every publishable runtime package (`evalvcr`, `@evalvcr/scorers`, `@evalvcr/storage-neon`, `apps/playground`, and Python `evalvcr`) has zero third-party runtime dependencies.

## 1. Repository Components

| Component | Package / Path | Runtime | Responsibilities |
| --- | --- | --- | --- |
| Core Engine & CLI | `evalvcr` (`packages/core`) | Node `>= 20` (ESM, zero runtime deps) | VCR Cassette v1 engine, 7-step secret/PII scrubber, RFC 8785 JCS canonical JSON & SHA-256 fingerprinting, shape-preserving request normalizers, `defineEval` runner, `evalite-compat`, MCP/AI-SDK/Anthropic/OpenAI/Gemini/`fetch` interceptors, streaming replay, `diff`/`verify`/`init`/`scrub` commands, SQLite/JSON storage, local web UI (`evalvcr serve`), reporters (`pretty`, JSON, JUnit XML, SARIF 2.1.0). |
| Atomic Scorers | `@evalvcr/scorers` (`packages/scorers`) | Node `>= 20` (ESM, depends only on `evalvcr`) | 24 modular single-file scorers: 14 deterministic quality, tool, and budget scorers, 9 SARIF-emitting security and integrity guards, plus opt-in cached `llmJudge`. |
| Optional History Adapter | `@evalvcr/storage-neon` (`packages/storage-neon`) | Node `>= 20` (ESM, depends only on `evalvcr`) | Optional Neon Serverless Postgres adapter for storing historical PR-branch evaluation runs via SQL-over-HTTP. |
| Python Companion | `evalvcr` on PyPI (`python/evalvcr`) | Python `>= 3.10` (stdlib-only; optional `pytest` extra) | Byte-compatible Cassette v1, Report v1, Diff v1, Verify v1, 7-step scrubber, async `httpx` / OpenAI / Anthropic / Gemini / MCP interceptors, 24 scorers, CLI, and guarded `pytest11` plugin. |
| Browser Playground | `@evalvcr/playground` (`apps/playground`) | Static Vite + TypeScript SPA (zero runtime deps) | Client-only trace waterfall, JSON/redaction inspector, drift diff viewer, security findings filter, Markdown/CSV/JSON exports, and SVG badge studio. |
| Composite GitHub Action | `action.yml` & `action/` | Node `>= 20` (ESM, zero runtime deps) | Runs `evalvcr` in CI, emits GitHub Job Summaries, produces SARIF 2.1.0 for Code Scanning, enforces `fail-on` thresholds, and posts opt-in sticky PR comments. |
| Container Image | `Dockerfile` | Non-root `node:22-alpine` (digest-pinned) | Multi-arch (`linux/amd64`, `linux/arm64`) CLI runtime exposing `/usr/local/bin/evalvcr`. |
| Verification Scripts | `scripts/` | Node `>= 20` (stdlib) | Deterministic replay benchmark (`benchmark.mjs`), coding-standards linter (`lint-check.mjs`), and reproducible build verifier (`verify-reproducible-build.mjs`). |

## 2. Core Data Flow

```text
Agent / Eval Task
  |
  v
[1] In-Process Interceptors (MCP stdio/HTTP, OpenAI, Anthropic, Gemini, AI SDK, fetch, Python async httpx)
  |
  v
[2] Pre-Disk 7-Step Secret & PII Scrubber (headers, PEM keys, DB/URL creds, tokens, SSNs, Luhn cards, emails)
  |
  v
[3] Canonical Request Envelope + Opt-In Normalizers -> RFC 8785 JCS JSON -> SHA-256 Fingerprint
  |
  +---> mode=record : execute live call -> scrub response -> write Cassette v1 (.evalvcr.json)
  +---> mode=replay : match cassette interaction offline (FIFO); throw CassetteMissError on miss (zero live fallback)
  +---> mode=auto   : replay existing cassette or record if missing
  +---> mode=strict : replay strictly from cassette; fail closed with CassetteDriftError on drift/miss
  |
  v
[4] Eval Runner (TS defineEval / Python runner & pytest11) -> 24 Atomic Scorers + Security Guards
  |
  v
[5] Report v1 (evalvcr.report.v1) -> Pretty CLI, JSON, JUnit XML, SARIF 2.1.0, Local UI, Storage, GitHub Action
```

Key pipeline invariants:

- **Scrub before hash and write:** Every recorded request and response passes through the 7-step deterministic scrubber prior to SHA-256 fingerprinting and disk write. Raw credentials never touch `.evalvcr.json` cassettes.
- **Zero external proxy process:** Interceptors wrap SDK clients, MCP transports, or `fetch()` directly in-process without TLS MITM proxies or sidecar daemons.
- **Deterministic streaming replay:** Streamed LLM and HTTP SSE responses are captured chunk-by-chunk, scrubbed across chunk boundaries (`cross-chunk` secret detection), and replayed as identical async chunks offline.

## 3. RFC 8785 JCS & Cross-Language Parity Contract

TypeScript (`packages/core/src/schemas.ts`, `packages/core/src/scrub.ts`) and Python (`python/evalvcr/src/evalvcr/cassette.py`, `python/evalvcr/src/evalvcr/scrub.py`) enforce byte-level parity across all versioned schemas (`evalvcr.cassette.v1`, `evalvcr.report.v1`, `evalvcr.diff.v1`, `evalvcr.verify.v1`, `evalvcr.report-diff.v1`):

- **Canonical Fingerprint Envelope:** Interaction hashes are computed over `SHA-256(JCS({ kind, provider, request }))`. Volatile authentication headers (`request.headers`) and auto-incrementing JSON-RPC IDs (`request.mcp.id`) are excluded so rotated API keys and dynamic request IDs replay cleanly without drift.
- **RFC 8785 JCS Rules:** Object keys are sorted by UTF-16 code-unit order (matching JavaScript `Array.prototype.sort` and explicit UTF-16 comparison in Python), numbers follow IEEE-754 ES6 serialization (`-0` normalized to `0`, non-finite numbers rejected by validators), and own `"__proto__"` keys are preserved safely without prototype pollution.
- **CamelCase Wire Format:** Both TypeScript and Python serialize identical camelCase field names so a cassette recorded in TypeScript replays strictly in Python and vice versa, verified continuously in `packages/core/test/interop.test.ts` and `python/evalvcr/tests/test_interop.py`.

### Conformance vectors

After `pnpm install` and `pnpm build`, run `pnpm run verify:conformance` or `node scripts/run-conformance.mjs --json`. The runner loads the built TypeScript packages and starts a single Python process against `python/evalvcr/src`. Set `PYTHON` to select a Python 3.10+ interpreter. The default search order is `python3`, then `python`.

Each [fixture group](packages/core/test/fixtures/conformance) declares `schemaVersion: "evalvcr.conformance.v1"` and an ordered `vectors` array. A vector specifies an exact `expected` value or a required `contains` substring for larger outputs. The latter still requires the SDKs to agree on the entire output. The `data/` directory contains the baseline and current cassettes and reports for the artifact and formatter groups.

The runner compares structured results in canonical JSON. It compares formatted text, including JUnit XML and indented SARIF 2.1.0 JSON, as UTF-8 bytes after converting CRLF to LF. On a mismatch it exits with code 1 and reports the category, one-based vector number and first differing byte offset without printing fixture values. A clean run exits with code 0.

## 4. Trust Boundaries & Security Controls

| Boundary | Threat Mitigated | Enforced Control |
| --- | --- | --- |
| **Offline CI Replay (`--mode strict`)** | Unexpected outbound API spend, flaky live calls, SSRF during CI | Fail-closed interceptors block unrecorded calls and throw `CassetteDriftError` (exit code `1`) with field-level `firstDiffPath`. |
| **Pre-Disk Scrubber & `evalvcr verify`** | Accidental commit of API keys, PEM keys, DB credentials, or PII | Linear `O(N)` 7-step ASCII scanners (bounded multi-pass idempotency, cross-chunk streaming scan); CI gates via `evalvcr scrub --check` and read-only `evalvcr verify`. |
| **Security & Integrity Guards** | Prompt injection, shell/SQL injection, path traversal, MCP tool poisoning, SSRF, secret/PII leakage | 9 deterministic guards in `@evalvcr/scorers` and `python/evalvcr`; every `SecurityFindingV1` scrubs `evidence` with `scrubText()` and includes actionable `remediation`. |
| **Browser Playground (`apps/playground`)** | Data exfiltration of uploaded cassettes/reports, XSS, CSV formula injection | Static SPA with strict CSP (`connect-src 'none'`), zero backend, zero telemetry, no production source maps, escaped Markdown/HTML exports, and CWE-1236 CSV neutralization. |
| **Local Web Inspector (`evalvcr serve`)** | DNS rebinding, path traversal outside cassette/storage roots, clickjacking | Loopback-only (`127.0.0.1`) bind, strict `Host` header validation, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, strict CSP, and `relative()`/`isFile()` path confinement. |
| **CI & Release Supply Chain** | Compromised actions, mutable dependencies, tampered release tarballs | SHA-pinned GitHub Actions, hash-pinned Python CI/release requirements, `--ignore-scripts` install in release jobs, OIDC Trusted Publishing (npm + PyPI), `pnpm run verify:reproducible`, `SHA256SUMS.txt`, and Sigstore-backed `actions/attest-build-provenance` on tagged GitHub Releases. |
