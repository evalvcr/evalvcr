# Roadmap

This roadmap tracks shipped milestones and upcoming work for `evalvcr`, along with explicit non-goals. Active roadmap progress is tracked in GitHub Issues (see [Issue #212](https://github.com/evalvcr/evalvcr/issues/212)).

## Shipped Releases

### v0.7.0 (2026-12-31) - Chaos Replay, `doctor` Hygiene, Baseline Diff Gates, Python MCP & Playground v2

- **Deterministic Fault Injection & `evalvcr doctor`:** Added Mulberry32 PRNG chaos fault-injection engine (#189), `evalvcr doctor` hygiene linter + `.pre-commit-hooks.yaml` (#201, #209), and SARIF 2.1.0 diagnostics for `verify`, drift, and misses (#200).
- **Python Companion, Conformance & Schemas:** Added zero-dependency Python `evalvcr mcp [--root <dir>]` stdio server parity (#184), `evalvcr diff --compact` parity (#177), Streamable HTTP MCP `Mcp-Session-Id` resumption conformance (#174), `forbiddenTools` / `forbidden_tools` (#175), baseline Report v1 diff & budget gates (#203), Draft 2020-12 v1 JSON Schemas (#176, #202), and offline multi-agent handoff `pytest` VCR recipe (#173).
- **Playground v2 & Assurance Hardening:** Shipped Playground v2 normalizer sandbox, closest-candidate diff, and client-side schema/policy inspector (#185, #187), plus record-time scrub collision detection and assurance boundary docs (#198).

### v0.6.0 (2026-12-18) - Framework Recipes, Volatile-Field Normalizers, Miss Diagnostics & Signed Tags

- **Framework Recipes & MCP Conformance:** Added runnable offline VCR recipes for Claude Agent SDK over MCP `stdio` (#152), Vercel AI SDK tool calls (#164), and PydanticAI structured tool calls with `pytest` (#165), plus shared TS/Python MCP edge-case and streaming normalization conformance vectors (#163).
- **Normalizers, Diagnostics & Scorers:** Added built-in `volatileFieldsPreset` / `volatile_fields_preset` across TypeScript and Python (#161), closest-candidate index and scrubbed field-level diff diagnostics on cassette misses (#162), and the deterministic `allowedToolsOnly` atomic scorer in `@evalvcr/scorers` (#159, #160).
- **Signed Release Tags:** Enabled cryptographically signed Git release tags (`git tag -s`) backed by `.github/allowed_signers` verification in `SECURITY.md`.

### v0.5.0 (2026-12-16) - MCP Server Mode, Framework Recipes & OpenSSF Gold Readiness

- **Zero-Dependency MCP Stdio Server:** Added `evalvcr mcp [--root <dir>]` exposing `evalvcr_inspect_cassette`, `evalvcr_verify_cassette`, `evalvcr_scrub_check`, and `evalvcr_diff_reports`, published to the Official MCP Registry as `io.github.evalvcr/evalvcr` (#143).
- **Framework Recipes & CLI Diagnostics:** Added offline `pytest` VCR recipes for OpenAI Agents SDK (#146) and LangGraph `ToolNode` (#147), plus compact CI diff output via `evalvcr diff --compact` (#144).
- **Property Tests & OpenSSF Gold Progress:** Added seeded RFC 8785 JCS and scrubber property tests (#145), per-file SPDX headers, and `SECURITY_REVIEW.md` (#142), raising weighted TypeScript coverage to `95.97%` statements / `89.88%` branches (#148) and advancing OpenSSF Best Practices (`#17957`) to Silver `100%` and Gold `91%`.

### v0.4.0 / v0.4.1 (2026-12-16) - Verification CLI, Playground Overhaul & Signed Releases

- **Verification & Diagnostics:** Added read-only `evalvcr verify` across TypeScript and Python (#111), optional `verify-cassettes` in the Composite GitHub Action (#124), structured JUnit `<properties>` on drift (#112), and MCP `tools/list` schema diff summaries (#119).
- **Offline Recipes & Benchmark:** Added runnable offline VCR recipes for Anthropic Messages (#113), Python async `httpx` SSE streaming (#126), Google Gemini (#128), and a reproducible offline CI benchmark (#127).
- **Supply-Chain & Playground:** Shipped GitHub Release artifact attestations, reproducible build checks (`pnpm run verify:reproducible`), light-first Swiss DevTools Playground with Markdown/JSON exports (#114, #132), and GitHub Marketplace Action metadata fixes (`v0.4.1`).

### v0.3.0 (2026-12-14) - Request Normalizers, Async Streaming & Bedrock Recipe

- **Cross-Language Parity:** Added opt-in shape-preserving request normalizers (`uuid`, `iso8601`, `unixTimestamp`, `pattern`, `field`) across TypeScript and Python (#104) and Python async `httpx` streaming capture/replay (#95).
- **Recipes & Reusable CI:** Added zero-dependency AWS Bedrock Converse offline VCR recipe (#100) and reusable strict-replay GitHub Actions workflow (#93).

## Upcoming Releases

### v0.8.0 - OpenSSF Gold Governance & Offline OpenTelemetry Trace Export

- **OpenSSF Gold Governance (`bus_factor >= 2` & `two_person_review`):** Onboard at least one repeat external co-maintainer with commit and release review rights under `GOVERNANCE.md` and sustain `>= 50%` independent peer review across pre-release changes (#212).
- **OpenTelemetry GenAI OTLP/JSON Export:** Add zero-dependency offline OTLP/JSON trace export (`ExportTraceServiceRequest`) for `CassetteV1` and `ReportV1` across TypeScript and Python (#179).

### v1.0.0 - Schema Stability & Long-Term Support

- **Frozen v1 Schema Guarantees:** Long-term backward-compatibility commitments for `evalvcr.cassette.v1` and `evalvcr.report.v1` across TypeScript and Python.
- **Hardened CI Action Ecosystem:** Versioned composite Action releases with documented upgrade paths and comprehensive regression test coverage.

## Explicit Non-Goals (What `evalvcr` Will Not Do)

- **No SaaS Paywalls or Vendor Lock-In:** `evalvcr` is MIT-licensed and local-first; cassettes and reports remain open, documented JSON schemas.
- **No Mandatory Cloud Backend or Telemetry:** Offline replay and verification will never require an account, API key, or background network telemetry.
- **No Third-Party Runtime Dependencies in Core Packages:** `evalvcr`, `@evalvcr/scorers`, `@evalvcr/storage-neon`, `@evalvcr/playground`, and `python/evalvcr` rely solely on Node.js (`>= 20`) and Python (`>= 3.10`) standard libraries at runtime.
