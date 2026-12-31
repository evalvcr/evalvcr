# Changelog

All notable changes to `evalvcr` are documented in this file.
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.7.0] - 2026-12-31

### Added
- **Deterministic Fault-Injection & Chaos Replay Engine:** Added repeatable HTTP `429`/`503` rate-limit, timeout (bounded by `maxTotalDelayMs`), truncated SSE stream, malformed JSON, and MCP tool-error fault injection backed by identical Mulberry32 PRNG sequences across TypeScript and Python ([#178](https://github.com/evalvcr/evalvcr/issues/178), [#189](https://github.com/evalvcr/evalvcr/pull/189)).
- **`evalvcr doctor` Cassette Hygiene Linter & Pre-Commit Hooks:** Added `evalvcr doctor` (`evalvcr.doctor.v1` JSON, pretty, and SARIF 2.1.0 output) across TypeScript and Python alongside `.pre-commit-hooks.yaml` (`evalvcr-verify`, `evalvcr-doctor`) to catch unnormalized volatile fields, oversized cassettes, duplicate fingerprints, non-monotonic sequences, and unscrubbed secrets ([#201](https://github.com/evalvcr/evalvcr/pull/201), [#209](https://github.com/evalvcr/evalvcr/pull/209) thanks `@JayDev-27`).
- **Baseline Report Diff & Regression Budget Gates:** Added `evalvcr.report-diff.v1` comparison, `--max-score-drop`, `--max-latency-increase-pct`, `--max-token-increase-pct`, `--max-cost-increase-usd`, `--fail-on-new-finding`, and GitHub Action `baseline-report` inputs across TypeScript, Python, and the Composite Action ([#203](https://github.com/evalvcr/evalvcr/pull/203) thanks `@osirisnasbre`).
- **SARIF 2.1.0 Diagnostics for Verify, Drift & Misses:** Emitted SARIF 2.1.0 results for `evalvcr verify`, cassette drift, and strict replay misses across TypeScript, Python, Playground, and the Composite GitHub Action ([#200](https://github.com/evalvcr/evalvcr/pull/200)).
- **Python `evalvcr mcp` Stdio Server & Containerized MCP Distribution:** Added zero-dependency Python `evalvcr mcp [--root <dir>]` stdio server parity (`evalvcr_inspect_cassette`, `evalvcr_verify_cassette`, `evalvcr_scrub_check`, `evalvcr_diff_reports`), plus `glama.json` and `Dockerfile.mcp` ([#184](https://github.com/evalvcr/evalvcr/pull/184), [#190](https://github.com/evalvcr/evalvcr/pull/190), [#191](https://github.com/evalvcr/evalvcr/pull/191) thanks `@wilsonccccc`).
- **Playground v2 (`@evalvcr/playground`):** Added live volatile-field normalizer sandbox, closest-candidate miss diff inspector, multi-agent / MCP session-resumption / `forbiddenTools` presets, and client-side Draft 2020-12 schema and policy scorer inspector ([#185](https://github.com/evalvcr/evalvcr/pull/185)).
- **Full Draft 2020-12 Schema Bundle & Unified Cross-Language Conformance Suite:** Published Draft 2020-12 JSON Schemas for `evalvcr.cassette.v1`, `evalvcr.report.v1`, and remaining `v1` artifacts alongside `pnpm run verify:conformance` (`34/34` checks) and `24/24` scorer parity across TypeScript and Python ([#175](https://github.com/evalvcr/evalvcr/pull/175), [#176](https://github.com/evalvcr/evalvcr/pull/176), [#202](https://github.com/evalvcr/evalvcr/pull/202) thanks `@osirisnasbre`).
- **Compact Cassette Diff, Streamable HTTP MCP Session Resumption & Multi-Agent Recipe:** Added Python `evalvcr diff --compact` parity ([#177](https://github.com/evalvcr/evalvcr/pull/177) thanks `@osirisnasbre`), Streamable HTTP MCP `Mcp-Session-Id` / `Last-Event-ID` conformance vectors ([#174](https://github.com/evalvcr/evalvcr/pull/174) thanks `@osirisnasbre`), and offline multi-agent handoff `pytest` VCR recipe (`examples/multi-agent-offline-vcr`, [#173](https://github.com/evalvcr/evalvcr/pull/173) thanks `@osirisnasbre`).

### Fixed
- **Cross-Runtime Hardening, Scrub Collision Detection & Windows LF Parity:** Added record-time scrub collision detection, fallback tracking documentation, assurance boundary clarifications ([#187](https://github.com/evalvcr/evalvcr/pull/187), [#188](https://github.com/evalvcr/evalvcr/pull/188), [#193](https://github.com/evalvcr/evalvcr/pull/193), [#198](https://github.com/evalvcr/evalvcr/pull/198), [#199](https://github.com/evalvcr/evalvcr/pull/199)), SonarCloud cleanup ([#192](https://github.com/evalvcr/evalvcr/pull/192)), collision-free duplicate report case indexing across `diff.ts` and `diff.py`, and consistent LF (`\n`) stdio output on Windows Python CLI invocations.

## [0.6.0] - 2026-12-18

### Added
- **Deterministic `allowedToolsOnly` Atomic Scorer:** Added `allowedToolsOnly` to `@evalvcr/scorers` enforcing explicit tool allowlists across LLM and MCP `tools/call` spans while ignoring non-call MCP discovery spans (`tools/list`, `initialize`) ([#158](https://github.com/evalvcr/evalvcr/issues/158), [#159](https://github.com/evalvcr/evalvcr/pull/159) thanks `@abubokkor-cse`, [#160](https://github.com/evalvcr/evalvcr/pull/160)).
- **Built-In Volatile-Fields Request Normalizer Preset:** Added `volatileFieldsPreset` (TypeScript) and `volatile_fields_preset` (Python) covering common dynamic fields (`id`, `created`, `request_id`, `timestamp`) with cross-language SHA-256 fingerprint parity ([#155](https://github.com/evalvcr/evalvcr/issues/155), [#161](https://github.com/evalvcr/evalvcr/pull/161) thanks `@JayDev-27`).
- **Enhanced Cassette Miss Diagnostics:** Surfaced the closest candidate interaction index and scrubbed field-level diffs when strict replay encounters a cassette miss across TypeScript and Python ([#156](https://github.com/evalvcr/evalvcr/issues/156), [#162](https://github.com/evalvcr/evalvcr/pull/162) thanks `@JayDev-27`).
- **Shared MCP Edge-Case & Streaming Normalization Conformance Vectors:** Added cross-language TypeScript and Python conformance fixtures verifying MCP transport edge cases and streaming normalization parity ([#157](https://github.com/evalvcr/evalvcr/issues/157), [#163](https://github.com/evalvcr/evalvcr/pull/163) thanks `@JayDev-27`).
- **Three New Runnable Offline Framework VCR Recipes:** Added offline replay recipes for Claude Agent SDK over MCP `stdio` (`examples/claude-agent-sdk-stdio`, [#152](https://github.com/evalvcr/evalvcr/pull/152) thanks `@osirisnasbre`), Vercel AI SDK tool calls (`examples/vercel-ai-sdk-vcr`, [#153](https://github.com/evalvcr/evalvcr/issues/153), [#164](https://github.com/evalvcr/evalvcr/pull/164) thanks `@JayDev-27`), and PydanticAI structured tool calls with `pytest` (`examples/pydantic-ai-offline-vcr`, [#154](https://github.com/evalvcr/evalvcr/issues/154), [#165](https://github.com/evalvcr/evalvcr/pull/165) thanks `@JayDev-27`).
- **Cryptographically Signed Git Version Tags:** Added `.github/allowed_signers` and offline SSH tag-signature verification instructions in `SECURITY.md` starting with signed release tag `v0.6.0`.

## [0.5.0] - 2026-12-16

### Added
- **Zero-Dependency `evalvcr mcp` Stdio Server & Official MCP Registry Manifest:** Added local JSON-RPC 2.0 MCP server (`evalvcr mcp [--root <dir>]`) exposing `evalvcr_inspect_cassette`, `evalvcr_verify_cassette`, `evalvcr_scrub_check`, and `evalvcr_diff_reports`, alongside root `server.json` (`io.github.evalvcr/evalvcr`) and automated OIDC MCP Registry publishing in `release.yml` (#143).
- **Compact CI Diff Summaries (`evalvcr diff --compact`):** Added a concise `--compact` output mode for CI logs and PR summaries with unchanged exit codes (#144, thanks `@abubokkor-cse`).
- **Offline Framework Recipes (OpenAI Agents SDK & LangGraph):** Added runnable offline pytest recipes for OpenAI Agents SDK (`examples/openai-agents-sdk-pytest`, #146) and LangGraph `ToolNode` (`examples/langgraph-offline-vcr`, #147, thanks `@osirisnasbre`).
- **Deterministic Seeded Property Tests & Gold Coverage Suite:** Added seeded zero-dependency property tests for RFC 8785 JCS `canonicalJson` and `scrubValue` (#145, thanks `@abubokkor-cse`) plus 12 behavioral test suites across `@evalvcr/playground`, `@evalvcr/scorers`, and `evalvcr` raising weighted TypeScript coverage to `95.97%` statements (`8331/8681`) and `89.88%` branches (`7494/8338`) (#148).
- **OpenSSF Gold Security Hygiene:** Added per-file SPDX/copyright headers across source files and published `SECURITY_REVIEW.md` (#142), advancing OpenSSF Best Practices (`#17957`) to Silver `100%` and Gold `91%`.

## [0.4.1] - 2026-12-16

### Fixed
- **GitHub Marketplace Action Metadata:** Updated `action.yml` display name (`evalvcr Agent & MCP Eval`) to satisfy unique Marketplace naming rules and shortened `description` to `107` characters (`< 125` char Marketplace limit).
- **npm 11 OIDC Release Packaging:** Prefixed local tarball paths with `./` in `.github/workflows/release.yml` (#134).

## [0.4.0] - 2026-12-16

### Added
- **Verification CLI (`evalvcr verify`):** Read-only cassette, scrubbing, SHA-256 fingerprint, and report validation across TypeScript and Python (#111), plus optional `verify-cassettes` input in the Composite GitHub Action (#124, thanks @Christiansada).
- **Diagnostics & MCP Diffs:** Structured JUnit `<properties>` on replay drift (#112) and MCP `tools/list` schema change summaries in `evalvcr diff` across TypeScript and Python (#119).
- **Offline Recipes & CI Benchmark:** Runnable offline VCR examples for Anthropic Messages (#113), Python async `httpx` SSE streaming (#126), Google Gemini (#128), and a reproducible offline CI replay benchmark measuring `0.204 ms` p50 single-turn / `11.13 ms` 25-turn replay with `$0.00` API cost (#127).
- **Playground Overhaul & Exports:** Rebuilt `@evalvcr/playground` (`apps/playground`) into a light-first Swiss/DevTools engineering instrument (preserving dark mode toggle and `connect-src 'none'` CSP) with Markdown/JSON trace and drift diff export (#114, #132) and refreshed `README.md` architecture SVG (#129) and screenshots.
- **OpenSSF Silver Supply-Chain & Coverage:** Added `ARCHITECTURE.md`, `ROADMAP.md`, `ASSURANCE_CASE.md`, `REGRESSION_TESTS.md`, zero-dependency `scripts/lint-check.mjs` (`pnpm run lint`), two-pass `scripts/verify-reproducible-build.mjs` (`pnpm run verify:reproducible`), GitHub Release artifact + SLSA attestation uploads (`release.yml`), and raised TypeScript statement coverage to `85.71%` including `@evalvcr/playground` (#125, #130, #131).

## [0.3.0] - 2026-12-14

### Added
- **Opt-in Shape-Preserving Request Normalizers** across TypeScript (`uuidNormalizer`, `iso8601Normalizer`, `unixTimestampNormalizer`, `patternNormalizer`, `fieldNormalizer`) and Python (`uuid_normalizer`, `iso8601_normalizer`, `unix_timestamp_normalizer`, `pattern_normalizer`, `field_normalizer`) with full TS↔Python SHA-256 parity and `CassetteDriftError` enforcement on malformed shapes ([#98](https://github.com/evalvcr/evalvcr/issues/98), [#104](https://github.com/evalvcr/evalvcr/pull/104)).
- **Python Async `httpx` Streaming Capture & Strict Replay Parity** via stdlib `wrap_async_http_client` (`AsyncVCRHttpClient`, `AsyncVCRHttpResponse`, `AsyncVCRStreamContext`), supporting live pass-through recording, cross-chunk secret scrubbing, declared charset decoding, and bidirectional TS `createVCRFetch` streaming interop ([#87](https://github.com/evalvcr/evalvcr/issues/87), [#95](https://github.com/evalvcr/evalvcr/pull/95)).
- **Playground Shareable Client-Only URL Hash Filters & `?` Keyboard Shortcuts Dialog** preserving strict `connect-src 'none'` isolation, `Home`/`End` span navigation, and `c` JSON span copy ([#85](https://github.com/evalvcr/evalvcr/issues/85), [#96](https://github.com/evalvcr/evalvcr/pull/96)).
- **AWS Bedrock Converse Offline VCR Recipe** (`examples/aws-bedrock`) using zero-dependency `node:crypto` SigV4 + Bearer auth ([#91](https://github.com/evalvcr/evalvcr/issues/91), [#100](https://github.com/evalvcr/evalvcr/pull/100), thanks `@andrewcb22`).
- **Reusable Strict-Replay GitHub Actions Workflow** (`.github/workflows/reusable-evalvcr.yml`) with read-only `contents: read`, SHA-pinned actions, and `--ignore-scripts` dependency installs ([#93](https://github.com/evalvcr/evalvcr/pull/93)).

### Changed
- Shared Python launcher discovery (`python-bin.ts`) across TypeScript interop test suites ([#92](https://github.com/evalvcr/evalvcr/issues/92), [#94](https://github.com/evalvcr/evalvcr/pull/94), thanks `@forsakenhug`).
- Expanded Neon Serverless Postgres self-hosting guide and aligned `@evalvcr/storage-neon` and `evalvcr` npm metadata and companion links ([#97](https://github.com/evalvcr/evalvcr/pull/97), [#99](https://github.com/evalvcr/evalvcr/pull/99)).
- Upgraded dev toolchain to TypeScript `7.0.2` and Vite `8.4.2` with explicit `"types": ["node"]` in `tsconfig.base.json`, alongside updated pinned `node:22-alpine` Docker digest and `github/codeql-action` SHA ([#101](https://github.com/evalvcr/evalvcr/pull/101), [#102](https://github.com/evalvcr/evalvcr/pull/102), [#103](https://github.com/evalvcr/evalvcr/pull/103)).

## [0.2.1] - 2026-12-11

### Added
- **JUnit XML output (`--format junit`)** for `evalvcr run` and `evalvcr export` across TypeScript and Python with byte-identical UTF-8 XML 1.0 output, defensive report handling, zero runtime dependencies, and unchanged exit codes ([#78](https://github.com/evalvcr/evalvcr/pull/78), thanks `@andrewcb22`).
- **Runnable Offline Model Examples**: Added offline strict-replay recipes for Ollama `/api/chat` (`examples/ollama-local-rest`, [#56](https://github.com/evalvcr/evalvcr/pull/56), thanks `@s1reyash`), OpenAI-compatible local servers (`examples/openai-compatible-local` for vLLM / llama.cpp / LM Studio, [#81](https://github.com/evalvcr/evalvcr/pull/81), thanks `@chenxiaokeng666-prog`), and Azure OpenAI (`examples/azure-openai`, [#89](https://github.com/evalvcr/evalvcr/pull/89), thanks `@MeHalogen`).
- **CLI `inspect --output` Parity**: Honored `--output <file>` when inspecting cassettes in TypeScript and added `--output <file>` support with UTF-8 pre-encoding and same-file overwrite guards in Python ([#69](https://github.com/evalvcr/evalvcr/pull/69), thanks `@chenxiaokeng666-prog`).
- **Playground Navigation**: Fixed `Jump to span` and `Jump to seq` with active filters and strict companion-cassette linkage ([#68](https://github.com/evalvcr/evalvcr/pull/68), thanks `@chenxiaokeng666-prog`).

### Security
- Hardened secret scrubbing around redaction markers and adjacent sensitive values, with up to four bounded passes; this is not a guarantee of convergence for every input ([#82](https://github.com/evalvcr/evalvcr/pull/82)).
- Hardened SARIF 2.1.0 artifact URIs against unsafe paths, URI schemes, control characters, and symlink loops across TypeScript, Python, Playground, and the Composite GitHub Action ([#82](https://github.com/evalvcr/evalvcr/pull/82)).
- Scrubbed sensitive cassette names and interaction targets across all cassette diff statuses and output formats ([#82](https://github.com/evalvcr/evalvcr/pull/82)).
- Hash-pinned Python CI/release dependencies, upgraded release workflow to Node 24, and added `fast-check` property-based fuzz tests ([#79](https://github.com/evalvcr/evalvcr/pull/79)).

### Changed
- Improved TypeScript and Python canonical JSON parity for integer-index object keys and own `__proto__` properties ([#82](https://github.com/evalvcr/evalvcr/pull/82)). These corrections can change existing fingerprints and affect compatibility with previously recorded cassettes.
- Schema validators (`validateCassetteV1`, `validateReportV1`, `validateDiffV1`, and CLI diff validation) reject nested non-finite numbers, while canonical JSON normalizes invalid `Date` values to `null`; cassette diffs preserve mixed-type acyclic values, match Python dict keys by canonical string form, and distinguish genuine back-references from literal `"[CIRCULAR]"` strings ([#82](https://github.com/evalvcr/evalvcr/pull/82), [#83](https://github.com/evalvcr/evalvcr/pull/83)).
- Migration is explicit and opt-in: back up cassettes first, then run `evalvcr scrub <dir> --check` and, if appropriate, `evalvcr scrub <dir> --write`. Newly redacted secrets in old cassettes may require re-recording.
- Synced CLI documentation, Action outputs, `CONTRIBUTING.md`, and Python `run --help` wording with implemented behavior ([#70](https://github.com/evalvcr/evalvcr/pull/70), thanks `@kartikbhai23`; [#76](https://github.com/evalvcr/evalvcr/pull/76) & [#84](https://github.com/evalvcr/evalvcr/pull/84), thanks `@forsakenhug`).

## [0.2.0] - 2026-12-08

### Security
- **Adversarial Hardening Audit (Scrubber, 9 Security & Integrity Guards, Gemini & Streaming Interceptors)**:
  - Replaced quadratic `DB_CONNECTION_RE` and `EMAIL_RE` regexes with linear $O(N)$ scanners in TypeScript and Python, adding coverage for URL/HTTP/Redis credentials, query/fragment secrets (`?key=`, `?access_token=`), `x-goog-api-key` and sensitive JSON keys, JWT/Stripe/Slack/GitHub/AWS STS/Google OAuth tokens, ED25519/PGP/unclosed PEM keys, greedy-prefix card bypasses, IIN validation (preventing Unix timestamp false positives), cycle-safe traversal of non-plain objects/tuples, safe `"__proto__"` handling, and upstream error scrubbing in `ReportV1`.
  - Hardened all 9 security/integrity guards (`promptInjectionGuard`, `sqlDestructiveGuard`, `piiLeakGuard`, `secretLeakGuard`, `shellInjectionGuard`, `pathTraversalGuard`, `mcpToolPoisoningGuard`, `ssrfUrlGuard`, `testIntegrityGuard`) across TypeScript and Python for full trace/tool-call inspection, SQL comment/subquery/string-literal `WHERE` bypasses, NFKC/zero-width prompt-injection obfuscation, inline-credential suffix redaction, `$IFS`/quote/process-substitution/redirect/pipe shell bypasses, path and SSRF literal classification, and full TS↔Python finding schema parity.
  - Hardened `wrapGoogleGenAI`, `wrapOpenAI`, `wrapAnthropic`, and Python `wrap_client` for streamed tool-call extraction, OpenAI Responses API event/usage extraction, eager `messages.stream` request snapshotting, `None`/empty usage handling, attribute passthrough, and Gemini `thought: true` / empty `models/` handling.
  - *Upgrade note for pre-`v0.2.0` cassettes:* Run `evalvcr scrub <dir> --check` to detect cassettes with newly covered secrets or stale fingerprints, then `evalvcr scrub <dir> --write` to redact them and migrate fingerprints in place. Re-record once with `--mode record` if an older Python `wrap_client` cassette used a different default provider name.

### Added
- **OpenAI & Anthropic Streaming Replay + Benchmark Harness**: Added deterministic streaming chunk capture & replay for `wrapOpenAI` (`chat.completions.create({ stream: true })`, `responses.create({ stream: true })`), `wrapAnthropic` (`messages.create({ stream: true })`, `messages.stream()`), and Python `wrap_client`, plus reproducible zero-API-key strict replay benchmark (`pnpm bench` / `scripts/benchmark.mjs`).
- **22 Atomic Scorers**: 12 deterministic quality, tool, and budget scorers (`exactMatch`, `contains`, `regexMatch`, `jsonSchema`, `jsonPathEquals`, `toolCallAccuracy`, `toolCallOrder`, `noDuplicateToolCalls`, `toolCallCountBudget`, `latencyBudget`, `tokenCostBudget`, `levenshteinSimilarity`), 9 SARIF-ready security/integrity guards, and cached `llmJudge`, with matching Python exports.
- **Deterministic Scorers & Python Parity**: Added `regexMatch`, `jsonPathEquals`, `noDuplicateToolCalls`, and `toolCallCountBudget` across `@evalvcr/scorers` and `python/evalvcr`, plus `shellInjectionGuard` ([#43](https://github.com/evalvcr/evalvcr/pull/43), thanks `@chenxiaokeng666-prog`) with matching Python `shell_injection_guard` parity and multiline/adjacent backtick detection hardening.
- **Path, MCP, and SSRF Guards**: Added `pathTraversalGuard`, `mcpToolPoisoningGuard`, and `ssrfUrlGuard` ([#52](https://github.com/evalvcr/evalvcr/pull/52), thanks `@techkayacodes`), plus Python `ssrf_url_guard` parity in [#60](https://github.com/evalvcr/evalvcr/pull/60).
- **Pre-Launch Hardening** ([#57](https://github.com/evalvcr/evalvcr/pull/57), [#58](https://github.com/evalvcr/evalvcr/pull/58), [#59](https://github.com/evalvcr/evalvcr/pull/59), [#60](https://github.com/evalvcr/evalvcr/pull/60)): Production Playground builds no longer emit source maps; the Playground verifies cassette fingerprints with JCS canonical JSON; `evalvcr scrub --check` detects remaining secrets and stale fingerprints, while `--write` validates all targets atomically before rewriting and migrating fingerprints; Python canonical JSON follows RFC 8785 float formatting; SQL, shell, path, SSRF, and inline-credential scanners reject the bypasses found in review; the Python runner filters skipped suites and cases before calling suite data.
- **Google Gemini (`@google/genai` / `google-genai`) VCR Interceptors**: Added `wrapGoogleGenAI` (TypeScript) and `wrap_google_genai` / `wrap_client` integration (Python) supporting both `generateContent` and streaming `generateContentStream`, extracting `usageMetadata` token telemetry, prototype/object getters (`text`, `functionCalls`), and cross-language TS↔Python canonical SHA-256 cassette parity.
- **CLI Cassette Drift Diff (`evalvcr diff`)**: Added `evalvcr diff <baseline.json> <actual.json> [--format pretty|json|markdown] [--json] [--ignore-response] [--output <file>]` across both TypeScript and Python CLIs (plus programmatic `diffCassettes` / `diff_cassettes` APIs) emitting `evalvcr.diff.v1` field-level drift reports with exit code `0` (clean), `1` (drift detected), or `2` (invalid/missing input), pre-scrubbing outputs, and ignoring volatile MCP JSON-RPC IDs.
- **CLI Project Scaffolder (`evalvcr init`)**: Added `evalvcr init [dir] [--ci] [--force] [--json]` across both TypeScript and Python CLIs to scaffold a zero-API-key starter eval (`evals/agent.eval.mjs` or `evals/agent_eval.py`), `.evalvcr/cassettes/.gitkeep`, idempotent `.gitignore` entries for local run storage, and an optional `.github/workflows/evalvcr.yml` strict-replay CI workflow.

## [0.1.2] - 2026-12-06

### Added
- **Playground CSV Export** ([#38](https://github.com/evalvcr/evalvcr/pull/38), thanks `@techkayacodes`): Added RFC-4180 client-side `Export CSV` button to the Waterfall toolbar with CWE-1236 spreadsheet formula-injection neutralization and dynamic artifact-scoped filenames.
- **CLI `--version` Parity**: Unified version constant (`EVALVCR_VERSION` / `evalvcr._version` / `ACTION_EVALVCR_VERSION`) across TypeScript CLI, Python CLI (`evalvcr --version` / `-v`), SARIF driver metadata, and PEP 561 `py.typed` marker.
- **Local Web UI (`evalvcr serve`) Findings & Traces**: Added Security & Integrity Findings rendering, per-trial trace span display, keyboard-accessible sidebar navigation, dark/light theme toggle, and inline SVG favicon.

### Fixed
- **Symlink CLI Execution (`evalvcr` bin)**: Resolved symlinks via `realpathSync` in `packages/core/src/cli.ts` so `npx evalvcr`, `node_modules/.bin/evalvcr`, composite GitHub Action runs, and Docker `/usr/local/bin/evalvcr` execute cleanly instead of exiting silently.
- **Node 20 Compatibility**: Bounded `pnpm.overrides` (`nanoid: ^3.3.18`, `postcss: ^8.5.23`, `source-map-js: ^1.2.2`) so Node 20 environments never resolve Node-22-only `nanoid@6`.
- **Playground Default Landing, Mobile UX & WCAG AA Contrast**: Changed initial landing sample to a clean **Passing Run** (96.3%) with nested `eval -> mcp -> llm -> tool` spans; fixed inline `<span>` stacking in waterfall rows, horizontal-scrolling mobile tabs, single-row mobile header, floating status toast, 1px CSS-grid hairlines, deep `validateReportV1()` validation, IME-safe search, full ARIA roles, and WCAG AA contrast across dark, light, and SVG badge themes.
- **Local Server Hardening (`evalvcr serve`)**: Added strict CSP & security headers (`X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`), loopback `Host` header DNS-rebinding guard, safe `relative()`/`isFile()` cassette resolution, `400` handling for malformed URL encoding, and bounded `/api/runs?limit=` queries.
- **GitHub Action & Workflows**: Fixed SARIF driver version and repo-relative POSIX URIs, added `Link`-header pagination and `GITHUB_API_URL` support for sticky PR comments, hardened `action.yml` path handling and storage isolation, upgraded workflows to Node-24 SHA-pinned Actions + CodeQL v4, added Docker CLI smoke testing and automated Docker Hub README sync.
- **Documentation & Examples**: Fixed `mode: "auto"` CLI override trap across Quick Starts, updated all npm/PyPI/Docker Hub/Mintlify links and absolute URLs in `packages/core/README.md`, added cross-language TS-cassette strict replay in Python `examples/python-pytest/`, and replaced dead contact email references.

## [0.1.1] - 2026-12-06

### Changed
- **Playground UI & Local Web Inspector (`evalvcr serve`)**: Updated Playground to a split-pane trace waterfall with syntax-highlighted JSON, `[REDACTED:...]` markers, and keyboard navigation, and refreshed the `evalvcr serve` local dashboard layout with zero external runtime dependencies.
- **Documentation & Examples**: Added offline runnable TypeScript (`pnpm demo`) and Python (`examples/python-pytest/`) examples and updated package READMEs with live Documentation and Playground links.
- **Supply Chain & Provenance**: Enabled npm OIDC Trusted Publishing with SLSA provenance attestation across `evalvcr`, `@evalvcr/scorers`, and `@evalvcr/storage-neon`; pinned GitHub Actions to commit SHAs and Docker base image to immutable SHA-256 digest; added CodeQL SAST and Dependabot; resolved all devDependency advisories (`0` open alerts).

## [0.1.0] - 2026-12-06

### Added
- **VCR Cassette Engine (`evalvcr.cassette.v1`)**: `record`, `replay`, `auto`, and `strict` modes with JCS-aligned canonical JSON and SHA-256 interaction fingerprinting across TypeScript (`evalvcr`) and Python (`python/evalvcr`).
- **Pre-Disk 7-Step Secret & PII Scrubber**: Deterministic ASCII redaction of auth headers, PEM keys, database URLs, API/Bearer tokens, SSNs, Luhn-validated payment cards, and email addresses prior to persistence and hashing.
- **Native Interceptors**: MCP Client & Server (`stdio` and Streamable HTTP JSON-RPC 2.0), Vercel AI SDK (`doGenerate` + chunked `doStream`), Anthropic / Claude Agent SDK, OpenAI, and generic `fetch()`.
- **14 Atomic Scorers (`@evalvcr/scorers`)**: 13 deterministic scorers (exact match, contains, JSON Schema, Levenshtein similarity, tool-call accuracy & order, latency & token cost budgets, and 5 SARIF-ready security/integrity guards) plus cached `llmJudge`.
- **Python Companion & `pytest11` Plugin**: Pure-Python (`>= 3.10`) stdlib package sharing byte-level Cassette v1 and Report v1 parity with TypeScript.
- **Local Storage, CLI & Web UI (`evalvcr serve`)**: Zero-dependency `node:sqlite` (Node 22.5+) with JSON fallback (Node 20), plus optional `@evalvcr/storage-neon` PR-branch adapter.
- **Evalite Migration Toolkit**: `evalvcr/evalite-compat` compatibility layer and `evalvcr migrate-evalite` (`--dry-run` / `--write`) codemod.
- **Interactive Browser Playground (`apps/playground`)**: Client-side (`connect-src 'none'`) split-pane trace waterfall, syntax-highlighted JSON & redaction inspector, wire-level drift diff viewer, security findings filter, Markdown PR summary generator, and SVG badge studio.
- **Composite GitHub Action (`action.yml`) & Multi-Arch Docker Image**: Job Summaries, SARIF 2.1.0 upload output, opt-in sticky PR comments, and `linux/amd64` + `linux/arm64` non-root CLI container image.
- **Supply-Chain Hardening**: SHA-pinned GitHub Actions, digest-pinned Docker base image, CodeQL SAST (`javascript-typescript` + `python`), Dependabot updates, OpenSSF Scorecard, and OIDC Trusted Publishing for npm and PyPI.
