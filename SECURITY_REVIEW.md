# Security Review (STRIDE)

- **Project:** `evalvcr` (`v0.7.0+`, MIT)
- **Scope:** Core VCR engine, 7-step scrubber, JCS canonicalization, security guard scorers, local Web UI (`evalvcr serve`), browser Playground, `evalvcr mcp` stdio server, `doctor`, deterministic fault injection, OTLP/JSON export, and OIDC release pipeline
- **Review date:** 2026-12-31
- **Methodology:** STRIDE threat modeling (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege) mapped to line-referenced code controls and residual risks.

## 1. System Boundaries & Trust Assumptions

1. **Developer workstation (`--mode record` / `--mode auto`):** Processes live LLM and MCP responses that may contain credentials, tokens, or PII before writing `.evalvcr.json` cassettes.
2. **Untrusted CI pull requests (`--mode strict` / `evalvcr verify`):** Must execute offline with zero outbound network calls, zero provider secrets, and read-only `contents: read` permissions.
3. **Local Web UI (`evalvcr serve`) & static Playground (`apps/playground`):** Inspect local JSON reports and cassettes inside a browser without leaking artifacts to remote origins or exposing arbitrary filesystem reads.
4. **Release pipeline (`.github/workflows/release.yml`):** Publishes signed/attested artifacts to npm, PyPI, GHCR, and GitHub Releases without long-lived static registry tokens on public infrastructure.

## 2. Component Controls (Line-Referenced)

### 2.1 Pre-Disk 7-Step ASCII Scrubber
- **TypeScript:** `packages/core/src/scrub.ts`
  - Sensitive headers (`SENSITIVE_HEADER_NAMES`, L12-27; `scrubHeadersDetailed`, L825-897) redacting `authorization`, `x-api-key`, `api-key`, `x-goog-api-key`, `cookie`, `set-cookie`, and related auth headers to `[REDACTED:SECRET]`.
  - Linear-time `O(n)` PEM block scanner (`redactPemPrivateKeys`, invoked L622) and URL/DB credential scanner (`redactUrlCredentials`, L368, invoked L630) avoiding catastrophic regex backtracking.
  - Bounded 4-pass convergence loop (`scrubTextDetailed`, L701-713) running all 7 steps in deterministic order: PEM keys (L622), DB/URL credentials and query secrets (L630-650), Bearer/JWT/provider tokens (L653-659), US SSNs with invalid-range exclusions (L662-677), Luhn + IIN validated payment cards (`passesLuhn`, L477; L680-688), and linear email scanner (L691-696).
  - Safe own-property assignment guarding against `__proto__` pollution (`setOwnProp`, L719-729) and cycle-safe recursive value traversal (`scrubValueDetailed`, L938-1263).
  - Cassette-wide scrubbing and canonical fingerprint recalculation (`scrubCassetteDetailed`, L1269-1332).
- **Python Parity:** `python/evalvcr/src/evalvcr/scrub.py`
  - Mirrors `SENSITIVE_HEADER_NAMES` (L21-38), `_redact_pem_private_keys` (L174), `_redact_url_credentials` (L226), `passes_luhn` (L365), bounded 4-pass `scrub_text_detailed` (L588-600), `scrub_headers_detailed` (L668-728), `scrub_value_detailed` (L759-1024), and `scrub_cassette_detailed` (L1031-1093).
  - Async HTTP/SSE streams (`python/evalvcr/src/evalvcr/async_http.py`) inspect decoded joined text across chunk boundaries and declared charsets before writing `response.sdk.chunks` to disk.

### 2.2 JCS Canonicalization & SHA-256 Fingerprinting
- **TypeScript:** `packages/core/src/schemas.ts`
  - `serializeCanonical` / `canonicalJson` (L37-65): UTF-16 code-unit key sorting (`Object.keys(obj).sort(...)`, L52), non-finite number normalization (`Number.isFinite`, L40), invalid `Date` normalization (L42), and cycle protection via `WeakSet` (`"[CIRCULAR]"`, L44).
  - `collectNonFinite` (L67-94): iterative stack-based validator rejecting `NaN`/`Infinity` anywhere in Cassette v1 (`validateCassetteV1`, L160) or Report v1 (`validateReportV1`, L260) without stack overflow risk.
  - `buildFingerprintEnvelope` / `computeFingerprint` (L96-150): runs `scrubValue(request)` before hashing (L130), excludes HTTP headers and volatile `mcp.id` (L107-114), and produces lowercase SHA-256 hex.
- **Python Parity:** `python/evalvcr/src/evalvcr/cassette.py`
  - `_json_stringify_float` (L209), UTF-16 key sort via `k.encode("utf-16-be")`, `canonical_json` (L259), `compute_fingerprint` (L310), `fingerprint_from_scrubbed` (L320), and `validate_cassette_v1` (L483).

### 2.3 Deterministic Security Guard Scorers
- **SSRF Guard (`packages/scorers/src/scorers/ssrf-url-guard.ts`, L28-70; `packages/scorers/src/guard-helpers.ts`, L1071):** Extracts URLs from tool/MCP args and HTTP spans, blocks loopback, RFC-1918 private, link-local, CGNAT, octal/encoded IP forms, cloud metadata endpoints, and non-HTTP schemes unless explicitly allowlisted via `allowHosts`; redacts userinfo and sensitive leaf evidence (`rawEvidence`, L54).
- **Shell Injection Guard (`packages/scorers/src/scorers/shell-injection-guard.ts`, L32-79; `guard-helpers.ts`, L729, L739):** Detects `$IFS` evasion (L52-53), command substitution `$(...)` (L55-59), process substitution `<(...)` / `>(...)` (L60-64), backtick execution (L65-66), and shell chaining/pipe/redirect patterns (`SHELL_PATTERNS`, L67-73) after normalization.
- **Path Traversal Guard (`packages/scorers/src/scorers/path-traversal-guard.ts`, L23-48; `guard-helpers.ts`, L1178):** Flags `../`, encoded traversal sequences, Windows extended/UNC paths, sensitive system file targets, and paths escaping caller-supplied `allowedRoots`.
- **Evidence Scrubbing Contract:** All 9 guards route findings through `makeGuardFinding` (`guard-helpers.ts`, L49), scrubbing `evidence` before emitting SARIF 2.1.0 findings.

### 2.4 Local Web UI (`evalvcr serve`) & Static Browser Playground
- **Local Web UI (`packages/core/src/server.ts`):**
  - Default loopback-only bind: `host = options.host ?? "127.0.0.1"` (L720).
  - DNS-rebinding defense: `isAllowedHostHeader` (L569-588) enforced on every request (L738-741), returning HTTP `403` for disallowed `Host` headers when bound to loopback.
  - Strict response headers (`SECURITY_HEADERS`, L30-37) applied to JSON, HTML, and `/app.js`: `x-content-type-options: nosniff`, `x-frame-options: DENY`, `referrer-policy: no-referrer`, `permissions-policy`, `cache-control: no-store`, and CSP `default-src 'self'; script-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'none'`.
  - Filesystem confinement: `isInsideDir` (L602-605), `listCassettes` (L607-665), and `readCassetteByName` (L667-715) reject `..` segments, resolve symlinks via `realpathSync`, verify `statSync(realFull).isFile()`, and validate Cassette v1 schema before serving. Malformed URL encoding returns `400` (`safeDecodeParam`, L561-567, L817-843); `/api/runs?limit=` is bounded to `1..200` (L805); unhandled errors return generic `500` JSON without stack traces (L854-856).
- **Browser Playground (`apps/playground/vercel.json`, L12-37):** Enforces `Content-Security-Policy` with `connect-src 'none'`, `object-src 'none'`, `frame-ancestors 'none'`, and `form-action 'none'`, keeping dropped cassettes and reports strictly client-side.

### 2.5 OIDC SLSA & PEP 740 Release Pipeline
- **Workflow (`.github/workflows/release.yml`):**
  - Least-privilege per-job `permissions:` blocks; all third-party GitHub Actions pinned to immutable full commit SHAs (`actions/checkout`, `actions/attest-build-provenance`, `pypa/gh-action-pypi-publish`, `actions/upload-artifact`, `actions/download-artifact`).
  - **npm (`publish-npm`, L114-166):** Uses `id-token: write` OIDC Trusted Publishing with `npm publish ... --provenance` and `actions/attest-build-provenance` (L145-146) for SLSA provenance.
  - **PyPI (`publish-pypi`, L253-281):** Uses `id-token: write` + `attestations: write`, `actions/attest-build-provenance` (L271-274), and `pypa/gh-action-pypi-publish` (L276-280) generating PEP 740 attestations.
  - **GitHub Release (`github-release`, L282-329):** Attests release tarballs/wheels and stages Sigstore provenance bundles alongside release assets.
  - **Container (`Dockerfile`):** Digest-pinned `node:22-alpine` non-root runtime image; zero third-party runtime dependencies verified automatically by `scripts/lint-check.mjs` (`zero-runtime-deps`).

### 2.6 MCP Stdio Server, Doctor, Fault Injection & Offline OTLP/JSON Export (`v0.5.0–v0.7.0+`)
- **Offline MCP Stdio Server (`packages/core/src/mcp-server.ts`, `python/evalvcr/src/evalvcr/mcp_server.py`):**
  - Exposes read-only local inspection tools (`createMcpServer` at `mcp-server.ts:1128`, `startMcpStdioServer` at `mcp-server.ts:1372`; `handleEvalvcrInspectCassette`, `handleEvalvcrVerifyCassette`, `handleEvalvcrScrubCheck`, `handleEvalvcrDiffReports` at L1070-1103).
  - Python server enforces path containment (`_safe_realpath` L278, `_is_within_root` L285, `_nearest_existing_realpath` L301) and rejects non-finite JSON tokens (`_reject_json_constant` L219).
- **Diagnostic Doctor (`packages/core/src/doctor.ts`, `python/evalvcr/src/evalvcr/doctor.py`):**
  - Audits cassette hygiene (`doctorCassette` L628 / `doctor_cassette` L601, `doctorSummaryToSarif` L852 / `doctor_summary_to_sarif` L858) with strict positive-integer option validation (`_validate_positive_safe_int` L69) and SARIF 2.1.0 output.
- **Deterministic Fault Injection (`packages/core/src/faults.ts`):**
  - Replays failures offline via seeded PRNG (`createSeededRng` L289) and validated rule sets (`validateFaultRules` L796) without outbound calls.
- **Zero-Dependency OTLP/JSON Export (`packages/core/src/reporters/otlp.ts`, `python/evalvcr/src/evalvcr/otlp.py`):**
  - Exports `CassetteV1` and `ReportV1` (`cassetteToOtlp` L306 / `cassette_to_otlp` L267, `reportToOtlp` L408 / `report_to_otlp` L372) completely offline, keeping `includeContent` false by default and scrubbing all string attributes.

## 3. STRIDE Threat Matrix

| STRIDE Category | Threat Scenario | Primary Mitigations (Code Refs) | Residual Risk & Operational Guidance |
| :--- | :--- | :--- | :--- |
| **Spoofing** | Malicious browser tab attempts DNS rebinding against `evalvcr serve`; attacker spoofs release artifacts. | Loopback default bind (`server.ts:720`) + `isAllowedHostHeader` (`server.ts:569-588,738-741`); OIDC Trusted Publishing + SLSA/PEP 740 attestations (`release.yml:114-166,253-281,319-329`). | Explicit `--host 0.0.0.0` intentionally allows non-loopback `Host` headers (`server.ts:584-586`); bind only to loopback on untrusted networks. |
| **Tampering** | Silent prompt/tool drift, cassette tampering, `__proto__` injection, or symlink escape in cassette lookup. | Canonical JCS SHA-256 fingerprints (`schemas.ts:37-150`); strict `seq` + fingerprint verification (`cassette.ts`); `setOwnProp` for `__proto__` (`scrub.ts:719-729`); `realpathSync` + `isInsideDir` (`server.ts:602-605,667-715`); read-only `evalvcr verify` (`verify.ts`). | `evalvcr verify` checks schema, scrubbing, and request fingerprints, not cryptographic signatures over recorded responses; protect cassettes via Git branch protection and PR review. |
| **Repudiation** | Unclear CI failure cause or untraceable artifact provenance in audit trails. | Structured `ReportV1` + SARIF 2.1.0 + JUnit drift `<properties>` (`evalvcr.cassette`, `evalvcr.seq`, `evalvcr.firstDiffPath`); immutable Sigstore/SLSA release attestations (`release.yml:145,271,319`). | Local runs use `--no-persist` when opted in; enable GitHub Actions SARIF upload and artifact retention for audit logs. |
| **Information Disclosure** | Live API keys, DB passwords, PEM keys, or PII committed into cassettes, reports, or diff outputs; browser exfiltration. | 7-step pre-disk & pre-hash scrubber (`scrub.ts:616-713`, `scrub.py:546-600`); `makeGuardFinding` evidence scrubbing (`guard-helpers.ts:49`); `evalvcr scrub --check` / `evalvcr verify` CI gates; Playground CSP `connect-src 'none'` (`vercel.json:34`); `server.ts` generic `500` errors (`server.ts:855`). | Regex/heuristic scrubbing cannot catch custom unpatterned internal secrets in free-form prose unless placed in sensitive keys/headers; record with synthetic non-production credentials and enforce `evalvcr verify` in CI. |
| **Denial of Service** | ReDoS on crafted responses, cyclic object crashes, deeply nested `NaN`/invalid numbers, unbounded API queries. | Linear `O(n)` PEM/URL/email scanners (`scrub.ts:368,622,691`, `scrub.py:174,226,576`); bounded 4-pass scrub loop (`scrub.ts:705`, `scrub.py:592`); `WeakSet` cycle guards (`schemas.ts:44`); iterative stack traversal in `collectNonFinite` (`schemas.ts:67-94`); `/api/runs?limit=` cap at `200` (`server.ts:805`). | Very large cassettes (tens of MB) loaded into memory during `JSON.parse` or browser inspection can increase RAM usage; keep per-case cassettes focused. |
| **Elevation of Privilege** | Prompt injection, SSRF, shell injection, or path traversal triggered via agent tool calls; untrusted fork PR workflow abuse. | Deterministic guards `ssrfUrlGuard` (`ssrf-url-guard.ts:28-70`), `shellInjectionGuard` (`shell-injection-guard.ts:32-79`), `pathTraversalGuard` (`path-traversal-guard.ts:23-48`), `mcpToolPoisoningGuard`, `sqlDestructiveGuard`; standard `pull_request` trigger (never `pull_request_target`) with `contents: read` in reusable workflow. | Guard scorers evaluate recorded/captured agent outputs and tool args; they do not sandbox live tool execution. Pair with OS/container sandboxing when running live tools. |

## 4. Verification & Ongoing Assurance

- **Automated Security Regression Tests:** Property-based fuzzing (`fast-check` in `packages/core/test/`) and adversarial bypass tests covering scrubber idempotency, cross-chunk SSE scrubbing, SARIF URI normalization, `server.ts` traversal/Host-header rejection, and TS/Python guard parity.
- **Static & Supply-Chain Checks:** CodeQL SAST (`javascript-typescript` and `python`), `pnpm run lint` (`scripts/lint-check.mjs` checking SPDX headers, zero third-party runtime dependencies, and TLS bypass bans), Dependabot, and OpenSSF Scorecard.
- **Vulnerability Reporting:** See [`SECURITY.md`](SECURITY.md) for private advisory reporting and cryptographic signature verification instructions.
