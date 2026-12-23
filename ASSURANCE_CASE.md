# Security Assurance Case

This document explains why `evalvcr` meets its security requirements by describing its security goals, threat model, trust boundaries, secure design principles, and mitigations for common implementation weaknesses.

## 1. Security Goals & Scope

`evalvcr` is a local-first AI-agent and MCP evaluation and deterministic VCR cassette testing suite spanning:

- TypeScript core (`packages/core`), atomic scorers (`packages/scorers`), and optional Neon Postgres adapter (`packages/storage-neon`)
- Python companion SDK & `pytest11` plugin (`python/evalvcr`)
- Static client-side Playground (`apps/playground`)
- Composite GitHub Action (`action.yml` + `action/`) and multi-arch container (`Dockerfile`)

Core security goals:
1. **Minimize secret and PII leakage** via default-on pre-disk scrubbing before recorded interactions reach disk or git repositories.
2. **Enforce offline determinism for VCR-intercepted calls** during `replay` and `strict` evaluation modes (zero live network calls through wrapped SDK, MCP, and `fetch` clients).
3. **Isolate untrusted inputs** (malformed cassettes, untrusted PR filenames, LLM/MCP payloads, local HTTP requests, and browser rendering).
4. **Harden CI/CD and release provenance** via least-privilege publishing permissions, SHA-pinned workflows, and cryptographic attestations.

## 2. Threat Model

| Threat | Asset at Risk | Mitigation |
| :--- | :--- | :--- |
| Accidental credential/PII commit in recorded cassettes | API keys, Bearer tokens, DB URLs, PEM keys, SSNs, cards, emails | Default-on 7-step pre-disk ASCII scrubber (`packages/core/src/scrub.ts`, `python/evalvcr/src/evalvcr/scrub.py`) redacts recorded request/response payloads, JSON cassette `name`, and optional cassette `metadata` before disk writes and SHA-256 fingerprinting (`scrub: false` opts out; default cassette filenames are derived from the path-sanitized, unredacted `name`, so do not place secrets/PII in cassette names or pass an explicit safe `cassettePath`); `evalvcr verify` & `evalvcr scrub --check` audit cassettes in CI. |
| Untrusted or tampered cassettes/reports in PRs | CI integrity, replay determinism, file system | Strict schema validation (`schemas.ts`), canonical JCS SHA-256 fingerprint checks in `strict` mode, symlink-safe path checks, and read-only `evalvcr verify`. |
| Untrusted LLM or MCP tool outputs | Host filesystem, SQL DBs, downstream URLs, CI logs | 9 SARIF-compatible deterministic security detection guards (`prompt-injection`, `secret-leak`, `pii-leak`, `mcp-tool-poisoning`, `path-traversal`, `shell-injection`, `sql-destructive`, `ssrf-url`, `test-integrity`). |
| Local Web UI (`evalvcr serve`) DNS rebinding / CSRF / XSS | Local `.evalvcr` cassettes & reports | Binds to `127.0.0.1` by default with strict loopback `Host` header allowlisting, CSP + `X-Frame-Options: DENY`, HTML escaping, and bounded request sizes (`packages/core/src/server.ts`). Explicitly opting into `--host 0.0.0.0` exposes all interfaces and accepts any non-empty `Host` header, so wildcard binding is intended only on trusted networks. |
| Browser XSS, exfiltration, or CSV formula injection in Playground | User's local cassettes/reports opened in browser | Static-only build with `connect-src 'none'` CSP (`apps/playground/index.html`), DOM text escaping, and CWE-1236 formula neutralization (`apps/playground/src/csv.ts`). |
| Fork PR / GitHub Action injection or token theft | Repository write access, secrets, SARIF/PR comments | Composite action designed for `pull_request` (never `pull_request_target`), `persist-credentials: false`, SHA-pinned third-party actions, and sanitized SARIF URIs (`action/lib.mjs`). |
| Compromised package registry tokens | npm, PyPI, GHCR package integrity | Keyless OIDC Trusted Publishing (`--provenance`) for npm and PyPI, pinned Python release hashes, `GITHUB_TOKEN` publishing for GHCR, and `actions/attest-build-provenance` SLSA attestations. |

## 3. Trust Boundaries

1. **CLI & Filesystem Boundary (`packages/core/src/cli.ts`, `verify.ts`, `runner.ts`):** CLI flags and JSON inputs are validated against strict allowlists and schemas before use; `--output` refuses overwriting the input file in place (other writable user-specified paths are accepted), and invalid inputs fail closed with exit code `2` and no stack trace.
2. **Pre-Disk Scrubbing Boundary (`scrub.ts` / `scrub.py`):** When scrubbing is enabled (the default), raw HTTP/SDK/MCP interaction payloads, JSON cassette `name`, and optional cassette `metadata` cross this boundary through deterministic 7-step redaction *before* serialization and *before* SHA-256 canonical fingerprinting. Note that default cassette filenames are derived from the path-sanitized `name` without scrubbing, so callers should avoid embedding secrets or PII in cassette names (or supply an explicit safe `cassettePath`).
3. **Local Web Server Boundary (`packages/core/src/server.ts`):** When bound to loopback (the default `127.0.0.1`), HTTP requests are gated by strict `Host` header allowlisting and response security headers (`CSP`, `X-Frame-Options: DENY`). When operators explicitly pass `--host 0.0.0.0`, the server listens on all interfaces and accepts any non-empty `Host` header.
4. **Playground Browser Boundary (`apps/playground`):** Files dropped into the browser are processed purely in-memory; `connect-src 'none'` blocks outbound network exfiltration.
5. **CI & Release Boundary (`.github/workflows/`):** Untrusted PRs run in read-only `contents: read` jobs. Package publishing jobs in `release.yml` run in isolated `npm-release` / `pypi-release` environments with OIDC `id-token: write` and `attestations: write`; container publishing in `docker.yml` runs without those environments, using `packages: write` (`GITHUB_TOKEN`) + `id-token: write` + `attestations: write` for GHCR and repository secrets for Docker Hub.

## 4. Application of Secure Design Principles (Saltzer & Schroeder)

- **Fail-Safe Defaults:** In `replay` and `strict` modes, VCR-wrapped SDK, MCP, and `createVCRFetch` interceptors make zero outbound network calls and fail closed on cassette miss or drift (unwrapped `globalThis.fetch` or raw sockets are not sandboxed by `evalvcr` and remain the caller's responsibility); `evalvcr serve` binds to `127.0.0.1` by default; GitHub Action `comment` defaults to `"false"`.
- **Least Privilege:** Zero third-party runtime dependencies in core packages; container runs as non-root user (`Dockerfile`); GitHub workflows declare minimal per-job `permissions` and `persist-credentials: false`.
- **Complete Mediation:** Every cassette interaction passes through canonical request matching and schema validation; every security finding scrubs `evidence` via `scrubText()`.
- **Economy of Mechanism:** Small, auditable, zero-dependency modules (`40–80` line atomic scorers) shared across TypeScript and Python with identical JCS + SHA-256 contracts.
- **Open Design:** Security does not rely on secrecy of algorithms; schemas, scrubbing rules, and verification logic are open-source and documented.

## 5. Countering Common Implementation Weaknesses (OWASP / CWE)

| Weakness | Control in `evalvcr` | Verification |
| :--- | :--- | :--- |
| **CWE-22** Path Traversal | `normalizeSarifUri` in `action/lib.mjs`, symlink/root guards in `verify.ts`, `path-traversal-guard` scorer | `action/test/action.test.mjs`, `packages/core/test/hardening*.test.ts` |
| **CWE-78** OS Command Injection | Array-based `execFileSync`/`spawnSync` without shell interpolation; `--` separator in `action.yml`; `shell-injection-guard` | `packages/scorers/test/`, `action/test/action.test.mjs` |
| **CWE-79** Cross-Site Scripting (XSS) | Strict CSP (`default-src 'none'`/`connect-src 'none'`), explicit HTML/XML escaping in Playground, server, Markdown, JUnit | `packages/core/test/server.test.ts`, `apps/playground/test/playground.test.ts` |
| **CWE-200 / CWE-312 / CWE-532** Secret Exposure | Default-on 7-step pre-disk scrubber for interactions + `scrubText()` on findings, errors, and paths | `packages/core/test/scrub.test.ts`, `python/evalvcr/tests/` |
| **CWE-352** CSRF / DNS Rebinding | Default `127.0.0.1` binding with strict loopback `Host` allowlist in `server.ts` (non-loopback requires explicit `--host`) | `packages/core/test/server.test.ts` |
| **CWE-918** SSRF | `ssrf-url-guard` post-execution scorer detects loopback/link-local/metadata IPs & non-HTTP schemes in outputs/traces and emits SARIF findings (does not block live requests inline; enforce outbound egress controls separately) | `packages/scorers/test/scorers.test.ts` |
| **CWE-1236** CSV Formula Injection | Prefix neutralization (`=`, `+`, `-`, `@`, `\t`, `\r`) in `apps/playground/src/csv.ts` | `apps/playground/test/pr4-polish.test.ts` |
| **CWE-1321** Prototype Pollution | `Object.create(null)` / safe key checks in JSON/JCS handling (`__proto__`, `constructor`) | `packages/core/test/hardening.test.ts` |
| **CWE-1333** ReDoS | Linear-time string/bounded-regex matching in scrubber and guards | `packages/core/test/scrub.test.ts` |

## 6. Explicit Assurance Boundaries & Non-Goals

To avoid overstating what offline VCR replay proves, `evalvcr` documents the following structural boundaries:

1. **Information loss after redaction (public zero-secret Cassette v1):** Pre-disk scrubbing replaces sensitive spans with deterministic placeholders (`[REDACTED:PII]`, `[REDACTED:SECRET]`) before canonical JCS + SHA-256 fingerprinting, with zero persisted keys or raw hashes. Under this public zero-secret threat model, two distinct pre-scrub requests whose differences lie solely inside scrubbed fields produce identical post-scrub fingerprints (information loss after redaction, not a SHA-256 collision). `strict` mode guarantees exact sequential matching of *post-scrub* canonical request envelopes, **not** semantic identity of redacted values. During recording, `VCREngine` / `CassetteVCR` detects record-time scrub collisions via ephemeral in-RAM pre-scrub normalized envelope comparison (`onScrubCollision` / `on_scrub_collision`: `"warn"` default, `"error"`, or `"ignore"`) while allowing legitimate identical-raw retries/polling and intentional opt-in normalizer collapses without false positives. Single-request replay-time substitution across redacted values remains fundamentally indistinguishable without secret-keyed hashing and must be defended by non-PII synthetic fixtures or explicit application/business-oracle assertions.
2. **Degraded opt-in fallback matching:** `allowFallbackMatch` (TypeScript) and `allow_fallback_match` (Python) default to `false` and are bypassed unconditionally in `strict` mode. When opted into in `replay`/`auto` mode, fallback matching relaxes matching to `(kind, scrubbed target)` only (ignoring `provider`, `body`, and `mcp.params`), emits a degraded-match warning, and records the event in `getFallbackMatches()` / `get_fallback_matches()` (`degraded: true`). Runs that rely on fallback matching do not provide request-integrity assurance.
3. **Unwrapped I/O:** Interceptors govern wrapped SDK, MCP, and `createVCRFetch` clients only; raw sockets or unwrapped `globalThis.fetch` calls require separate OS/network egress controls.
