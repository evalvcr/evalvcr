# Regression Test Index

`evalvcr` requires automated regression tests for bug fixes and security hardening commits (`fix(...)`) across TypeScript, Python, the Browser Playground, and the Composite GitHub Action. This document maps verified fix commits and hardening waves to their executable regression suites.

## 1. Verified `fix(...)` Commits (`git log`)

| Commit | Date | PR | Summary of Defects & Hardening Fixed | Regression Test Files |
| --- | --- | --- | --- | --- |
| `46c1bf1` | 2026-12-15 | `#120` | Cross-chunk streaming secret scrubbing, custom `toJSON()` traversal safety, strict drift edge cases, read-only `evalvcr verify` validation, CLI error handling, and SDK interceptor hardening. | `packages/core/test/pr1-security-hardening.test.ts`, `packages/core/test/streaming.test.ts`, `python/evalvcr/tests/test_pr1_security_hardening.py` |
| `3b78dff` | 2026-12-15 | `#121` | Security guard bypass hardening (prompt injection, MCP tool poisoning, budget guards), `@evalvcr/storage-neon` SQL/query safety, release OIDC checks, and Action path/input validation. | `packages/scorers/test/pr2-hardening.test.ts`, `packages/storage-neon/test/pr2-neon-hardening.test.ts`, `action/test/action.test.mjs` |
| `9d6de95` | 2026-12-15 | `#122` | SARIF 2.1.0 URI normalization, Markdown escaping parity across TS/Python/Action/Playground, guard alignment, and Python/Node runtime hardening (`async_http.py`, `cassette.py`, `runner.py`). | `packages/core/test/pr3-parity.test.ts`, `python/evalvcr/tests/test_pr3_parity.py`, `action/test/action.test.mjs` |
| `8c29fd6` | 2026-12-15 | `#123` | Playground SPA schema validation, CSV formula-injection neutralization (CWE-1236), XML/SVG badge escaping, non-root Docker user verification, and Dependabot configuration. | `apps/playground/test/pr4-polish.test.ts` |

## 2. Historical Security & Hardening Regression Suites (`CHANGELOG.md`)

In addition to the PR-scoped suites above, earlier `v0.1.2`, `v0.2.0`, and `v0.2.1` hardening fixes (PRs `#38`, `#57-#60`, `#82`, `#83`) are locked in dedicated regression suites that execute on every CI run:

| Regression Suite | Defect Class Covered |
| --- | --- |
| `packages/core/test/hardening.test.ts` & `python/evalvcr/tests/test_hardening.py` | Linear `O(N)` DB/email/URL credential scanning, query/fragment secrets (`?key=`), `x-goog-api-key` header redaction, PEM/JWT/token redaction, IIN card validation, cycle-safe traversal, and `__proto__` safety. |
| `packages/core/test/hardening-round3.test.ts` & `python/evalvcr/tests/test_hardening_round3.py` | Bounded multi-pass scrubbing around existing `[REDACTED:*]` markers, SARIF symlink-loop and traversal guards, diff target scrubbing, and nested non-finite number rejection. |
| `packages/core/test/wave5-hardening.test.ts`, `python/evalvcr/tests/test_wave5_core.py`, `python/evalvcr/tests/test_wave5_scorers.py` | RFC 8785 float formatting, atomic `scrub --write` validation, stale fingerprint detection, callable suite data filtering, and SQL/shell/path/SSRF obfuscation bypasses. |
| `packages/core/test/challenger-regression.test.ts` & `python/evalvcr/tests/test_challenger.py` | Strict drift reporting (`failed` vs `error` status), MCP `stdio` POST method parity, and cross-language edge regressions. |
| `packages/scorers/test/hardening.test.ts` | Security guard bypass regressions across all 9 SARIF-emitting guards (zero-width NFKC obfuscation, SQL comment `WHERE` bypasses, `$IFS` shell splitting, SSRF literal edge cases). |
| `packages/core/test/fuzz.test.ts` | Property-based `fast-check` fuzzing of canonical JSON JCS serialization, scrubber idempotency, and schema validators. |
| `packages/core/test/interop.test.ts` & `python/evalvcr/tests/test_interop.py` | Bidirectional TS <-> Python Cassette v1, Report v1, Diff v1, Verify v1, and JUnit XML byte-level parity regressions. |
| `packages/core/test/otlp.test.ts` | OTLP export CLI accepts `--include-content`, preserves default metadata-only output, redacts synthetic credentials and produces byte-identical TS/Python output for the offline example. |

## 3. Running All Regression Suites Locally

```bash
pnpm build
pnpm test
node --test action/test/action.test.mjs
PYTHONPATH=python/evalvcr/src python -m unittest discover -s python/evalvcr/tests -t python/evalvcr/tests -v
```
