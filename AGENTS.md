# AGENTS.md

Project-level instructions for AI coding agents working on `evalvcr`.

## Project Identity

`evalvcr` is a 100% non-commercial, MIT-licensed, local-first AI-agent and MCP
evaluation and deterministic VCR cassette testing suite across TypeScript
(`packages/core`, `packages/scorers`, `packages/storage-neon`), Python
(`python/evalvcr`), an interactive client-side Playground (`apps/playground`), a
composite GitHub Action (`action.yml` + `action/`), and Docker (`Dockerfile`).

Do not add SaaS paywalls, telemetry, mandatory cloud backends, or external
runtime dependencies without explicit maintainer approval.

## Repository Layout

- `packages/core` (`evalvcr`): VCR Cassette v1 engine, 7-step secret/PII scrubber,
  JCS canonical JSON & SHA-256 fingerprinting, `defineEval` runner,
  `evalvcr/evalite-compat`, MCP/AI-SDK/Anthropic/OpenAI/Gemini/`fetch` interceptors,
  streaming replay, `evalvcr diff`, `evalvcr init`, `evalvcr scrub --check`,
  SQLite/JSON storage, local Web UI (`evalvcr serve`), and CLI.
- `packages/scorers` (`@evalvcr/scorers`): 22 atomic scorers (12 deterministic
  quality, tool, and budget scorers, 9 security/integrity guards, plus cached `llmJudge`).
- `packages/storage-neon` (`@evalvcr/storage-neon`): optional Neon Postgres
  PR-branch history adapter.
- `python/evalvcr` (`evalvcr` on PyPI): pure-Python stdlib companion + guarded
  `pytest11` plugin sharing Cassette v1 and Report v1 schemas.
- `apps/playground` (`@evalvcr/playground`): zero-backend static Vite + TS app
  for inspecting cassettes, reports, drift diffs, traces, and findings.
- `action.yml` & `action/`: composite GitHub Action generating Job Summaries,
  SARIF 2.1.0, and opt-in sticky PR comments.
- `docs/`: Mintlify documentation (`docs/docs.json` + `.mdx` pages and SVG assets).

## Setup & Verification Commands

- Install workspace dependencies: `pnpm install`
- Build all TypeScript packages & apps: `pnpm build`
- Typecheck all TypeScript packages: `pnpm typecheck`
- Run full TypeScript test suite: `pnpm test`
- Run full TS CI pipeline: `pnpm run ci`
- Run Action helper tests: `node --test action/test/action.test.mjs`
- Build Playground only: `pnpm --filter @evalvcr/playground build`
- Run Python tests (`unittest`):
  ```bash
  PYTHONPATH=python/evalvcr/src python -m unittest discover -s python/evalvcr/tests -t python/evalvcr/tests -v
  ```
- CLI smoke & exit code check (after `pnpm build`):
  ```bash
  node packages/core/dist/cli.js --help
  node packages/core/dist/cli.js inspect ./definitely-not-existing-path.json
  ```
  Expected invalid-path behavior: concise `evalvcr: ...` error on `stderr`,
  no Node stack trace, exit code `2`.

## Build Ordering Rule

CLI integration and cross-language interop tests invoke `packages/core/dist/cli.js`,
so always run `pnpm build` before running `pnpm test` or Python interop tests.

## Code Style & Contracts

- Strict TypeScript ESM (`node >= 20`), zero third-party runtime dependencies in
  `packages/*`, `apps/playground`, and `python/evalvcr`.
- Maintain strict byte-level Cassette v1 (`evalvcr.cassette.v1`) and Report v1
  (`evalvcr.report.v1`) camelCase + JCS canonical JSON + SHA-256 parity between
  TypeScript and Python.
- Every security/integrity finding must include actionable `remediation` text
  and scrub `evidence` with `scrubText()`.
- New scorers under `packages/scorers/src/scorers/` should remain small,
  atomic, 1-file-per-scorer modules (40–80 lines) with accompanying unit tests.

## Safety & Repository Guardrails

- **NEVER modify, delete, or commit `Scope.md`**. It must remain untouched and
  listed in `.gitignore`.
- Never commit real API keys, tokens, `.env` secrets, or unscrubbed PII into
  cassettes or test fixtures.
- Never run `git push`, create git tags/releases, modify git remotes, or run
  `npm publish`, `twine upload`, or `docker push` unless explicitly instructed.
- Keep `README.md` and `docs/` strictly truthful to implemented, tested code.
