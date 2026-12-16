# Roadmap

This roadmap outlines planned work for `evalvcr` over the next 12+ months, along with explicit non-goals. Active milestones are tracked in GitHub Issues (see [Issue #110](https://github.com/evalvcr/evalvcr/issues/110)).

## Upcoming Releases

### v0.4 (Q1 2027) — Verification, Diagnostics & Signed Artifacts

- **CI Preflight & Diagnostics:** Optional `verify-cassettes` input in the composite GitHub Action, structured MCP `tools/list` schema diff summaries across TypeScript and Python, and richer CLI diagnostics.
- **Runnable Cookbook Examples:** Offline VCR recipes for Python async `httpx` streaming and Google Gemini SDK interception.
- **Supply-Chain Hardening:** GitHub Artifact Attestations (`actions/attest-build-provenance`) for npm tarballs, PyPI distributions, and GHCR multi-arch container images, plus automated statement coverage reporting (`pnpm run test:coverage`).

### v0.5 (Q2 2027) — Expanded Protocol & Drift Tooling

- **Extended SDK & MCP Coverage:** Additional MCP transport edge-case fixtures, broader streaming normalization helpers, and deeper cross-language conformance vectors.
- **Playground & Reporting Polish:** Enhanced drift inspection views for multi-turn agent trajectories and expanded SARIF/JUnit metadata filtering.

### v1.0 (H2 2027) — Schema Stability & Long-Term Support

- **Frozen v1 Schema Guarantees:** Long-term backward-compatibility commitments for `evalvcr.cassette.v1` and `evalvcr.report.v1` across TypeScript and Python.
- **Hardened CI Action Ecosystem:** Versioned composite Action releases with documented upgrade paths and comprehensive regression test coverage.

## Explicit Non-Goals (What `evalvcr` Will Not Do)

- **No SaaS Paywalls or Vendor Lock-In:** `evalvcr` is MIT-licensed and local-first; cassettes and reports remain open, documented JSON schemas.
- **No Mandatory Cloud Backend or Telemetry:** Offline replay and verification will never require an account, API key, or background network telemetry.
- **No Third-Party Runtime Dependencies in Core Packages:** `evalvcr`, `@evalvcr/scorers`, `@evalvcr/storage-neon`, `@evalvcr/playground`, and `python/evalvcr` rely solely on Node.js (`>= 20`) and Python (`>= 3.10`) standard libraries at runtime.
