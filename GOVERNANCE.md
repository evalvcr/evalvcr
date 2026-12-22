# Governance

`evalvcr` is an independent, community-maintained open-source project licensed
under the MIT License.

## Roles

- **Contributors:** Anyone who opens an issue, submits a pull request, writes a
  scorer, improves documentation, or helps triage bugs.
- **Reviewers / Triagers:** Active contributors granted triage permissions for
  a specific area (TypeScript core, `@evalvcr/scorers`, Python companion, or
  `@evalvcr/playground`).
- **Maintainers:** Stewards responsible for architectural consistency, schema
  compatibility across TypeScript and Python, security disclosures, and
  releases.

## Current Maintainers & Role Assignments

| Role | GitHub Handle | Responsibilities |
| :--- | :--- | :--- |
| Organization Owner & Lead Maintainer | `@northgardtracker` | Core TypeScript engine (`packages/core`), `@evalvcr/scorers`, Python companion (`python/evalvcr`), Playground (`apps/playground`), security triage, releases, and OpenSSF compliance |

> **Bus Factor Transparency:** `evalvcr` currently operates with a single active
> lead maintainer (`bus_factor = 1`). External pull requests are reviewed by the
> lead maintainer, while owner-authored pull requests pass full automated CI
> (TypeScript matrix, Python interop, Action E2E, CodeQL, SonarCloud, OpenSSF
> Scorecard) and are transparently self-merged. We actively welcome repeat
> external contributors to join as co-maintainers under the nomination path
> below.

## Decision Making

- **Routine changes** (bug fixes, new atomic scorers, docs improvements, test
  coverage) are merged via pull request review after all CI checks pass.
- **Schema or cross-language contract changes** (Cassette v1, Report v1,
  JCS canonical JSON fingerprinting, or 7-step scrubbing rules) require
  updating both TypeScript and Python implementations and passing bidirectional
  interop tests before merge.
- **Scope changes** (new runtime dependencies or protocol additions) are
  discussed in a GitHub Issue before implementation.

## Core Principles

1. **Local-First & Zero Telemetry:** `evalvcr` works completely offline during
   replay and never collects telemetry.
2. **Zero Runtime Bloat:** Core packages (`evalvcr`, `@evalvcr/scorers`,
   `python/evalvcr`) avoid third-party runtime dependencies.
3. **Truthfulness:** Documentation and examples only claim implemented and
   tested capabilities.
4. **Vendor Neutrality:** No vendor lock-in; cassettes and reports use open,
   documented JSON schemas.
5. **Open-Source Core Commitment (Pure MIT, Zero Paywalls):** The `evalvcr` core
   packages (`packages/core`, `@evalvcr/scorers`, `python/evalvcr`,
   `@evalvcr/playground`, `action/`, and CLI) remain 100% MIT-licensed and
   local-first with zero telemetry and zero feature paywalls. Any separately
   developed commercial product or hosted offering must live in an independent
   brand and repository without gating or degrading `evalvcr` core
   functionality.

## Succession & Maintainer Changes

New co-maintainers are nominated based on sustained, verifiable technical
contributions (for example, `>= 3` merged non-trivial pull requests and `>= 3`
constructive code reviews) and alignment with the project's Code of Conduct and
technical principles.

## Access & Release Continuity

- **Two-Factor Authentication (2FA):** Repository administration requires 2FA
  on the lead maintainer's GitHub account.
- **Automated CI Publishing & Provenance:** npm (`--provenance`) and PyPI
  publish via GitHub Actions OIDC Trusted Publishing (zero personal long-lived
  registry publish tokens); GHCR and GitHub Releases publish with ephemeral
  `GITHUB_TOKEN` credentials and GitHub SLSA build provenance attestations.
- **Continuity Plan:** Because `evalvcr` currently has one active maintainer
  (`bus_factor = 1`), offline recovery instructions for domain, registry, and
  organization administration are maintained securely outside public
  repositories, and repeat external contributors are invited onto the
  co-maintainer path to establish multi-person operational continuity.
