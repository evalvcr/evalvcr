# Security Policy

`evalvcr` is a local-first evaluation and deterministic VCR cassette testing
suite. By default, replay mode makes zero live network requests and scrubs
recorded secrets and PII before writing `.evalvcr.json` cassettes to disk.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.7.x` | Yes |
| `0.6.x` | Yes |
| `0.5.x` | Yes |
| `<0.5.0` | No |

## Reporting a Vulnerability

**Do not report security vulnerabilities in public GitHub issues.**

If you discover a security issue in `evalvcr` (for example, a secret-scrubbing
bypass, path traversal or host-header issue in `evalvcr serve`, CSV/HTML
injection in the Playground, or unsafe GitHub Action input handling), please
report it privately through GitHub Private Vulnerability Reporting:

- **GitHub Security Advisories:** https://github.com/evalvcr/evalvcr/security/advisories/new

Please include:
1. Affected package (`evalvcr`, `@evalvcr/scorers`, `@evalvcr/storage-neon`,
   `python/evalvcr`, `@evalvcr/playground`, or `action/`).
2. Minimal reproduction steps or sanitized payload.
3. Expected vs actual behavior and suggested remediation (if known).

## Response Timeline

- **Acknowledgment:** Within 48 hours
- **Triage & Assessment:** Within 5 business days
- **Fix & Advisory:** Critical issues targeted within 14 days

## Reporter Recognition & Credit

We credit security researchers and reporters of all resolved vulnerabilities in
the corresponding GitHub Security Advisory and in [`CHANGELOG.md`](CHANGELOG.md),
unless the reporter requests anonymity.

## Verifying Release Signatures & Provenance

Official `evalvcr` releases are published through GitHub Actions — using OIDC
Trusted Publishing for npm and PyPI, and `GITHUB_TOKEN` + SLSA build provenance
for GHCR and GitHub Releases — with cryptographic attestations:

- **npm packages (`evalvcr`, `@evalvcr/scorers`, `@evalvcr/storage-neon`):**
  Install the versions you want to verify inside a project (or temporary
  directory), then run `npm audit signatures` against the installed tree:
  ```bash
  mkdir /tmp/verify-evalvcr && cd /tmp/verify-evalvcr
  npm init -y && npm install evalvcr @evalvcr/scorers @evalvcr/storage-neon
  npm audit signatures
  ```
- **PyPI package (`evalvcr`):** Published via PyPI Trusted Publishing with PEP
  740 build attestations (verifiable on `https://pypi.org/project/evalvcr/` or
  via `pypi-attestations`).
- **GitHub Release & SLSA Build Provenance:**
  ```bash
  gh attestation verify <downloaded-artifact> --repo evalvcr/evalvcr
  ```
- **Docker images (`ghcr.io/evalvcr/evalvcr`):**
  ```bash
  gh attestation verify oci://ghcr.io/evalvcr/evalvcr:latest --repo evalvcr/evalvcr
  ```
- **Signed Git Version Tags (`v0.6.0+`):**
  Release tags are cryptographically signed with SSH (`git tag -s`). Verify tags offline against [`.github/allowed_signers`](.github/allowed_signers):
  ```bash
  git -c gpg.ssh.allowedSignersFile=.github/allowed_signers tag -v v0.7.0
  ```

Private signing keys never reside on public distribution servers; all
provenance attestations are minted ephemerally by GitHub's Sigstore-backed OIDC
issuer.

## Security Design Principles

- **Pre-disk Scrubbing:** 7-step deterministic ASCII scrubber redacts sensitive
  headers, PEM private keys, DB passwords in connection strings, API/Bearer
  tokens, US SSNs, Luhn-validated payment cards, and email addresses before
  cassette persistence and before computing interaction fingerprints.
- **No Telemetry or Forced Cloud:** Zero analytics, zero background uploads,
  and zero network calls during `replay` or `strict` runs.
- **Hardened Local & Browser UIs:** Both `@evalvcr/playground` (`connect-src 'none'`)
  and `evalvcr serve` (loopback `Host` validation + CSP + `X-Frame-Options: DENY`)
  enforce strict browser isolation.
- **Safe CI Action:** Uses standard `pull_request` workflows (never
  `pull_request_target`).

## Assurance Boundaries & Known Limitations

Under the public zero-secret Cassette v1 threat model (no secret key material,
raw unredacted values, or raw hashes persisted to `.evalvcr.json`):

- **Post-Redaction Indistinguishability (Information Loss, Not a SHA-256 Collision):**
  Because `evalvcr` scrubs sensitive values to fixed placeholders (such as
  `[REDACTED:PII]` or `[REDACTED:SECRET]`) *before* canonical JCS + SHA-256
  fingerprinting and writing Cassette v1 files without any persisted secret key,
  two distinct pre-scrub inputs that differ only inside redacted spans collapse
  to the same post-scrub fingerprint. Consequently, neither `replay` nor `strict`
  mode can prove semantic identity of already-redacted values across replay runs
  (for example, replaying `to="bob@sample.test"` against a single recorded
  request for `to="alice@sample.test"`). `strict` guarantees exact sequence and
  structural matching of the *post-scrub* canonical request envelope, not raw
  identity of redacted substrings. For security-critical assertions over redacted
  fields (such as email recipients or account IDs), assert on non-PII synthetic
  test identifiers or explicit application/business-oracle checks rather than
  relying solely on VCR replay matching.
- **Record-Time Scrub Collision Detection:** During `record` (and initial `auto`
  capture), `VCREngine` / `CassetteVCR` compares an ephemeral in-RAM digest of
  each normalized pre-scrub request envelope against earlier interactions sharing
  the same post-scrub fingerprint (raw values and raw digests are never written
  to disk). Legitimate identical-raw retries/polling and intentional opt-in
  `requestNormalizers` collapses are not flagged; distinct pre-scrub requests
  that collapse after scrubbing are recorded in `getScrubCollisions()` /
  `get_scrub_collisions()` and governed by `onScrubCollision` /
  `on_scrub_collision` (`"warn"` default, `"error"` to reject recording and
  raise `CassetteScrubCollisionError` after `execute()` returns — it prevents
  persisting the colliding interaction, not upstream live side effects — or
  `"ignore"` to silence warnings).
- **Opt-In Degraded Fallback Matching (`allowFallbackMatch` / `allow_fallback_match`):**
  Defaults to `false` and is never consulted in `strict` mode. When explicitly
  enabled in `replay` or `auto` mode, fallback matching relaxes matching to the
  first unconsumed `(kind, scrubbed target)` pair and ignores `provider`, request
  `body`, and `mcp.params`. Every fallback match emits a warning and is recorded
  via `getFallbackMatches()` / `get_fallback_matches()` (`degraded: true`); do
  not treat runs using fallback matching as assured replay.
