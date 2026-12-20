# Privacy Policy

**Effective Date:** 2026-12-21
**Applies To:** `evalvcr` CLI and SDKs (TypeScript and Python), the local MCP `stdio` server (`io.github.evalvcr/evalvcr`), `@evalvcr/scorers`, `@evalvcr/playground`, and the `evalvcr/evalvcr` GitHub Action.

`evalvcr` is a local-first, open-source (MIT) evaluation and deterministic VCR cassette testing suite with zero third-party runtime dependencies. The `evalvcr` maintainers do not operate a SaaS backend, do not collect telemetry or analytics, and never receive user files, prompts, cassettes, reports, or credentials.

## 1. Local-Only Execution and Zero Telemetry

- **No telemetry or analytics:** `evalvcr` collects zero usage analytics, crash reports, device identifiers, IP addresses, or phone-home beacons.
- **Zero outbound network calls in replay and MCP modes:** The offline VCR replay engine (`replay` and `strict` modes), CLI verification and diff commands (`inspect`, `verify`, `diff`, `scrub`, `export`), and the MCP `stdio` server (`evalvcr mcp` / `python -m evalvcr mcp`) make zero outbound network connections.
- **Zero runtime dependencies:** Core TypeScript (`evalvcr`, `@evalvcr/scorers`, `@evalvcr/storage-neon`, `@evalvcr/playground`) and Python (`evalvcr`) packages run exclusively on Node.js (`>= 20`) and Python (`>= 3.10`) standard libraries.

## 2. MCP Server (`io.github.evalvcr/evalvcr`) Data Handling

The local MCP `stdio` server exposes four read-only tools (`evalvcr_inspect_cassette`, `evalvcr_verify_cassette`, `evalvcr_scrub_check`, and `evalvcr_diff_reports`), all declared with `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, and `openWorldHint: false`.

- **Workspace confinement:** Every file read is strictly confined to the directory configured by `--root` (defaulting to the current working directory). Path traversal (`..`), null bytes, reserved OS device paths, and symlinks resolving outside `--root` are rejected.
- **No disk mutations:** The MCP server never creates, modifies, or deletes files on disk.
- **Data minimization:** Tools inspect only the specific cassette or report paths requested in each tool call and return concise summaries, verification diagnostics, scrub checks, or diff results. The server does not log conversations, prompt history, or tool payloads.
- **Pre-output secret and PII scrubbing:** A deterministic 7-step ASCII scrubber redacts sensitive headers, PEM private keys, database and URL credentials, query/fragment secrets, Bearer/JWT/provider API tokens (including `\u00xx` escaped tokens), US SSNs, Luhn-validated payment cards, and email addresses across all tool responses and error messages before returning output.

## 3. Data Retention

- **MCP server and offline commands:** Zero retention. File contents are processed strictly in memory for the duration of a single request and discarded immediately afterward.
- **Local developer artifacts:** When you explicitly run `evalvcr run` (without `--no-persist`) or record cassettes, outputs are stored solely on your own machine (under `.evalvcr/` or the directory you configure). You control deletion at any time.

## 4. Third-Party Recipients

- `evalvcr` itself does not transmit data to any third party.
- When you invoke the `evalvcr` MCP server through an AI host client (such as Claude Desktop, ChatGPT, Cursor, or another MCP-compatible host), tool results are returned solely over local `stdio` to your host client and are subsequently governed by that host client's privacy policy and settings.

## 5. Browser Playground and Local Web UI

- **Interactive Playground (`https://evalvcr.vercel.app`):** Runs 100% client-side in your browser and enforces a strict Content Security Policy with `connect-src 'none'`, `frame-ancestors 'none'`, and `form-action 'none'`. Files opened or pasted into the Playground never leave your browser and are scrubbed client-side before display and export.
- **Local Web UI (`evalvcr serve`):** Binds to `127.0.0.1` by default, validates loopback `Host` headers, enforces CSP and `X-Frame-Options: DENY`, and serves only local run history and cassettes from your machine.

## 6. Optional User-Configured Integrations

External network activity occurs **only** when you explicitly configure and invoke one of the following optional features:

- **Live `record` mode (or `auto` mode when no cassette exists):** Forwards requests to the LLM APIs or MCP servers that you configure in your own test code. Recorded interactions are scrubbed before being written to `.evalvcr.json` cassettes.
- **`@evalvcr/storage-neon`:** Connects only to a Postgres connection string that you explicitly supply to store evaluation run history in your own database.
- **GitHub Action (`evalvcr/evalvcr`):** Runs inside your own GitHub Actions workflow using standard `pull_request` permissions; writes Step Summaries, SARIF 2.1.0 artifacts, or PR comments (`comment: "true"`) only within your repository.

## 7. Contact and Security Reporting

- **General privacy questions or issues:** [https://github.com/evalvcr/evalvcr/issues](https://github.com/evalvcr/evalvcr/issues)
- **Private security or secret-scrubbing vulnerability reports:** Follow [SECURITY.md](SECURITY.md) and submit privately via [GitHub Security Advisories](https://github.com/evalvcr/evalvcr/security/advisories/new).
