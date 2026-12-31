# Export an offline cassette as OTLP/JSON

The checked-in [cassette](cassettes/offline-demo.evalvcr.json) contains one
fictional LLM response and one MCP tool call. Its authorization header is
already redacted and the payloads are synthetic. No API keys, OpenTelemetry
Collector or network connection are needed for the export.

From the repository root after building the TypeScript CLI (`pnpm build`),
or with the TypeScript and Python packages installed, run:

```sh
# Default: span metadata only (no request or response bodies)
evalvcr export examples/otlp-export/cassettes/offline-demo.evalvcr.json --format otlp --output ts.otlp.json
python -m evalvcr export examples/otlp-export/cassettes/offline-demo.evalvcr.json --format otlp --output py.otlp.json

# Opt in to scrubbed request and response content
evalvcr export examples/otlp-export/cassettes/offline-demo.evalvcr.json --format otlp --include-content --output ts-content.otlp.json
python -m evalvcr export examples/otlp-export/cassettes/offline-demo.evalvcr.json --format otlp --include-content --output py-content.otlp.json

# Compare the exact file bytes on a POSIX shell
cmp ts.otlp.json py.otlp.json
cmp ts-content.otlp.json py-content.otlp.json
```

For a source checkout without installed CLIs, replace `evalvcr` with
`node packages/core/dist/cli.js` and prefix the Python commands with
`PYTHONPATH=python/evalvcr/src` (in PowerShell, set
`$env:PYTHONPATH = "python/evalvcr/src"` first).

Both default exports are identical OTLP/JSON `ExportTraceServiceRequest`
documents, containing three spans (cassette root, LLM call, MCP call) with
trace IDs, timestamps, model/tool attributes and recorded usage.
The default corresponds to `includeContent: false`; the opt-in adds
`evalvcr.request.body` and `evalvcr.response.body` for the LLM call.
The exporter still scrubs content when enabled. Only enable content when you
intend to share it; scrubbed payloads can still contain sensitive context.

The exporter writes local JSON; it does not contact a collector. The
original cassette is not modified. Remove the four generated JSON files
when you are done.

Run the automated cross-language smoke test from the repository root:

```sh
pnpm build
pnpm --filter evalvcr exec vitest run test/otlp.test.ts
```
