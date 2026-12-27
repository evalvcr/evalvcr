# `evalvcr` (Python Companion)

Local-first AI-agent & MCP evaluation and deterministic VCR cassette testing suite: pure Python (`>= 3.10`, zero required external runtime dependencies) with an optional `pytest11` plugin.

Shares exact byte-level `evalvcr.cassette.v1`, `evalvcr.report.v1`, and Mulberry32 chaos-replay parity with the TypeScript `evalvcr` packages so cassettes recorded in TypeScript replay strictly in Python and vice versa.

## Installation

```bash
pip install evalvcr
# With optional pytest plugin support:
pip install "evalvcr[pytest]"
```

## Quick Start (`pytest`)

Leave `mode` unset on the marker so `--evalvcr-mode=auto` records locally and `--evalvcr-mode=strict` enforces CI:

```python
import pytest
from evalvcr import CassetteVCR, allowed_tools_only, exact_match


@pytest.mark.evalvcr(cassette="weather-agent")
def test_agent_replay(evalvcr_cassette: CassetteVCR) -> None:
    interaction = evalvcr_cassette.interact(
        kind="llm.chat",
        provider="anthropic",
        request={"method": "POST", "target": "/v1/messages", "body": {"prompt": "hi"}},
        execute=lambda: {"response": {"status": 200, "sdk": {"text": "hello"}}},
    )
    res = exact_match()({"output": interaction["response"]["sdk"]["text"], "expected": "hello"})
    assert res["score"] == 1.0
    policy = allowed_tools_only(["lookup_order"])({"input": "hi", "output": ["lookup_order"]})
    assert policy["passed"] is True
```

```bash
pytest --evalvcr-mode=auto --evalvcr-cassette-dir=.evalvcr/cassettes
pytest --evalvcr-mode=strict --evalvcr-cassette-dir=.evalvcr/cassettes
```

## Deterministic Fault Injection & Chaos Replay

Inject repeatable HTTP 429/503s, timeouts (capped by `max_total_delay_ms`), truncated SSE/SDK streams, malformed JSON, and MCP tool errors offline without mutating cassette files on disk:

```python
from evalvcr import (
    CassetteVCR,
    malformed_json_fault,
    mcp_tool_error_fault,
    rate_limit_fault,
    timeout_fault,
    truncated_stream_fault,
)

with CassetteVCR(
    "retry-resilience",
    mode="strict",
    fault_seed=42,
    faults=[
        rate_limit_fault({"seq": 0, "provider": "openai"}, rule_id="rl-once"),
        truncated_stream_fault({"provider": "anthropic"}, 2),
        mcp_tool_error_fault({"mcpMethod": "tools/call", "mcpToolName": "search"}, "Tool offline"),
        timeout_fault({"kind": "http.fetch", "httpMethod": "POST"}, delay_ms=0),
        malformed_json_fault({"targetIncludes": "/v1/orders"}),
    ],
) as vcr:
    ...
    history = vcr.get_fault_history()
```

## CLI

```bash
evalvcr --version
python -m evalvcr --help
python -m evalvcr run ./evals --mode strict
python -m evalvcr inspect .evalvcr/cassettes/demo.evalvcr.json
python -m evalvcr verify .evalvcr/cassettes
python -m evalvcr scrub .evalvcr/cassettes/demo.evalvcr.json --check
python -m evalvcr scrub .evalvcr/cassettes/demo.evalvcr.json --write
python -m evalvcr export report.json --format sarif --output evalvcr.sarif
python -m evalvcr init ./my-eval --ci
python -m evalvcr diff baseline.evalvcr.json actual.evalvcr.json --format pretty --compact
python -m evalvcr diff baseline-report.json actual-report.json --max-score-drop 0.02 --max-latency-increase-pct 15 --max-token-increase-pct 5 --max-cost-increase-usd 0.05 --fail-on-new-finding warning
python -m evalvcr mcp --root .
```

- `python -m evalvcr diff` compares both `evalvcr.cassette.v1` files (`evalvcr.diff.v1`) and `evalvcr.report.v1` files (`evalvcr.report-diff.v1`) with regression budget gates (`--max-score-drop`, `--max-latency-increase-pct`, `--max-token-increase-pct`, `--max-cost-increase-usd`, `--fail-on-new-finding`), matching TypeScript 1:1.
- `python -m evalvcr verify [paths...] [--format pretty|json] [--json]` validates Cassette v1 and Report v1 schemas, scrubbing state, and canonical SHA-256 fingerprints read-only, exiting `1` on any failure.
- `python -m evalvcr mcp [--root <dir>]` runs the zero-dependency read-only local MCP `stdio` server exposing `evalvcr_inspect_cassette`, `evalvcr_verify_cassette`, `evalvcr_scrub_check`, and `evalvcr_diff_reports` confined to `--root`.
- The package exports all 24/24 scorers (14 quality/tool/budget scorers including `allowed_tools_only` and `forbidden_tools`, 9 security/integrity guards including `ssrf_url_guard`, and cached `llm_judge`) plus sync/async interceptors (`wrap_client`, `wrap_google_genai`, `wrap_http_call`, `wrap_async_http_client` for `httpx.AsyncClient` streaming, `wrap_mcp_stdio`, and `wrap_mcp_http`). `--check` exits `1` when secrets or stale fingerprints remain.

## Links

- [Python & pytest Documentation](https://evalvcr.mintlify.site/python)
- [Interactive Playground](https://evalvcr.vercel.app)
- [TypeScript npm Package](https://www.npmjs.com/package/evalvcr)
- [Docker Hub Image](https://hub.docker.com/r/evalvcr/evalvcr)
- [Privacy Policy](https://github.com/evalvcr/evalvcr/blob/main/PRIVACY.md)
- [GitHub Repository](https://github.com/evalvcr/evalvcr)

## License

MIT - see [LICENSE](https://github.com/evalvcr/evalvcr/blob/main/LICENSE)
