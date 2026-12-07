# examples/python-pytest/test_support_agent.py
# language: Python >= 3.10 | pure stdlib offline VCR replay demo + pytest11 plugin example

from __future__ import annotations

import tempfile
from pathlib import Path

from evalvcr import CassetteVCR, secret_leak_guard, tool_call_accuracy

try:
    import pytest
except ImportError:  # pragma: no cover - allows standalone `python test_support_agent.py`
    pytest = None  # type: ignore[assignment]


def _order_request() -> dict[str, object]:
    return {
        "method": "POST",
        "target": "mcp://orders-mcp",
        "mcp": {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "transport": "stdio",
            "params": {"name": "lookup_order", "arguments": {"orderId": "ORD-94821"}},
        },
    }


def _order_response() -> dict[str, object]:
    return {
        "response": {
            "mcp": {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "orderId": "ORD-94821",
                    "status": "delivered",
                    "amountUsd": 49,
                    "eligibleForRefund": True,
                },
            }
        }
    }


def test_deterministic_offline_replay() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        # 1. Record once against a real or stubbed agent transport
        with CassetteVCR(name="order-agent", cassette_dir=tmp, mode="record") as vcr:
            recorded = vcr.interact(
                kind="mcp.stdio",
                provider="orders-mcp",
                request=_order_request(),
                execute=_order_response,
            )

        # 2. Replay strictly in CI (zero network / execute callback never invoked)
        def _must_not_run() -> dict[str, object]:
            raise AssertionError("Strict replay must never invoke live transport")

        with CassetteVCR(name="order-agent", cassette_dir=tmp, mode="strict") as vcr:
            replayed = vcr.interact(
                kind="mcp.stdio",
                provider="orders-mcp",
                request=_order_request(),
                execute=_must_not_run,
            )

        assert replayed["response"] == recorded["response"]
        acc = tool_call_accuracy()(
            {
                "output": {"toolCalls": [{"name": "lookup_order", "args": {"orderId": "ORD-94821"}}]},
                "expected": {"toolCalls": [{"name": "lookup_order", "args": {"orderId": "ORD-94821"}}]},
            }
        )
        sec = secret_leak_guard()({"output": "Order ORD-94821 is eligible for a full refund."})
        assert acc["passed"] is True and acc["score"] == 1.0
        assert sec["passed"] is True and sec["score"] == 1.0


if pytest is not None:

    @pytest.mark.evalvcr(
        cassette="support-agent-mcp--refund-lookup-and-reply",
        cassette_dir=str(Path(__file__).resolve().parents[1] / "ts-agent-eval" / "cassettes"),
        mode="strict",
    )
    def test_cross_language_ts_cassette_replay(evalvcr_cassette: CassetteVCR) -> None:
        """Replay a multi-step cassette recorded by TypeScript strictly inside Python pytest."""

        def _must_not_run() -> dict[str, object]:
            raise AssertionError("Cross-language strict replay must never call live transport")

        mcp_replayed = evalvcr_cassette.interact(
            kind="mcp.stdio",
            provider="orders-mcp",
            request=_order_request(),
            execute=_must_not_run,
        )
        result = mcp_replayed["response"]["mcp"]["result"]
        assert result["orderId"] == "ORD-94821"
        assert result["eligibleForRefund"] is True

        llm_replayed = evalvcr_cassette.interact(
            kind="llm.chat",
            provider="openai",
            request={
                "method": "doGenerate",
                "target": "ai-sdk://openai/gpt-4o-mini",
                "body": {
                    "prompt": (
                        "Customer question: Can I get a refund on order ORD-94821?\n"
                        'Order context: {"orderId":"ORD-94821","status":"delivered","amountUsd":49,"eligibleForRefund":true}'
                    )
                },
                "sdk": {
                    "adapter": "vercel-ai",
                    "model": "gpt-4o-mini",
                    "operation": "doGenerate",
                },
            },
            execute=_must_not_run,
        )
        assert "ORD-94821" in llm_replayed["response"]["sdk"]["text"]


if __name__ == "__main__":
    test_deterministic_offline_replay()
    print("Python evalvcr offline strict replay demo passed.")
    from evalvcr.cassette import CassetteVCR as _Cassette

    class _Dummy:
        nodeid = "cross-language"
        def get_closest_marker(self, _name: str):
            return None
        class config:
            @staticmethod
            def getoption(_name: str, default=None):
                return None
            class invocation_params:
                args = []

    # Reuse the same helper body as the pytest test without pytest fixture wiring.
    cassette_dir = str(Path(__file__).resolve().parents[1] / "ts-agent-eval" / "cassettes")
    vcr = _Cassette(
        "support-agent-mcp--refund-lookup-and-reply",
        cassette_dir=cassette_dir,
        mode="strict",
    )
    def _must_not_run() -> dict[str, object]:
        raise AssertionError("live execute() must not run during cassette replay")
    vcr.interact(
        kind="mcp.stdio",
        provider="orders-mcp",
        request=_order_request(),
        execute=_must_not_run,
    )
    llm_replayed = vcr.interact(
        kind="llm.chat",
        provider="openai",
        request={
            "method": "doGenerate",
            "target": "ai-sdk://openai/gpt-4o-mini",
            "body": {
                "prompt": "Customer question: Can I get a refund on order ORD-94821?\nOrder context: {\"orderId\":\"ORD-94821\",\"status\":\"delivered\",\"amountUsd\":49,\"eligibleForRefund\":true}"
            },
            "sdk": {
                "adapter": "vercel-ai",
                "model": "gpt-4o-mini",
                "operation": "doGenerate",
            },
        },
        execute=_must_not_run,
    )
    assert "ORD-94821" in str(llm_replayed.get("response", {}).get("sdk", {}).get("text", ""))
    print("Python evalvcr cross-language replay helper passed.")
