# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/tests/test_faults.py
# language: Python >= 3.10 | deterministic fault-injection & chaos replay tests

from __future__ import annotations

import asyncio
import json
import math
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from evalvcr import (  # noqa: E402
    DEFAULT_FAULT_SEED,
    CassetteVCR,
    EvalVCRFaultError,
    EvalVCRTimeoutFaultError,
    FaultEngine,
    clear_registered_suites,
    create_seeded_rng,
    define_eval,
    malformed_json_fault,
    mcp_tool_error_fault,
    rate_limit_fault,
    run_evals,
    service_unavailable_fault,
    timeout_fault,
    truncated_stream_fault,
    validate_fault_rules,
    wrap_async_http_client,
    wrap_client,
    wrap_google_genai,
    wrap_http_call,
    wrap_mcp_http,
    wrap_mcp_stdio,
)
from evalvcr.pytest_plugin import _cassette_context, resolve_fault_options  # noqa: E402
from evalvcr.scrub import REDACTED_SECRET  # noqa: E402


def _record_http_cassette(path: Path) -> None:
    with CassetteVCR("chaos", cassette_path=path, mode="record") as vcr:
        vcr.interact(
            "http.fetch",
            "api.example.test",
            {"method": "GET", "target": "https://api.example.test/v1/items"},
            lambda: {
                "response": {
                    "status": 200,
                    "headers": {"content-type": "application/json"},
                    "body": {"items": ["a", "b"]},
                }
            },
        )


class TestFaultInjection(unittest.TestCase):
    def tearDown(self) -> None:
        clear_registered_suites()

    def test_seeded_rng_reproducibility_and_validation(self) -> None:
        a = create_seeded_rng(42)
        b = create_seeded_rng(42)
        seq_a = [a() for _ in range(10)]
        seq_b = [b() for _ in range(10)]
        self.assertEqual(seq_a, seq_b)
        self.assertTrue(all(0.0 <= v < 1.0 for v in seq_a))
        self.assertEqual(create_seeded_rng(-1)(), create_seeded_rng(0xFFFFFFFF)())
        self.assertEqual(DEFAULT_FAULT_SEED, 0x6D2B79F5)

        for bad in (1.5, True, "42"):
            with self.assertRaises(ValueError):
                create_seeded_rng(bad)  # type: ignore[arg-type]

    def test_eager_validation_rejects_invalid_rules(self) -> None:
        bad_rules = [
            "not-a-dict",
            {"match": {}, "action": {"type": "timeout"}},
            {"match": {"provider": "x"}, "action": {"type": "http_status", "status": 99}},
            {"match": {"provider": "x"}, "action": {"type": "http_status", "status": 600}},
            {"match": {"provider": "x"}, "action": {"type": "http_status", "status": True}},
            {"match": {"provider": "x"}, "action": {"type": "http_status", "status": 500, "headers": {"__proto__": "x"}}},
            {"match": {"provider": "x"}, "action": {"type": "http_status", "status": 500, "headers": {"a": 1}}},
            {"match": {"provider": "x"}, "action": {"type": "timeout", "delayMs": -1}},
            {"match": {"provider": "x"}, "action": {"type": "timeout", "delayMs": math.inf}},
            {"match": {"provider": "x"}, "action": {"type": "timeout", "delayMs": True}},
            {"match": {"provider": "x"}, "action": {"type": "truncated_stream", "keepChunks": -1}},
            {"match": {"provider": "x"}, "action": {"type": "truncated_stream", "keepChunks": True}},
            {"match": {"provider": "x"}, "action": {"type": "mcp_error", "code": 1.2, "message": "x"}},
            {"match": {"provider": "x"}, "action": {"type": "mcp_error", "code": -32000, "message": 12}},
            {"match": {"provider": "x"}, "action": {"type": "malformed_json", "rawBody": 1}},
            {"match": {"provider": "x"}, "action": {"type": "unknown"}},
            {"match": {"probability": -0.1}, "action": {"type": "timeout"}},
            {"match": {"probability": 1.1}, "action": {"type": "timeout"}},
            {"match": {"probability": math.nan}, "action": {"type": "timeout"}},
            {"match": {"seq": -1}, "action": {"type": "timeout"}},
            {"match": {"seq": []}, "action": {"type": "timeout"}},
            {"match": {"occurrence": 0}, "action": {"type": "timeout"}},
            {"match": {"kind": "bad.kind"}, "action": {"type": "timeout"}},
            {"match": {"bogus": "x"}, "action": {"type": "timeout"}},
            {"match": {"provider": "x"}, "action": {"type": "timeout"}, "consumeInteraction": "yes"},
            {"match": {"provider": "x"}, "action": {"type": "timeout"}, "seed": True},
        ]
        for rule in bad_rules:
            with self.subTest(rule=rule):
                with self.assertRaises(ValueError):
                    validate_fault_rules([rule])  # type: ignore[list-item]
        with self.assertRaises(ValueError):
            validate_fault_rules("bad")  # type: ignore[arg-type]

    def test_probability_zero_one_and_seeded_partial(self) -> None:
        recorded = {
            "seq": 0,
            "kind": "http.fetch",
            "provider": "api.example.test",
            "fingerprint": "0" * 64,
            "timestamp": "2026-12-20T00:00:00.000Z",
            "durationMs": 1,
            "request": {"target": "https://api.example.test/v1/items"},
            "response": {"status": 200, "body": {"ok": True}},
        }
        never = FaultEngine([rate_limit_fault({"provider": "api.example.test", "probability": 0})])
        for _ in range(10):
            self.assertIsNone(
                never.evaluate(
                    slot_index=0,
                    kind="http.fetch",
                    provider="api.example.test",
                    request=recorded["request"],
                    recorded=recorded,
                )
            )
        self.assertEqual(never.get_history(), [])

        always = FaultEngine([rate_limit_fault({"provider": "api.example.test", "probability": 1})])
        for _ in range(5):
            self.assertIsNotNone(
                always.evaluate(
                    slot_index=0,
                    kind="http.fetch",
                    provider="api.example.test",
                    request=recorded["request"],
                    recorded=recorded,
                )
            )
        self.assertEqual(len(always.get_history()), 5)

        def run_seed(seed: int) -> list[bool]:
            eng = FaultEngine(
                [rate_limit_fault({"provider": "api.example.test", "probability": 0.5})],
                seed=seed,
            )
            return [
                eng.evaluate(
                    slot_index=0,
                    kind="http.fetch",
                    provider="api.example.test",
                    request=recorded["request"],
                    recorded=recorded,
                )
                is not None
                for _ in range(20)
            ]

        first = run_seed(1337)
        self.assertEqual(run_seed(1337), first)
        self.assertTrue(any(first) and any(not x for x in first))

    def test_record_mode_never_faults_and_strict_retry_preserves_disk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cpath = Path(tmp) / "retry.evalvcr.json"
            with CassetteVCR(
                "retry",
                cassette_path=cpath,
                mode="record",
                faults=[timeout_fault({"provider": "api.example.test"})],
            ) as vcr:
                res = vcr.interact(
                    "http.fetch",
                    "api.example.test",
                    {"method": "GET", "target": "https://api.example.test/v1/items"},
                    lambda: {
                        "response": {
                            "status": 200,
                            "headers": {"content-type": "application/json"},
                            "body": {"items": ["a", "b"]},
                        }
                    },
                )
                self.assertEqual(res["response"]["status"], 200)
                self.assertEqual(vcr.get_fault_history(), [])

            original_bytes = cpath.read_bytes()

            with CassetteVCR(
                "retry-auto",
                cassette_path=cpath,
                mode="auto",
                faults=[
                    rate_limit_fault(
                        {"seq": 0, "httpMethod": "get", "targetIncludes": "/v1/items", "occurrence": [1, 2]},
                        rule_id="rl-twice",
                    )
                ],
            ) as vcr:
                http_call = wrap_http_call(vcr)
                self.assertEqual(http_call("https://api.example.test/v1/items")["status"], 429)
                self.assertEqual(http_call("https://api.example.test/v1/items")["status"], 429)
                ok = http_call("https://api.example.test/v1/items")
                self.assertEqual(ok["status"], 200)
                self.assertEqual(ok["body"], {"items": ["a", "b"]})
                hist = vcr.get_fault_history()
                self.assertEqual(len(hist), 2)
                self.assertEqual(
                    hist[0],
                    {
                        "attempt": 0,
                        "ruleId": "rl-twice",
                        "faultType": "http_status",
                        "kind": "http.fetch",
                        "provider": "api.example.test",
                        "target": "https://api.example.test/v1/items",
                        "consumedInteraction": False,
                    },
                )
                hist[0]["ruleId"] = "mutated"
                self.assertEqual(vcr.get_fault_history()[0]["ruleId"], "rl-twice")

            # First rule wins + consume_interaction=True
            with CassetteVCR(
                "consume-true",
                cassette_path=cpath,
                mode="strict",
                faults=[
                    service_unavailable_fault(
                        {"seq": 0}, rule_id="first", consume_interaction=True
                    ),
                    rate_limit_fault({"seq": 0}, rule_id="second"),
                ],
            ) as vcr:
                r = wrap_http_call(vcr)("https://api.example.test/v1/items")
                self.assertEqual(r["status"], 503)
                self.assertEqual(len(vcr.get_fault_history()), 1)
                self.assertTrue(vcr.get_fault_history()[0]["consumedInteraction"])

            self.assertEqual(cpath.read_bytes(), original_bytes)

    def test_scrubs_fault_payloads_and_raises_timeout_subclass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cpath = Path(tmp) / "scrub.evalvcr.json"
            _record_http_cassette(cpath)
            fake_secret = "sk-" + "live_1234567890abcdef1234567890"

            with CassetteVCR(
                "scrub-http",
                cassette_path=cpath,
                mode="strict",
                faults=[
                    rate_limit_fault(
                        {"provider": "api.example.test"},
                        rule_id=f"r-{fake_secret}",
                        message=f"Leak {fake_secret}",
                        headers={"Authorization": f"Bearer {fake_secret}", "Retry-After": "2"},
                    )
                ],
            ) as vcr:
                http_call = wrap_http_call(vcr)
                resp = http_call("https://api.example.test/v1/items")
                self.assertEqual(resp["status"], 429)
                self.assertEqual(resp["headers"]["authorization"], REDACTED_SECRET)
                self.assertEqual(resp["headers"]["retry-after"], "2")
                self.assertNotIn(fake_secret, json.dumps(resp))
                self.assertNotIn(fake_secret, vcr.get_fault_history()[0]["ruleId"])
                self.assertEqual(http_call("https://api.example.test/v1/items")["status"], 200)

            with CassetteVCR(
                "scrub-timeout",
                cassette_path=cpath,
                mode="strict",
                faults=[
                    timeout_fault(
                        {"provider": "api.example.test"},
                        rule_id=f"t-{fake_secret}",
                        message=f"Timeout {fake_secret}",
                        delay_ms=1,
                    )
                ],
            ) as vcr:
                http_call = wrap_http_call(vcr)
                with self.assertRaises(EvalVCRTimeoutFaultError) as ctx:
                    http_call("https://api.example.test/v1/items")
                self.assertIsInstance(ctx.exception, TimeoutError)
                self.assertIsInstance(ctx.exception, EvalVCRFaultError)
                self.assertNotIn(fake_secret, str(ctx.exception))
                self.assertNotIn(fake_secret, ctx.exception.fault_id)
                self.assertEqual(http_call("https://api.example.test/v1/items")["status"], 200)

    def test_async_http_malformed_json_status_timeout_and_truncated_stream(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                cpath = Path(tmp) / "async-http.evalvcr.json"
                _record_http_cassette(cpath)

                async with CassetteVCR(
                    "async-malformed",
                    cassette_path=cpath,
                    mode="strict",
                    faults=[
                        malformed_json_fault({"seq": 0, "occurrence": 1}),
                        timeout_fault({"seq": 0, "occurrence": 1}, delay_ms=1),
                    ],
                ) as vcr:
                    client = wrap_async_http_client(vcr, None)
                    bad = await client.get("https://api.example.test/v1/items")
                    with self.assertRaises(json.JSONDecodeError):
                        bad.json()
                    with self.assertRaises(TimeoutError):
                        await client.get("https://api.example.test/v1/items")
                    ok = await client.get("https://api.example.test/v1/items")
                    self.assertEqual(ok.json(), {"items": ["a", "b"]})

                sse_path = Path(tmp) / "sse.evalvcr.json"
                with CassetteVCR("sse", cassette_path=sse_path, mode="record") as vcr:
                    await vcr.ainteract(
                        "http.fetch",
                        "sse.example.test",
                        {"method": "GET", "target": "https://sse.example.test/stream"},
                        lambda: {
                            "response": {
                                "status": 200,
                                "headers": {"content-type": "text/event-stream"},
                                "body": "data: 1\n\ndata: 2\n\n",
                                "sdk": {"chunks": ["data: 1\n\n", "data: 2\n\n"]},
                            }
                        },
                    )
                async with CassetteVCR(
                    "sse-trunc",
                    cassette_path=sse_path,
                    mode="strict",
                    faults=[truncated_stream_fault({"kind": "http.fetch"}, 1)],
                ) as vcr:
                    client = wrap_async_http_client(vcr, None)
                    got: list[bytes] = []
                    async with client.stream("GET", "https://sse.example.test/stream") as resp:
                        with self.assertRaises(EvalVCRFaultError):
                            async for chunk in resp.aiter_bytes():
                                got.append(chunk)
                    self.assertEqual(got, [b"data: 1\n\n"])
                    async with client.stream("GET", "https://sse.example.test/stream") as ok_resp:
                        self.assertEqual(await ok_resp.aread(), b"data: 1\n\ndata: 2\n\n")

        asyncio.run(_run())

    def test_streaming_sdk_and_gemini_truncation_and_mcp_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            openai_path = Path(tmp) / "openai.evalvcr.json"

            class _FakeOpenAI:
                class chat:
                    class completions:
                        @staticmethod
                        def create(**_kwargs):
                            return iter(
                                [
                                    {"choices": [{"delta": {"content": "one"}}]},
                                    {"choices": [{"delta": {"content": "two"}}]},
                                    {"choices": [{"delta": {"content": "three"}}]},
                                ]
                            )

            with CassetteVCR("oai", cassette_path=openai_path, mode="record") as vcr:
                client = wrap_client(vcr, _FakeOpenAI(), adapter="openai")
                list(
                    client.chat.completions.create(
                        model="gpt-4o-mini",
                        stream=True,
                        messages=[{"role": "user", "content": "count"}],
                    )
                )

            for keep in (0, 1, 5):
                with CassetteVCR(
                    f"oai-k{keep}",
                    cassette_path=openai_path,
                    mode="strict",
                    faults=[truncated_stream_fault({"provider": "openai"}, keep)],
                ) as vcr:
                    client = wrap_client(vcr, _FakeOpenAI(), adapter="openai")
                    got: list[object] = []
                    with self.assertRaises(EvalVCRFaultError):
                        for ch in client.chat.completions.create(
                            model="gpt-4o-mini",
                            stream=True,
                            messages=[{"role": "user", "content": "count"}],
                        ):
                            got.append(ch)
                    self.assertEqual(len(got), min(keep, 3))
                    recovered = list(
                        client.chat.completions.create(
                            model="gpt-4o-mini",
                            stream=True,
                            messages=[{"role": "user", "content": "count"}],
                        )
                    )
                    self.assertEqual(len(recovered), 3)

            gem_path = Path(tmp) / "gem.evalvcr.json"

            class _FakeGemini:
                class models:
                    @staticmethod
                    def generate_content_stream(**_kwargs):
                        return iter([{"text": "g1"}, {"text": "g2"}])

            with CassetteVCR("gem", cassette_path=gem_path, mode="record") as vcr:
                g = wrap_google_genai(vcr, _FakeGemini())
                list(g.models.generate_content_stream(model="gemini-2.5-flash"))

            with CassetteVCR(
                "gem-trunc",
                cassette_path=gem_path,
                mode="strict",
                faults=[truncated_stream_fault({"provider": "google"}, 1)],
            ) as vcr:
                g = wrap_google_genai(vcr, _FakeGemini())
                got_g: list[object] = []
                with self.assertRaises(EvalVCRFaultError):
                    for ch in g.models.generate_content_stream(model="gemini-2.5-flash"):
                        got_g.append(ch)
                self.assertEqual(len(got_g), 1)
                self.assertEqual(
                    len(list(g.models.generate_content_stream(model="gemini-2.5-flash"))),
                    2,
                )

            mcp_path = Path(tmp) / "mcp.evalvcr.json"
            with CassetteVCR("mcp", cassette_path=mcp_path, mode="record") as vcr:
                call_stdio = wrap_mcp_stdio(
                    vcr,
                    lambda p: {"jsonrpc": "2.0", "id": p["id"], "result": {"ok": True}},
                    provider="tools-mcp",
                    target="stdio://tools-mcp",
                )
                call_stdio("tools/call", {"name": "search", "arguments": {"q": "hi"}})

            with CassetteVCR(
                "mcp-fault",
                cassette_path=mcp_path,
                mode="strict",
                faults=[
                    mcp_tool_error_fault(
                        {"mcpMethod": "tools/call", "mcpToolName": "search"},
                        "Tool down",
                        code=-32001,
                        data={"retryable": True},
                    )
                ],
            ) as vcr:
                call_stdio = wrap_mcp_stdio(
                    vcr,
                    lambda _p: self.fail("no live"),
                    provider="tools-mcp",
                    target="stdio://tools-mcp",
                )
                err = call_stdio(
                    "tools/call",
                    {"name": "search", "arguments": {"q": "hi"}},
                    request_id=42,
                )
                self.assertEqual(
                    err,
                    {
                        "jsonrpc": "2.0",
                        "id": 42,
                        "error": {
                            "code": -32001,
                            "message": "Tool down",
                            "data": {"retryable": True},
                        },
                    },
                )
                ok = call_stdio(
                    "tools/call",
                    {"name": "search", "arguments": {"q": "hi"}},
                    request_id=43,
                )
                self.assertEqual(ok["result"], {"ok": True})

            mcp_http_path = Path(tmp) / "mcp-http.evalvcr.json"
            with CassetteVCR("mcp-http", cassette_path=mcp_http_path, mode="record") as vcr:
                call_http = wrap_mcp_http(
                    vcr,
                    lambda p: {"jsonrpc": "2.0", "id": p["id"], "result": {"ok": True}},
                )
                call_http("tools/call", {"name": "ping"})

            with CassetteVCR(
                "mcp-http-fault",
                cassette_path=mcp_http_path,
                mode="strict",
                faults=[mcp_tool_error_fault({"kind": "mcp.http", "mcpToolName": "ping"}, "http fail")],
            ) as vcr:
                call_http = wrap_mcp_http(vcr, lambda _p: self.fail("no live"))
                self.assertEqual(call_http("tools/call", {"name": "ping"})["error"]["message"], "http fail")
                self.assertEqual(call_http("tools/call", {"name": "ping"})["result"], {"ok": True})

    def test_define_eval_traces_and_pytest_marker_faults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cpath = Path(tmp) / "trace-suite--case-1.evalvcr.json"
            _record_http_cassette(cpath)

            def _task(_inp, ctx):
                http_call = wrap_http_call(ctx.vcr)
                r1 = http_call("https://api.example.test/v1/items")
                self.assertEqual(r1["status"], 429)
                with self.assertRaises(TimeoutError):
                    http_call("https://api.example.test/v1/items")
                return http_call("https://api.example.test/v1/items")["body"]

            define_eval(
                "trace-suite",
                data=[{"name": "case-1", "input": "go"}],
                task=_task,
                cassette_dir=tmp,
                faults=[
                    rate_limit_fault({"seq": 0, "occurrence": 1}, rule_id="rl-trace"),
                    timeout_fault({"seq": 0, "occurrence": 1}, rule_id="to-trace"),
                ],
            )
            report = run_evals(mode="strict", cassette_dir=tmp)
            self.assertEqual(report["status"], "passed")
            traces = report["suites"][0]["cases"][0]["trials"][0]["traces"]
            fault_spans = [
                t for t in traces if t.get("attributes", {}).get("evalvcr.fault.injected") is True
            ]
            self.assertEqual(len(fault_spans), 2)
            self.assertEqual(fault_spans[0]["attributes"]["evalvcr.fault.id"], "rl-trace")
            self.assertEqual(fault_spans[1]["attributes"]["evalvcr.fault.id"], "to-trace")

            # pytest marker option forwarding
            marker_faults = [rate_limit_fault({"seq": 0}, rule_id="pytest-rl")]
            fake_marker = SimpleNamespace(
                kwargs={
                    "mode": "strict",
                    "cassette": "trace-suite--case-1",
                    "cassette_dir": tmp,
                    "faults": marker_faults,
                    "fault_seed": 77,
                }
            )
            fake_request = SimpleNamespace(
                config=SimpleNamespace(
                    getoption=lambda opt: tmp if opt == "--evalvcr-cassette-dir" else None,
                    invocation_params=SimpleNamespace(args=[]),
                ),
                node=SimpleNamespace(
                    get_closest_marker=lambda name: fake_marker if name == "evalvcr" else None,
                    rep_setup=SimpleNamespace(outcome="passed"),
                    rep_call=SimpleNamespace(outcome="passed", failed=False),
                ),
            )
            faults_opt, seed_opt = resolve_fault_options(fake_request)
            self.assertEqual(faults_opt, marker_faults)
            self.assertEqual(seed_opt, 77)
            gen = _cassette_context(fake_request)
            vcr = next(gen)
            try:
                http_call = wrap_http_call(vcr)
                self.assertEqual(http_call("https://api.example.test/v1/items")["status"], 429)
                self.assertEqual(http_call("https://api.example.test/v1/items")["status"], 200)
                self.assertEqual(vcr.get_fault_history()[0]["ruleId"], "pytest-rl")
            finally:
                with self.assertRaises(StopIteration):
                    next(gen)


if __name__ == "__main__":
    unittest.main()
