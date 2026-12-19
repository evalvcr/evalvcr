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
    MAX_FAULT_DELAY_MS,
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

    def test_red_team_hardening_bounds_headers_streams_and_runner_parity(self) -> None:
        # 1) Safe-integer seed bounds
        for valid_seed in (-9007199254740991, -2147483648, -1, 0, 1, 0xFFFFFFFF, 2**32, 9007199254740991):
            val = create_seeded_rng(valid_seed)()
            self.assertGreaterEqual(val, 0.0)
            self.assertLess(val, 1.0)
        for bad_seed in (2**53, -(2**53), 10**25, math.nan, math.inf):
            with self.assertRaises(ValueError):
                create_seeded_rng(bad_seed)  # type: ignore[arg-type]

        # 2) delayMs cap
        self.assertEqual(MAX_FAULT_DELAY_MS, 60_000)
        validate_fault_rules([timeout_fault({"provider": "x"}, delay_ms=MAX_FAULT_DELAY_MS)])
        for huge_delay in (MAX_FAULT_DELAY_MS + 1, 2147483648, 1e300):
            with self.assertRaises(ValueError):
                validate_fault_rules([timeout_fault({"provider": "x"}, delay_ms=huge_delay)])

        # 3) RFC header name/value validation & factory proto/type rejection
        validate_fault_rules([rate_limit_fault({"provider": "x"}, headers={"X-Custom": "ok\tval"})])
        for bad_headers in (
            {"x-evil\r\nSet-Cookie": "a=1"},
            {"bad header": "val"},
            {"": "val"},
            {"x-ok": "val\r\nSet-Cookie: admin=1"},
            {"x-ok": "val\x00null"},
            {"x-ok": "emoji-\u2603"},
        ):
            with self.assertRaises(ValueError):
                validate_fault_rules(
                    [{"match": {"provider": "x"}, "action": {"type": "http_status", "status": 500, "headers": bad_headers}}]
                )
        with self.assertRaises(ValueError):
            rate_limit_fault({"provider": "x"}, headers={"__proto__": "evil"})
        with self.assertRaises(ValueError):
            rate_limit_fault({"provider": "x"}, retry_after="1\r\nX-Evil: 1")

        # 4) Rule & action __proto__ and unknown typo keys rejected
        for bad_rule in (
            {"match": {"provider": "x"}, "action": {"type": "timeout"}, "__proto__": {"p": 1}},
            {"match": {"provider": "x"}, "action": {"type": "timeout", "__proto__": {"p": 1}}},
            {"match": {"provider": "x"}, "action": {"type": "timeout", "delay_ms": 50}},
            {"match": {"provider": "x"}, "action": {"type": "truncated_stream", "keepChunks": 1, "error_message": "x"}},
            {"match": {"provider": "x"}, "action": {"type": "timeout"}, "consume_interaction": True},
        ):
            with self.assertRaises(ValueError):
                validate_fault_rules([bad_rule])  # type: ignore[list-item]

        # 5) define_eval eagerly validates fault_seed and snapshots rules
        with self.assertRaises(ValueError):
            define_eval("bad-seed", data=[{"name": "c", "input": "x"}], task=lambda _i, _c: "ok", fault_seed=1.5)  # type: ignore[arg-type]

        # 6) pytest resolve_fault_options handles explicit fault_seed=None
        null_seed_req = SimpleNamespace(
            node=SimpleNamespace(
                get_closest_marker=lambda name: SimpleNamespace(kwargs={"fault_seed": None}) if name == "evalvcr" else None
            )
        )
        _, resolved_seed = resolve_fault_options(null_seed_req)
        self.assertEqual(resolved_seed, DEFAULT_FAULT_SEED)

        with tempfile.TemporaryDirectory() as tmp:
            # 7) AsyncVCRHttpResponse: empty body=[] yields 0 chunks, buffered keep_chunks=0 yields 0,
            #    truncated stream never populates _content_cache, repeat aread() still raises, aclose() clears chunks
            async def _run_async_checks() -> None:
                arr_path = Path(tmp) / "arr.evalvcr.json"
                with CassetteVCR("arr", cassette_path=arr_path, mode="record") as vcr:
                    vcr.interact(
                        "http.fetch",
                        "ex.test",
                        {"method": "GET", "target": "https://ex.test/arr"},
                        lambda: {
                            "response": {
                                "status": 200,
                                "headers": {"content-type": "application/json"},
                                "body": [],
                                "sdk": {"chunks": []},
                            }
                        },
                    )
                async with CassetteVCR(
                    "arr-trunc",
                    cassette_path=arr_path,
                    mode="replay",
                    faults=[truncated_stream_fault({"seq": 0}, 1)],
                ) as vcr:
                    client = wrap_async_http_client(vcr, None)
                    got: list[bytes] = []
                    async with client.stream("GET", "https://ex.test/arr") as resp:
                        with self.assertRaises(EvalVCRFaultError):
                            async for ch in resp.aiter_bytes():
                                got.append(ch)
                    self.assertEqual(got, [])

                buf_path = Path(tmp) / "buf.evalvcr.json"
                _record_http_cassette(buf_path)
                async with CassetteVCR(
                    "buf-k0",
                    cassette_path=buf_path,
                    mode="replay",
                    faults=[truncated_stream_fault({"seq": 0}, 0)],
                ) as vcr:
                    client = wrap_async_http_client(vcr, None)
                    got_buf: list[bytes] = []
                    async with client.stream("GET", "https://api.example.test/v1/items") as resp:
                        with self.assertRaises(EvalVCRFaultError):
                            async for ch in resp.aiter_bytes():
                                got_buf.append(ch)
                    self.assertEqual(got_buf, [])

                sse_path = Path(tmp) / "sse-cache.evalvcr.json"
                with CassetteVCR("sse-cache", cassette_path=sse_path, mode="record") as vcr:
                    vcr.interact(
                        "http.fetch",
                        "sse.test",
                        {"method": "GET", "target": "https://sse.test/s"},
                        lambda: {
                            "response": {
                                "status": 200,
                                "headers": {"content-type": "text/event-stream"},
                                "body": "a\nb\n",
                                "sdk": {"chunks": ["a\n", "b\n"]},
                            }
                        },
                    )
                async with CassetteVCR(
                    "sse-cache-replay",
                    cassette_path=sse_path,
                    mode="replay",
                    faults=[truncated_stream_fault({"seq": 0}, 1)],
                ) as vcr:
                    client = wrap_async_http_client(vcr, None)
                    async with client.stream("GET", "https://sse.test/s") as resp:
                        with self.assertRaises(EvalVCRFaultError):
                            async for _ in resp.aiter_bytes():
                                pass
                        with self.assertRaises(RuntimeError):
                            _ = resp.content
                        with self.assertRaises(EvalVCRFaultError):
                            await resp.aread()
                    self.assertEqual(resp._chunks, [])

            asyncio.run(_run_async_checks())

            # 8) _ReplayStream preserves truncation error in get_final_text/get_final_message and stops cleanly on close()
            oai_path = Path(tmp) / "oai-stream.evalvcr.json"

            class _FakeOAI:
                class chat:
                    class completions:
                        @staticmethod
                        def create(**_kw):
                            return iter(
                                [
                                    {"choices": [{"delta": {"content": "one"}}]},
                                    {"choices": [{"delta": {"content": "two"}}]},
                                ]
                            )

            with CassetteVCR("oai-stream", cassette_path=oai_path, mode="record") as vcr:
                list(wrap_client(vcr, _FakeOAI(), adapter="openai").chat.completions.create(model="gpt", stream=True))
            with CassetteVCR(
                "oai-stream-trunc",
                cassette_path=oai_path,
                mode="replay",
                faults=[truncated_stream_fault({"seq": 0}, 1)],
            ) as vcr:
                s = wrap_client(vcr, _FakeOAI(), adapter="openai").chat.completions.create(model="gpt", stream=True)
                with self.assertRaises(EvalVCRFaultError):
                    list(s)
                with self.assertRaises(EvalVCRFaultError):
                    s.get_final_text()
                with self.assertRaises(EvalVCRFaultError):
                    s.get_final_message()
            with CassetteVCR(
                "oai-stream-close",
                cassette_path=oai_path,
                mode="replay",
                faults=[truncated_stream_fault({"seq": 0}, 1)],
            ) as vcr:
                s2 = wrap_client(vcr, _FakeOAI(), adapter="openai").chat.completions.create(model="gpt", stream=True)
                s2.close()
                with self.assertRaises(StopIteration):
                    next(s2)

            # 9) runner.py: consume_interaction=True emits 1 error span (no duplicate ok span, no phantom token usage)
            #    and retries emit spans in exact chronological order ["error", "ok"]
            cpath = Path(tmp) / "pyrun--case-1.evalvcr.json"
            with CassetteVCR("pyrun--case-1", cassette_path=cpath, mode="record") as vcr:
                vcr.interact(
                    "llm.chat",
                    "openai",
                    {"method": "POST", "target": "https://api.openai.com/v1/chat/completions"},
                    lambda: {
                        "response": {"status": 200, "body": {"ok": True}},
                        "usage": {"inputTokens": 100, "outputTokens": 50, "totalTokens": 150, "costUsd": 0.01},
                    },
                )
            clear_registered_suites()
            define_eval(
                "pyrun",
                data=[{"name": "case-1", "input": "x"}],
                cassette_dir=tmp,
                faults=[service_unavailable_fault({"seq": 0}, rule_id="drop-503", consume_interaction=True)],
                task=lambda _i, ctx: ctx.vcr.interact(
                    "llm.chat",
                    "openai",
                    {"method": "POST", "target": "https://api.openai.com/v1/chat/completions"},
                    lambda: {},
                )["response"],
            )
            rep_consume = run_evals(mode="strict", cassette_dir=tmp)
            trial_consume = rep_consume["suites"][0]["cases"][0]["trials"][0]
            self.assertEqual(len(trial_consume["traces"]), 1)
            self.assertEqual(trial_consume["traces"][0]["status"], "error")
            self.assertNotIn("usage", trial_consume)

            clear_registered_suites()
            define_eval(
                "pyrun",
                data=[{"name": "case-1", "input": "x"}],
                cassette_dir=tmp,
                faults=[rate_limit_fault({"seq": 0}, rule_id="rl-first")],
                task=lambda _i, ctx: [
                    ctx.vcr.interact(
                        "llm.chat",
                        "openai",
                        {"method": "POST", "target": "https://api.openai.com/v1/chat/completions"},
                        lambda: {},
                    )["response"]["status"],
                    ctx.vcr.interact(
                        "llm.chat",
                        "openai",
                        {"method": "POST", "target": "https://api.openai.com/v1/chat/completions"},
                        lambda: {},
                    )["response"]["status"],
                ],
            )
            rep_order = run_evals(mode="strict", cassette_dir=tmp)
            trial_order = rep_order["suites"][0]["cases"][0]["trials"][0]
            self.assertEqual([s["status"] for s in trial_order["traces"]], ["error", "ok"])
            self.assertEqual(trial_order["usage"]["totalTokens"], 150)


if __name__ == "__main__":
    unittest.main()
