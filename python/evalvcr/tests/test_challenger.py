# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/tests/test_challenger.py
# language: Python >= 3.10 | Gate 2 Challenger regression tests

from __future__ import annotations

import tempfile
import unittest

from evalvcr import clear_registered_suites, define_eval, run_evals
from evalvcr.cassette import CassetteVCR
from evalvcr.interceptors import wrap_mcp_stdio


class TestChallengerRegressions(unittest.TestCase):
    def tearDown(self) -> None:
        clear_registered_suites()

    def test_strict_drift_produces_failed_status_not_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vcr = CassetteVCR("drift-status", cassette_dir=tmp, mode="record")
            vcr.interact(
                "llm.chat",
                "openai",
                {"method": "POST", "target": "/v1/chat", "body": {"prompt": "a"}},
                lambda: {"response": {"status": 200, "sdk": {"text": "ok"}}},
            )
            vcr.close()

            define_eval(
                "drift-status-suite",
                data=[{"name": "c1", "input": "b", "cassette": "drift-status"}],
                task=lambda inp, ctx: ctx.vcr.interact(
                    "llm.chat",
                    "openai",
                    {"method": "POST", "target": "/v1/chat", "body": {"prompt": inp}},
                    lambda: {"response": {}},
                )["response"],
            )
            report = run_evals(mode="strict", cassette_dir=tmp)
            self.assertEqual(report["exitCode"], 1)
            self.assertEqual(report["status"], "failed")

    def test_wrap_mcp_stdio_sets_post_method_for_ts_interop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vcr = CassetteVCR("mcp-method", cassette_dir=tmp, mode="record")
            call = wrap_mcp_stdio(
                vcr,
                lambda payload: {"jsonrpc": "2.0", "id": payload["id"], "result": {"ok": True}},
                provider="interop-mcp",
                target="stdio://interop-mcp",
            )
            call("tools/call", {"name": "ping"})
            cassette = vcr.get_cassette()
            self.assertEqual(cassette["interactions"][0]["request"].get("method"), "POST")


if __name__ == "__main__":
    unittest.main()
