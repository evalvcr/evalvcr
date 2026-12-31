# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/tests/test_interceptors_and_runner.py
# language: Python >= 3.10 | unittest suite for interceptors and runner features

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from evalvcr.cassette import CassetteVCR  # noqa: E402
from evalvcr.interceptors import wrap_client, wrap_mcp_http  # noqa: E402
from evalvcr.runner import (  # noqa: E402
    clear_registered_suites,
    define_eval,
    report_trace,
    run_evals,
)
from evalvcr.scorers import exact_match  # noqa: E402


class TestInterceptorsAndRunner(unittest.TestCase):
    def test_wrap_client_openai_anthropic_and_mcp_http(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            openai_raw = SimpleNamespace(
                chat=SimpleNamespace(
                    completions=SimpleNamespace(
                        create=lambda **_kw: {
                            "text": "oa-ok",
                            "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5},
                        }
                    )
                ),
                responses=SimpleNamespace(
                    create=lambda **_kw: {
                        "text": "resp-ok",
                        "usage": {"input_tokens": 4, "output_tokens": 2, "total_tokens": 6},
                    }
                ),
            )
            anthropic_raw = SimpleNamespace(
                messages=SimpleNamespace(
                    create=lambda **_kw: {
                        "text": "ant-ok",
                        "usage": {"input_tokens": 5, "output_tokens": 3},
                    }
                )
            )

            with CassetteVCR("clients", cassette_dir=tmp, mode="record") as vcr:
                oa = wrap_client(vcr, openai_raw, adapter="openai")
                ant = wrap_client(vcr, anthropic_raw, adapter="anthropic")
                mcp_http = wrap_mcp_http(
                    vcr,
                    lambda payload: {"jsonrpc": "2.0", "id": payload["id"], "result": {"ok": True}},
                )

                self.assertEqual(oa.chat.completions.create(model="gpt-4o-mini")["text"], "oa-ok")
                self.assertEqual(oa.responses.create(model="gpt-4o-mini")["text"], "resp-ok")
                self.assertEqual(ant.messages.create(model="claude-3-5-haiku")["text"], "ant-ok")
                self.assertEqual(mcp_http("tools/list", {}, request_id="r1")["result"], {"ok": True})

            with CassetteVCR("clients", cassette_dir=tmp, mode="strict") as vcr:
                oa_rep = wrap_client(
                    vcr,
                    SimpleNamespace(
                        chat=SimpleNamespace(completions=SimpleNamespace(create=lambda **_k: self.fail("no live"))),
                        responses=SimpleNamespace(create=lambda **_k: self.fail("no live")),
                    ),
                    adapter="openai",
                )
                ant_rep = wrap_client(
                    vcr,
                    SimpleNamespace(messages=SimpleNamespace(create=lambda **_k: self.fail("no live"))),
                    adapter="anthropic",
                )
                mcp_rep = wrap_mcp_http(vcr, lambda _p: self.fail("no live"))

                self.assertEqual(oa_rep.chat.completions.create(model="gpt-4o-mini")["text"], "oa-ok")
                self.assertEqual(oa_rep.responses.create(model="gpt-4o-mini")["text"], "resp-ok")
                self.assertEqual(ant_rep.messages.create(model="claude-3-5-haiku")["text"], "ant-ok")
                self.assertEqual(mcp_rep("tools/list", {}, request_id="r99")["id"], "r99")

    def test_runner_trials_only_skip_and_traces(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            clear_registered_suites()
            define_eval(
                "skipped-suite",
                data=[{"name": "s1", "input": "x", "expected": "y"}],
                task=lambda _i, _c: "wrong",
                scorers=[exact_match()],
                skip=True,
            )
            define_eval(
                "active-suite",
                data=[{"name": "c1", "input": "hello", "expected": "hello"}],
                task=lambda inp, ctx: (
                    report_trace({"name": "step", "kind": "custom", "startMs": 0, "durationMs": 1, "status": "ok"}),
                    ctx.report_trace({"name": "ctx-step", "kind": "eval", "startMs": 1, "durationMs": 1, "status": "ok"}),
                    inp,
                )[-1],
                scorers=[exact_match()],
                trial_count=2,
                score_threshold=0.8,
                only=True,
            )
            report = run_evals(mode="auto", cassette_dir=tmp)
            self.assertEqual(report["status"], "passed")
            self.assertEqual(report["summary"]["suitesTotal"], 1)
            self.assertEqual(report["summary"]["trialsTotal"], 2)
            self.assertEqual(len(report["suites"][0]["cases"][0]["trials"][0]["traces"]), 2)


if __name__ == "__main__":
    unittest.main()
