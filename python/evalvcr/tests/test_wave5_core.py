# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/tests/test_wave5_core.py
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from evalvcr.cassette import CassetteVCR, _json_stringify_float, compute_fingerprint  # noqa: E402
from evalvcr.cli import main  # noqa: E402
from evalvcr.interceptors import wrap_client  # noqa: E402
from evalvcr.runner import run_evals  # noqa: E402
from evalvcr.scrub import REDACTED_PII, REDACTED_SECRET, scrub_text, scrub_text_detailed  # noqa: E402


class TestWave5Core(unittest.TestCase):
    def test_json_stringify_float_rfc8785(self) -> None:
        cases = [
            (1.1, "1.1"),
            (1.4, "1.4"),
            (2.3, "2.3"),
            (19.99, "19.99"),
            (100.1, "100.1"),
            (0.1 + 0.2, "0.30000000000000004"),
            (1e-6, "0.000001"),
            (1.5e-6, "0.0000015"),
            (9.99e-7, "9.99e-7"),
            (1e-7, "1e-7"),
            (1e16, "10000000000000000"),
            (1e20, "100000000000000000000"),
            (1e21, "1e+21"),
            (1.0, "1"),
        ]
        for value, expected in cases:
            self.assertEqual(_json_stringify_float(value), expected, msg=repr(value))

    def test_ssn_and_query_and_email_exceptions(self) -> None:
        self.assertEqual(scrub_text("000-12-3456"), "000-12-3456")
        self.assertEqual(scrub_text("123-45-6789"), REDACTED_PII)
        self.assertEqual(scrub_text("git@github.com:org/repo.git"), "git@github.com:org/repo.git")
        self.assertEqual(scrub_text("icon@2x.png"), "icon@2x.png")
        self.assertIn(REDACTED_SECRET, scrub_text("https://ex.com?api_key=x"))
        self.assertIn(REDACTED_SECRET, scrub_text("https://ex.com?key=short"))

    def test_parenthesized_query_secrets_keep_markdown_closers(self) -> None:
        self.assertEqual(
            scrub_text("https://example.com/?password=(hunter2)"),
            f"https://example.com/?password={REDACTED_SECRET}",
        )
        self.assertEqual(
            scrub_text("https://example.com/?password=foo)bar"),
            f"https://example.com/?password={REDACTED_SECRET}",
        )
        self.assertEqual(
            scrub_text("[docs](https://example.com/?token=secret123)"),
            f"[docs](https://example.com/?token={REDACTED_SECRET})",
        )
        escaped = '\\"https://example.com/?token=secret123\\"'
        self.assertEqual(scrub_text(escaped), f'\\"https://example.com/?token={REDACTED_SECRET}\\"')
        already = f"[docs](https://example.com/?token={REDACTED_SECRET})"
        self.assertEqual(scrub_text_detailed(already).redacted_count, 0)
        self.assertEqual(
            scrub_text("https://example.com/?password=)"),
            f"https://example.com/?password={REDACTED_SECRET}",
        )

    def _cassette(self, fingerprint: str, target: str) -> dict:
        return {
            "schemaVersion": "evalvcr.cassette.v1",
            "id": "cas-w5",
            "name": "wave5",
            "createdAt": "2026-12-08T00:00:00.000Z",
            "updatedAt": "2026-12-08T00:00:00.000Z",
            "runtime": {"language": "python", "sdkVersion": "0.1.2"},
            "scrubbing": {"enabled": True, "redactedCount": 0, "rulesApplied": []},
            "interactions": [{
                "seq": 0,
                "kind": "http.fetch",
                "provider": "example",
                "fingerprint": fingerprint,
                "timestamp": "2026-12-08T00:00:00.000Z",
                "durationMs": 1,
                "request": {"target": target},
                "response": {"status": 200, "body": {"ok": True}},
            }],
        }

    def test_scrub_check_and_stale_fingerprint_migration(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            clean = root / "clean.evalvcr.json"
            clean.write_text(
                json.dumps(self._cassette(
                    compute_fingerprint("http.fetch", "example", {"target": "https://example.com/ok"}),
                    "https://example.com/ok",
                )),
                encoding="utf-8",
            )
            self.assertEqual(main(["scrub", str(clean), "--check", "--json"]), 0)
            dirty = root / "dirty.evalvcr.json"
            dirty.write_text(
                json.dumps(self._cassette("b" * 64, "https://example.com/?password=hunter2")),
                encoding="utf-8",
            )
            self.assertEqual(main(["scrub", str(dirty), "--check", "--json"]), 1)
            stale = root / "stale.evalvcr.json"
            stale.write_text(json.dumps(self._cassette("c" * 64, "https://example.com/ok")), encoding="utf-8")
            self.assertEqual(main(["scrub", str(stale), "--check", "--json"]), 1)
            self.assertEqual(main(["scrub", str(stale), "--write", "--json"]), 0)
            migrated = json.loads(stale.read_text(encoding="utf-8"))
            self.assertNotEqual(migrated["interactions"][0]["fingerprint"], "c" * 64)
            self.assertEqual(main(["scrub", str(stale), "--check", "--json"]), 0)

    def test_filter_resolves_callable_data_once(self) -> None:
        calls = {"n": 0}

        def data() -> list[dict]:
            calls["n"] += 1
            return [{"name": "alpha", "input": "x", "expected": "x"}]

        with tempfile.TemporaryDirectory() as raw:
            from evalvcr.runner import define_eval

            suite = define_eval(
                "suite",
                data=data,
                task=lambda value, _ctx: value,
                file="suite.py",
            )
            report = run_evals([suite], filter_pattern="alpha", mode="replay", cassette_dir=raw)
            self.assertEqual(calls["n"], 1)
            self.assertEqual(report["summary"]["casesTotal"], 1)
            calls["n"] = 0
            again = define_eval(
                "suite-all",
                data=data,
                task=lambda value, _ctx: value,
                file="suite.py",
            )
            unfiltered = run_evals([again], mode="replay", cassette_dir=raw)
            self.assertEqual(calls["n"], 1)
            self.assertEqual(unfiltered["summary"]["casesTotal"], 1)

    def test_filter_skips_callable_data_and_limits_matched_cases(self) -> None:
        def boom() -> list[dict]:
            raise AssertionError("skipped suite data must not be called")

        with tempfile.TemporaryDirectory() as raw:
            from evalvcr.runner import define_eval

            skipped = define_eval(
                "skipped-suite",
                data=boom,
                task=lambda value, _ctx: value,
                file="skipped.py",
                skip=True,
            )
            report = run_evals([skipped], filter_pattern="alpha", mode="replay", cassette_dir=raw)
            self.assertEqual(report["summary"]["casesTotal"], 0)

            def siblings() -> list[dict]:
                return [
                    {"name": "alpha", "input": "a", "expected": "a"},
                    {"name": "beta", "input": "b", "expected": "b"},
                ]

            mixed = define_eval(
                "mixed-suite",
                data=siblings,
                task=lambda value, _ctx: value,
                file="mixed.py",
            )
            filtered = run_evals([mixed], filter_pattern="alpha", mode="replay", cassette_dir=raw)
            self.assertEqual(filtered["summary"]["casesTotal"], 1)

    def test_wrap_client_correlates_stream_ids_and_keeps_sdk_fields(self) -> None:
        chunks = [
            {"type": "response.function_call_arguments.done", "item_id": "fc_1", "arguments": "{\"q\":\"a\"}"},
            {
                "type": "response.output_item.done",
                "item": {
                    "id": "fc_1",
                    "call_id": "call_1",
                    "type": "function_call",
                    "name": "search",
                    "arguments": "{\"q\":\"a\"}",
                },
            },
        ]

        def create(**_kwargs):
            return iter(chunks)

        with tempfile.TemporaryDirectory() as raw:
            with CassetteVCR("py-stream", cassette_dir=raw, mode="record") as vcr:
                client = SimpleNamespace(responses=SimpleNamespace(create=create))
                wrapped = wrap_client(vcr, client, adapter="openai")
                list(wrapped.responses.create(model="gpt", input="x", stream=True))
            recorded = json.loads(next(Path(raw).glob("*.evalvcr.json")).read_text(encoding="utf-8"))
            calls = recorded["interactions"][0]["response"]["sdk"]["toolCalls"]
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0]["id"], "call_1")
            self.assertEqual(calls[0]["name"], "search")

            def plain(**_kwargs):
                return {"text": "hi", "toolCalls": [{"name": "t", "args": {}}], "finishReason": "stop"}

            with CassetteVCR("py-plain", cassette_dir=raw, mode="record") as vcr2:
                wrapped2 = wrap_client(vcr2, plain, adapter="custom")
                wrapped2(model="gpt")
            plain_rec = json.loads((Path(raw) / "py-plain.evalvcr.json").read_text(encoding="utf-8"))
            sdk = plain_rec["interactions"][0]["response"]["sdk"]
            self.assertEqual(sdk["text"], "hi")
            self.assertEqual(sdk["finishReason"], "stop")
            self.assertEqual(sdk["toolCalls"][0]["name"], "t")


if __name__ == "__main__":
    unittest.main()
