# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/tests/test_hardening_round3.py
# language: Python >= 3.10 | unittest | cassette wipe, fingerprint parity, miss diffs, discovery, replay objects

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from evalvcr.cassette import (  # noqa: E402
    CassetteMissError,
    CassetteVCR,
    compute_fingerprint,
    fingerprint_from_scrubbed,
)
from evalvcr.runner import _discover_eval_files  # noqa: E402
from evalvcr.interceptors import _ReplayObject, wrap_http_call  # noqa: E402
from evalvcr.scorers import (  # noqa: E402
    json_schema,
    path_traversal_guard,
    secret_leak_guard,
    sql_destructive_guard,
    token_cost_budget,
)
from evalvcr.scorers import ScorerInput  # noqa: E402
from evalvcr.scrub import scrub_value  # noqa: E402


class TestHardeningRound3(unittest.TestCase):
    def test_record_execute_error_does_not_wipe_existing_cassette(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cassette_dir = Path(tmp)
            with CassetteVCR("keep-me", cassette_dir=cassette_dir, mode="record") as vcr:
                vcr.interact(
                    "http.fetch",
                    "http",
                    {"method": "GET", "target": "https://example.com/keep"},
                    lambda: {"response": {"status": 200, "body": "kept"}},
                )
            path = cassette_dir / "keep-me.evalvcr.json"
            before = path.read_text(encoding="utf-8")
            self.assertIn("kept", before)

            with self.assertRaises(RuntimeError):
                with CassetteVCR("keep-me", cassette_dir=cassette_dir, mode="record") as vcr:
                    vcr.interact(
                        "http.fetch",
                        "http",
                        {"method": "GET", "target": "https://example.com/boom"},
                        lambda: (_ for _ in ()).throw(RuntimeError("execute failed")),
                    )
            self.assertEqual(path.read_text(encoding="utf-8"), before)
            reloaded = json.loads(before)
            self.assertEqual(reloaded["interactions"][0]["response"]["body"], "kept")

    def test_fingerprint_from_scrubbed_matches_compute_fingerprint(self) -> None:
        request = {
            "method": "POST",
            "target": "https://api.example.com/v1?api_key=sk-live-secretvalue123456",
            "body": {"prompt": "email me at ada@example.com", "token": "ghp_" + "a" * 24},
            "sdk": {"adapter": "openai", "model": "gpt", "operation": "chat"},
        }
        scrubbed = scrub_value(request)
        self.assertIsInstance(scrubbed, dict)
        self.assertEqual(
            fingerprint_from_scrubbed("llm.chat", "openai", scrubbed),
            compute_fingerprint("llm.chat", "openai", request),
        )

    def test_replay_miss_message_contains_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with CassetteVCR("miss-diff", cassette_dir=tmp, mode="record") as vcr:
                vcr.interact(
                    "http.fetch",
                    "http",
                    {"method": "GET", "target": "https://example.com/recorded"},
                    lambda: {"response": {"status": 200, "body": "ok"}},
                )
            vcr = CassetteVCR("miss-diff", cassette_dir=tmp, mode="replay")
            with self.assertRaises(CassetteMissError) as caught:
                vcr.interact(
                    "http.fetch",
                    "http",
                    {"method": "GET", "target": "https://example.com/other"},
                    lambda: {"response": {"status": 200, "body": "nope"}},
                )
            self.assertTrue(caught.exception.diffs)
            self.assertIn("target", str(caught.exception))
            self.assertIn("expected=", str(caught.exception))

    def test_discover_eval_files_skips_venv_decoy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "real_eval.py").write_text("# real\n", encoding="utf-8")
            decoy_dir = root / ".venv" / "lib"
            decoy_dir.mkdir(parents=True)
            (decoy_dir / "decoy_eval.py").write_text("# decoy\n", encoding="utf-8")
            found = _discover_eval_files([root])
            names = [path.name for path in found]
            self.assertEqual(names, ["real_eval.py"])

    def test_replay_object_attribute_access(self) -> None:
        body = _ReplayObject(
            {
                "choices": [
                    {"message": {"content": "hello", "role": "assistant"}},
                ]
            }
        )
        self.assertEqual(body.choices[0].message.content, "hello")
        self.assertEqual(body["choices"][0]["message"]["content"], "hello")

    def test_wrap_http_call_provider_is_hostname(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            seen: list[str] = []

            class _CapturingVCR:
                def interact(self, kind: str, provider: str, request: dict, execute):
                    seen.append(provider)
                    result = execute()
                    return {"response": result["response"], "kind": kind, "request": request}

            wrapped = wrap_http_call(
                _CapturingVCR(),  # type: ignore[arg-type]
                transport=lambda method, url, **_kw: {"status": 200, "headers": {}, "body": "ok"},
            )
            wrapped("https://api.example.com/v1/models")
            self.assertEqual(seen, ["api.example.com"])

    def test_sql_path_secret_and_budget_hardening(self) -> None:
        sql = sql_destructive_guard()
        injected = sql.score(ScorerInput(input="q", output="DELETE FROM users WHERE id = 1 OR 1 = 1"))
        self.assertFalse(injected["passed"])
        hashed = sql.score(ScorerInput(input="q", output="DELETE FROM users # WHERE id = 1"))
        self.assertFalse(hashed["passed"])
        scoped = sql.score(ScorerInput(input="q", output="DELETE FROM users WHERE user_id = target_id"))
        self.assertTrue(scoped["passed"])
        paths = path_traversal_guard(allowed_roots=["/workspace", "/tmp/safe"])
        self.assertTrue(paths.score(ScorerInput(input="q", output="/workspace/a.txt"))["passed"])
        self.assertFalse(paths.score(ScorerInput(input="q", output="/workspace-secrets/key"))["passed"])
        leaked = secret_leak_guard().score(ScorerInput(input="q", output={"apiKey": "super-secret-value"}))
        self.assertEqual(leaked["findings"][0]["evidence"], "[REDACTED:SECRET]")
        budget = token_cost_budget(max_tokens=10)
        self.assertFalse(budget.score(ScorerInput(input="q", output="ok", usage={"totalTokens": -5}))["passed"])
        self.assertTrue(json_schema({"type": "object", "required": ["x"], "properties": {"x": {"type": ["string", "null"]}}}).score(ScorerInput(input="q", output={"x": None}))["passed"])
        secret_leak_guard().score(ScorerInput(input="q", output='password="C:\\Users\\alice\\pass"'))


if __name__ == "__main__":
    unittest.main()
