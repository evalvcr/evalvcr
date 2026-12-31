# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/tests/test_example_async_httpx.py
# language: Python >= 3.10 | end-to-end verification of examples/python-async-httpx

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
PYTHON_SRC = REPO_ROOT / "python" / "evalvcr" / "src"
EXAMPLE_DIR = REPO_ROOT / "examples" / "python-async-httpx"
SCRIPT_PATH = EXAMPLE_DIR / "stream_chat.py"
TEST_PATH = EXAMPLE_DIR / "test_stream_chat.py"
CASSETTE_DIR = EXAMPLE_DIR / "cassettes"
CASSETTE_PATH = CASSETTE_DIR / "async-httpx--sse-chat-turn.evalvcr.json"

if str(PYTHON_SRC) not in sys.path:
    sys.path.insert(0, str(PYTHON_SRC))

from evalvcr import validate_cassette_v1  # noqa: E402


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    for key in ("OPENAI_BASE_URL", "OPENAI_MODEL", "OPENAI_API_KEY", "OPENAI_TEMPERATURE"):
        env.pop(key, None)
    env["PYTHONPATH"] = str(PYTHON_SRC)
    env["PYTHONIOENCODING"] = "utf-8"
    if extra:
        env.update(extra)
    return env


class TestPythonAsyncHttpxExample(unittest.TestCase):
    def _run_python(
        self,
        args: list[str],
        *,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-B", *args],
            cwd=str(REPO_ROOT),
            env=_clean_env(extra_env),
            text=True,
            encoding="utf-8",
            capture_output=True,
            check=False,
        )

    def test_checked_in_cassette_passes_schema_scrub_check_and_verify(self) -> None:
        self.assertTrue(CASSETTE_PATH.is_file(), f"Missing cassette: {CASSETTE_PATH}")
        parsed = json.loads(CASSETTE_PATH.read_text(encoding="utf-8"))
        validated = validate_cassette_v1(parsed)
        self.assertTrue(validated.valid, validated.errors)
        self.assertEqual(parsed["runtime"]["language"], "python")
        self.assertGreaterEqual(parsed["scrubbing"]["redactedCount"], 1)

        interaction = parsed["interactions"][0]
        self.assertEqual(interaction["kind"], "http.fetch")
        self.assertEqual(interaction["provider"], "api.openai.com")
        self.assertEqual(interaction["request"]["headers"]["authorization"], "[REDACTED:SECRET]")
        self.assertEqual(
            interaction["response"]["headers"]["content-type"],
            "text/event-stream; charset=utf-8",
        )
        chunks = interaction["response"]["sdk"]["chunks"]
        self.assertIsInstance(chunks, list)
        self.assertGreaterEqual(len(chunks), 3)
        self.assertIn("[DONE]", chunks[-1])

        scrub_res = self._run_python(["-m", "evalvcr", "scrub", str(CASSETTE_DIR), "--check"])
        self.assertEqual(scrub_res.returncode, 0, scrub_res.stderr)
        self.assertIn("scrub check clean", scrub_res.stdout)

        verify_res = self._run_python(["-m", "evalvcr", "verify", str(CASSETTE_DIR), "--json"])
        self.assertEqual(verify_res.returncode, 0, verify_res.stderr)
        summary = json.loads(verify_res.stdout)
        self.assertTrue(summary["ok"])
        self.assertEqual(summary["checked"], 1)
        self.assertEqual(summary["passed"], 1)

    def test_script_strict_replay_rotated_key_drift_and_validation(self) -> None:
        pretty = self._run_python([str(SCRIPT_PATH)])
        self.assertEqual(pretty.returncode, 0, pretty.stderr)
        self.assertIn("[PASS] async-httpx--sse-chat-turn", pretty.stdout)
        self.assertIn("Hanoi is 28C and partly cloudy with a light breeze.", pretty.stdout)

        as_json = self._run_python([str(SCRIPT_PATH), "--json"])
        self.assertEqual(as_json.returncode, 0, as_json.stderr)
        payload = json.loads(as_json.stdout)
        self.assertTrue(payload["evaluation"]["passed"])
        self.assertEqual(payload["result"]["chunkCount"], 4)
        self.assertEqual(payload["result"]["finishReason"], "stop")
        self.assertTrue(payload["result"]["done"])

        # Rotated API key is excluded from the fingerprint and still replays strictly.
        rotated = self._run_python(
            [str(SCRIPT_PATH), "--json"],
            extra_env={"OPENAI_API_KEY": "sk-rotated-key-never-sent"},
        )
        self.assertEqual(rotated.returncode, 0, rotated.stderr)
        self.assertTrue(json.loads(rotated.stdout)["evaluation"]["passed"])

        # Temperature, model, and prompt changes must fail strict replay with exit code 1.
        for label, args, env in (
            ("temperature", [str(SCRIPT_PATH)], {"OPENAI_TEMPERATURE": "0.7"}),
            ("model", [str(SCRIPT_PATH)], {"OPENAI_MODEL": "gpt-4.1-mini"}),
            ("prompt", [str(SCRIPT_PATH), "--prompt", "Summarize Tokyo weather."], None),
        ):
            drift = self._run_python(args, extra_env=env)
            self.assertEqual(drift.returncode, 1, f"Expected drift exit 1 for {label}: {drift.stdout}")
            self.assertIn("drift", drift.stderr.lower())

        # Invalid numeric configuration exits 2 without traceback.
        invalid = self._run_python(
            [str(SCRIPT_PATH)],
            extra_env={"OPENAI_TEMPERATURE": "not-a-number"},
        )
        self.assertEqual(invalid.returncode, 2)
        self.assertIn("evalvcr:", invalid.stderr)
        self.assertNotIn("Traceback", invalid.stderr)

    def test_example_unittest_file_passes_offline(self) -> None:
        res = self._run_python(["-m", "unittest", str(TEST_PATH), "-v"])
        self.assertEqual(res.returncode, 0, f"{res.stdout}\n{res.stderr}")

    def test_zero_third_party_dependencies_when_httpx_and_pytest_absent(self) -> None:
        blocker_driver = "\n".join(
            [
                "import importlib.abc, json, sys, unittest",
                "from pathlib import Path",
                "",
                "class _BlockOptional(importlib.abc.MetaPathFinder):",
                "    def find_spec(self, fullname, path, target=None):",
                "        root = fullname.split('.', 1)[0]",
                "        if root in ('httpx', 'pytest'):",
                "            raise ModuleNotFoundError(f'blocked optional dependency: {fullname}')",
                "        return None",
                "",
                "sys.meta_path.insert(0, _BlockOptional())",
                f"sys.path.insert(0, {str(EXAMPLE_DIR)!r})",
                "import stream_chat",
                "import test_stream_chat",
                "",
                "code = stream_chat.main(['--json'])",
                "assert code == 0, f'expected 0, got {code}'",
                "bad_code = stream_chat.main(['--use-httpx'])",
                "assert bad_code == 2, f'expected 2 when httpx missing, got {bad_code}'",
                "suite = unittest.defaultTestLoader.loadTestsFromModule(test_stream_chat)",
                "result = unittest.TextTestRunner(verbosity=0).run(suite)",
                "assert result.wasSuccessful(), f'unittest failed: {result.failures} {result.errors}'",
                "assert len(result.skipped) == 1, f'expected httpx test skipped, got {result.skipped}'",
                "assert result.testsRun >= 5",
            ]
        )
        res = self._run_python(["-c", blocker_driver])
        self.assertEqual(res.returncode, 0, f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}")
        self.assertIn("pip install httpx", res.stderr)

    def test_optional_httpx_flag_replays_when_httpx_installed(self) -> None:
        if importlib.util.find_spec("httpx") is None:
            self.skipTest("httpx is not installed in this Python interpreter")
        res = self._run_python([str(SCRIPT_PATH), "--use-httpx", "--json"])
        self.assertEqual(res.returncode, 0, res.stderr)
        payload = json.loads(res.stdout)
        self.assertTrue(payload["evaluation"]["passed"])
        self.assertEqual(
            payload["result"]["text"],
            "Hanoi is 28C and partly cloudy with a light breeze.",
        )


if __name__ == "__main__":
    unittest.main()
