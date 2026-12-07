# python/evalvcr/tests/test_wave5_core.py
from __future__ import annotations

import sys
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from evalvcr.cassette import _json_stringify_float  # noqa: E402
from evalvcr.scrub import REDACTED_PII, REDACTED_SECRET, scrub_text  # noqa: E402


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


if __name__ == "__main__":
    unittest.main()
