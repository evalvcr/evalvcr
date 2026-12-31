# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
from __future__ import annotations

import unittest

from evalvcr.cassette import CassetteVCR
from evalvcr.report import to_json_pretty, to_markdown, to_sarif
from evalvcr.scorers import (
    ScorerInput,
    json_schema,
    path_traversal_guard,
    shell_injection_guard,
    ssrf_url_guard,
)


class TestPR3Parity(unittest.TestCase):
    def test_ssrf_octal_and_cgnat(self) -> None:
        g = ssrf_url_guard()
        self.assertFalse(g.score(ScorerInput(input="q", output={"toolCalls": [{"name": "f", "args": {"url": "http://012.0.0.1/"}}]}))["passed"])
        self.assertFalse(g.score(ScorerInput(input="q", output={"toolCalls": [{"name": "f", "args": {"url": "http://017700000001/"}}]}))["passed"])
        self.assertFalse(g.score(ScorerInput(input="q", output={"toolCalls": [{"name": "f", "args": {"url": "http://100.64.1.5/"}}]}))["passed"])

    def test_shell_case_insensitive_and_path_extended_unc(self) -> None:
        sh = shell_injection_guard()
        self.assertFalse(sh.score(ScorerInput(input="q", output={"toolCalls": [{"name": "run", "args": "BASH -c id"}]}))["passed"])

        pt = path_traversal_guard()
        self.assertFalse(pt.score(ScorerInput(input="q", output={"toolCalls": [{"name": "r", "args": "//?/C:/Windows/win.ini"}]}))["passed"])
        self.assertFalse(pt.score(ScorerInput(input="q", output={"toolCalls": [{"name": "r", "args": "file:/etc/passwd"}]}))["passed"])

    def test_json_schema_keywords_and_proto_guard(self) -> None:
        sc = json_schema({"type": "object", "minProperties": 2, "properties": {"n": {"type": "number", "exclusiveMinimum": 0}}})
        self.assertFalse(sc.score(ScorerInput(input="q", output={"n": 0}))["passed"])
        self.assertTrue(sc.score(ScorerInput(input="q", output={"n": 1, "b": 2}))["passed"])
        self.assertFalse(json_schema({"$ref": "#/__proto__/x"}).score(ScorerInput(input="q", output={}))["passed"])

    def test_sarif_markdown_and_json_nan(self) -> None:
        rep = {
            "runId": "r1",
            "mode": "replay",
            "threshold": 0.7,
            "status": "failed",
            "summary": {},
            "suites": [{"name": "a|b\rc", "passed": False, "averageScore": 0, "cases": [], "durationMs": 1}],
            "findings": [
                {"ruleId": "evalvcr/secret-leak", "severity": "error", "message": "Leaked", "evidence": "e", "remediation": ""}
            ],
        }
        sarif = to_sarif(rep)
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["rules"][0]["help"]["text"], "evalvcr: secret-leak")
        self.assertEqual(sarif["runs"][0]["results"][0]["message"]["text"], "Leaked | Evidence: e")
        md = to_markdown(rep)
        self.assertIn("a\\|b c", md)
        with self.assertRaises(ValueError):
            to_json_pretty({"bad": float("nan")})


if __name__ == "__main__":
    unittest.main()
