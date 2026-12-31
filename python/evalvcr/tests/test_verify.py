# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/tests/test_verify.py
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from evalvcr import verify_artifacts

REPO_ROOT = Path(__file__).resolve().parents[3]
PYTHON_SRC = REPO_ROOT / "python" / "evalvcr" / "src"


class VerifyCommandTests(unittest.TestCase):
    def _run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(PYTHON_SRC)
        return subprocess.run(
            [sys.executable, "-m", "evalvcr", *args],
            cwd=str(REPO_ROOT),
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )

    def test_examples_verify_cleanly(self) -> None:
        res = self._run_cli("verify", "examples", "--json")
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["schemaVersion"], "evalvcr.verify.v1")
        self.assertTrue(data["ok"])
        count = sum(
            path.is_file() for path in (REPO_ROOT / "examples").rglob("*.evalvcr.json")
        )
        self.assertGreater(count, 0)
        self.assertEqual(data["checked"], count)
        self.assertEqual(data["passed"], count)
        self.assertEqual(data["failed"], 0)

    def test_detects_dirty_cassette_stale_fp_and_dirty_report_without_mutating(self) -> None:
        unscrubbed_sample = "alice" + "@example.com"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            dirty_path = tmp_path / "dirty.evalvcr.json"
            dirty_raw = json.dumps(
                {
                    "schemaVersion": "evalvcr.cassette.v1",
                    "id": "cas-dirty",
                    "name": "dirty",
                    "createdAt": "2026-12-14T00:00:00.000Z",
                    "updatedAt": "2026-12-14T00:00:00.000Z",
                    "runtime": {"language": "python", "sdkVersion": "0.3.0"},
                    "scrubbing": {"enabled": True, "redactedCount": 0, "rulesApplied": []},
                    "interactions": [
                        {
                            "seq": 0,
                            "kind": "http.fetch",
                            "provider": "example.test",
                            "fingerprint": "0" * 64,
                            "timestamp": "2026-12-14T00:00:00.000Z",
                            "durationMs": 1,
                            "request": {
                                "method": "POST",
                                "target": "https://api.example.test/v1/chat",
                                "body": {"contact": unscrubbed_sample},
                            },
                            "response": {"status": 200, "body": {"ok": True}},
                        }
                    ],
                },
                indent=2,
            )
            dirty_path.write_text(dirty_raw, encoding="utf-8")

            report_path = tmp_path / "report.json"
            report_path.write_text(
                json.dumps(
                    {
                        "schemaVersion": "evalvcr.report.v1",
                        "runId": "run-1",
                        "createdAt": "2026-12-14T00:00:00.000Z",
                        "durationMs": 5,
                        "mode": "strict",
                        "runtime": {"language": "python", "version": "3.12.0"},
                        "threshold": 0.7,
                        "status": "failed",
                        "exitCode": 1,
                        "summary": {
                            "suitesTotal": 1,
                            "suitesPassed": 0,
                            "casesTotal": 1,
                            "casesPassed": 0,
                            "casesFailed": 1,
                            "trialsTotal": 1,
                            "averageScore": 0,
                            "passRate": 0,
                            "totalDurationMs": 5,
                            "totalTokens": 0,
                            "totalCostUsd": 0,
                            "findingsCount": 1,
                            "findingsBySeverity": {"error": 1, "warning": 0, "info": 0},
                        },
                        "suites": [],
                        "findings": [
                            {
                                "ruleId": "evalvcr/secret-leak",
                                "severity": "error",
                                "message": "Leaked token",
                                "evidence": f"Contact: {unscrubbed_sample}",
                                "remediation": "Scrub PII",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            broken_path = tmp_path / "broken.evalvcr.json"
            broken_path.write_text("{not-json", encoding="utf-8")

            res = self._run_cli("verify", str(tmp_path), str(report_path), "--json")
            self.assertEqual(res.returncode, 1)
            self.assertNotIn(unscrubbed_sample, res.stdout)
            parsed = json.loads(res.stdout)
            self.assertFalse(parsed["ok"])
            self.assertEqual(parsed["checked"], 3)
            self.assertEqual(parsed["failed"], 3)
            self.assertEqual(dirty_path.read_text(encoding="utf-8"), dirty_raw)

    def test_missing_path_returns_exit_2_without_traceback(self) -> None:
        res = self._run_cli("verify", "./definitely-missing-verify-target.json")
        self.assertEqual(res.returncode, 2)
        self.assertIn("evalvcr:", res.stderr)
        self.assertNotIn("Traceback", res.stderr)
        with self.assertRaises(FileNotFoundError):
            verify_artifacts(["./definitely-missing-verify-target.json"])

    def test_verify_sarif_output_and_refuses_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            sample_pii = "alice" + "@example.test"
            dirty_path = tmp_path / "dirty.evalvcr.json"
            dirty_path.write_text(
                json.dumps(
                    {
                        "schemaVersion": "evalvcr.cassette.v1",
                        "id": "cas-dirty-py",
                        "name": "dirty-py",
                        "createdAt": "2026-12-14T00:00:00.000Z",
                        "updatedAt": "2026-12-14T00:00:00.000Z",
                        "runtime": {"language": "python", "sdkVersion": "0.6.0"},
                        "scrubbing": {"enabled": True, "redactedCount": 0, "rulesApplied": []},
                        "interactions": [
                            {
                                "seq": 0,
                                "kind": "http.fetch",
                                "provider": "example.test",
                                "fingerprint": "0" * 64,
                                "timestamp": "2026-12-14T00:00:00.000Z",
                                "durationMs": 1,
                                "request": {
                                    "method": "POST",
                                    "target": "https://api.example.test/v1/chat",
                                    "body": {"contact": sample_pii},
                                },
                                "response": {"status": 200, "body": {"ok": True}},
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            out_sarif = tmp_path / "verify.sarif"
            res = self._run_cli(
                "verify",
                str(dirty_path),
                "--format",
                "sarif",
                "--output",
                str(out_sarif),
            )
            self.assertEqual(res.returncode, 1)
            text = out_sarif.read_text(encoding="utf-8")
            self.assertNotIn(sample_pii, text)
            sarif = json.loads(text)
            self.assertEqual(sarif["version"], "2.1.0")
            rule_ids = [r["ruleId"] for r in sarif["runs"][0]["results"]]
            self.assertIn("evalvcr/verify-unscrubbed-secret", rule_ids)
            self.assertIn("evalvcr/verify-fingerprint-mismatch", rule_ids)

            overwrite = self._run_cli(
                "verify",
                str(dirty_path),
                "--format",
                "sarif",
                "--output",
                str(dirty_path),
            )
            self.assertEqual(overwrite.returncode, 2)
            self.assertIn("Refusing to overwrite", overwrite.stderr)

    def test_verify_reports_dirty_object_key_once_with_parent_path(self) -> None:
        raw_email = "owner" + "@example.test"
        with tempfile.TemporaryDirectory() as td:
            report_path = Path(td) / "dirty-key-report.json"
            report_path.write_text(
                json.dumps(
                    {
                        "schemaVersion": "evalvcr.report.v1",
                        "runId": "run-key",
                        "createdAt": "2026-12-14T00:00:00.000Z",
                        "durationMs": 5,
                        "mode": "strict",
                        "runtime": {"language": "python", "version": "3.12.0"},
                        "threshold": 0.7,
                        "status": "passed",
                        "exitCode": 0,
                        "summary": {
                            "suitesTotal": 0,
                            "suitesPassed": 0,
                            "casesTotal": 0,
                            "casesPassed": 0,
                            "casesFailed": 0,
                            "trialsTotal": 0,
                            "averageScore": 1,
                            "passRate": 1,
                            "totalDurationMs": 0,
                            "totalTokens": 0,
                            "totalCostUsd": 0,
                            "findingsCount": 0,
                            "findingsBySeverity": {"error": 0, "warning": 0, "info": 0},
                        },
                        "suites": [],
                        "findings": [],
                        "meta": {raw_email: "clean"},
                    }
                ),
                encoding="utf-8",
            )
            summary = verify_artifacts([report_path], cwd=td)
            self.assertFalse(summary["ok"])
            self.assertNotIn(raw_email, json.dumps(summary))
            self.assertEqual(
                summary["files"][0]["issues"],
                ["meta.[REDACTED:PII] contains unscrubbed secret or PII"],
            )

            collision_path = Path(td) / "collision-report.json"
            collision_path.write_text(
                json.dumps(
                    {
                        "schemaVersion": "evalvcr.report.v1",
                        "runId": "run-collision",
                        "createdAt": "2026-12-14T00:00:00.000Z",
                        "durationMs": 5,
                        "mode": "strict",
                        "runtime": {"language": "python", "version": "3.12.0"},
                        "threshold": 0.7,
                        "status": "passed",
                        "exitCode": 0,
                        "summary": {
                            "suitesTotal": 0,
                            "suitesPassed": 0,
                            "casesTotal": 0,
                            "casesPassed": 0,
                            "casesFailed": 0,
                            "trialsTotal": 0,
                            "averageScore": 1,
                            "passRate": 1,
                            "totalDurationMs": 0,
                            "totalTokens": 0,
                            "totalCostUsd": 0,
                            "findingsCount": 0,
                            "findingsBySeverity": {"error": 0, "warning": 0, "info": 0},
                        },
                        "suites": [],
                        "findings": [],
                        "meta": {
                            raw_email: {"x": "clean"},
                            "[REDACTED:PII]": {"x": "different", "realLeak": "second@example.test"},
                        },
                    }
                ),
                encoding="utf-8",
            )
            collision_summary = verify_artifacts([collision_path], cwd=td)
            self.assertFalse(collision_summary["ok"])
            self.assertEqual(
                collision_summary["files"][0]["issues"],
                [
                    "meta.[REDACTED:PII] contains unscrubbed secret or PII",
                    "meta.[REDACTED:PII].realLeak contains unscrubbed secret or PII",
                ],
            )


if __name__ == "__main__":
    unittest.main()
