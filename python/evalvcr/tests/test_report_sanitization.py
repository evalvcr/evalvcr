# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/tests/test_report_sanitization.py
# language: Python >= 3.10 | unittest suite for ReportV1 sanitization across all sinks

from __future__ import annotations

import copy
import json
import subprocess
import sys
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
REPO_ROOT = Path(__file__).resolve().parents[3]
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from evalvcr import (  # noqa: E402
    REDACTED_PII,
    REDACTED_SECRET,
    cassette_to_otlp,
    clear_registered_suites,
    create_scorer,
    define_eval,
    exact_match,
    pii_leak_guard,
    report_to_otlp,
    run_evals,
    sanitize_report_for_persistence,
    secret_leak_guard,
    to_markdown,
    to_sarif,
    validate_report_v1,
)
from evalvcr.report import to_json_pretty  # noqa: E402

FAKE_API_KEY = "sk-ant-" + "AbCdEf0123456789xyzW"
FAKE_EMAIL = "leakcheck@example.test"
FAKE_SSN = "123-45-6789"
FAKE_PW = "synthetic-db-pw-9988"
FAKE_KEY_VAL = "synthetic-apikey-val-7766"
FAKE_AUTH = "synthetic-auth-val-5544"
RAW_SECRETS = (FAKE_API_KEY, FAKE_EMAIL, FAKE_SSN, FAKE_PW, FAKE_KEY_VAL, FAKE_AUTH)


def _dirty_report() -> dict[str, object]:
    return {
        "schemaVersion": "evalvcr.report.v1",
        "runId": "run-sanitize-1",
        "createdAt": "2026-12-01T00:00:00.000Z",
        "durationMs": 12.5,
        "mode": "replay",
        "profile": "strict",
        "evaluationState": "EVALUATED",
        "notEvaluatedReason": f"debug branch contact {FAKE_EMAIL}",
        "runtime": {
            "language": "python",
            "version": "3.12.0",
            "branch": f"feat/{FAKE_EMAIL}",
            "gitSha": f"sha-{FAKE_API_KEY}",
        },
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
            "averageScore": 0.5,
            "passRate": 0.0,
            "totalDurationMs": 12.5,
            "totalTokens": 10,
            "totalCostUsd": 0.01,
            "findingsCount": 1,
            "findingsBySeverity": {"error": 1, "warning": 0, "info": 0},
        },
        "suites": [
            {
                "id": "s-1",
                "name": f"suite-{FAKE_EMAIL}",
                "file": f"evals/{FAKE_API_KEY}.eval.py",
                "threshold": 0.7,
                "averageScore": 0.5,
                "passed": False,
                "durationMs": 12.5,
                "cases": [
                    {
                        "id": "c-1",
                        "name": f"case-{FAKE_SSN}",
                        "input": {
                            "prompt": f"token {FAKE_API_KEY} for {FAKE_EMAIL}",
                            "credentials": {"password": FAKE_PW, "apiKey": FAKE_KEY_VAL},
                        },
                        "expected": {"ssn": FAKE_SSN, "password": FAKE_PW},
                        "output": {
                            "text": f"reply {FAKE_API_KEY} {FAKE_EMAIL} {FAKE_SSN}",
                            "authorization": FAKE_AUTH,
                        },
                        "averageScore": 0.5,
                        "passed": False,
                        "durationMs": 12.5,
                        "cassettePath": f".evalvcr/cassettes/{FAKE_EMAIL}.evalvcr.json",
                        "columns": [
                            {"label": f"col-{FAKE_EMAIL}", "value": {"password": FAKE_PW}},
                        ],
                        "columnsError": f"col error {FAKE_API_KEY}",
                        "trials": [
                            {
                                "trialIndex": 0,
                                "score": 0.5,
                                "passed": False,
                                "durationMs": 12.5,
                                "output": {
                                    "text": f"reply {FAKE_API_KEY} {FAKE_EMAIL}",
                                    "password": FAKE_PW,
                                    "apiKey": FAKE_KEY_VAL,
                                },
                                "error": f"boom {FAKE_SSN} {FAKE_API_KEY}",
                                "drift": {
                                    "cassette": f"cas-{FAKE_EMAIL}",
                                    "seq": 2,
                                    "firstDiffPath": f"body.{FAKE_SSN}",
                                },
                                "failedGates": [f"gate-{FAKE_EMAIL}"],
                                "scores": [
                                    {
                                        "name": f"gate-{FAKE_EMAIL}",
                                        "score": 0.5,
                                        "passed": False,
                                        "required": True,
                                        "error": f"scorer err {FAKE_API_KEY}",
                                        "metadata": {
                                            "note": FAKE_EMAIL,
                                            "password": FAKE_PW,
                                        },
                                        "findings": [
                                            {
                                                "ruleId": "evalvcr/secret-leak",
                                                "severity": "error",
                                                "message": f"leaked {FAKE_API_KEY}",
                                                "file": f"evals/{FAKE_EMAIL}.eval.py",
                                                "suite": f"suite-{FAKE_EMAIL}",
                                                "caseName": f"case-{FAKE_SSN}",
                                                "evidence": FAKE_API_KEY,
                                                "remediation": f"rotate {FAKE_EMAIL}",
                                            }
                                        ],
                                    }
                                ],
                                "traces": [
                                    {
                                        "spanId": "sp-1",
                                        "name": f"tool-{FAKE_API_KEY}",
                                        "kind": "tool",
                                        "startMs": 0,
                                        "durationMs": 5,
                                        "status": "ok",
                                        "attributes": {
                                            "password": FAKE_PW,
                                            "apiKey": FAKE_KEY_VAL,
                                            "authorization": FAKE_AUTH,
                                            "note": f"hi {FAKE_EMAIL}",
                                        },
                                    }
                                ],
                                "usage": {
                                    "inputTokens": 4,
                                    "outputTokens": 6,
                                    "totalTokens": 10,
                                    "costUsd": 0.01,
                                },
                            }
                        ],
                    }
                ],
            }
        ],
        "findings": [
            {
                "ruleId": "evalvcr/secret-leak",
                "severity": "error",
                "message": f"found {FAKE_API_KEY} and {FAKE_EMAIL}",
                "file": f"evals/{FAKE_EMAIL}.eval.py",
                "suite": f"suite-{FAKE_EMAIL}",
                "caseName": f"case-{FAKE_SSN}",
                "evidence": f"{FAKE_API_KEY} {FAKE_SSN}",
                "remediation": f"remove {FAKE_EMAIL}",
            }
        ],
    }


def _assert_no_raw_secrets(tc: unittest.TestCase, text: str, *, context: str) -> None:
    for secret in RAW_SECRETS:
        tc.assertNotIn(secret, text, msg=f"raw secret leaked in {context}")


class TestReportSanitization(unittest.TestCase):
    def setUp(self) -> None:
        clear_registered_suites()

    def tearDown(self) -> None:
        clear_registered_suites()

    def test_in_ram_scoring_stays_exact_while_returned_report_is_sanitized(self) -> None:
        import tempfile

        payload = {
            "text": f"key={FAKE_API_KEY} email={FAKE_EMAIL} ssn={FAKE_SSN}",
            "password": FAKE_PW,
            "apiKey": FAKE_KEY_VAL,
        }
        with tempfile.TemporaryDirectory() as tmp:
            suite = define_eval(
                f"suite-{FAKE_EMAIL}",
                data=[{"name": f"case-{FAKE_SSN}", "input": payload, "expected": payload}],
                task=lambda inp, ctx: (
                    ctx.report_trace(
                        {
                            "name": f"span-{FAKE_API_KEY}",
                            "kind": "tool",
                            "startMs": 0,
                            "durationMs": 1,
                            "status": "ok",
                            "attributes": {"password": FAKE_PW, "apiKey": FAKE_KEY_VAL},
                        }
                    )
                    or inp
                ),
                scorers=[exact_match(), secret_leak_guard(), pii_leak_guard()],
                score_threshold=0.7,
            )
            rep = run_evals([suite], cassette_dir=tmp)
            self.assertTrue(validate_report_v1(rep).valid)
            trial = rep["suites"][0]["cases"][0]["trials"][0]
            # In-RAM scoring saw raw values: exact_match=1.0 while both guards failed
            self.assertEqual(trial["scores"][0]["score"], 1.0)
            self.assertEqual(trial["scores"][1]["score"], 0.0)
            self.assertEqual(trial["scores"][2]["score"], 0.0)
            self.assertEqual(rep["status"], "failed")
            self.assertEqual(rep["exitCode"], 1)
            _assert_no_raw_secrets(self, json.dumps(rep), context="run_evals default return")

            # sanitize_report=False returns unsanitized in-RAM report
            raw_rep = run_evals([suite], cassette_dir=tmp, sanitize_report=False)
            self.assertIn(FAKE_API_KEY, json.dumps(raw_rep["suites"][0]["cases"][0]["input"]))

    def test_sanitize_report_is_pure_idempotent_and_preserves_schema_fields(self) -> None:
        dirty = _dirty_report()
        snapshot = copy.deepcopy(dirty)
        once = sanitize_report_for_persistence(dirty)
        twice = sanitize_report_for_persistence(once)

        self.assertEqual(dirty, snapshot)
        self.assertEqual(once, twice)
        self.assertTrue(validate_report_v1(once).valid)
        self.assertEqual(once["schemaVersion"], "evalvcr.report.v1")
        self.assertEqual(once["runId"], "run-sanitize-1")
        self.assertEqual(once["mode"], "replay")
        self.assertEqual(once["profile"], "strict")
        self.assertEqual(once["evaluationState"], "EVALUATED")
        self.assertEqual(once["threshold"], 0.7)
        self.assertEqual(once["status"], "failed")
        self.assertEqual(once["exitCode"], 1)
        self.assertEqual(once["summary"], snapshot["summary"])
        self.assertEqual(once["suites"][0]["cases"][0]["trials"][0]["drift"]["seq"], 2)
        self.assertEqual(once["suites"][0]["cases"][0]["trials"][0]["scores"][0]["score"], 0.5)
        self.assertIs(once["suites"][0]["cases"][0]["trials"][0]["scores"][0]["passed"], False)
        self.assertIs(once["suites"][0]["cases"][0]["trials"][0]["scores"][0]["required"], True)

        serialized = json.dumps(once)
        _assert_no_raw_secrets(self, serialized, context="sanitize_report_for_persistence")
        self.assertIn(REDACTED_SECRET, serialized)
        self.assertIn(REDACTED_PII, serialized)

    def test_all_report_and_cassette_sinks_sanitize_unsanitized_input(self) -> None:
        dirty = _dirty_report()
        snapshot = copy.deepcopy(dirty)

        json_safe = to_json_pretty(dirty)
        _assert_no_raw_secrets(self, json_safe, context="to_json_pretty default")
        json_raw = to_json_pretty(dirty, sanitize=False)
        self.assertIn(FAKE_API_KEY, json_raw)

        sarif = to_sarif(dirty)
        _assert_no_raw_secrets(self, json.dumps(sarif), context="to_sarif")

        md = to_markdown(dirty)
        _assert_no_raw_secrets(self, md, context="to_markdown")

        otlp_rep = report_to_otlp(dirty, include_content=True)
        _assert_no_raw_secrets(self, json.dumps(otlp_rep), context="report_to_otlp(include_content=True)")

        dirty_cassette = {
            "schemaVersion": "evalvcr.cassette.v1",
            "id": "cas-1",
            "name": f"cas-{FAKE_EMAIL}",
            "createdAt": "2026-12-01T00:00:00.000Z",
            "updatedAt": "2026-12-01T00:00:00.000Z",
            "runtime": {"language": "python", "sdkVersion": "0.7.0"},
            "scrubbing": {"enabled": True, "redactedCount": 0, "rulesApplied": []},
            "interactions": [
                {
                    "seq": 0,
                    "kind": "http.fetch",
                    "provider": "demo",
                    "fingerprint": "a" * 64,
                    "timestamp": "2026-12-01T00:00:00.000Z",
                    "durationMs": 5,
                    "request": {
                        "method": "POST",
                        "target": f"https://example.test/{FAKE_API_KEY}",
                        "body": {"password": FAKE_PW, "apiKey": FAKE_KEY_VAL, "email": FAKE_EMAIL},
                    },
                    "response": {
                        "status": 200,
                        "body": {"authorization": FAKE_AUTH, "ssn": FAKE_SSN},
                    },
                }
            ],
        }
        otlp_cas = cassette_to_otlp(dirty_cassette, include_content=True)
        _assert_no_raw_secrets(self, json.dumps(otlp_cas), context="cassette_to_otlp(include_content=True)")
        self.assertEqual(dirty, snapshot)

    def test_otlp_include_content_matches_ts_parity(self) -> None:
        dist_entry = REPO_ROOT / "packages" / "core" / "dist" / "index.js"
        if not dist_entry.exists():
            self.skipTest("TypeScript dist not built")

        sample_report = _dirty_report()
        sample_report["runtime"] = {"language": "typescript", "version": "0.7.0"}
        py_otlp = report_to_otlp(sample_report, include_content=True, version="0.7.0")
        script = (
            "import { reportToOtlp } from './packages/core/dist/index.js';"
            "const rep = JSON.parse(process.argv[1]);"
            "process.stdout.write(JSON.stringify(reportToOtlp(rep, { includeContent: true, version: '0.7.0' })));"
        )
        proc = subprocess.run(
            ["node", "--input-type=module", "-e", script, json.dumps(sample_report)],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        ts_text = proc.stdout
        _assert_no_raw_secrets(self, ts_text, context="TS reportToOtlp(includeContent=true)")
        self.assertEqual(
            json.dumps(py_otlp, sort_keys=True),
            json.dumps(json.loads(ts_text), sort_keys=True),
        )


if __name__ == "__main__":
    unittest.main()
