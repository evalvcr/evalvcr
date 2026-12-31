# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/tests/test_otlp.py
# language: Python >= 3.10 | tests for offline OTLP/JSON trace exporter

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from evalvcr.cli import main as cli_main
from evalvcr.otlp import cassette_to_otlp, report_to_otlp

DUMMY_API_KEY = "sk-" + ("1234567890abcdef" * 2)


def _sample_cassette(include_api_key: bool = False) -> dict:
    return {
        "schemaVersion": "evalvcr.cassette.v1",
        "id": "cas-py-otlp-1",
        "name": "py-otlp-demo",
        "createdAt": "2026-12-31T10:00:00.000Z",
        "updatedAt": "2026-12-31T10:00:02.000Z",
        "runtime": {"language": "python", "sdkVersion": "0.7.0"},
        "scrubbing": {"enabled": True, "redactedCount": 0, "rulesApplied": []},
        "interactions": [
            {
                "seq": 0,
                "kind": "llm.chat",
                "provider": "openai",
                "fingerprint": "a" * 64,
                "timestamp": "2026-12-31T10:00:00.000Z",
                "durationMs": 50,
                "request": {
                    "target": "https://api.openai.com/v1/chat/completions",
                    "sdk": {"adapter": "openai", "model": "gpt-4o-mini"},
                    "body": {"auth": DUMMY_API_KEY} if include_api_key else {"prompt": "hello"},
                },
                "response": {"status": 200, "sdk": {"text": "ok", "finishReason": "stop"}},
                "usage": {"inputTokens": 5, "outputTokens": 7, "totalTokens": 12, "costUsd": 0.0002},
            },
            {
                "seq": 1,
                "kind": "mcp.stdio",
                "provider": "mcp",
                "fingerprint": "b" * 64,
                "timestamp": "2026-12-31T10:00:01.000Z",
                "durationMs": 0,
                "request": {
                    "target": "mcp://calc",
                    "mcp": {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "add"},
                        "transport": "stdio",
                    },
                },
                "response": {"mcp": {"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "boom"}}},
            },
        ],
    }


def _sample_report() -> dict:
    return {
        "schemaVersion": "evalvcr.report.v1",
        "runId": "run-py-otlp-1",
        "createdAt": "2026-12-31T10:00:00.000Z",
        "durationMs": 120,
        "mode": "replay",
        "runtime": {"language": "python", "version": "0.7.0"},
        "threshold": 0.7,
        "status": "passed",
        "exitCode": 0,
        "summary": {
            "suitesTotal": 1,
            "suitesPassed": 1,
            "casesTotal": 1,
            "casesPassed": 1,
            "casesFailed": 0,
            "trialsTotal": 1,
            "averageScore": 1.0,
            "passRate": 1.0,
            "totalDurationMs": 120,
            "totalTokens": 12,
            "totalCostUsd": 0.0002,
            "findingsCount": 0,
            "findingsBySeverity": {"error": 0, "warning": 0, "info": 0},
        },
        "findings": [],
        "suites": [
            {
                "id": "suite-1",
                "name": "Py Suite",
                "file": "evals/py_eval.py",
                "threshold": 0.7,
                "averageScore": 1.0,
                "passed": True,
                "durationMs": 120,
                "cases": [
                    {
                        "id": "case-1",
                        "name": "works",
                        "averageScore": 1.0,
                        "passed": True,
                        "durationMs": 120,
                        "trials": [
                            {
                                "trialIndex": 0,
                                "score": 1.0,
                                "passed": True,
                                "durationMs": 100,
                                "output": "ok",
                                "scores": [{"name": "exact_match", "score": 1.0, "passed": True}],
                                "traces": [
                                    {
                                        "spanId": "sp-1",
                                        "name": "tool.run",
                                        "kind": "tool",
                                        "startMs": 5,
                                        "durationMs": 20,
                                        "status": "ok",
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
        ],
    }


class TestOtlpExporter(unittest.TestCase):
    def test_cassette_to_otlp_and_scrub(self) -> None:
        cas = _sample_cassette(include_api_key=True)
        otlp = cassette_to_otlp(cas, include_content=True)
        dumped = json.dumps(otlp)
        self.assertNotIn(DUMMY_API_KEY, dumped)
        spans = otlp["resourceSpans"][0]["scopeSpans"][0]["spans"]
        self.assertEqual(len(spans), 3)
        self.assertEqual(spans[2]["status"]["code"], 2)

        malformed = _sample_cassette()
        malformed["interactions"][1]["timestamp"] = "bad-ts"
        malformed["interactions"][1]["durationMs"] = -1
        mal_spans = cassette_to_otlp(malformed)["resourceSpans"][0]["scopeSpans"][0]["spans"]
        self.assertEqual(mal_spans[2]["startTimeUnixNano"], "0")

    def test_report_to_otlp_and_cli_export(self) -> None:
        cas = _sample_cassette()
        rep = _sample_report()
        otlp = report_to_otlp(rep)
        spans = otlp["resourceSpans"][0]["scopeSpans"][0]["spans"]
        self.assertEqual(len(spans), 5)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cas_in = tmp_path / "cas.json"
            cas_out = tmp_path / "cas.otlp.json"
            rep_in = tmp_path / "rep.json"
            rep_out = tmp_path / "rep.otlp.json"
            cas_in.write_text(json.dumps(cas), encoding="utf-8")
            rep_in.write_text(json.dumps(rep), encoding="utf-8")

            self.assertEqual(cli_main(["export", str(cas_in), "--format", "otlp", "--output", str(cas_out)]), 0)
            self.assertEqual(cli_main(["export", str(rep_in), "--format", "otlp", "--output", str(rep_out)]), 0)
            self.assertEqual(len(json.loads(cas_out.read_text(encoding="utf-8"))["resourceSpans"][0]["scopeSpans"][0]["spans"]), 3)
            self.assertEqual(len(json.loads(rep_out.read_text(encoding="utf-8"))["resourceSpans"][0]["scopeSpans"][0]["spans"]), 5)


if __name__ == "__main__":
    unittest.main()
