# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/tests/test_max_ceiling_hardening.py
# language: Python >= 3.10 | Phase 2 hardening, chaos replay, allowed_tools_only & report diff budget gate tests

from __future__ import annotations

import asyncio
import copy
import json
import math
import os
import subprocess
import sys
import tempfile
import time
import unittest
import unittest.mock
from pathlib import Path
from typing import Any

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from evalvcr import (  # noqa: E402
    DEFAULT_MAX_TOTAL_DELAY_MS,
    REDACTED_PII,
    REDACTED_SECRET,
    CassetteVCR,
    EvalVCRFaultError,
    EvalVCRTimeoutFaultError,
    FaultEngine,
    __all__ as evalvcr_all,
    allowed_tools_only,
    compute_cassette_integrity_digest,
    compute_fingerprint,
    create_mcp_server,
    diff_reports,
    format_report_diff,
    rate_limit_fault,
    scrub_value,
    timeout_fault,
    truncated_stream_fault,
    validate_cassette_v1,
    validate_fault_rules,
    verify_artifact_file,
    verify_artifacts,
    wrap_async_http_client,
)
from evalvcr.faults import _build_mcp_error_response  # noqa: E402
from evalvcr.scorers import (  # noqa: E402
    ScorerInput,
    _IPV4_RE,
    _PATH_LIKE_KEY_RE,
    _ROUTE_KEY_RE,
    _SECRET_TOKEN_RE,
)
from evalvcr.scrub import _PEM_B64_LINE_RE, _TLD_RE  # noqa: E402


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{SRC_DIR}{os.pathsep}{existing_pp}" if existing_pp else str(SRC_DIR)
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [sys.executable, "-m", "evalvcr", *args],
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )


def _make_cassette(
    interactions: list[dict[str, Any]] | None = None,
    *,
    scrub_enabled: bool = True,
    with_integrity: bool = False,
) -> dict[str, Any]:
    if interactions is None:
        req = {"method": "GET", "target": "https://api.example.test/ok"}
        interactions = [
            {
                "seq": 0,
                "kind": "http.fetch",
                "provider": "example",
                "fingerprint": compute_fingerprint("http.fetch", "example", req),
                "timestamp": "2026-12-21T00:00:00.000Z",
                "durationMs": 2,
                "request": req,
                "response": {"status": 200, "body": {"ok": True}},
            }
        ]
    cassette: dict[str, Any] = {
        "schemaVersion": "evalvcr.cassette.v1",
        "id": "cas-hardening-1",
        "name": "hardening-test",
        "createdAt": "2026-12-21T00:00:00.000Z",
        "updatedAt": "2026-12-21T00:00:00.000Z",
        "runtime": {"language": "python", "sdkVersion": "0.6.0"},
        "scrubbing": {
            "enabled": scrub_enabled,
            "redactedCount": 0,
            "rulesApplied": [],
        },
        "interactions": interactions,
    }
    if with_integrity:
        cassette["integrity"] = {
            "algorithm": "sha256",
            "digest": compute_cassette_integrity_digest(cassette),
        }
    return cassette


def _make_report(
    *,
    run_id: str = "run-1",
    status: str = "passed",
    avg_score: float = 1.0,
    pass_rate: float = 1.0,
    cost_usd: float = 0.01,
    cases_passed: int = 1,
    cases_failed: int = 0,
    case_score: float | None = None,
    case_passed: bool = True,
    findings: list[Any] | None = None,
    suites: list[Any] | None = None,
) -> dict[str, Any]:
    findings_list = list(findings) if findings is not None else []
    err_cnt = sum(1 for f in findings_list if isinstance(f, dict) and f.get("severity") == "error")
    warn_cnt = sum(1 for f in findings_list if isinstance(f, dict) and f.get("severity") == "warning")
    info_cnt = sum(1 for f in findings_list if isinstance(f, dict) and f.get("severity") == "info")
    c_score = avg_score if case_score is None else case_score
    suites_list = (
        suites
        if suites is not None
        else [
            {
                "id": "suite-1",
                "name": "Core Suite",
                "file": "evals/core_eval.py",
                "threshold": 0.7,
                "averageScore": avg_score,
                "passed": status == "passed",
                "durationMs": 12,
                "cases": [
                    {
                        "id": "case-1",
                        "name": "answers-refund",
                        "input": "refund policy",
                        "expected": "30 days",
                        "output": "30 days",
                        "averageScore": c_score,
                        "passed": case_passed,
                        "durationMs": 12,
                        "trials": [
                            {
                                "trialIndex": 0,
                                "score": c_score,
                                "passed": case_passed,
                                "durationMs": 12,
                                "output": "30 days",
                                "scores": [],
                                "traces": [],
                            }
                        ],
                    }
                ],
            }
        ]
    )
    return {
        "schemaVersion": "evalvcr.report.v1",
        "runId": run_id,
        "createdAt": "2026-12-21T00:00:00.000Z",
        "durationMs": 12,
        "mode": "strict",
        "runtime": {"language": "python", "version": "3.12.4"},
        "threshold": 0.7,
        "status": status,
        "exitCode": 0 if status == "passed" else 1,
        "summary": {
            "suitesTotal": 1,
            "suitesPassed": 1 if status == "passed" else 0,
            "casesTotal": cases_passed + cases_failed,
            "casesPassed": cases_passed,
            "casesFailed": cases_failed,
            "trialsTotal": 1,
            "averageScore": avg_score,
            "passRate": pass_rate,
            "totalDurationMs": 12,
            "totalTokens": 100,
            "totalCostUsd": cost_usd,
            "findingsCount": len(findings_list),
            "findingsBySeverity": {
                "error": err_cnt,
                "warning": warn_cnt,
                "info": info_cnt,
            },
        },
        "suites": suites_list,
        "findings": findings_list,
    }


class TestRegexEndOfStringHardening(unittest.TestCase):
    def test_dollar_to_end_of_string_rejects_trailing_newlines(self) -> None:
        with self.assertRaises(ValueError):
            validate_fault_rules([rate_limit_fault({"provider": "api"}, headers={"x-evil\n": "1"})])

        bad_fp_cassette = _make_cassette()
        bad_fp_cassette["interactions"][0]["fingerprint"] = ("a" * 64) + "\n"
        self.assertFalse(validate_cassette_v1(bad_fp_cassette).valid)

        self.assertIsNone(_PEM_B64_LINE_RE.fullmatch(("A" * 20) + "\n"))
        self.assertIsNotNone(_PEM_B64_LINE_RE.fullmatch("A" * 20))
        self.assertIsNone(_TLD_RE.fullmatch("com\n"))
        self.assertIsNotNone(_TLD_RE.fullmatch("com"))

        self.assertIsNone(_SECRET_TOKEN_RE.fullmatch("secret1234\n"))
        self.assertIsNotNone(_SECRET_TOKEN_RE.fullmatch("secret1234"))
        self.assertIsNone(_PATH_LIKE_KEY_RE.fullmatch("path\n"))
        self.assertIsNotNone(_PATH_LIKE_KEY_RE.fullmatch("path"))
        self.assertIsNone(_ROUTE_KEY_RE.fullmatch("route\n"))
        self.assertIsNotNone(_ROUTE_KEY_RE.fullmatch("route"))
        self.assertIsNone(_IPV4_RE.fullmatch("127.0.0.1\n"))
        self.assertIsNotNone(_IPV4_RE.fullmatch("127.0.0.1"))


class TestVerifyAndIntegrityHardening(unittest.TestCase):
    def test_verify_cassette_integrity_scrubbing_monotonic_seq_and_decode_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            # 1) Backwards-compatible cassette without integrity passes
            plain = _make_cassette(with_integrity=False)
            plain_file = tmp_path / "plain.evalvcr.json"
            plain_file.write_text(json.dumps(plain), encoding="utf-8")
            self.assertTrue(verify_artifact_file(plain_file, tmp_path)["ok"])

            # 2) Valid integrity passes, tampered response fails integrity
            signed = _make_cassette(with_integrity=True)
            signed_file = tmp_path / "signed.evalvcr.json"
            signed_file.write_text(json.dumps(signed), encoding="utf-8")
            self.assertTrue(verify_artifact_file(signed_file, tmp_path)["ok"])

            tampered = copy.deepcopy(signed)
            tampered["interactions"][0]["response"]["body"] = {"ok": False}
            tampered_file = tmp_path / "tampered.evalvcr.json"
            tampered_file.write_text(json.dumps(tampered), encoding="utf-8")
            tampered_res = verify_artifact_file(tampered_file, tmp_path)
            self.assertFalse(tampered_res["ok"])
            self.assertTrue(any("integrity digest mismatch" in i for i in tampered_res["issues"]))

            bad_int = copy.deepcopy(signed)
            bad_int["integrity"] = {"algorithm": "md5", "digest": "abc"}
            bad_int_file = tmp_path / "bad-int.evalvcr.json"
            bad_int_file.write_text(json.dumps(bad_int), encoding="utf-8")
            bad_int_res = verify_artifact_file(bad_int_file, tmp_path)
            self.assertFalse(bad_int_res["ok"])
            self.assertTrue(any('algorithm "sha256"' in i for i in bad_int_res["issues"]))

            # 3) scrubbing.enabled is False flagged
            unscrubbed_flag = _make_cassette(scrub_enabled=False)
            unscrubbed_file = tmp_path / "scrub-off.evalvcr.json"
            unscrubbed_file.write_text(json.dumps(unscrubbed_flag), encoding="utf-8")
            scrub_off_res = verify_artifact_file(unscrubbed_file, tmp_path)
            self.assertFalse(scrub_off_res["ok"])
            self.assertTrue(any("scrubbing.enabled is false" in i for i in scrub_off_res["issues"]))

            # 4) Non-monotonic seq flagged
            req0 = {"method": "GET", "target": "https://api.example.test/a"}
            req1 = {"method": "GET", "target": "https://api.example.test/b"}
            non_mono = _make_cassette(
                interactions=[
                    {
                        "seq": 2,
                        "kind": "http.fetch",
                        "provider": "example",
                        "fingerprint": compute_fingerprint("http.fetch", "example", req0),
                        "timestamp": "2026-12-21T00:00:00.000Z",
                        "durationMs": 1,
                        "request": req0,
                        "response": {"status": 200},
                    },
                    {
                        "seq": 2,
                        "kind": "http.fetch",
                        "provider": "example",
                        "fingerprint": compute_fingerprint("http.fetch", "example", req1),
                        "timestamp": "2026-12-21T00:00:00.000Z",
                        "durationMs": 1,
                        "request": req1,
                        "response": {"status": 200},
                    },
                ]
            )
            mono_file = tmp_path / "non-mono.evalvcr.json"
            mono_file.write_text(json.dumps(non_mono), encoding="utf-8")
            mono_res = verify_artifact_file(mono_file, tmp_path)
            self.assertFalse(mono_res["ok"])
            self.assertTrue(any("strictly monotonic" in i for i in mono_res["issues"]))

            # 5) Invalid UTF-8, NaN constant, and RecursionError handled cleanly
            bad_utf8 = tmp_path / "bad-utf8.evalvcr.json"
            bad_utf8.write_bytes(b"\xff\xfe\xfd")
            utf8_res = verify_artifact_file(bad_utf8, tmp_path)
            self.assertFalse(utf8_res["ok"])
            self.assertTrue(any("Failed to read file" in i for i in utf8_res["issues"]))

            nan_file = tmp_path / "nan.evalvcr.json"
            nan_file.write_text('{"schemaVersion":"evalvcr.cassette.v1","x":NaN}', encoding="utf-8")
            nan_res = verify_artifact_file(nan_file, tmp_path)
            self.assertFalse(nan_res["ok"])
            self.assertTrue(any("Invalid JSON" in i for i in nan_res["issues"]))

            deep_file = tmp_path / "deep.evalvcr.json"
            deep_file.write_text("[" * 25000 + "]" * 25000, encoding="utf-8")
            deep_res = verify_artifact_file(deep_file, tmp_path)
            self.assertFalse(deep_res["ok"])
            self.assertTrue(
                any(
                    "Invalid JSON" in i or "Root JSON value must be an object" in i
                    for i in deep_res["issues"]
                ),
                msg=deep_res["issues"],
            )
            with unittest.mock.patch(
                "evalvcr.verify.json.loads",
                side_effect=RecursionError("maximum recursion depth exceeded"),
            ):
                rec_res = verify_artifact_file(deep_file, tmp_path)
                self.assertFalse(rec_res["ok"])
                self.assertTrue(any("Invalid JSON" in i for i in rec_res["issues"]))

            # 6) Report findings: [null] returns clean issue without AttributeError,
            #    and scans all finding fields + suite case/trial fields
            email = "leak" + "@example.com"
            null_finding_report = _make_report(findings=[None])
            nf_file = tmp_path / "null-finding.json"
            nf_file.write_text(json.dumps(null_finding_report), encoding="utf-8")
            nf_res = verify_artifact_file(nf_file, tmp_path)
            self.assertFalse(nf_res["ok"])
            self.assertIn("findings[0] must be an object", nf_res["issues"])

            leaky_report = _make_report(
                findings=[
                    {
                        "ruleId": "evalvcr/test",
                        "severity": "warning",
                        "message": f"User {email} failed",
                        "remediation": f"Contact {email}",
                        "file": f"evals/{email}.py",
                        "suite": f"suite-{email}",
                        "caseName": f"case-{email}",
                        "evidence": f"ev-{email}",
                    }
                ]
            )
            leaky_report["suites"][0]["cases"][0]["input"] = f"in {email}"
            leaky_report["suites"][0]["cases"][0]["expected"] = f"exp {email}"
            leaky_report["suites"][0]["cases"][0]["output"] = f"out {email}"
            leaky_report["suites"][0]["cases"][0]["trials"][0]["output"] = f"trial-out {email}"
            leaky_report["suites"][0]["cases"][0]["trials"][0]["error"] = f"trial-err {email}"
            lr_file = tmp_path / "leaky-report.json"
            lr_file.write_text(json.dumps(leaky_report), encoding="utf-8")
            lr_res = verify_artifact_file(lr_file, tmp_path)
            self.assertFalse(lr_res["ok"])
            self.assertNotIn(email, json.dumps(lr_res))
            for expected_prefix in (
                "findings[0].evidence",
                "findings[0].message",
                "findings[0].remediation",
                "findings[0].file",
                "findings[0].suite",
                "findings[0].caseName",
                "suites[0].cases[0].output",
                "suites[0].cases[0].input",
                "suites[0].cases[0].expected",
                "suites[0].cases[0].trials[0].output",
                "suites[0].cases[0].trials[0].error",
            ):
                self.assertTrue(
                    any(i.startswith(expected_prefix) for i in lr_res["issues"]),
                    msg=f"Missing issue for {expected_prefix} in {lr_res['issues']}",
                )

            # 7) Case-insensitive prune dirs on Windows
            if sys.platform == "win32":
                scan_root = tmp_path / "prune-scan"
                (scan_root / "NODE_MODULES").mkdir(parents=True)
                (scan_root / "NODE_MODULES" / "broken.evalvcr.json").write_text(
                    "{not-json", encoding="utf-8"
                )
                (scan_root / "ok.evalvcr.json").write_text(json.dumps(plain), encoding="utf-8")
                summary = verify_artifacts([scan_root], tmp_path)
                self.assertTrue(summary["ok"])
                self.assertEqual(summary["checked"], 1)


class TestChaosReplayHardening(unittest.TestCase):
    def test_sse_string_and_non_sse_truncated_stream_and_async_http(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                sse_path = Path(tmp) / "sse-string.evalvcr.json"
                with CassetteVCR("sse-string", cassette_path=sse_path, mode="record") as vcr:
                    vcr.interact(
                        "http.fetch",
                        "sse.example.test",
                        {"method": "GET", "target": "https://sse.example.test/events"},
                        lambda: {
                            "response": {
                                "status": 200,
                                "headers": {"content-type": "text/event-stream"},
                                "body": "data: one\r\n\r\ndata: two\r\n\r\ndata: three\r\n\r\n",
                            }
                        },
                    )
                async with CassetteVCR(
                    "sse-string-replay",
                    cassette_path=sse_path,
                    mode="strict",
                    faults=[truncated_stream_fault({"kind": "http.fetch"}, 2)],
                ) as vcr:
                    client = wrap_async_http_client(vcr, None)
                    got: list[bytes] = []
                    async with client.stream("GET", "https://sse.example.test/events") as resp:
                        with self.assertRaises(EvalVCRFaultError):
                            async for chunk in resp.aiter_bytes():
                                got.append(chunk)
                    self.assertEqual(got, [b"data: one\r\n\r\n", b"data: two\r\n\r\n"])
                    async with client.stream("GET", "https://sse.example.test/events") as ok_resp:
                        self.assertEqual(
                            await ok_resp.aread(),
                            b"data: one\r\n\r\ndata: two\r\n\r\ndata: three\r\n\r\n",
                        )

                # Non-SSE string body with keepChunks=0 yields empty body & sdk.chunks=[]
                text_path = Path(tmp) / "plain-str.evalvcr.json"
                with CassetteVCR("plain-str", cassette_path=text_path, mode="record") as vcr:
                    vcr.interact(
                        "http.fetch",
                        "txt.example.test",
                        {"method": "GET", "target": "https://txt.example.test/doc"},
                        lambda: {
                            "response": {
                                "status": 200,
                                "headers": {"content-type": "text/plain"},
                                "body": "hello world",
                            }
                        },
                    )
                async with CassetteVCR(
                    "plain-str-replay",
                    cassette_path=text_path,
                    mode="strict",
                    faults=[truncated_stream_fault({"kind": "http.fetch"}, 0)],
                ) as vcr:
                    client = wrap_async_http_client(vcr, None)
                    got_empty: list[bytes] = []
                    async with client.stream("GET", "https://txt.example.test/doc") as resp:
                        with self.assertRaises(EvalVCRFaultError):
                            async for chunk in resp.aiter_bytes():
                                got_empty.append(chunk)
                    self.assertEqual(got_empty, [])
                    async with client.stream("GET", "https://txt.example.test/doc") as ok_resp:
                        self.assertEqual(await ok_resp.aread(), b"hello world")

        asyncio.run(_run())

    def test_mcp_error_req_id_parity_and_cumulative_delay_budget(self) -> None:
        action = {"type": "mcp_error", "code": -32000, "message": "boom"}
        self.assertEqual(_build_mcp_error_response({"mcp": {"id": "abc"}}, action)["mcp"]["id"], "abc")
        self.assertEqual(_build_mcp_error_response({"mcp": {"id": 42}}, action)["mcp"]["id"], 42)
        self.assertEqual(_build_mcp_error_response({"mcp": {"id": 42.0}}, action)["mcp"]["id"], 42)
        for bad_id in (True, False, 1.5, float("nan"), float("inf"), 2**53, {"a": 1}, [1], None):
            self.assertIsNone(
                _build_mcp_error_response({"mcp": {"id": bad_id}}, action)["mcp"]["id"],
                msg=f"Expected None for id={bad_id!r}",
            )

        self.assertEqual(DEFAULT_MAX_TOTAL_DELAY_MS, 120_000.0)
        for bad_budget in (-1, float("nan"), float("inf"), True):
            with self.assertRaises(ValueError):
                FaultEngine([], max_total_delay_ms=bad_budget)  # type: ignore[arg-type]

        engine = FaultEngine([], max_total_delay_ms=15)
        self.assertEqual(engine.consume_delay_budget(10), 10.0)
        self.assertEqual(engine.consume_delay_budget(10), 5.0)
        self.assertEqual(engine.consume_delay_budget(10), 0.0)

        # CassetteVCR clamps timeout sleeps to remaining budget while still raising EvalVCRTimeoutFaultError
        with tempfile.TemporaryDirectory() as tmp:
            cpath = Path(tmp) / "budget.evalvcr.json"
            with CassetteVCR("budget", cassette_path=cpath, mode="record") as vcr:
                vcr.interact(
                    "http.fetch",
                    "api",
                    {"method": "GET", "target": "https://api.example.test/t"},
                    lambda: {"response": {"status": 200}},
                )
            with CassetteVCR(
                "budget-sync",
                cassette_path=cpath,
                mode="strict",
                max_total_delay_ms=0,
                faults=[timeout_fault({"seq": 0, "occurrence": [1, 2]}, delay_ms=5000)],
            ) as vcr:
                t0 = time.perf_counter()
                with self.assertRaises(EvalVCRTimeoutFaultError):
                    vcr.interact("http.fetch", "api", {"method": "GET", "target": "https://api.example.test/t"}, lambda: {})
                with self.assertRaises(EvalVCRTimeoutFaultError):
                    vcr.interact("http.fetch", "api", {"method": "GET", "target": "https://api.example.test/t"}, lambda: {})
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                self.assertLess(elapsed_ms, 500.0)
                ok = vcr.interact("http.fetch", "api", {"method": "GET", "target": "https://api.example.test/t"}, lambda: {})
                self.assertEqual(ok["response"]["status"], 200)


class TestScrubberHardening(unittest.TestCase):
    def test_cross_chunk_content_parts_messages_and_explicit_sensitive_keys(self) -> None:
        token_a = "sk-" + "proj-"
        token_b = "SplitSecret1234567890"
        payload = {
            "content": [{"type": "text", "text": token_a}, {"type": "text", "text": token_b}],
            "parts": [{"text": token_a}, {"text": token_b}],
            "messages": [{"content": token_a}, {"content": token_b}],
            "openai_api_key": "raw-openai-val",
            "anthropicApiKey": "raw-anthropic-val",
            "google_api_key": "raw-google-val",
            "gemini_api_key": "raw-gemini-val",
            "db_password": "raw-db-pass",
            "database_password": "raw-database-pass",
            "user_password": "raw-user-pass",
            "stripe_secret": "raw-stripe-sec",
            "stripe_secret_key": "raw-stripe-sec-key",
            "github_token": "raw-gh-tok",
            "gitlab_token": "raw-gl-tok",
            "x_api_key": 1234,
        }
        cleaned = scrub_value(payload)
        serialized = json.dumps(cleaned)
        self.assertNotIn("SplitSecret1234567890", serialized)
        self.assertIn(REDACTED_SECRET, cleaned["content"][0]["text"])
        self.assertIn(REDACTED_SECRET, cleaned["parts"][0]["text"])
        self.assertIn(REDACTED_SECRET, cleaned["messages"][0]["content"])

        for key in (
            "openai_api_key",
            "anthropicApiKey",
            "google_api_key",
            "gemini_api_key",
            "db_password",
            "database_password",
            "user_password",
            "stripe_secret",
            "stripe_secret_key",
            "github_token",
            "gitlab_token",
        ):
            self.assertEqual(cleaned[key], REDACTED_SECRET, msg=key)
        # Contract #18: x_api_key (underscore) stays untouched
        self.assertEqual(cleaned["x_api_key"], 1234)


class TestMcpServerParityAndHygiene(unittest.TestCase):
    def test_verify_invalid_utf8_integrity_seq_windows_paths_and_dir_scrub_continue(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            clean_cas = _make_cassette(with_integrity=True)
            (tmp_path / "clean.evalvcr.json").write_text(
                json.dumps(clean_cas, indent=2) + "\n", encoding="utf-8"
            )
            (tmp_path / "bad-utf8.evalvcr.json").write_bytes(b"\xff\xfe\xfd")
            (tmp_path / "malformed.evalvcr.json").write_text("{broken", encoding="utf-8")
            (tmp_path / "bad-schema.evalvcr.json").write_text(
                json.dumps({"schemaVersion": "wrong"}), encoding="utf-8"
            )

            scrub_off = _make_cassette(scrub_enabled=False)
            (tmp_path / "scrub-off.evalvcr.json").write_text(
                json.dumps(scrub_off, indent=2) + "\n", encoding="utf-8"
            )

            tampered = copy.deepcopy(clean_cas)
            tampered["interactions"][0]["response"]["body"] = {"ok": False}
            (tmp_path / "tampered.evalvcr.json").write_text(
                json.dumps(tampered, indent=2) + "\n", encoding="utf-8"
            )

            if sys.platform == "win32":
                (tmp_path / "NODE_MODULES").mkdir()
                (tmp_path / "NODE_MODULES" / "pruned.evalvcr.json").write_text(
                    "{pruned", encoding="utf-8"
                )

            server = create_mcp_server(root_dir=tmp_path)

            # 1) verify_cassette on invalid UTF-8 returns structured non-error payload
            utf8_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "evalvcr_verify_cassette",
                        "arguments": {"path": "bad-utf8.evalvcr.json"},
                    },
                }
            )
            assert utf8_resp is not None
            self.assertIs(utf8_resp["result"]["isError"], False)
            utf8_data = utf8_resp["result"]["structuredContent"]
            self.assertFalse(utf8_data["valid"])
            self.assertFalse(utf8_data["schemaValid"])
            self.assertTrue(any("Unable to read file" in i for i in utf8_data["issues"]))

            # 2) verify_cassette checks scrubbing.enabled and integrity
            off_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "evalvcr_verify_cassette",
                        "arguments": {"path": "scrub-off.evalvcr.json"},
                    },
                }
            )
            assert off_resp is not None
            off_data = off_resp["result"]["structuredContent"]
            self.assertFalse(off_data["valid"])
            self.assertFalse(off_data["scrubbedClean"])
            self.assertTrue(any("scrubbing.enabled is false" in i for i in off_data["issues"]))

            tamp_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "evalvcr_verify_cassette",
                        "arguments": {"path": "tampered.evalvcr.json"},
                    },
                }
            )
            assert tamp_resp is not None
            tamp_data = tamp_resp["result"]["structuredContent"]
            self.assertFalse(tamp_data["valid"])
            self.assertTrue(any("integrity digest mismatch" in i for i in tamp_data["issues"]))

            # 3) scrub_check on directory records errors and continues scanning remaining files
            dir_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "evalvcr_scrub_check",
                        "arguments": {"path": "."},
                    },
                }
            )
            assert dir_resp is not None
            self.assertIs(dir_resp["result"]["isError"], False)
            dir_data = dir_resp["result"]["structuredContent"]
            self.assertFalse(dir_data["clean"])
            self.assertEqual(dir_data["checkedFiles"], 6)
            by_name = {f["file"]: f for f in dir_data["files"]}
            self.assertTrue(by_name["clean.evalvcr.json"]["clean"])
            self.assertFalse(by_name["malformed.evalvcr.json"]["clean"])
            self.assertIn("error", by_name["malformed.evalvcr.json"])
            self.assertFalse(by_name["bad-schema.evalvcr.json"]["clean"])
            self.assertIn("error", by_name["bad-schema.evalvcr.json"])
            self.assertFalse(by_name["bad-utf8.evalvcr.json"]["clean"])
            self.assertIn("error", by_name["bad-utf8.evalvcr.json"])
            self.assertNotIn("NODE_MODULES/pruned.evalvcr.json", by_name)

            # Single explicit malformed file still returns isError=True
            single_bad = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "evalvcr_scrub_check",
                        "arguments": {"path": "malformed.evalvcr.json"},
                    },
                }
            )
            assert single_bad is not None
            self.assertIs(single_bad["result"]["isError"], True)

            # 4) Windows trailing dots/spaces & reserved device names -> -32602
            if sys.platform == "win32":
                for bad_win_path in (
                    "clean.evalvcr.json.",
                    "sub./clean.evalvcr.json",
                    "sub /clean.evalvcr.json",
                    "CON",
                    "NUL.evalvcr.json",
                    "sub/COM1",
                    "sub/lpt9.json",
                ):
                    resp = server.handle_message(
                        {
                            "jsonrpc": "2.0",
                            "id": 6,
                            "method": "tools/call",
                            "params": {
                                "name": "evalvcr_inspect_cassette",
                                "arguments": {"path": bad_win_path},
                            },
                        }
                    )
                    assert resp is not None
                    self.assertIn("error", resp, msg=bad_win_path)
                    self.assertEqual(resp["error"]["code"], -32602, msg=bad_win_path)


class TestAllowedToolsOnlyScorer(unittest.TestCase):
    def test_allowed_tools_only_full_ts_parity(self) -> None:
        self.assertIn("allowed_tools_only", evalvcr_all)

        sc = allowed_tools_only(["search", "read_file"])
        self.assertEqual(sc.name, "allowed_tools_only")

        # Empty calls allowed by default
        empty_ok = sc.score(ScorerInput(input="q", output="plain answer"))
        self.assertTrue(empty_ok["passed"])
        self.assertEqual(empty_ok["score"], 1.0)
        self.assertEqual(empty_ok["metadata"]["totalCalls"], 0)
        self.assertEqual(empty_ok["metadata"]["disallowedTools"], [])
        self.assertNotIn("reason", empty_ok["metadata"])

        # Empty calls fail when require_at_least_one=True
        sc_req = allowed_tools_only(["search"], require_at_least_one=True, name="custom_allow")
        self.assertEqual(sc_req.name, "custom_allow")
        empty_fail = sc_req.score(ScorerInput(input="q", output="plain answer"))
        self.assertFalse(empty_fail["passed"])
        self.assertEqual(empty_fail["score"], 0.0)
        self.assertIn("requireAtLeastOne", empty_fail["metadata"]["reason"])

        # All allowed tools pass
        ok_res = sc.score(
            ScorerInput(
                input="q",
                output={"toolCalls": [{"name": "search"}, {"name": "read_file"}]},
            )
        )
        self.assertTrue(ok_res["passed"])
        self.assertEqual(ok_res["score"], 1.0)
        self.assertEqual(ok_res["metadata"]["totalCalls"], 2)
        self.assertEqual(ok_res["metadata"]["disallowedTools"], [])

        # Disallowed tools fail with deduplicated list and call count
        bad_res = sc.score(
            ScorerInput(
                input="q",
                output={
                    "toolCalls": [
                        {"name": "search"},
                        {"name": "shell_exec"},
                        {"name": "delete_db"},
                        {"name": "shell_exec"},
                    ]
                },
            )
        )
        self.assertFalse(bad_res["passed"])
        self.assertEqual(bad_res["score"], 0.0)
        self.assertEqual(bad_res["metadata"]["disallowedTools"], ["shell_exec", "delete_db"])
        self.assertEqual(bad_res["metadata"]["disallowedCallCount"], 3)
        self.assertEqual(bad_res["metadata"]["totalCalls"], 4)
        self.assertEqual(
            bad_res["metadata"]["reason"],
            "Disallowed tool(s) invoked: shell_exec, delete_db",
        )

        # Case-insensitive matching + trace fallback
        ci_sc = allowed_tools_only(["Search"], case_insensitive=True)
        ci_res = ci_sc.score(
            ScorerInput(
                input="q",
                output="done",
                traces=[
                    {"kind": "mcp", "name": "mcp", "attributes": {"mcpMethod": "tools/call", "toolName": "SEARCH"}},
                ],
            )
        )
        self.assertTrue(ci_res["passed"])


class TestReportDiffAndBudgetGatesCLI(unittest.TestCase):
    def test_percentage_budgets(self) -> None:
        base = _make_report()
        base["summary"].update(totalTokens=3, totalDurationMs=0)
        current = copy.deepcopy(base)
        current["summary"].update(totalTokens=4, totalDurationMs=0)
        limits = {"max_latency_increase_pct": 0, "max_token_increase_pct": 33.333333}
        result = diff_reports(base, current, **limits)
        self.assertTrue(result["budgetPassed"])
        self.assertEqual([c["pctChange"] for c in result["budgetChecks"]], [0, 33.333333])
        base["summary"]["totalTokens"] = 0
        current["summary"]["totalDurationMs"] = 1
        result = diff_reports(base, current, **limits)
        self.assertFalse(result["budgetPassed"])
        self.assertEqual([c["pctChange"] for c in result["budgetChecks"]], [None, None])
        self.assertEqual(len(result["budget"]["breaches"]), 2)
        self.assertIn("zero baseline", format_report_diff(result, "markdown"))
        for key in limits:
            for value in (-1, math.nan, math.inf, True):
                with self.assertRaises(ValueError):
                    diff_reports(base, current, **{key: value})

    def test_report_diff_formats_budget_gates_and_cli_errors(self) -> None:
        base_rep = _make_report(
            run_id="run-base",
            status="passed",
            avg_score=0.90,
            pass_rate=1.0,
            cost_usd=0.01,
            case_score=0.90,
            case_passed=True,
        )
        small_drop_rep = _make_report(
            run_id="run-curr",
            status="passed",
            avg_score=0.87,
            pass_rate=1.0,
            cost_usd=0.015,
            case_score=0.87,
            case_passed=True,
            findings=[
                {
                    "ruleId": "evalvcr/note",
                    "severity": "info",
                    "message": "Minor note",
                    "remediation": "None",
                }
            ],
        )

        # Without budget: exact existing behavior (no budget key, hasRegression=True on score drop)
        raw_diff = diff_reports(base_rep, small_drop_rep)
        self.assertTrue(raw_diff["hasRegression"])
        self.assertNotIn("budget", raw_diff)

        # Within budget -> passes
        pass_diff = diff_reports(
            base_rep,
            small_drop_rep,
            max_score_drop=0.05,
            max_cost_increase_usd=0.01,
            fail_on_new_finding="warning",
        )
        self.assertFalse(pass_diff["hasRegression"])
        self.assertTrue(pass_diff["budget"]["passed"])
        self.assertEqual(pass_diff["budget"]["breaches"], [])

        # Breached budget -> fails with breaches rendered in pretty/markdown/compact JSON
        breach_diff = diff_reports(
            base_rep,
            small_drop_rep,
            max_score_drop=0.01,
            max_cost_increase_usd=0.001,
            fail_on_new_finding="info",
        )
        self.assertTrue(breach_diff["hasRegression"])
        self.assertFalse(breach_diff["budget"]["passed"])
        self.assertEqual(len(breach_diff["budget"]["breaches"]), 3)

        pretty = format_report_diff(breach_diff, "pretty")
        self.assertIn("evalvcr diff: REGRESSION DETECTED", pretty)
        self.assertIn("Budget Breaches:", pretty)
        self.assertIn("[BUDGET]", pretty)

        md = format_report_diff(breach_diff, "markdown")
        self.assertIn("## evalvcr Report Diff: REGRESSION DETECTED", md)
        self.assertIn("### Budget Breaches", md)

        compact_json = json.loads(format_report_diff(breach_diff, "json", compact=True))
        self.assertEqual(compact_json["budget"], breach_diff["budget"])
        self.assertIn("newlyFailingCases", compact_json)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            base_file = tmp_path / "base.json"
            curr_file = tmp_path / "curr.json"
            cas_file = tmp_path / "cas.evalvcr.json"
            bad_utf8 = tmp_path / "bad-utf8.json"
            deep_json = tmp_path / "deep.json"

            base_file.write_text(json.dumps(base_rep), encoding="utf-8")
            curr_file.write_text(json.dumps(small_drop_rep), encoding="utf-8")
            cas_file.write_text(json.dumps(_make_cassette()), encoding="utf-8")
            bad_utf8.write_bytes(b"\xff\xfe\xfd")
            deep_json.write_text("[" * 25000 + "]" * 25000, encoding="utf-8")

            # CLI Report v1 diff default -> exit 1 (regression)
            default_proc = _run_cli("diff", str(base_file), str(curr_file), "--json")
            self.assertEqual(default_proc.returncode, 1, msg=default_proc.stderr)
            self.assertTrue(json.loads(default_proc.stdout)["hasRegression"])
            self.assertNotIn("budget", json.loads(default_proc.stdout))

            # CLI Report v1 diff with generous budget -> exit 0
            pass_proc = _run_cli(
                "diff",
                str(base_file),
                str(curr_file),
                "--max-score-drop",
                "0.05",
                "--max-cost-increase-usd",
                "0.01",
                "--fail-on-new-finding",
                "warning",
                "--format",
                "markdown",
            )
            self.assertEqual(pass_proc.returncode, 0, msg=pass_proc.stderr)
            self.assertIn("## evalvcr Report Diff: CLEAN", pass_proc.stdout)

            # CLI Report v1 diff with tight budget -> exit 1
            fail_proc = _run_cli(
                "diff",
                str(base_file),
                str(curr_file),
                "--max-score-drop",
                "0.01",
                "--compact",
                "--json",
            )
            self.assertEqual(fail_proc.returncode, 1, msg=fail_proc.stderr)
            parsed_fail = json.loads(fail_proc.stdout)
            self.assertFalse(parsed_fail["budget"]["passed"])

            # Invalid flags, mismatched flags, invalid UTF-8, RecursionError -> exit 2, zero traceback
            for bad_args in (
                ("diff", str(base_file), str(curr_file), "--max-token-increase-pct", "1_2"),
                ("diff", str(base_file), str(curr_file), "--max-latency-increase-pct", "-1"),
                ("diff", str(base_file), str(curr_file), "--max-latency-increase-pct", "NaN"),
                ("diff", str(base_file), str(curr_file), "--max-token-increase-pct", "Infinity"),
                ("diff", str(cas_file), str(cas_file), "--max-latency-increase-pct", "0"),
                ("diff", str(cas_file), str(cas_file), "--max-token-increase-pct", "0"),
                ("diff", str(base_file), str(curr_file), "--max-score-drop", "1.5"),
                ("diff", str(base_file), str(curr_file), "--max-score-drop", "-0.1"),
                ("diff", str(base_file), str(curr_file), "--max-cost-increase-usd", "-1"),
                ("diff", str(base_file), str(curr_file), "--fail-on-new-finding", "critical"),
                ("diff", str(base_file), str(curr_file), "--ignore-response"),
                ("diff", str(cas_file), str(cas_file), "--max-score-drop", "0.05"),
                ("inspect", str(bad_utf8)),
                ("inspect", str(deep_json)),
            ):
                proc = _run_cli(*bad_args)
                self.assertEqual(proc.returncode, 2, msg=f"args={bad_args} stderr={proc.stderr}")
                self.assertIn("evalvcr:", proc.stderr)
                self.assertNotIn("Traceback", proc.stderr)

            # UTF-8 Vietnamese / emoji output without PYTHONIOENCODING set
            uni_rep = _make_report(run_id="run-tieng-viet-\u2705-\u0110\u00e0-N\u1eb5ng")
            uni_file = tmp_path / "uni.json"
            uni_file.write_text(json.dumps(uni_rep, ensure_ascii=False), encoding="utf-8")
            raw_env = dict(os.environ)
            raw_env.pop("PYTHONIOENCODING", None)
            existing_pp = raw_env.get("PYTHONPATH", "")
            raw_env["PYTHONPATH"] = f"{SRC_DIR}{os.pathsep}{existing_pp}" if existing_pp else str(SRC_DIR)
            uni_proc = subprocess.run(
                [sys.executable, "-m", "evalvcr", "diff", str(uni_file), str(uni_file)],
                env=raw_env,
                capture_output=True,
                check=False,
            )
            self.assertEqual(uni_proc.returncode, 0, msg=uni_proc.stderr.decode("utf-8", errors="replace"))
            self.assertIn("run-tieng-viet-", uni_proc.stdout.decode("utf-8", errors="replace"))

    def test_r2_audit_regression_locks(self) -> None:
        # 1) Full ReportV1 secret scan (runId, suites[].name, cases[].name, trials[].scores[].reason)
        #    plus null structural entries in suites/cases/trials
        tok = "sk" + "-ant-api03-" + "1234567890abcdef1234567890"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            nested_report = _make_report(run_id=f"run-{tok}")
            nested_report["suites"] = [
                None,
                {
                    "name": f"suite-{tok}",
                    "passed": False,
                    "averageScore": 0,
                    "durationMs": 1,
                    "cases": [
                        None,
                        {
                            "name": f"case-{tok}",
                            "passed": False,
                            "averageScore": 0,
                            "passRate": 0,
                            "trials": [
                                None,
                                {
                                    "trial": 1,
                                    "passed": False,
                                    "score": 0,
                                    "durationMs": 1,
                                    "scores": [
                                        {
                                            "scorer": "regex",
                                            "score": 0,
                                            "passed": False,
                                            "reason": f"reason-{tok}",
                                        }
                                    ],
                                },
                            ],
                        },
                    ],
                },
            ]
            rep_file = tmp_path / "nested-leaky-report.json"
            rep_file.write_text(json.dumps(nested_report), encoding="utf-8")
            ver = verify_artifact_file(rep_file, tmp_path)
            self.assertFalse(ver["ok"])
            self.assertNotIn(tok, json.dumps(ver))
            for expected in (
                "suites[0] must be an object",
                "suites[1].cases[0] must be an object",
                "suites[1].cases[1].trials[0] must be an object",
                "runId contains unscrubbed secret or PII",
                "suites[1].name contains unscrubbed secret or PII",
                "suites[1].cases[1].name contains unscrubbed secret or PII",
                "suites[1].cases[1].trials[1].scores[0].reason contains unscrubbed secret or PII",
            ):
                self.assertIn(expected, ver["issues"])

            # 2) Embedded raw 0xff byte inside cassette JSON rejected cleanly
            clean_json = json.dumps(_make_cassette())
            marker = '"name": "hardening-test"'
            idx = clean_json.index(marker)
            bad_bytes = (
                clean_json[:idx].encode("utf-8")
                + b'"name": "a\xffb"'
                + clean_json[idx + len(marker) :].encode("utf-8")
            )
            bad_utf8_cas = tmp_path / "embedded-utf8.evalvcr.json"
            bad_utf8_cas.write_bytes(bad_bytes)
            utf8_ver = verify_artifact_file(bad_utf8_cas, tmp_path)
            self.assertFalse(utf8_ver["ok"])
            self.assertTrue(any("Failed to read file" in i for i in utf8_ver["issues"]))

            # 3) Windows raw trailing-space on final segment returns -32602
            if sys.platform == "win32":
                (tmp_path / "a.evalvcr.json").write_text(
                    json.dumps(_make_cassette()), encoding="utf-8"
                )
                srv = create_mcp_server(root_dir=tmp_path)
                for bad_path in ("a.evalvcr.json ", "sub /a.evalvcr.json", "a.evalvcr.json."):
                    resp = srv.handle_message(
                        {
                            "jsonrpc": "2.0",
                            "id": bad_path,
                            "method": "tools/call",
                            "params": {
                                "name": "evalvcr_inspect_cassette",
                                "arguments": {"path": bad_path},
                            },
                        }
                    )
                    self.assertIsNotNone(resp)
                    self.assertEqual(resp["error"]["code"], -32602, msg=f"path={bad_path!r} resp={resp}")

        # 4) ROUND_HALF_UP breach rounding parity with JS .toFixed()
        base_half = _make_report(run_id="base-half")
        base_half["summary"]["passRate"] = 0.5025
        base_half["summary"]["totalCostUsd"] = 0.1
        curr_half = _make_report(run_id="curr-half")
        curr_half["summary"]["passRate"] = 0.5
        curr_half["summary"]["totalCostUsd"] = 0.20025
        half_diff = diff_reports(base_half, curr_half, max_cost_increase_usd=0.0001)
        self.assertTrue(half_diff["hasRegression"])
        self.assertIn("Pass rate regressed by 0.3%", half_diff["budget"]["breaches"])
        self.assertTrue(
            any("Total cost increased by $0.1003" in b for b in half_diff["budget"]["breaches"]),
            msg=half_diff["budget"]["breaches"],
        )


if __name__ == "__main__":
    unittest.main()
