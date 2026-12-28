# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/tests/test_doctor.py

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from evalvcr.cassette import compute_fingerprint  # noqa: E402
from evalvcr.doctor import (  # noqa: E402
    _walk_volatile_values,
    doctor_cassette,
    doctor_cassettes,
    doctor_file,
    doctor_summary_to_sarif,
    format_doctor_pretty,
)

REPO_ROOT = Path(__file__).resolve().parents[3]


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC_DIR)
    return subprocess.run(
        [sys.executable, "-m", "evalvcr", *args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )


def _make_clean_cassette(
    request_overrides: dict[str, Any] | None = None,
    cassette_overrides: dict[str, Any] | None = None,
) -> dict[str, Any]:
    request: dict[str, Any] = {
        "method": "POST",
        "target": "https://api.example.test/v1/chat",
        "headers": {
            "content-type": "application/json",
            "authorization": "[REDACTED:SECRET]",
            "x-request-id": "11111111-2222-4333-8444-555555555555",
        },
        "body": {"prompt": "hello"},
    }
    if request_overrides:
        request.update(request_overrides)
    fp = compute_fingerprint("http.fetch", "api.example.test", request)
    cassette: dict[str, Any] = {
        "schemaVersion": "evalvcr.cassette.v1",
        "id": "cas-doctor-1",
        "name": "doctor-test",
        "createdAt": "2026-12-01T00:00:00.000Z",
        "updatedAt": "2026-12-01T00:00:00.000Z",
        "runtime": {"language": "python", "sdkVersion": "0.6.0"},
        "scrubbing": {"enabled": True, "redactedCount": 0, "rulesApplied": []},
        "interactions": [
            {
                "seq": 0,
                "kind": "http.fetch",
                "provider": "api.example.test",
                "fingerprint": fp,
                "timestamp": "2026-12-01T00:00:00.000Z",
                "durationMs": 1,
                "request": request,
                "response": {"status": 200, "body": {"ok": True}},
            }
        ],
    }
    if cassette_overrides:
        cassette.update(cassette_overrides)
    return cassette


class TestDoctor(unittest.TestCase):
    def test_clean_cassette_and_exclusions(self) -> None:
        clean = _make_clean_cassette(
            {
                "target": "https://api.example.test/v1/items/<uuid>",
                "body": {
                    "id": "<uuid>",
                    "created": "<unix-s>",
                    "tsMs": "<unix-ms>",
                    "sentAt": "<iso8601>",
                    "note": "<volatile>",
                    "prompt": "plain text",
                },
                "mcp": {
                    "jsonrpc": "2.0",
                    "id": "11111111-2222-4333-8444-555555555555",
                    "method": "tools/call",
                    "params": {"name": "search", "arguments": {"query": "evalvcr"}},
                    "transport": "stdio",
                },
            }
        )
        summary = doctor_cassette(clean, "clean.evalvcr.json")
        self.assertEqual(summary["schemaVersion"], "evalvcr.doctor.v1")
        self.assertTrue(summary["ok"])
        self.assertEqual(summary["counts"], {"error": 0, "warning": 0, "info": 0})
        self.assertEqual(summary["findings"], [])

    def test_schema_secrets_and_fingerprint_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            broken = Path(tmp) / "broken.evalvcr.json"
            broken.write_text("{not-json", encoding="utf-8")
            broken_summary = doctor_file(broken, cwd=tmp)
            self.assertFalse(broken_summary["ok"])
            self.assertEqual(
                broken_summary["findings"][0]["ruleId"],
                "evalvcr/doctor-schema-invalid",
            )

        raw_secret = "sk-proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2"
        dirty = _make_clean_cassette(
            {"body": {"token": raw_secret}},
            {"scrubbing": {"enabled": False, "redactedCount": 0, "rulesApplied": []}},
        )
        dirty["interactions"][0]["fingerprint"] = "0" * 64
        dirty["integrity"] = {"algorithm": "sha256", "digest": "f" * 64}
        summary = doctor_cassette(dirty, "dirty.evalvcr.json")
        self.assertFalse(summary["ok"])
        rules = [f["ruleId"] for f in summary["findings"]]
        self.assertIn("evalvcr/doctor-unscrubbed-secret", rules)
        self.assertIn("evalvcr/doctor-fingerprint-mismatch", rules)
        self.assertNotIn(raw_secret, json.dumps(summary))
        self.assertNotIn(raw_secret, format_doctor_pretty(summary))
        self.assertNotIn(raw_secret, json.dumps(doctor_summary_to_sarif(summary)))

    def test_volatile_fields_detection_and_redaction(self) -> None:
        raw_uuid = "11111111-2222-4333-8444-555555555555"
        raw_iso = "2026-12-14T10:20:30.123Z"
        cas = _make_clean_cassette(
            {
                "target": f"https://api.example.test/v1/runs/{raw_uuid}",
                "body": {
                    "request_id": "req-abc",
                    "sessionUuid": raw_uuid,
                    "sentAt": raw_iso,
                    "inlineMsg": f"run={raw_uuid} at {raw_iso}",
                    "unixSec": 1797243330,
                    "unixMs": 1797243330123,
                },
                "mcp": {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"timestamp": 1797243330},
                    "transport": "stdio",
                },
            }
        )
        summary = doctor_cassette(cas, "volatile.evalvcr.json", fail_on="warning")
        self.assertFalse(summary["ok"])
        self.assertEqual(summary["counts"]["warning"], 9)
        serialized = json.dumps(summary)
        self.assertNotIn(raw_uuid, serialized)
        self.assertNotIn(raw_iso, serialized)
        self.assertNotIn("req-abc", serialized)
        suggestions = [f.get("suggestedNormalizer") for f in summary["findings"]]
        self.assertIn("volatileFieldsPreset()", suggestions)
        self.assertIn('uuidNormalizer({ paths: ["body.sessionUuid"] })', suggestions)
        self.assertIn('iso8601Normalizer({ paths: ["body.sentAt"] })', suggestions)
        self.assertIn('uuidNormalizer({ paths: ["target"], inline: true })', suggestions)
        self.assertIn(
            'unixTimestampNormalizer({ paths: ["body.unixSec"], unit: "seconds" })',
            suggestions,
        )
        self.assertIn(
            'unixTimestampNormalizer({ paths: ["body.unixMs"], unit: "milliseconds" })',
            suggestions,
        )

    def test_oversized_duplicate_seq_and_stale(self) -> None:
        req = {
            "method": "POST",
            "target": "https://api.example.test/v1/chat",
            "body": {"prompt": "hi"},
        }
        fp = compute_fingerprint("http.fetch", "api.example.test", req)
        cas = {
            "schemaVersion": "evalvcr.cassette.v1",
            "id": "cas-doctor-2",
            "name": "hygiene",
            "createdAt": "2026-12-01T00:00:00.000Z",
            "updatedAt": "2026-12-01T00:00:00.000Z",
            "runtime": {"language": "python", "sdkVersion": "0.6.0"},
            "scrubbing": {"enabled": True, "redactedCount": 0, "rulesApplied": []},
            "interactions": [
                {
                    "seq": 2,
                    "kind": "http.fetch",
                    "provider": "api.example.test",
                    "fingerprint": fp,
                    "timestamp": "2026-12-01T00:00:00.000Z",
                    "durationMs": 1,
                    "request": req,
                    "response": {"status": 200},
                },
                {
                    "seq": 1,
                    "kind": "http.fetch",
                    "provider": "api.example.test",
                    "fingerprint": fp,
                    "timestamp": "2026-12-01T00:00:01.000Z",
                    "durationMs": 1,
                    "request": req,
                    "response": {"status": 200},
                },
            ],
        }
        boundary = doctor_cassette(
            cas,
            "hygiene.evalvcr.json",
            max_age_days=10,
            now="2026-12-11T00:00:00.000Z",
        )
        self.assertFalse(
            any(f["ruleId"] == "evalvcr/doctor-stale-cassette" for f in boundary["findings"])
        )

        summary = doctor_cassette(
            cas,
            "hygiene.evalvcr.json",
            fail_on="warning",
            max_bytes=100,
            max_interactions=1,
            max_age_days=10,
            now="2026-12-12T00:00:00.000Z",
        )
        self.assertFalse(summary["ok"])
        rules = [f["ruleId"] for f in summary["findings"]]
        self.assertIn("evalvcr/doctor-seq-non-monotonic", rules)
        self.assertIn("evalvcr/doctor-duplicate-fingerprint", rules)
        self.assertIn("evalvcr/doctor-oversized-cassette", rules)
        self.assertIn("evalvcr/doctor-stale-cassette", rules)

        off_summary = doctor_cassette(
            cas, "hygiene.evalvcr.json", fail_on="off", max_bytes=100
        )
        self.assertTrue(off_summary["ok"])

        for frac_ts in (
            "2026-12-01T00:00:00.5Z",
            "2026-12-01T00:00:00.12Z",
            "2026-12-01T00:00:00.1234Z",
            "2026-12-01T00:00:00.12345Z",
        ):
            frac_cas = dict(cas, updatedAt=frac_ts)
            frac_summary = doctor_cassette(
                frac_cas,
                "frac.evalvcr.json",
                max_age_days=10,
                now="2026-12-12T00:00:00.5Z",
            )
            stale_msgs = [
                f["message"]
                for f in frac_summary["findings"]
                if f["ruleId"] == "evalvcr/doctor-stale-cassette"
            ]
            self.assertEqual(len(stale_msgs), 1)
            self.assertIn("day(s) old", stale_msgs[0])

        leap_cas = dict(cas, updatedAt="2026-12-01T00:00:60Z")
        leap_summary = doctor_cassette(
            leap_cas,
            "leap.evalvcr.json",
            max_age_days=10,
            now="2026-12-12T00:00:00.000Z",
        )
        self.assertTrue(
            any(
                f["ruleId"] == "evalvcr/doctor-stale-cassette"
                and "not a valid ISO-8601 timestamp" in f["message"]
                for f in leap_summary["findings"]
            )
        )
        with self.assertRaisesRegex(ValueError, "unable to parse ISO-8601 timestamp"):
            doctor_cassette(cas, "leap.evalvcr.json", max_age_days=10, now="2026-12-12T00:00:60Z")

        from evalvcr.doctor import _parse_iso8601_ms

        self.assertIsInstance(_parse_iso8601_ms("0001-01-01T00:00:00+05:00"), int)
        self.assertIsInstance(_parse_iso8601_ms("9999-12-31T23:59:59-05:00"), int)

    def test_depth_cap_circular_and_cli_contracts(self) -> None:
        deep: dict[str, Any] = {"sessionUuid": "11111111-2222-4333-8444-555555555555"}
        for _ in range(70):
            deep = {"nested": deep}
        cas = _make_clean_cassette({"body": {"deep": deep}})
        self.assertEqual(doctor_cassette(cas, "depth.evalvcr.json")["counts"]["warning"], 0)

        circular: dict[str, Any] = {"ok": True}
        circular["self"] = circular
        cycle_findings: list[dict[str, Any]] = []
        _walk_volatile_values(circular, "body", 0, set(), "cycle.evalvcr.json", 0, cycle_findings)
        self.assertEqual(cycle_findings, [])

        ex = doctor_cassettes([REPO_ROOT / "examples"], cwd=REPO_ROOT)
        self.assertTrue(ex["ok"])
        self.assertEqual(ex["counts"]["error"], 0)
        self.assertGreaterEqual(ex["checked"], 16)

        hooks_yaml = (REPO_ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8")
        self.assertIn("- id: evalvcr-verify", hooks_yaml)
        self.assertIn("- id: evalvcr-doctor", hooks_yaml)
        self.assertIn("language: python", hooks_yaml)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cas_path = tmp_path / "warn.evalvcr.json"
            cas_path.write_text(
                json.dumps(_make_clean_cassette({"body": {"request_id": "req-123"}}), indent=2),
                encoding="utf-8",
            )
            sarif_out = tmp_path / "doctor.sarif"
            res = _run_cli(
                "doctor",
                str(cas_path),
                "--format",
                "sarif",
                "--fail-on",
                "warning",
                "--output",
                str(sarif_out),
            )
            self.assertEqual(res.returncode, 1, res.stderr)
            sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(
                sarif["runs"][0]["results"][0]["ruleId"],
                "evalvcr/doctor-volatile-field",
            )

            self.assertEqual(_run_cli("doctor", str(cas_path), "--output", str(cas_path)).returncode, 2)
            for bad in ("0", "-1", "1.5", "abc", "Infinity", ""):
                self.assertEqual(_run_cli("doctor", str(cas_path), "--max-bytes", bad).returncode, 2)
                self.assertEqual(_run_cli("doctor", str(cas_path), "--max-interactions", bad).returncode, 2)
                self.assertEqual(_run_cli("doctor", str(cas_path), "--max-age-days", bad).returncode, 2)


if __name__ == "__main__":
    unittest.main()
