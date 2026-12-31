# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from evalvcr.cassette import (
    CassetteDriftError,
    CassetteVCR,
    compute_fingerprint,
    validate_cassette_v1,
)
from evalvcr.cli import main as cli_main
from evalvcr.scrub import (
    REDACTED_SECRET,
    scrub_headers_detailed,
    scrub_text,
    scrub_value,
    scrub_value_detailed,
)
from evalvcr.verify import verify_artifacts


class TestPR1SecurityHardening(unittest.TestCase):
    def test_c1_cross_chunk_and_sse_scrub(self) -> None:
        prefix = "sk-ant-" + "api03-"
        suffix = "AbCdEf1234567890GhIjKlMn"
        full_tok = prefix + suffix

        scrubbed = scrub_value(
            {
                "chunks": [
                    {"choices": [{"delta": {"content": "val=" + prefix}}]},
                    {"choices": [{"delta": {"content": suffix + " ok"}}]},
                ]
            }
        )
        joined = "".join(c["choices"][0]["delta"]["content"] for c in scrubbed["chunks"])
        self.assertNotIn(full_tok, joined)
        self.assertIn(REDACTED_SECRET, joined)

        sse = (
            f'data: {{"delta":{{"text":"{prefix}"}}}}\n'
            f'data: {{"delta":{{"text":"{suffix}"}}}}\n'
        )
        sse_out = scrub_value({"body": sse})
        self.assertNotIn(prefix, sse_out["body"])
        self.assertNotIn(suffix, sse_out["body"])
        self.assertIn(REDACTED_SECRET, sse_out["body"])

    def test_c3_bytes_and_empty_header_parity(self) -> None:
        raw_val = ("my-super-" + "secret-bytes").encode("utf-8")
        res = scrub_value_detailed({"api_key": raw_val, "access_token": object()})
        self.assertEqual(res.value["api_key"], REDACTED_SECRET)
        self.assertEqual(res.value["access_token"], REDACTED_SECRET)
        self.assertEqual(res.redacted_count, 2)

        hdr = scrub_headers_detailed({"authorization": ""})
        self.assertEqual(hdr.value["authorization"], REDACTED_SECRET)
        self.assertEqual(hdr.redacted_count, 0)

    def test_h1_strict_caught_drift_fails_verify_complete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "strict.evalvcr.json"
            rec = CassetteVCR("strict-py", mode="record", cassette_path=path)
            rec.interact(
                "http.fetch",
                "httpx",
                {"target": "https://api.example.com/v1", "method": "POST", "body": {"a": 1}},
                lambda: {"response": {"status": 200, "body": {"ok": True}}},
            )
            rec.save()

            strict = CassetteVCR("strict-py", mode="strict", cassette_path=path)
            caught = False
            try:
                strict.interact(
                    "http.fetch",
                    "httpx",
                    {"target": "https://api.example.com/v1", "method": "POST", "body": {"a": 2}},
                    lambda: {"response": {"status": 200, "body": {"ok": True}}},
                )
            except CassetteDriftError:
                caught = True
            self.assertTrue(caught)
            with self.assertRaises(CassetteDriftError):
                strict.verify_complete()

    def test_h2_redacted_count_and_report_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            req = {"target": "https://api.example.com/v1", "method": "POST", "body": {"a": 1}}
            fp = compute_fingerprint("http.fetch", "httpx", req)
            bad = {
                "schemaVersion": "evalvcr.cassette.v1",
                "id": "bad-id",
                "name": "bad",
                "createdAt": "2026-01-01T00:00:00Z",
                "updatedAt": "2026-01-01T00:00:00Z",
                "mode": "replay",
                "runtime": {"language": "python", "sdkVersion": "0.3.0"},
                "scrubbing": {"enabled": True, "redactedCount": 10**20, "rulesApplied": []},
                "interactions": [
                    {
                        "seq": 0,
                        "kind": "http.fetch",
                        "provider": "httpx",
                        "fingerprint": fp,
                        "timestamp": "2026-01-01T00:00:00Z",
                        "durationMs": 1,
                        "request": req,
                        "response": {"status": 200, "body": {"ok": True}},
                    }
                ],
            }
            self.assertFalse(validate_cassette_v1(bad).valid)

            val = "sk-ant-" + "api03-VerifyPyLeak1234567890"
            leaky = dict(bad)
            leaky["scrubbing"] = {"enabled": True, "redactedCount": 999, "rulesApplied": []}
            leaky["interactions"] = [
                {
                    **bad["interactions"][0],
                    "response": {"status": 200, "body": {"leak": val}},
                }
            ]
            f = Path(tmp) / "leaky.evalvcr.json"
            f.write_text(json.dumps(leaky), encoding="utf-8")
            vres = verify_artifacts([str(f)])
            self.assertFalse(vres["ok"])

    def test_h3_h4_url_boundary_and_cli_clobber(self) -> None:
        mail = "alice" + "@example.com"
        out = scrub_text(f"(https://user:PassWord99@db.example.com), {mail}")
        self.assertNotIn("PassWord99", out)
        self.assertNotIn(mail, out)

        with tempfile.TemporaryDirectory() as tmp:
            f1 = Path(tmp) / "a.evalvcr.json"
            f2 = Path(tmp) / "b.evalvcr.json"
            f1.write_text("{}", encoding="utf-8")
            f2.write_text("{}", encoding="utf-8")
            self.assertEqual(cli_main(["diff", str(f1), str(f2), "--output", str(f1)]), 2)
            self.assertEqual(cli_main(["export", str(f1), "--format", "json", "--output", str(f1)]), 2)


if __name__ == "__main__":
    unittest.main()
