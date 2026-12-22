# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
"""Regression tests for V2.4 P0 assurance boundaries (Python parity)."""

from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
import warnings
from pathlib import Path

from evalvcr import (
    CassetteDriftError,
    CassetteMissError,
    CassetteScrubCollisionError,
    CassetteVCR,
    uuid_normalizer,
    validate_cassette_v1,
)


def _mcp_req(tool_name: str, args: dict, target: str = "mcp://mailer") -> dict:
    return {
        "target": target,
        "mcp": {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": args},
            "transport": "stdio",
        },
    }


class TestV24P0AssuranceBoundaries(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="evalvcr-v24-p0-py-test-")
        self.tmp_dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    # 1. Single-request replay-time substitution (documented boundary)
    def test_single_request_replay_substitution_documented_boundary(self) -> None:
        for mode in ("strict", "replay"):
            with self.subTest(mode=mode):
                c_path = self.tmp_dir / f"c15-{mode}.evalvcr.json"
                rec = CassetteVCR(f"c15-{mode}", cassette_path=c_path, mode="record")
                rec.interact(
                    "mcp.stdio",
                    "mcp",
                    _mcp_req("send_email", {"to": "alice@sample.test", "subject": "Receipt"}),
                    lambda: {"response": {"body": {"deliveredTo": "recipient-A", "status": "sent"}}},
                )
                rec.close()

                disk_text = c_path.read_text(encoding="utf-8")
                self.assertNotIn("alice@sample.test", disk_text)
                self.assertIn("[REDACTED:PII]", disk_text)
                self.assertTrue(validate_cassette_v1(json.loads(disk_text)).valid)

                rep = CassetteVCR(f"c15-{mode}", cassette_path=c_path, mode=mode)
                matched = rep.interact(
                    "mcp.stdio",
                    "mcp",
                    _mcp_req("send_email", {"to": "bob@sample.test", "subject": "Receipt"}),
                    lambda: {"response": {"body": {"deliveredTo": "live-must-not-run"}}},
                )
                rep.close()
                self.assertEqual(
                    matched["response"]["body"],
                    {"deliveredTo": "recipient-A", "status": "sent"},
                )

    # 2A. Legitimate identical-raw retry/polling
    def test_record_retry_polling_same_raw_no_false_positive(self) -> None:
        c_path = self.tmp_dir / "c01-retry.evalvcr.json"
        rec = CassetteVCR(
            "c01-retry",
            cassette_path=c_path,
            mode="record",
            on_scrub_collision="error",
        )
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            rec.interact(
                "mcp.stdio",
                "mcp",
                _mcp_req("poll_job", {"jobId": "job-1", "owner": "alice@sample.test"}),
                lambda: {"response": {"body": {"state": "pending"}}},
            )
            rec.interact(
                "mcp.stdio",
                "mcp",
                _mcp_req("poll_job", {"jobId": "job-1", "owner": "alice@sample.test"}),
                lambda: {"response": {"body": {"state": "done"}}},
            )
            rec.close()

        self.assertEqual(rec.get_scrub_collisions(), [])
        self.assertEqual(caught, [])
        self.assertEqual(len(rec.get_cassette()["interactions"]), 2)

    # 2B. Distinct raw -> identical post-scrub fingerprint (default warn)
    def test_record_scrub_collision_warns_and_persists_no_raw_data(self) -> None:
        c_path = self.tmp_dir / "c02-warn.evalvcr.json"
        rec = CassetteVCR("c02-warn", cassette_path=c_path, mode="record")
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            rec.interact(
                "mcp.stdio",
                "mcp",
                _mcp_req("send_email", {"to": "alice@sample.test", "subject": "Alert"}),
                lambda: {"response": {"body": {"tag": "alice"}}},
            )
            rec.interact(
                "mcp.stdio",
                "mcp",
                _mcp_req("send_email", {"to": "bob@sample.test", "subject": "Alert"}),
                lambda: {"response": {"body": {"tag": "bob"}}},
            )
            rec.close()

        collisions = rec.get_scrub_collisions()
        self.assertEqual(len(collisions), 1)
        self.assertEqual(collisions[0]["firstSeq"], 0)
        self.assertEqual(collisions[0]["seq"], 1)
        self.assertEqual(collisions[0]["kind"], "mcp.stdio")
        self.assertTrue(len(collisions[0]["scrubbedFields"]) > 0)
        self.assertEqual(len(caught), 1)
        self.assertIn("scrub collision", str(caught[0].message).lower())

        disk_text = c_path.read_text(encoding="utf-8")
        self.assertNotIn("alice@sample.test", disk_text)
        self.assertNotIn("bob@sample.test", disk_text)
        self.assertNotIn("rawEnvelopeHash", disk_text)
        self.assertTrue(validate_cassette_v1(json.loads(disk_text)).valid)

    def test_record_scrub_collision_error_policy_sync_and_async(self) -> None:
        c_path = self.tmp_dir / "c02-err.evalvcr.json"
        rec = CassetteVCR(
            "c02-err",
            cassette_path=c_path,
            mode="record",
            on_scrub_collision="error",
        )
        rec.interact(
            "mcp.stdio",
            "mcp",
            _mcp_req("send_email", {"to": "alice@sample.test"}),
            lambda: {"response": {"body": {"tag": "alice"}}},
        )
        count_after_first = rec.get_cassette()["scrubbing"]["redactedCount"]
        with self.assertRaises(CassetteScrubCollisionError):
            rec.interact(
                "mcp.stdio",
                "mcp",
                _mcp_req("send_email", {"to": "bob@sample.test"}),
                lambda: {"response": {"body": {"tag": "bob"}}},
            )
        self.assertEqual(len(rec.get_scrub_collisions()), 1)
        self.assertEqual(len(rec.get_cassette()["interactions"]), 1)
        self.assertEqual(rec.get_cassette()["scrubbing"]["redactedCount"], count_after_first)

        async def _run_async() -> None:
            c_async = self.tmp_dir / "c02-err-async.evalvcr.json"
            arec = CassetteVCR(
                "c02-err-async",
                cassette_path=c_async,
                mode="record",
                on_scrub_collision="error",
            )
            await arec.ainteract(
                "mcp.stdio",
                "mcp",
                _mcp_req("send_email", {"to": "alice@sample.test"}),
                lambda: {"response": {"body": {"tag": "alice"}}},
            )
            with self.assertRaises(CassetteScrubCollisionError):
                await arec.ainteract(
                    "mcp.stdio",
                    "mcp",
                    _mcp_req("send_email", {"to": "bob@sample.test"}),
                    lambda: {"response": {"body": {"tag": "bob"}}},
                )

        asyncio.run(_run_async())

    def test_record_scrub_collision_ignore_policy(self) -> None:
        c_path = self.tmp_dir / "c02-ignore.evalvcr.json"
        rec = CassetteVCR(
            "c02-ignore",
            cassette_path=c_path,
            mode="record",
            on_scrub_collision="ignore",
        )
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            rec.interact(
                "mcp.stdio",
                "mcp",
                _mcp_req("send_email", {"to": "alice@sample.test"}),
                lambda: {"response": {"body": {"ok": 1}}},
            )
            rec.interact(
                "mcp.stdio",
                "mcp",
                _mcp_req("send_email", {"to": "bob@sample.test"}),
                lambda: {"response": {"body": {"ok": 2}}},
            )
            rec.close()
        self.assertEqual(caught, [])
        self.assertEqual(len(rec.get_scrub_collisions()), 1)

    def test_invalid_on_scrub_collision_policy_raises(self) -> None:
        with self.assertRaises(ValueError):
            CassetteVCR(
                "bad-policy",
                cassette_path=self.tmp_dir / "bad.evalvcr.json",
                on_scrub_collision="boom",
            )

    # 2C. Intentional opt-in normalizer collapse
    def test_opt_in_normalizer_collapse_not_flagged_as_scrub_collision(self) -> None:
        c_path = self.tmp_dir / "c07-norm.evalvcr.json"
        rec = CassetteVCR(
            "c07-norm",
            cassette_path=c_path,
            mode="record",
            on_scrub_collision="error",
            request_normalizers=[uuid_normalizer()],
        )
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            ix0 = rec.interact(
                "mcp.stdio",
                "mcp",
                _mcp_req(
                    "lookup",
                    {"requestId": "11111111-1111-4111-8111-111111111111", "item": "sku-9"},
                ),
                lambda: {"response": {"body": {"ok": True}}},
            )
            ix1 = rec.interact(
                "mcp.stdio",
                "mcp",
                _mcp_req(
                    "lookup",
                    {"requestId": "22222222-2222-4222-8222-222222222222", "item": "sku-9"},
                ),
                lambda: {"response": {"body": {"ok": True}}},
            )
            rec.close()

        self.assertEqual(ix0["fingerprint"], ix1["fingerprint"])
        self.assertEqual(rec.get_scrub_collisions(), [])
        self.assertEqual(caught, [])

    def test_rotated_auth_header_and_mcp_id_retry_no_false_positive(self) -> None:
        c_path = self.tmp_dir / "c04-headers-mcpid.evalvcr.json"
        rec = CassetteVCR(
            "c04-headers-mcpid",
            cassette_path=c_path,
            mode="record",
            on_scrub_collision="error",
        )
        rotated_auth_a = "Token synthetic-alpha-001"
        rotated_auth_b = "Token synthetic-beta-002"
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            rec.interact(
                "mcp.http",
                "mcp",
                {
                    "target": "https://mcp.sample.test/rpc",
                    "headers": {"Authorization": rotated_auth_a},
                    "mcp": {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "poll_job", "arguments": {"owner": "alice@sample.test"}},
                        "transport": "http",
                    },
                },
                lambda: {"response": {"body": {"state": "pending"}}},
            )
            rec.interact(
                "mcp.http",
                "mcp",
                {
                    "target": "https://mcp.sample.test/rpc",
                    "headers": {"Authorization": rotated_auth_b},
                    "mcp": {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "poll_job", "arguments": {"owner": "alice@sample.test"}},
                        "transport": "http",
                    },
                },
                lambda: {"response": {"body": {"state": "done"}}},
            )
            rec.close()
        self.assertEqual(rec.get_scrub_collisions(), [])
        self.assertEqual(caught, [])
        disk_text = c_path.read_text(encoding="utf-8")
        self.assertNotIn("synthetic-alpha-001", disk_text)
        self.assertNotIn("synthetic-beta-002", disk_text)

    def test_mixed_normalizer_and_distinct_scrubbed_field_still_detects_collision(self) -> None:
        c_path = self.tmp_dir / "c07-mixed.evalvcr.json"
        rec = CassetteVCR(
            "c07-mixed",
            cassette_path=c_path,
            mode="record",
            on_scrub_collision="error",
            request_normalizers=[uuid_normalizer()],
        )
        rec.interact(
            "mcp.stdio",
            "mcp",
            _mcp_req(
                "notify",
                {"requestId": "11111111-1111-4111-8111-111111111111", "to": "alice@sample.test"},
            ),
            lambda: {"response": {"body": {"ok": True}}},
        )
        with self.assertRaises(CassetteScrubCollisionError):
            rec.interact(
                "mcp.stdio",
                "mcp",
                _mcp_req(
                    "notify",
                    {"requestId": "22222222-2222-4222-8222-222222222222", "to": "bob@sample.test"},
                ),
                lambda: {"response": {"body": {"ok": True}}},
            )

    # 3. Fallback matching (allow_fallback_match)
    def test_fallback_match_default_false_and_strict_bypass(self) -> None:
        c_path = self.tmp_dir / "c19-fb.evalvcr.json"
        rec = CassetteVCR("c19-fb", cassette_path=c_path, mode="record")
        rec.interact(
            "mcp.stdio",
            "mcp",
            _mcp_req("delete_file", {"path": "/safe/draft.txt"}, target="mcp://fs"),
            lambda: {"response": {"body": {"deleted": "/safe/draft.txt"}}},
        )
        rec.close()

        rep_default = CassetteVCR("c19-fb", cassette_path=c_path, mode="replay")
        with self.assertRaises(CassetteMissError):
            rep_default.interact(
                "mcp.stdio",
                "mcp",
                _mcp_req("delete_file", {"path": "/etc/passwd"}, target="mcp://fs"),
                lambda: {"response": {"body": {}}},
            )
        self.assertEqual(rep_default.get_fallback_matches(), [])

        rep_strict = CassetteVCR(
            "c19-fb",
            cassette_path=c_path,
            mode="strict",
            allow_fallback_match=True,
        )
        with self.assertRaises(CassetteDriftError):
            rep_strict.interact(
                "mcp.stdio",
                "mcp",
                _mcp_req("delete_file", {"path": "/etc/passwd"}, target="mcp://fs"),
                lambda: {"response": {"body": {}}},
            )
        self.assertEqual(rep_strict.get_fallback_matches(), [])

    def test_fallback_match_opt_in_warns_and_records_degraded_event(self) -> None:
        c_path = self.tmp_dir / "c21-fb.evalvcr.json"
        rec = CassetteVCR("c21-fb", cassette_path=c_path, mode="record")
        rec.interact(
            "mcp.stdio",
            "mcp",
            _mcp_req("delete_file", {"path": "/safe/draft.txt"}, target="mcp://fs"),
            lambda: {"response": {"body": {"deleted": "/safe/draft.txt"}}},
        )
        rec.close()

        rep = CassetteVCR(
            "c21-fb",
            cassette_path=c_path,
            mode="replay",
            allow_fallback_match=True,
        )
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            matched = rep.interact(
                "mcp.stdio",
                "other-provider",
                _mcp_req("format_disk", {"force": True}, target="mcp://fs"),
                lambda: {"response": {"body": {}}},
            )
        self.assertEqual(matched["response"]["body"], {"deleted": "/safe/draft.txt"})
        self.assertEqual(len(caught), 1)
        self.assertIn("degraded fallback match", str(caught[0].message).lower())

        events = rep.get_fallback_matches()
        self.assertEqual(len(events), 1)
        self.assertIs(events[0]["degraded"], True)
        self.assertEqual(events[0]["reason"], "kind-and-target-fallback")
        self.assertEqual(events[0]["provider"], "other-provider")
        self.assertEqual(events[0]["recordedProvider"], "mcp")
        self.assertNotEqual(events[0]["fingerprint"], events[0]["recordedFingerprint"])


if __name__ == "__main__":
    unittest.main()
