# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/tests/test_normalizers.py
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from evalvcr import (
    CassetteDriftError,
    CassetteVCR,
    clear_registered_suites,
    compute_fingerprint,
    define_eval,
    field_normalizer,
    iso8601_normalizer,
    pattern_normalizer,
    run_evals,
    scrub_cassette,
    unix_timestamp_normalizer,
    uuid_normalizer,
    volatile_fields_preset,
)
from evalvcr.normalizers import matches_normalizer_path


class RequestNormalizersTests(unittest.TestCase):
    def tearDown(self) -> None:
        clear_registered_suites()

    def test_typed_replay(self) -> None:
        preset = volatile_fields_preset(paths=[])
        ctx = {"kind": "http.fetch", "provider": "example.test"}
        body = {"id": 42.0, "created": 1700000000, "business.id": "keep", "timestamp": 2**53}
        req = {"target": "https://example.test", "body": body}
        normalized = preset(req, ctx)
        self.assertEqual(normalized["body"], {**body, "id": "<int>", "created": "<unix-s>"})
        self.assertEqual(preset(normalized, ctx), normalized)
        with tempfile.TemporaryDirectory() as tmp:
            for mode in ("record", "strict"):
                with CassetteVCR("typed", cassette_path=Path(tmp) / "typed.evalvcr.json",
                                 mode=mode, request_normalizers=[preset]) as vcr:
                    vcr.interact("http.fetch", "example.test", req,
                                 lambda: {"response": {"status": 200}})

    def test_unset_normalizers_preserve_exact_fingerprint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cassette_path = Path(tmp) / "baseline.evalvcr.json"
            req = {
                "method": "POST",
                "target": "https://api.example.test/v1/turns",
                "body": {"requestId": "550e8400-e29b-41d4-a716-446655440000", "ok": True},
            }
            with CassetteVCR("baseline", cassette_path=cassette_path, mode="record") as vcr:
                vcr.interact(
                    "http.fetch",
                    "example.test",
                    req,
                    lambda: {"response": {"status": 200, "body": {"reply": "hi"}}},
                )
            saved = json.loads(cassette_path.read_text(encoding="utf-8"))
            self.assertEqual(
                saved["interactions"][0]["fingerprint"],
                compute_fingerprint("http.fetch", "example.test", req),
            )

    def test_uuid_iso8601_unix_replay_and_drift_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cassette_path = Path(tmp) / "multi.evalvcr.json"
            normalizers = [
                uuid_normalizer(paths=["body.requestId"]),
                iso8601_normalizer(paths=["body.sentAt"]),
                unix_timestamp_normalizer(paths=["body.tsMs"], unit="milliseconds"),
            ]
            with CassetteVCR(
                "multi",
                cassette_path=cassette_path,
                mode="record",
                request_normalizers=normalizers,
            ) as vcr:
                vcr.interact(
                    "http.fetch",
                    "example.test",
                    {
                        "method": "POST",
                        "target": "https://api.example.test/v1/chat",
                        "body": {
                            "requestId": "11111111-2222-4333-8444-555555555555",
                            "sentAt": "2026-12-14T10:15:30.123Z",
                            "tsMs": 1797243330123,
                            "prompt": "hello",
                        },
                    },
                    lambda: {"response": {"status": 200, "body": {"ok": True}}},
                )

            saved = json.loads(cassette_path.read_text(encoding="utf-8"))
            self.assertEqual(
                saved["interactions"][0]["request"]["body"],
                {
                    "requestId": "<uuid>",
                    "sentAt": "<iso8601>",
                    "tsMs": "<unix-ms>",
                    "prompt": "hello",
                },
            )
            rescrubbed = scrub_cassette(saved)
            self.assertEqual(
                rescrubbed["interactions"][0]["fingerprint"],
                saved["interactions"][0]["fingerprint"],
            )

            with CassetteVCR(
                "multi",
                cassette_path=cassette_path,
                mode="strict",
                request_normalizers=normalizers,
            ) as vcr:
                hit = vcr.interact(
                    "http.fetch",
                    "example.test",
                    {
                        "method": "POST",
                        "target": "https://api.example.test/v1/chat",
                        "body": {
                            "requestId": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                            "sentAt": "2026-12-14T18:59:59+07:00",
                            "tsMs": 1797274799000,
                            "prompt": "hello",
                        },
                    },
                    lambda: (_ for _ in ()).throw(AssertionError("no live call")),
                )
                self.assertEqual(hit["response"]["body"], {"ok": True})

            bad_bodies = [
                {"requestId": "not-a-uuid", "sentAt": "2026-12-14T10:15:30Z", "tsMs": 1797243330123, "prompt": "hello"},
                {"requestId": "", "sentAt": "2026-12-14T10:15:30Z", "tsMs": 1797243330123, "prompt": "hello"},
                {"requestId": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", "sentAt": "2026-02-30T00:00:00Z", "tsMs": 1797243330123, "prompt": "hello"},
                {"requestId": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", "sentAt": "2026-99-99T99:99:99Z", "tsMs": 1797243330123, "prompt": "hello"},
                {"requestId": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", "sentAt": "2026-12-14T10:15:30Z", "tsMs": True, "prompt": "hello"},
                {"requestId": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", "sentAt": "2026-12-14T10:15:30Z", "tsMs": 0, "prompt": "hello"},
                {"requestId": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", "sentAt": "2026-12-14T10:15:30Z", "tsMs": 123, "prompt": "hello"},
            ]
            for bad_body in bad_bodies:
                with self.assertRaises(CassetteDriftError):
                    with CassetteVCR(
                        "multi",
                        cassette_path=cassette_path,
                        mode="strict",
                        request_normalizers=normalizers,
                    ) as vcr:
                        vcr.interact(
                            "http.fetch",
                            "example.test",
                            {
                                "method": "POST",
                                "target": "https://api.example.test/v1/chat",
                                "body": bad_body,
                            },
                            lambda: {"response": {"status": 200}},
                        )

    def test_preexisting_unnormalized_cassette_and_runner(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cassette_path = Path(tmp) / "legacy.evalvcr.json"
            with CassetteVCR("legacy", cassette_path=cassette_path, mode="record") as vcr:
                vcr.interact(
                    "http.fetch",
                    "example.test",
                    {
                        "method": "POST",
                        "target": "https://api.example.test/runs/11111111-2222-4333-8444-555555555555/events",
                        "body": {"messages": [{"id": "nonce_0001", "ts": 1797243330}]},
                    },
                    lambda: {"response": {"status": 200, "body": {"saved": True}}},
                )

            normalizers = [
                uuid_normalizer(paths=["target"], inline=True),
                pattern_normalizer(r"nonce_[0-9]+", "<nonce>", paths=["body.messages[*].id"]),
                unix_timestamp_normalizer(paths=["body.messages[*].ts"], unit="seconds"),
            ]
            for mode in ("strict", "replay"):
                with CassetteVCR(
                    "legacy",
                    cassette_path=cassette_path,
                    mode=mode,
                    request_normalizers=normalizers,
                ) as vcr:
                    res = vcr.interact(
                        "http.fetch",
                        "example.test",
                        {
                            "method": "POST",
                            "target": "https://api.example.test/runs/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee/events",
                            "body": {"messages": [{"id": "nonce_9999", "ts": 1797249999}]},
                        },
                        lambda: (_ for _ in ()).throw(AssertionError("live call forbidden")),
                    )
                    self.assertEqual(res["response"]["body"], {"saved": True})

            # field_normalizer re-scrubs any secret-like output
            sec_path = Path(tmp) / "sec.evalvcr.json"
            secret_tok = "sk-proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2"
            with CassetteVCR(
                "sec",
                cassette_path=sec_path,
                mode="record",
                request_normalizers=[field_normalizer(["body.note"], lambda _v, _c: secret_tok)],
            ) as vcr:
                vcr.interact(
                    "http.fetch",
                    "example.test",
                    {"method": "POST", "target": "https://api.example.test/x", "body": {"note": "ok"}},
                    lambda: {"response": {"status": 200}},
                )
            raw_sec = sec_path.read_text(encoding="utf-8")
            self.assertNotIn(secret_tok, raw_sec)
            self.assertIn("[REDACTED:SECRET]", raw_sec)

            # define_eval + run_evals integration
            c_dir = Path(tmp) / "cassettes"
            trace_id = ["11111111-1111-4111-8111-111111111111"]

            def task(inp: dict[str, str], ctx) -> str:
                res = ctx.vcr.interact(
                    "http.fetch",
                    "example.test",
                    {
                        "method": "POST",
                        "target": "https://api.example.test/turn",
                        "body": {"prompt": inp["prompt"], "traceId": trace_id[0]},
                    },
                    lambda: {"response": {"status": 200, "body": {"text": "pong"}}},
                )
                return res["response"]["body"]["text"]

            define_eval(
                "py-norm",
                cassette_dir=str(c_dir),
                request_normalizers=[uuid_normalizer(paths=["body.traceId"])],
                data=[{"name": "turn", "input": {"prompt": "ping"}, "expected": "pong"}],
                task=task,
            )
            rec = run_evals(mode="record")
            self.assertEqual(rec["status"], "passed")
            trace_id[0] = "22222222-2222-4222-8222-222222222222"
            rep = run_evals(mode="strict")
            self.assertEqual(rep["status"], "passed")

    def test_linear_bracket_path_and_alternation_parity(self) -> None:
        self.assertFalse(matches_normalizer_path("[" * 5000, ["body.id"]))
        norm = pattern_normalizer(r"a|ab", "<tok>", paths=["body.token"])
        out = norm(
            {"target": "https://api.example.test", "body": {"token": "ab"}},
            {"kind": "http.fetch", "provider": "example.test"},
        )
        self.assertEqual(out["body"]["token"], "<tok>")

    def test_volatile_fields_preset_shapes_and_overrides(self) -> None:
        preset = volatile_fields_preset(extra_keys=["trace_id"])
        req_a = {
            "method": "POST",
            "target": "https://api.example.test/v1/chat",
            "body": {
                "id": "chatcmpl-1",
                "created": 1735689600,
                "request_id": "11111111-2222-4333-8444-555555555555",
                "timestamp": "2026-12-17T10:15:30Z",
                "meta": {
                    "id": 7,
                    "timestamp": 1735689600123,
                    "trace_id": "trace-1",
                },
                "prompt": "unchanged",
            },
        }
        req_b = {
            "method": "POST",
            "target": "https://api.example.test/v1/chat",
            "body": {
                "id": "chatcmpl-2",
                "created": 1735689999,
                "request_id": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                "timestamp": "2026-12-17T11:00:00Z",
                "meta": {
                    "id": 99,
                    "timestamp": 1735689999999,
                    "trace_id": "trace-2",
                },
                "prompt": "unchanged",
            },
        }
        norm_a = preset(req_a, {"kind": "http.fetch", "provider": "example.test"})
        norm_b = preset(req_b, {"kind": "http.fetch", "provider": "example.test"})
        self.assertEqual(
            norm_a["body"],
            {
                "id": "<string>",
                "created": "<unix-s>",
                "request_id": "<uuid>",
                "timestamp": "<iso8601>",
                "meta": {
                    "id": "<int>",
                    "timestamp": "<unix-ms>",
                    "trace_id": "<string>",
                },
                "prompt": "unchanged",
            },
        )
        self.assertEqual(norm_a, norm_b)
        self.assertNotEqual(
            compute_fingerprint("http.fetch", "example.test", req_a),
            compute_fingerprint("http.fetch", "example.test", req_b),
        )
        self.assertEqual(
            compute_fingerprint("http.fetch", "example.test", norm_a),
            compute_fingerprint("http.fetch", "example.test", norm_b),
        )

        # Custom keys replace defaults cleanly.
        only_nonce = volatile_fields_preset(keys=["nonce"])
        out = only_nonce(
            {"target": "https://api.example.test", "body": {"id": "keep", "nonce": "n1"}},
            {"kind": "http.fetch", "provider": "example.test"},
        )
        self.assertEqual(out["body"], {"id": "keep", "nonce": "<string>"})


if __name__ == "__main__":
    unittest.main()
