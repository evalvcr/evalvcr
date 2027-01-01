# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/tests/test_vcr_semantic_integrity.py
# language: Python >= 3.10 | unittest suite for EV-05, EV-06, EV-07 (VCR-A01..A07)

from __future__ import annotations

import json
import sys
import tempfile
import unittest
import warnings
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from evalvcr import (  # noqa: E402
    build_fingerprint_envelope_from_scrubbed as pkg_build_fingerprint_envelope_from_scrubbed,
    compute_fingerprint_from_scrubbed as pkg_compute_fingerprint_from_scrubbed,
    normalize_semantic_header_allowlist as pkg_normalize_semantic_header_allowlist,
)
from evalvcr.cassette import (  # noqa: E402
    CassetteDriftError,
    CassetteScrubCollisionError,
    CassetteVCR,
    InvalidCassetteError,
    build_fingerprint_envelope,
    build_fingerprint_envelope_from_scrubbed,
    compute_cassette_integrity_digest,
    compute_fingerprint,
    compute_fingerprint_from_scrubbed,
    normalize_semantic_header_allowlist,
    validate_cassette_v1,
    with_vcr,
)
from evalvcr.diff import diff_cassettes  # noqa: E402
from evalvcr.scrub import REDACTED_PII, scrub_cassette_detailed  # noqa: E402
from evalvcr.verify import verify_artifact_file  # noqa: E402


class TestVcrSemanticIdentityAndIntegrity(unittest.TestCase):
    # VCR-A01 / EV-05: Strict profile defaults and scrub collision policy
    def test_vcr_a01_strict_profile_errors_on_scrub_collision_and_standard_warns(self) -> None:
        alice_email = "alice" + "@example.com"
        bob_email = "bob" + "@example.com"

        with tempfile.TemporaryDirectory() as tmp:
            strict_path = Path(tmp) / "strict-collision.evalvcr.json"
            vcr_strict = CassetteVCR(
                "strict-collision",
                cassette_path=strict_path,
                mode="record",
                profile="strict",
            )
            self.assertEqual(vcr_strict.get_profile(), "strict")
            self.assertEqual(vcr_strict.on_scrub_collision, "error")
            self.assertEqual(vcr_strict.verify_integrity, "strict")

            vcr_strict.interact(
                "http.fetch",
                "crm",
                {
                    "method": "POST",
                    "target": "https://api.example.test/lookup",
                    "body": {"email": alice_email},
                },
                lambda: {"response": {"status": 200, "body": {"tier": "pro"}}},
            )
            # Identical pre-scrub retry must still succeed in strict profile.
            vcr_strict.interact(
                "http.fetch",
                "crm",
                {
                    "method": "POST",
                    "target": "https://api.example.test/lookup",
                    "body": {"email": alice_email},
                },
                lambda: {"response": {"status": 200, "body": {"tier": "pro"}}},
            )
            with self.assertRaises(CassetteScrubCollisionError) as ctx:
                vcr_strict.interact(
                    "http.fetch",
                    "crm",
                    {
                        "method": "POST",
                        "target": "https://api.example.test/lookup",
                        "body": {"email": bob_email},
                    },
                    lambda: {"response": {"status": 200, "body": {"tier": "free"}}},
                )
            self.assertNotIn(alice_email, str(ctx.exception))
            self.assertNotIn(bob_email, str(ctx.exception))

            # Standard profile preserves warn default and if-present integrity verification.
            std_path = Path(tmp) / "std-collision.evalvcr.json"
            vcr_std = CassetteVCR(
                "std-collision",
                cassette_path=std_path,
                mode="record",
            )
            self.assertEqual(vcr_std.get_profile(), "standard")
            self.assertEqual(vcr_std.on_scrub_collision, "warn")
            self.assertEqual(vcr_std.verify_integrity, "if-present")
            vcr_std.interact(
                "http.fetch",
                "crm",
                {
                    "method": "POST",
                    "target": "https://api.example.test/lookup",
                    "body": {"email": alice_email},
                },
                lambda: {"response": {"status": 200, "body": {"tier": "pro"}}},
            )
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                vcr_std.interact(
                    "http.fetch",
                    "crm",
                    {
                        "method": "POST",
                        "target": "https://api.example.test/lookup",
                        "body": {"email": bob_email},
                    },
                    lambda: {"response": {"status": 200, "body": {"tier": "free"}}},
                )
            self.assertEqual(len(caught), 1)
            self.assertEqual(len(vcr_std.get_scrub_collisions()), 1)

            # Explicit caller override beats profile default.
            override_path = Path(tmp) / "strict-override.evalvcr.json"
            vcr_override = CassetteVCR(
                "strict-override",
                cassette_path=override_path,
                mode="record",
                profile="strict",
                on_scrub_collision="warn",
            )
            self.assertEqual(vcr_override.on_scrub_collision, "warn")
            vcr_override.interact(
                "http.fetch",
                "crm",
                {"method": "POST", "target": "https://api.example.test/lookup", "body": {"email": alice_email}},
                lambda: {"response": {"status": 200}},
            )
            with warnings.catch_warnings(record=True) as caught_override:
                warnings.simplefilter("always")
                vcr_override.interact(
                    "http.fetch",
                    "crm",
                    {"method": "POST", "target": "https://api.example.test/lookup", "body": {"email": bob_email}},
                    lambda: {"response": {"status": 200}},
                )
            self.assertEqual(len(caught_override), 1)

        with self.assertRaises(ValueError):
            CassetteVCR("bad-profile", profile="enterprise")
        with self.assertRaises(ValueError):
            CassetteVCR("bad-verify", verify_integrity="always")

    # VCR-A02 / EV-06: Normalization & Guardrail #2 rejection of sensitive headers
    def test_vcr_a02_semantic_header_allowlist_normalizes_and_rejects_sensitive_headers(self) -> None:
        self.assertEqual(normalize_semantic_header_allowlist(None), [])
        self.assertEqual(normalize_semantic_header_allowlist([]), [])
        self.assertEqual(
            normalize_semantic_header_allowlist(
                ["  X-Tenant-Mode ", "Accept-Language", "accept-language", "", "   "]
            ),
            ["accept-language", "x-tenant-mode"],
        )

        with self.assertRaises(ValueError):
            normalize_semantic_header_allowlist("accept-language")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            normalize_semantic_header_allowlist([123])  # type: ignore[list-item]

        sensitive_cases = [
            "authorization",
            "Authorization",
            "  Cookie  ",
            "set-cookie",
            "Set-Cookie",
            "x-api-key",
            "X-API-Key",
            "proxy-authorization",
            "x-auth-token",
            "x-session-token",
            "access-token",
            "client-secret",
        ]
        for header in sensitive_cases:
            with self.subTest(header=header):
                with self.assertRaises(ValueError):
                    normalize_semantic_header_allowlist([header])
                with self.assertRaises(ValueError):
                    compute_fingerprint(
                        "http.fetch",
                        "api",
                        {"target": "https://api.example.test/v1"},
                        semantic_header_allowlist=[header],
                    )
                with self.assertRaises(ValueError):
                    CassetteVCR(
                        "reject-sensitive",
                        mode="record",
                        semantic_header_allowlist=[header],
                    )

    # VCR-A03 / EV-06: Fingerprint differentiation, unallowlisted exclusion, and backward compat
    def test_vcr_a03_semantic_header_fingerprinting_and_backward_compat(self) -> None:
        allowlist = ["Accept-Language", "X-Tenant-Mode"]
        req_en = {
            "method": "POST",
            "target": "https://api.example.test/v1/chat",
            "headers": {
                "Accept-Language": "en-US",
                "X-Tenant-Mode": "pro",
                "X-Request-Id": "req-111",
            },
            "body": {"prompt": "hello"},
        }
        req_en_diff_req_id = {
            "method": "POST",
            "target": "https://api.example.test/v1/chat",
            "headers": {
                "accept-language": "en-US",
                "x-tenant-mode": "pro",
                "X-Request-Id": "req-222",
            },
            "body": {"prompt": "hello"},
        }
        req_vi = {
            "method": "POST",
            "target": "https://api.example.test/v1/chat",
            "headers": {
                "Accept-Language": "vi-VN",
                "X-Tenant-Mode": "pro",
                "X-Request-Id": "req-111",
            },
            "body": {"prompt": "hello"},
        }
        req_unmatched_headers = {
            "method": "POST",
            "target": "https://api.example.test/v1/chat",
            "headers": {"X-Request-Id": "req-999"},
            "body": {"prompt": "hello"},
        }

        # Without allowlist, headers are excluded (100% backward compatible).
        env_default = build_fingerprint_envelope("http.fetch", "api", req_en)
        self.assertNotIn("headers", env_default)
        self.assertEqual(
            compute_fingerprint("http.fetch", "api", req_en),
            compute_fingerprint("http.fetch", "api", req_vi),
        )

        # With allowlist, when no allowlisted header is present, headers key is omitted.
        env_unmatched = build_fingerprint_envelope(
            "http.fetch", "api", req_unmatched_headers, semantic_header_allowlist=allowlist
        )
        self.assertNotIn("headers", env_unmatched)
        self.assertEqual(
            compute_fingerprint("http.fetch", "api", req_unmatched_headers),
            compute_fingerprint(
                "http.fetch", "api", req_unmatched_headers, semantic_header_allowlist=allowlist
            ),
        )

        # With allowlist, en-US vs vi-VN differ, while case and X-Request-Id do not.
        env_en = build_fingerprint_envelope(
            "http.fetch", "api", req_en, semantic_header_allowlist=allowlist
        )
        self.assertEqual(
            env_en["headers"],
            {"accept-language": "en-US", "x-tenant-mode": "pro"},
        )
        fp_en = compute_fingerprint(
            "http.fetch", "api", req_en, semantic_header_allowlist=allowlist
        )
        fp_en_case = compute_fingerprint(
            "http.fetch", "api", req_en_diff_req_id, semantic_header_allowlist=allowlist
        )
        fp_vi = compute_fingerprint(
            "http.fetch", "api", req_vi, semantic_header_allowlist=allowlist
        )
        self.assertEqual(fp_en, fp_en_case)
        self.assertNotEqual(fp_en, fp_vi)

        # Scrubbed helper parity
        self.assertEqual(
            build_fingerprint_envelope_from_scrubbed(
                "http.fetch", "api", req_en, semantic_header_allowlist=allowlist
            ),
            env_en,
        )
        self.assertEqual(
            compute_fingerprint_from_scrubbed(
                "http.fetch", "api", req_en, semantic_header_allowlist=allowlist
            ),
            fp_en,
        )

        # PII inside an allowlisted header is scrubbed before hashing.
        pii_email = "tenant" + "@example.com"
        env_pii = build_fingerprint_envelope(
            "http.fetch",
            "api",
            {
                "method": "POST",
                "target": "https://api.example.test/v1/chat",
                "headers": {"X-Tenant-Mode": pii_email},
            },
            semantic_header_allowlist=["x-tenant-mode"],
        )
        self.assertEqual(env_pii["headers"], {"x-tenant-mode": REDACTED_PII})

    # VCR-A04 / EV-06: End-to-end persistence, replay, strict drift, and verify pass
    def test_vcr_a04_persists_matching_allowlist_and_passes_verify_and_replay(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cpath = Path(tmp) / "locale.evalvcr.json"
            with CassetteVCR(
                "locale",
                cassette_path=cpath,
                mode="record",
                profile="strict",
                semantic_header_allowlist=["X-Tenant-Mode", "Accept-Language"],
            ) as rec:
                rec.interact(
                    "http.fetch",
                    "i18n",
                    {
                        "method": "POST",
                        "target": "https://api.example.test/greet",
                        "headers": {"Accept-Language": "en-US", "X-Request-Id": "r1"},
                        "body": {"k": "hello"},
                    },
                    lambda: {"response": {"status": 200, "body": {"text": "Hello"}}},
                )
                rec.interact(
                    "http.fetch",
                    "i18n",
                    {
                        "method": "POST",
                        "target": "https://api.example.test/greet",
                        "headers": {"Accept-Language": "vi-VN", "X-Request-Id": "r2"},
                        "body": {"k": "hello"},
                    },
                    lambda: {"response": {"status": 200, "body": {"text": "Xin chao"}}},
                )

            saved = json.loads(cpath.read_text(encoding="utf-8"))
            self.assertEqual(
                saved["matching"],
                {"semanticHeaderAllowlist": ["accept-language", "x-tenant-mode"]},
            )
            self.assertEqual(saved["integrity"]["algorithm"], "sha256")
            self.assertEqual(
                saved["integrity"]["digest"],
                compute_cassette_integrity_digest(saved),
            )
            self.assertTrue(validate_cassette_v1(saved).valid)

            # verify_artifact_file must pass cleanly with matching.semanticHeaderAllowlist!
            v_res = verify_artifact_file(cpath, tmp)
            self.assertTrue(v_res["ok"], v_res["issues"])
            self.assertEqual(v_res["issues"], [])

            # Replay adopts persisted matching.semanticHeaderAllowlist automatically.
            with CassetteVCR("locale", cassette_path=cpath, mode="replay", profile="strict") as rep:
                vi_resp = rep.interact(
                    "http.fetch",
                    "i18n",
                    {
                        "method": "POST",
                        "target": "https://api.example.test/greet",
                        "headers": {"accept-language": "vi-VN", "X-Request-Id": "r999"},
                        "body": {"k": "hello"},
                    },
                    lambda: self.fail("must not execute live in replay"),
                )
                en_resp = rep.interact(
                    "http.fetch",
                    "i18n",
                    {
                        "method": "POST",
                        "target": "https://api.example.test/greet",
                        "headers": {"Accept-Language": "en-US", "X-Request-Id": "r888"},
                        "body": {"k": "hello"},
                    },
                    lambda: self.fail("must not execute live in replay"),
                )
                self.assertEqual(vi_resp["response"]["body"]["text"], "Xin chao")
                self.assertEqual(en_resp["response"]["body"]["text"], "Hello")

            # Strict replay drift reports headers.accept-language diff.
            with self.assertRaises(CassetteDriftError) as drift_ctx:
                with CassetteVCR("locale", cassette_path=cpath, mode="strict", profile="strict") as rep:
                    rep.interact(
                        "http.fetch",
                        "i18n",
                        {
                            "method": "POST",
                            "target": "https://api.example.test/greet",
                            "headers": {"Accept-Language": "fr-FR"},
                            "body": {"k": "hello"},
                        },
                        lambda: self.fail("must not execute live in strict"),
                    )
            diff_paths = [d["path"] for d in drift_ctx.exception.diffs]
            self.assertIn("headers.accept-language", diff_paths)

            # Invalid matching shapes fail schema validation.
            bad_matching_obj = dict(saved, matching="not-an-object")
            self.assertFalse(validate_cassette_v1(bad_matching_obj).valid)
            bad_matching_list = dict(saved, matching={"semanticHeaderAllowlist": [123]})
            self.assertFalse(validate_cassette_v1(bad_matching_list).valid)
            bad_matching_blank = dict(saved, matching={"semanticHeaderAllowlist": ["   "]})
            self.assertFalse(validate_cassette_v1(bad_matching_blank).valid)

            # Tampered sensitive header in matching.semanticHeaderAllowlist is rejected on load & verify.
            tampered_matching = dict(
                saved,
                matching={"semanticHeaderAllowlist": ["authorization"]},
            )
            tampered_path = Path(tmp) / "tampered-matching.evalvcr.json"
            tampered_path.write_text(json.dumps(tampered_matching), encoding="utf-8")
            with self.assertRaises(InvalidCassetteError):
                CassetteVCR("tampered", cassette_path=tampered_path, mode="replay")
            v_tampered = verify_artifact_file(tampered_path, tmp)
            self.assertFalse(v_tampered["ok"])

    # VCR-A05 / EV-07: Auto-written integrity.digest and response tamper rejection
    def test_vcr_a05_auto_integrity_and_tamper_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cpath = Path(tmp) / "integrity.evalvcr.json"
            with CassetteVCR("integrity", cassette_path=cpath, mode="record") as vcr:
                vcr.interact(
                    "llm.chat",
                    "openai",
                    {
                        "method": "POST",
                        "target": "https://api.openai.com/v1/chat/completions",
                        "body": {"messages": [{"role": "user", "content": "hi"}]},
                        "sdk": {"adapter": "openai", "model": "gpt-4o-mini"},
                    },
                    lambda: {
                        "response": {
                            "status": 200,
                            "body": {"verdict": "deny"},
                            "sdk": {"text": "Denied"},
                        }
                    },
                )

            saved = json.loads(cpath.read_text(encoding="utf-8"))
            self.assertIn("integrity", saved)
            self.assertEqual(saved["integrity"]["algorithm"], "sha256")
            self.assertEqual(
                saved["integrity"]["digest"],
                compute_cassette_integrity_digest(saved),
            )

            # Tamper response.body -> fails in BOTH standard (if-present) and strict.
            tampered_body = json.loads(json.dumps(saved))
            tampered_body["interactions"][0]["response"]["body"]["verdict"] = "allow"
            body_path = Path(tmp) / "tampered-body.evalvcr.json"
            body_path.write_text(json.dumps(tampered_body), encoding="utf-8")

            with self.assertRaises(InvalidCassetteError):
                CassetteVCR("t-body", cassette_path=body_path, mode="replay")
            with self.assertRaises(InvalidCassetteError):
                CassetteVCR("t-body", cassette_path=body_path, mode="strict", profile="strict")

            # Tamper response.sdk.text -> fails in BOTH standard (if-present) and strict.
            tampered_sdk = json.loads(json.dumps(saved))
            tampered_sdk["interactions"][0]["response"]["sdk"]["text"] = "Approved"
            sdk_path = Path(tmp) / "tampered-sdk.evalvcr.json"
            sdk_path.write_text(json.dumps(tampered_sdk), encoding="utf-8")

            with self.assertRaises(InvalidCassetteError):
                CassetteVCR("t-sdk", cassette_path=sdk_path, mode="replay")
            with self.assertRaises(InvalidCassetteError):
                CassetteVCR("t-sdk", cassette_path=sdk_path, mode="strict", profile="strict")

            # Malformed integrity object -> fails in if-present and strict.
            bad_integrity = json.loads(json.dumps(saved))
            bad_integrity["integrity"] = {"algorithm": "md5", "digest": "not-a-hex"}
            bad_int_path = Path(tmp) / "bad-integrity.evalvcr.json"
            bad_int_path.write_text(json.dumps(bad_integrity), encoding="utf-8")
            with self.assertRaises(InvalidCassetteError):
                CassetteVCR("bad-int", cassette_path=bad_int_path, mode="replay")

            # verify_integrity="off" explicitly bypasses integrity checking.
            with CassetteVCR(
                "t-sdk-off",
                cassette_path=sdk_path,
                mode="replay",
                verify_integrity="off",
            ) as vcr_off:
                replayed = vcr_off.interact(
                    "llm.chat",
                    "openai",
                    {
                        "method": "POST",
                        "target": "https://api.openai.com/v1/chat/completions",
                        "body": {"messages": [{"role": "user", "content": "hi"}]},
                        "sdk": {"adapter": "openai", "model": "gpt-4o-mini"},
                    },
                    lambda: self.fail("must replay"),
                )
                self.assertEqual(replayed["response"]["sdk"]["text"], "Approved")

    # VCR-A06 / EV-07: Missing integrity behavior across modes
    def test_vcr_a06_missing_integrity_allowed_in_standard_and_rejected_in_strict(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cpath = Path(tmp) / "legacy.evalvcr.json"
            with CassetteVCR("legacy", cassette_path=cpath, mode="record") as vcr:
                vcr.interact(
                    "http.fetch",
                    "api",
                    {"method": "GET", "target": "https://api.example.test/status"},
                    lambda: {"response": {"status": 200, "body": {"ok": True}}},
                )
            legacy = json.loads(cpath.read_text(encoding="utf-8"))
            del legacy["integrity"]
            cpath.write_text(json.dumps(legacy), encoding="utf-8")

            # Standard profile (if-present) and explicit off allow missing integrity.
            for kwargs in (
                {"mode": "replay"},
                {"mode": "replay", "verify_integrity": "off"},
                {"mode": "replay", "profile": "strict", "verify_integrity": "if-present"},
            ):
                with CassetteVCR("legacy", cassette_path=cpath, **kwargs) as vcr:
                    resp = vcr.interact(
                        "http.fetch",
                        "api",
                        {"method": "GET", "target": "https://api.example.test/status"},
                        lambda: self.fail("must replay"),
                    )
                    self.assertTrue(resp["response"]["body"]["ok"])

            # Strict profile or explicit verify_integrity="strict" rejects missing integrity.
            with self.assertRaises(InvalidCassetteError) as ctx_strict:
                CassetteVCR("legacy", cassette_path=cpath, mode="replay", profile="strict")
            self.assertIn("integrity.digest", str(ctx_strict.exception))

            with self.assertRaises(InvalidCassetteError) as ctx_explicit:
                CassetteVCR("legacy", cassette_path=cpath, mode="replay", verify_integrity="strict")
            self.assertIn("integrity.digest", str(ctx_explicit.exception))

    # VCR-A07: with_vcr helper parity & strict collision on PII inside allowlisted header
    def test_vcr_a07_with_vcr_helper_and_allowlisted_header_pii_collision(self) -> None:
        alice_email = "alice" + "@example.com"
        bob_email = "bob" + "@example.com"

        with tempfile.TemporaryDirectory() as tmp:
            cpath = Path(tmp) / "with-vcr-strict.evalvcr.json"
            result = with_vcr(
                "with-vcr-strict",
                lambda vcr: vcr.interact(
                    "http.fetch",
                    "api",
                    {
                        "method": "GET",
                        "target": "https://api.example.test/items",
                        "headers": {"Accept-Language": "vi-VN"},
                    },
                    lambda: {"response": {"status": 200, "body": {"lang": "vi"}}},
                )["response"]["body"]["lang"],
                cassette_path=cpath,
                mode="record",
                profile="strict",
                semantic_header_allowlist=["Accept-Language"],
            )
            self.assertEqual(result, "vi")

            replayed = with_vcr(
                "with-vcr-strict",
                lambda vcr: vcr.interact(
                    "http.fetch",
                    "api",
                    {
                        "method": "GET",
                        "target": "https://api.example.test/items",
                        "headers": {"accept-language": "vi-VN"},
                    },
                    lambda: self.fail("must replay"),
                )["response"]["body"]["lang"],
                cassette_path=cpath,
                mode="strict",
                profile="strict",
                verify_integrity="strict",
            )
            self.assertEqual(replayed, "vi")

            # Distinct PII values in an allowlisted header collide post-scrub under strict profile.
            pii_path = Path(tmp) / "header-pii-collision.evalvcr.json"
            with self.assertRaises(CassetteScrubCollisionError):
                with CassetteVCR(
                    "header-pii-collision",
                    cassette_path=pii_path,
                    mode="record",
                    profile="strict",
                    semantic_header_allowlist=["x-tenant-mode"],
                ) as vcr:
                    vcr.interact(
                        "http.fetch",
                        "api",
                        {
                            "method": "GET",
                            "target": "https://api.example.test/me",
                            "headers": {"X-Tenant-Mode": alice_email},
                        },
                        lambda: {"response": {"status": 200}},
                    )
                    vcr.interact(
                        "http.fetch",
                        "api",
                        {
                            "method": "GET",
                            "target": "https://api.example.test/me",
                            "headers": {"X-Tenant-Mode": bob_email},
                        },
                        lambda: {"response": {"status": 200}},
                    )

    # Regression A1 & A2: scrub_cassette_detailed preserves semantic headers & refreshes integrity
    def test_scrub_cassette_preserves_semantic_headers_and_refreshes_integrity(self) -> None:
        self.assertIs(pkg_normalize_semantic_header_allowlist, normalize_semantic_header_allowlist)
        self.assertIs(
            pkg_build_fingerprint_envelope_from_scrubbed,
            build_fingerprint_envelope_from_scrubbed,
        )
        self.assertIs(pkg_compute_fingerprint_from_scrubbed, compute_fingerprint_from_scrubbed)

        alice_email = "alice" + "@example.com"
        with tempfile.TemporaryDirectory() as tmp:
            # A1: Clean cassette with semanticHeaderAllowlist stays invariant under scrub_cassette_detailed
            clean_path = Path(tmp) / "clean-sem.evalvcr.json"
            with CassetteVCR(
                "clean-sem",
                cassette_path=clean_path,
                mode="record",
                profile="strict",
                semantic_header_allowlist=["accept-language", "x-tenant-mode"],
            ) as vcr:
                vcr.interact(
                    "http.fetch",
                    "api",
                    {
                        "method": "POST",
                        "target": "https://api.example.test/greet",
                        "headers": {"Accept-Language": "vi-VN", "X-Tenant-Mode": "pro"},
                        "body": {"k": "hello"},
                    },
                    lambda: {"response": {"status": 200, "body": {"text": "Xin chao"}}},
                )
            clean_saved = json.loads(clean_path.read_text(encoding="utf-8"))
            clean_scrubbed, clean_delta = scrub_cassette_detailed(clean_saved)
            self.assertEqual(clean_delta, 0)
            self.assertEqual(
                clean_scrubbed["interactions"][0]["fingerprint"],
                clean_saved["interactions"][0]["fingerprint"],
            )
            self.assertEqual(clean_scrubbed["integrity"], clean_saved["integrity"])
            clean_path.write_text(json.dumps(clean_scrubbed), encoding="utf-8")
            self.assertTrue(verify_artifact_file(clean_path, tmp)["ok"])

            # A2: Dirty cassette with scrub=False + integrity + semanticHeaderAllowlist scrubs cleanly
            dirty_path = Path(tmp) / "dirty-sem.evalvcr.json"
            with CassetteVCR(
                "dirty-sem",
                cassette_path=dirty_path,
                mode="record",
                scrub=False,
                semantic_header_allowlist=["accept-language"],
            ) as vcr:
                vcr.interact(
                    "http.fetch",
                    "api",
                    {
                        "method": "POST",
                        "target": "https://api.example.test/profile",
                        "headers": {"Accept-Language": "vi-VN"},
                        "body": {"contact": alice_email},
                    },
                    lambda: {"response": {"status": 200, "body": {"echo": alice_email}}},
                )
            dirty_saved = json.loads(dirty_path.read_text(encoding="utf-8"))
            self.assertIn("integrity", dirty_saved)
            repaired, repaired_delta = scrub_cassette_detailed(dirty_saved)
            self.assertGreater(repaired_delta, 0)
            self.assertNotIn(alice_email, json.dumps(repaired))
            self.assertEqual(
                repaired["integrity"]["digest"],
                compute_cassette_integrity_digest(repaired),
            )
            self.assertNotEqual(
                repaired["integrity"]["digest"],
                dirty_saved["integrity"]["digest"],
            )
            dirty_path.write_text(json.dumps(repaired), encoding="utf-8")
            v_repaired = verify_artifact_file(dirty_path, tmp)
            self.assertTrue(v_repaired["ok"], v_repaired["issues"])

            # Strict reload + replay of the scrubbed cassette must succeed.
            with CassetteVCR(
                "dirty-sem",
                cassette_path=dirty_path,
                mode="strict",
                profile="strict",
            ) as rep:
                out = rep.interact(
                    "http.fetch",
                    "api",
                    {
                        "method": "POST",
                        "target": "https://api.example.test/profile",
                        "headers": {"Accept-Language": "vi-VN"},
                        "body": {"contact": alice_email},
                    },
                    lambda: self.fail("must replay"),
                )
                self.assertEqual(out["response"]["body"]["echo"], REDACTED_PII)

            # Legacy cassette without integrity must not gain an integrity field on scrub.
            legacy = json.loads(json.dumps(clean_saved))
            del legacy["integrity"]
            legacy_scrubbed, _ = scrub_cassette_detailed(legacy)
            self.assertNotIn("integrity", legacy_scrubbed)

    # Regression B: diff_cassettes honors matching.semanticHeaderAllowlist (TS parity)
    def test_diff_cassettes_honors_semantic_header_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            en_path = Path(tmp) / "en.evalvcr.json"
            vi_path = Path(tmp) / "vi.evalvcr.json"
            with CassetteVCR(
                "locale",
                cassette_path=en_path,
                mode="record",
                semantic_header_allowlist=["accept-language"],
            ) as vcr_en:
                vcr_en.interact(
                    "http.fetch",
                    "i18n",
                    {
                        "method": "POST",
                        "target": "https://api.example.test/greet",
                        "headers": {"Accept-Language": "en-US"},
                        "body": {"k": "hello"},
                    },
                    lambda: {"response": {"status": 200, "body": {"text": "Hello"}}},
                )
            with CassetteVCR(
                "locale",
                cassette_path=vi_path,
                mode="record",
                semantic_header_allowlist=["accept-language"],
            ) as vcr_vi:
                vcr_vi.interact(
                    "http.fetch",
                    "i18n",
                    {
                        "method": "POST",
                        "target": "https://api.example.test/greet",
                        "headers": {"Accept-Language": "vi-VN"},
                        "body": {"k": "hello"},
                    },
                    lambda: {"response": {"status": 200, "body": {"text": "Xin chao"}}},
                )
                vcr_vi.interact(
                    "http.fetch",
                    "i18n",
                    {
                        "method": "POST",
                        "target": "https://api.example.test/extra",
                        "headers": {"Accept-Language": "vi-VN"},
                    },
                    lambda: {"response": {"status": 200}},
                )

            base_cas = json.loads(en_path.read_text(encoding="utf-8"))
            act_cas = json.loads(vi_path.read_text(encoding="utf-8"))
            report = diff_cassettes(base_cas, act_cas, ignore_response=True)
            self.assertTrue(report["hasDrift"])
            self.assertEqual(
                report["entries"][0]["diffs"],
                [
                    {
                        "path": "headers.accept-language",
                        "expected": "en-US",
                        "actual": "vi-VN",
                    }
                ],
            )
            self.assertEqual(report["entries"][1]["status"], "extra")
            self.assertEqual(
                report["entries"][1]["diffs"][0]["actual"]["headers"],
                {"accept-language": "vi-VN"},
            )
            reverse = diff_cassettes(act_cas, base_cas, ignore_response=True)
            self.assertEqual(reverse["entries"][1]["status"], "missing")
            self.assertEqual(
                reverse["entries"][1]["diffs"][0]["expected"]["headers"],
                {"accept-language": "vi-VN"},
            )


if __name__ == "__main__":
    unittest.main()
