# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/tests/test_scrub_ev13.py
# language: Python >= 3.10 | unittest suite for EV-13 vi-VN preset, custom rules, Unicode email, dot cards, and inline creds

from __future__ import annotations

import re
import sys
import time
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from evalvcr import (  # noqa: E402
    REDACTED_PII,
    REDACTED_SECRET,
    ScrubRule,
    get_scrub_preset_rules,
    scrub_cassette,
    scrub_headers,
    scrub_text,
    scrub_text_detailed,
    scrub_value,
    scrub_value_detailed,
)


class TestScrubEv13(unittest.TestCase):
    def _assert_idempotent(self, text: str, **kwargs: object) -> str:
        once = scrub_text(text, **kwargs)
        twice = scrub_text(once, **kwargs)
        self.assertEqual(once, twice, msg=f"non-idempotent for {text!r}")
        return once

    def test_pwd_and_matkhau_sensitive_keys(self) -> None:
        raw = {
            "pwd": "fake-pwd-value",
            "PWD": "fake-upper-value",
            "mat_khau": "bi-mat-1",
            "mat-khau": "bi-mat-2",
            "matKhau": "bi-mat-3",
            "safe": "visible",
        }
        out = scrub_value(raw)
        self.assertEqual(
            out,
            {
                "pwd": REDACTED_SECRET,
                "PWD": REDACTED_SECRET,
                "mat_khau": REDACTED_SECRET,
                "mat-khau": REDACTED_SECRET,
                "matKhau": REDACTED_SECRET,
                "safe": "visible",
            },
        )
        self.assertEqual(scrub_value(out), out)
        # Original unmutated
        self.assertEqual(raw["pwd"], "fake-pwd-value")

    def test_dot_separated_cards_and_negative_cases(self) -> None:
        self.assertEqual(self._assert_idempotent("4111.1111.1111.1111"), REDACTED_PII)
        self.assertEqual(self._assert_idempotent("3782.822463.10005"), REDACTED_PII)
        self.assertEqual(self._assert_idempotent("Card: 4111.1111.1111.1111."), f"Card: {REDACTED_PII}.")
        self.assertEqual(self._assert_idempotent("4111-1111.1111 1111"), REDACTED_PII)
        # Negative tests: IPv4, semver, non-IIN 16 digits
        for benign in ("192.168.1.1", "127.0.0.1", "1.2.3", "2026.01.02", "2026.1234.5678.9012"):
            self.assertEqual(self._assert_idempotent(benign), benign)

    def test_unicode_email_local_parts_rfc6531(self) -> None:
        samples = [
            "nguyễn.văn.a@example.invalid",
            "josé@example.invalid",
            "müller+tag@example.invalid",
            "e\u0301@example.invalid",
            "пользователь@example.invalid",
        ]
        for addr in samples:
            with self.subTest(addr=addr):
                self.assertEqual(self._assert_idempotent(addr), REDACTED_PII)
                self.assertEqual(self._assert_idempotent(f"email={addr}"), f"email={REDACTED_PII}")
        self.assertEqual(self._assert_idempotent("“nguyễn@example.invalid”"), f"“{REDACTED_PII}”")
        self.assertEqual(self._assert_idempotent("icon@2x.png"), "icon@2x.png")
        self.assertEqual(self._assert_idempotent(".bad@example.invalid"), ".bad@example.invalid")

    def test_inline_free_text_credentials_and_prose_negatives(self) -> None:
        positives = [
            ("Cookie: sid=abc123; theme=dark", f"Cookie: {REDACTED_SECRET}"),
            ("Set-Cookie: sid=xyz; HttpOnly; Path=/", f"Set-Cookie: {REDACTED_SECRET}"),
            ("api_key: demo_secret_val", f"api_key: {REDACTED_SECRET}"),
            ("x-api-key: tok_123456", f"x-api-key: {REDACTED_SECRET}"),
            ("api-key=tok_123456", f"api-key={REDACTED_SECRET}"),
            ('password="s3cr3t!"', f'password="{REDACTED_SECRET}"'),
            ("passwd: hunter2", f"passwd: {REDACTED_SECRET}"),
            ("pwd: abc123", f"pwd: {REDACTED_SECRET}"),
            ("mat_khau: bi_mat_123", f"mat_khau: {REDACTED_SECRET}"),
            ("mat-khau=bi_mat_456", f"mat-khau={REDACTED_SECRET}"),
            ("matkhau: bi_mat_789", f"matkhau: {REDACTED_SECRET}"),
        ]
        for raw, expected in positives:
            with self.subTest(raw=raw):
                res = scrub_text_detailed(raw)
                self.assertEqual(res.text, expected)
                expected_rules = ("inline-credential", "url-query-secret") if "=" in raw and "Cookie" not in raw else ("inline-credential",)
                self.assertTrue(
                    any(r in res.rules_applied for r in expected_rules),
                    msg=f"expected one of {expected_rules} in {res.rules_applied} for {raw!r}",
                )
                self.assertEqual(scrub_text(res.text), res.text)
                self.assertEqual(scrub_text_detailed(res.text).redacted_count, 0)

        negatives = [
            "password: required",
            "pwd: is required",
            "api_key: ${MY_KEY}",
            "password: process.env.PW",
            "password: os.environ.PW",
            "password: example",
            "password: placeholder",
            "Cookie: header stores session IDs",
            f"Cookie: {REDACTED_SECRET}",
            f"password: {REDACTED_SECRET}",
        ]
        for benign in negatives:
            with self.subTest(benign=benign):
                self.assertEqual(self._assert_idempotent(benign), benign)

    def test_vi_vn_preset_opt_in_and_validation(self) -> None:
        self.assertEqual(len(get_scrub_preset_rules("vi-VN")), 3)
        with self.assertRaises(ValueError):
            scrub_text("", presets=["unknown-preset"])

        phones = [
            "0901234567",
            "090 123 4567",
            "090-123-4567",
            "090.123.4567",
            "+84901234567",
            "+84 90 123 4567",
            "+84-90-123-4567",
            "84 90 123 4567",
            "84-901234567",
        ]
        cccds = ["001099012345", "079200012345", "096123456789"]
        for sample in [*phones, *cccds]:
            with self.subTest(sample=sample):
                # Off by default
                self.assertEqual(scrub_text(sample), sample)
                # Opt-in with vi-VN
                self.assertEqual(self._assert_idempotent(sample, presets=["vi-VN"]), REDACTED_PII)

        # Invalid CCCD prefixes stay untouched
        for benign in ("000123456789", "097123456789", "123456789012"):
            self.assertEqual(self._assert_idempotent(benign, presets=["vi-VN"]), benign)

        det = scrub_text_detailed("sdt 0901234567 cccd 079200012345", presets=["vi-VN"])
        self.assertIn("vi-vn-phone", det.rules_applied)
        self.assertIn("vi-vn-cccd", det.rules_applied)

    def test_custom_rules_zero_length_guard_and_threading(self) -> None:
        rules = [
            ScrubRule(id="zero-len-start", pattern=re.compile(r"^"), replacement="X"),
            ScrubRule(id="zero-len-look", pattern=re.compile(r"(?=INT)"), replacement="Y"),
            ScrubRule(id="internal-id", pattern=re.compile(r"INT-[0-9]{4}")),
            ScrubRule(id="ticket", pattern=r"TKT-[0-9]{3}", replacement="[REDACTED:TICKET]"),
        ]
        self.assertEqual(
            self._assert_idempotent("ref INT-1234 and TKT-999", custom_rules=rules),
            f"ref {REDACTED_SECRET} and [REDACTED:TICKET]",
        )
        # Broad rule stays idempotent and terminates
        broad = [ScrubRule(id="all", pattern=re.compile(r".+"))]
        self.assertEqual(self._assert_idempotent("secret text", custom_rules=broad), REDACTED_SECRET)

        # Threaded through headers, value, and cassette
        hdr = scrub_headers({"x-note": "INT-4321"}, custom_rules=rules)
        self.assertEqual(hdr, {"x-note": REDACTED_SECRET})

        val_res = scrub_value_detailed({"msg": "0901234567 INT-2222"}, presets=["vi-VN"], custom_rules=rules)
        self.assertEqual(val_res.value, {"msg": f"{REDACTED_PII} {REDACTED_SECRET}"})
        self.assertIn("vi-vn-phone", val_res.rules_applied)
        self.assertIn("internal-id", val_res.rules_applied)

        cassette = {
            "schemaVersion": "evalvcr.cassette.v1",
            "id": "cas-ev13",
            "name": "0901234567",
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
                    "durationMs": 1,
                    "request": {"target": "https://example.test", "body": {"note": "INT-5555"}},
                    "response": {"status": 200, "body": {"phone": "0901234567"}},
                }
            ],
        }
        scrubbed_cas = scrub_cassette(cassette, presets=["vi-VN"], custom_rules=rules)
        self.assertEqual(scrubbed_cas["name"], REDACTED_PII)
        self.assertEqual(scrubbed_cas["interactions"][0]["request"]["body"]["note"], REDACTED_SECRET)
        self.assertEqual(scrubbed_cas["interactions"][0]["response"]["body"]["phone"], REDACTED_PII)

    def test_linear_time_on_large_inputs(self) -> None:
        big = ("Cookie: " + "a" * 1000 + "\n") + ("api_key: " + "b" * 1000 + "\n") * 40 + ("nguyễn" * 5000)
        start = time.perf_counter()
        out = scrub_text(big, presets=["vi-VN"])
        elapsed = time.perf_counter() - start
        self.assertLess(elapsed, 2.0, msg=f"unexpectedly slow scrub: {elapsed:.3f}s")
        self.assertEqual(scrub_text(out, presets=["vi-VN"]), out)


if __name__ == "__main__":
    unittest.main()
