# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/tests/test_fuzz_properties.py
# language: Python >= 3.10 | Hypothesis property tests for scrub.py and cassette.py

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

try:
    from hypothesis import given, settings, strategies as st
except ImportError:  # zero-dependency stdlib-only environments
    given = settings = st = None  # type: ignore[assignment]

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from evalvcr.cassette import (  # noqa: E402
    canonical_json,
    compute_fingerprint,
)
from evalvcr.scrub import (  # noqa: E402
    REDACTED_SECRET,
    scrub_text_detailed,
)


def _reject_json_constant(token: str) -> None:
    raise ValueError(f"non-finite JSON constant is not valid JSON: {token}")


if st is not None:
    # Deterministic settings for CI: fixed examples and no deadline flakiness.
    PROPERTY_SETTINGS = settings(
        max_examples=75, derandomize=True, deadline=None, database=None
    )

    ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    SAFE_TEXT = st.text(
        alphabet=st.characters(blacklist_categories=("Cs",)),
        max_size=200,
    )
    JSON_SCALARS = (
        st.none()
        | st.booleans()
        | st.integers()
        | SAFE_TEXT
        | st.floats(allow_nan=True, allow_infinity=True)
    )
    JSON_VALUES = st.recursive(
        JSON_SCALARS,
        lambda children: st.lists(children, max_size=4)
        | st.dictionaries(SAFE_TEXT, children, max_size=4),
        max_leaves=20,
    )

    class ScrubPropertyTests(unittest.TestCase):
        @PROPERTY_SETTINGS
        @given(text=SAFE_TEXT)
        def test_scrub_text_detailed_is_idempotent(self, text: str) -> None:
            first = scrub_text_detailed(text)
            second = scrub_text_detailed(first.text)
            self.assertEqual(second.text, first.text)
            self.assertGreaterEqual(first.redacted_count, 0)

        @PROPERTY_SETTINGS
        @given(
            suffix=st.text(alphabet=ALNUM, min_size=24, max_size=48),
            prefix=st.sampled_from(["sk-ant-", "sk-proj-", "ghp_", "github_pat_"]),
            lead=SAFE_TEXT,
        )
        def test_scrub_text_detailed_removes_injected_provider_tokens(
            self, suffix: str, prefix: str, lead: str
        ) -> None:
            token = f"{prefix}{suffix}"
            result = scrub_text_detailed(f"{lead} {token} {lead}")
            self.assertNotIn(token, result.text)
            self.assertIn(REDACTED_SECRET, result.text)

        @PROPERTY_SETTINGS
        @given(suffix=st.text(alphabet=ALNUM, min_size=24, max_size=48), lead=SAFE_TEXT)
        def test_scrub_text_detailed_removes_bearer_tokens(
            self, suffix: str, lead: str
        ) -> None:
            token = f"Bearer {suffix}"
            result = scrub_text_detailed(f"{lead} {token} {lead}")
            self.assertNotIn(token, result.text)
            self.assertIn(REDACTED_SECRET, result.text)

    class CanonicalJsonPropertyTests(unittest.TestCase):
        @PROPERTY_SETTINGS
        @given(value=JSON_VALUES)
        def test_canonical_json_is_deterministic_valid_and_free_of_non_finite_tokens(
            self, value: object
        ) -> None:
            first = canonical_json(value)
            second = canonical_json(value)
            self.assertEqual(first, second)
            # Always valid JSON; non-finite floats serialize as null, never bare
            # NaN/Infinity constants (which parse_constant rejects, while strings
            # that merely contain the text "NaN" or "Infinity" stay valid).
            json.loads(first, parse_constant=_reject_json_constant)

        @PROPERTY_SETTINGS
        @given(data=st.dictionaries(SAFE_TEXT, st.integers(), max_size=8))
        def test_canonical_json_ignores_object_insertion_order(
            self, data: dict[str, int]
        ) -> None:
            reversed_data = dict(reversed(list(data.items())))
            self.assertEqual(canonical_json(data), canonical_json(reversed_data))
            self.assertEqual(
                canonical_json(data), canonical_json(dict(sorted(data.items())))
            )

        def test_non_finite_floats_serialize_as_json_null(self) -> None:
            for value in (float("nan"), float("inf"), float("-inf")):
                self.assertEqual(
                    canonical_json({"value": value}), '{"value":null}'
                )

    class FingerprintPropertyTests(unittest.TestCase):
        @PROPERTY_SETTINGS
        @given(
            header_name=st.sampled_from(
                ["Authorization", "authorization", "AUTHORIZATION", "X-Request-Id"]
            ),
            value=st.text(alphabet=ALNUM, max_size=24),
            id1=st.integers(),
            id2=st.integers(),
        )
        def test_fingerprint_ignores_header_casing_and_volatile_mcp_request_id(
            self, header_name: str, value: str, id1: int, id2: int
        ) -> None:
            def request(header: str, mcp_id: int) -> dict[str, object]:
                return {
                    "target": "https://api.example.test/v1/items",
                    "method": "POST",
                    "headers": {header: value},
                    "body": {"items": [1, 2, 3]},
                    "mcp": {
                        "jsonrpc": "2.0",
                        "id": mcp_id,
                        "method": "tools/call",
                        "params": {"name": "demo", "arguments": {"count": 2}},
                        "transport": "stdio",
                    },
                }

            base = compute_fingerprint("http.fetch", "http", request(header_name, id1))
            same_headers_other_case = compute_fingerprint(
                "http.fetch", "http", request(header_name.lower(), id2)
            )
            other_provider = compute_fingerprint(
                "http.fetch", "other", request(header_name, id1)
            )
            self.assertEqual(base, same_headers_other_case)
            self.assertRegex(base, r"^[a-f0-9]{64}$")
            self.assertNotEqual(base, other_provider)

else:

    class HypothesisPropertyTests(unittest.TestCase):
        def test_property_tests_are_skipped_without_hypothesis(self) -> None:
            self.skipTest("hypothesis is not installed")


if __name__ == "__main__":
    unittest.main()
