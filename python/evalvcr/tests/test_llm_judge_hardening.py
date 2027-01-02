# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/tests/test_llm_judge_hardening.py
# language: Python >= 3.10 | zero external deps | EV-21 llm_judge score range & disk cache tests

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from evalvcr.scorers import ScorerInput, llm_judge


class TestLlmJudgeHardening(unittest.TestCase):
    """EV-21 / SC-B05: fail-closed invalid scores, non-caching, and scrubbed disk cache."""

    def test_invalid_scores_fail_closed_and_are_never_cached(self) -> None:
        invalid_values: list[Any] = [
            87,
            1.5,
            1.0001,
            -0.1,
            float("nan"),
            float("inf"),
            float("-inf"),
            True,
            False,
            "0.9",
            None,
        ]
        with tempfile.TemporaryDirectory() as tmp:
            cache_file = Path(tmp) / "judge-cache.json"
            for idx, bad_val in enumerate(invalid_values):
                calls = 0

                def _judge(_ctx: ScorerInput, val: Any = bad_val) -> Any:
                    nonlocal calls
                    calls += 1
                    return val

                scorer = llm_judge(
                    _judge,
                    model="gpt-4o-mini",
                    rubric="strict",
                    cache_path=cache_file,
                )
                ctx = ScorerInput(input=f"q-{idx}", output=f"a-{idx}", expected="ok")
                r1 = scorer.score(ctx)
                r2 = scorer.score(ctx)

                self.assertEqual(calls, 2, msg=f"Invalid score {bad_val!r} must not be cached")
                for res in (r1, r2):
                    self.assertEqual(res["score"], 0.0, msg=f"val={bad_val!r}")
                    self.assertIs(res["passed"], False, msg=f"val={bad_val!r}")
                    self.assertEqual(res["metadata"]["error"], "invalid-score-range")
                    self.assertIs(res["metadata"]["cached"], False)
                    self.assertIsInstance(res["metadata"]["cacheKey"], str)
                    self.assertEqual(len(res["metadata"]["cacheKey"]), 64)

            self.assertFalse(cache_file.exists())

    def test_invalid_dict_score_fails_closed_with_scrubbed_reason(self) -> None:
        calls = 0
        secret = "sk-proj-" + "JudgeReasonSecret1234567890"

        def _judge(_ctx: ScorerInput) -> dict[str, Any]:
            nonlocal calls
            calls += 1
            return {"score": 87, "reason": f"leaked {secret}"}

        scorer = llm_judge(_judge)
        ctx = ScorerInput(input="q", output="a")
        res = scorer.score(ctx)
        self.assertEqual(calls, 1)
        self.assertEqual(res["score"], 0.0)
        self.assertIs(res["passed"], False)
        self.assertEqual(res["metadata"]["error"], "invalid-score-range")
        self.assertEqual(res["metadata"]["rawScore"], 87.0)
        self.assertNotIn(secret, str(res["metadata"].get("reason", "")))

    def test_valid_boundaries_and_custom_threshold(self) -> None:
        for val, threshold, expected_pass in (
            (0.0, 0.0, True),
            (0.0, 0.7, False),
            (0.7, 0.7, True),
            (1.0, 1.0, True),
        ):
            scorer = llm_judge(lambda _ctx, v=val: v, threshold=threshold)
            res = scorer.score(ScorerInput(input="i", output="o"))
            self.assertEqual(res["score"], val)
            self.assertIs(res["passed"], expected_pass)
            self.assertNotIn("error", res["metadata"])
            self.assertIs(res["metadata"]["cached"], False)

    def test_disk_cache_path_cross_instance_hit_scrubbing_and_corruption_resilience(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache_file = Path(tmp) / "nested" / "judge-cache.json"
            secret = "sk-ant-" + "api03-DiskCacheLeakValue1234567890"
            email = "alice@example.com"
            calls_1 = 0

            def _judge_1(_ctx: ScorerInput) -> dict[str, Any]:
                nonlocal calls_1
                calls_1 += 1
                return {
                    "score": 0.85,
                    "reason": f"Reviewed {secret} for {email}",
                }

            ctx = ScorerInput(input="Explain retry logic", output="Use backoff", expected="backoff")
            s1 = llm_judge(
                _judge_1,
                model="judge-v1",
                rubric="accuracy",
                threshold=0.8,
                cache_path=cache_file,
            )
            r1 = s1.score(ctx)
            self.assertEqual(calls_1, 1)
            self.assertEqual(r1["score"], 0.85)
            self.assertIs(r1["passed"], True)
            self.assertIs(r1["metadata"]["cached"], False)
            self.assertNotIn(secret, r1["metadata"]["reason"])
            self.assertNotIn(email, r1["metadata"]["reason"])

            # Verify persisted disk file is valid schema and 100% scrubbed
            raw_on_disk = cache_file.read_text(encoding="utf-8")
            self.assertNotIn(secret, raw_on_disk)
            self.assertNotIn(email, raw_on_disk)
            parsed = json.loads(raw_on_disk)
            self.assertEqual(parsed["schemaVersion"], "evalvcr.llm-judge-cache.v1")
            cache_key = r1["metadata"]["cacheKey"]
            self.assertIn(cache_key, parsed["entries"])

            # Fresh scorer instance with empty memory cache hits disk cache without calling judge_fn
            calls_2 = 0

            def _judge_2(_ctx: ScorerInput) -> float:
                nonlocal calls_2
                calls_2 += 1
                return 0.1

            s2 = llm_judge(
                _judge_2,
                model="judge-v1",
                rubric="accuracy",
                threshold=0.8,
                cache_path=cache_file,
            )
            r2 = s2.score(ctx)
            self.assertEqual(calls_2, 0)
            self.assertEqual(r2["score"], 0.85)
            self.assertIs(r2["passed"], True)
            self.assertIs(r2["metadata"]["cached"], True)
            self.assertEqual(r2["metadata"]["cacheKey"], cache_key)

            # Out-of-range disk entry is ignored and recomputed cleanly
            parsed["entries"][cache_key] = {"score": 99.0, "reason": "tampered"}
            cache_file.write_text(json.dumps(parsed), encoding="utf-8")

            calls_3 = 0

            def _judge_3(_ctx: ScorerInput) -> float:
                nonlocal calls_3
                calls_3 += 1
                return 0.92

            s3 = llm_judge(
                _judge_3,
                model="judge-v1",
                rubric="accuracy",
                threshold=0.8,
                cache_path=cache_file,
            )
            r3 = s3.score(ctx)
            self.assertEqual(calls_3, 1)
            self.assertEqual(r3["score"], 0.92)
            self.assertIs(r3["metadata"]["cached"], False)

            # Corrupted JSON disk cache is ignored gracefully and rewritten on valid call
            cache_file.write_text("{corrupt-json", encoding="utf-8")
            s4 = llm_judge(
                lambda _ctx: 0.75,
                model="judge-v1",
                rubric="accuracy",
                threshold=0.7,
                cache_path=cache_file,
            )
            r4 = s4.score(ctx)
            self.assertEqual(r4["score"], 0.75)
            self.assertIs(r4["passed"], True)
            self.assertEqual(
                json.loads(cache_file.read_text(encoding="utf-8"))["entries"][cache_key]["score"],
                0.75,
            )

    def test_oversized_int_disk_entry_scrubbed_raw_score_and_explicit_gate_preservation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache_file = Path(tmp) / "judge-cache.json"
            cache_file.write_text(
                json.dumps(
                    {
                        "schemaVersion": "evalvcr.llm-judge-cache.v1",
                        "entries": {"huge": {"score": 10**400}},
                    }
                ),
                encoding="utf-8",
            )
            secret = "Bearer " + "ghp_ExampleSecretToken1234567890abcdef"
            bad_scorer = llm_judge(lambda _ctx: {"score": secret}, cache_path=cache_file)
            bad_res = bad_scorer.score(ScorerInput(input="q", output="a"))
            self.assertEqual(bad_res["metadata"]["error"], "invalid-score-range")
            self.assertNotIn("ghp_ExampleSecretToken", str(bad_res["metadata"]["rawScore"]))

            # Preserves explicit passed=False and required=True across cache hits
            gate_calls = 0

            def _gate_judge(_ctx: ScorerInput) -> dict[str, Any]:
                nonlocal gate_calls
                gate_calls += 1
                return {"score": 0.9, "passed": False, "required": True}

            gate_scorer = llm_judge(_gate_judge, threshold=0.5, cache_path=cache_file)
            g1 = gate_scorer.score(ScorerInput(input="gate-q", output="gate-a"))
            g2 = gate_scorer.score(ScorerInput(input="gate-q", output="gate-a"))
            self.assertEqual(gate_calls, 1)
            self.assertIs(g1["passed"], False)
            self.assertIs(g1.get("required"), True)
            self.assertIs(g2["passed"], False)
            self.assertIs(g2.get("required"), True)
            self.assertIs(g2["metadata"]["cached"], True)

            # Distinct sensitive values must not collide in memory or leak onto disk cache
            pii_calls = 0

            def _eq_judge(ctx: ScorerInput) -> float:
                nonlocal pii_calls
                pii_calls += 1
                return 1.0 if ctx.output == ctx.expected else 0.0

            pii_scorer = llm_judge(_eq_judge, cache_path=cache_file)
            p1 = pii_scorer.score(ScorerInput(input="q", output="alice@example.com", expected="alice@example.com"))
            p2 = pii_scorer.score(ScorerInput(input="q", output="bob@example.com", expected="alice@example.com"))
            self.assertEqual(pii_calls, 2)
            self.assertEqual((p1["score"], p2["score"]), (1.0, 0.0))
            disk_text = cache_file.read_text(encoding="utf-8")
            self.assertNotIn("alice@example.com", disk_text)
            self.assertNotIn("bob@example.com", disk_text)


if __name__ == "__main__":
    unittest.main()
