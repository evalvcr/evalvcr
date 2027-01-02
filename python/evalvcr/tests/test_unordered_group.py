# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/tests/test_unordered_group.py
# language: Python >= 3.10 | zero external deps | EV-20 CassetteVCR.unordered_group tests

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from evalvcr.cassette import CassetteDriftError, CassetteVCR
from evalvcr.faults import rate_limit_fault
from evalvcr.runner import clear_registered_suites, define_eval, run_evals
from evalvcr.scorers import create_scorer


def _http_req(name: str) -> dict[str, Any]:
    return {
        "method": "GET",
        "target": f"https://api.example.test/{name}",
    }


def _record_sequence(cassette_dir: Path, name: str, labels: list[str]) -> None:
    with CassetteVCR(name, cassette_dir=cassette_dir, mode="record") as vcr:
        for label in labels:
            vcr.interact(
                "http.fetch",
                "http",
                _http_req(label),
                lambda lbl=label: {"response": {"status": 200, "body": {"label": lbl}}},
            )


class TestUnorderedGroup(unittest.TestCase):
    """EV-20: strict-mode unordered_group for concurrent tool/HTTP calls."""

    def test_asyncio_gather_out_of_order_with_ordered_prefix_and_suffix(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                cdir = Path(tmp)
                _record_sequence(cdir, "async-fanout", ["init", "a", "b", "c", "finish"])

                with CassetteVCR("async-fanout", cassette_dir=cdir, mode="strict") as vcr:
                    first = await vcr.ainteract(
                        "http.fetch",
                        "http",
                        _http_req("init"),
                        lambda: {"response": {"status": 500}},
                    )
                    self.assertEqual(first["response"]["body"]["label"], "init")

                    async def _call(label: str, delay_s: float) -> str:
                        await asyncio.sleep(delay_s)
                        res = await vcr.ainteract(
                            "http.fetch",
                            "http",
                            _http_req(label),
                            lambda: {"response": {"status": 500}},
                        )
                        return str(res["response"]["body"]["label"])

                    with vcr.unordered_group(size=3):
                        results = await asyncio.gather(
                            _call("c", 0.0),
                            _call("a", 0.015),
                            _call("b", 0.005),
                        )
                    self.assertEqual(results, ["c", "a", "b"])

                    last = await vcr.ainteract(
                        "http.fetch",
                        "http",
                        _http_req("finish"),
                        lambda: {"response": {"status": 500}},
                    )
                    self.assertEqual(last["response"]["body"]["label"], "finish")
                    vcr.verify_complete()

        asyncio.run(_run())

    def test_thread_pool_concurrent_calls_and_duplicate_identical_slots(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cdir = Path(tmp)
            # Duplicate identical requests in the same group must each claim a distinct slot
            with CassetteVCR("thread-dup", cassette_dir=cdir, mode="record") as vcr:
                for idx, label in enumerate(("dup", "dup", "other")):
                    vcr.interact(
                        "http.fetch",
                        "http",
                        _http_req(label),
                        lambda i=idx, lbl=label: {
                            "response": {"status": 200, "body": {"label": lbl, "idx": i}}
                        },
                    )

            with CassetteVCR("thread-dup", cassette_dir=cdir, mode="strict") as vcr:
                def _worker(label: str) -> dict[str, Any]:
                    return vcr.interact(
                        "http.fetch",
                        "http",
                        _http_req(label),
                        lambda: {"response": {"status": 500}},
                    )["response"]["body"]

                with vcr.unordered_group(size=3):
                    with ThreadPoolExecutor(max_workers=3) as pool:
                        futs = [
                            pool.submit(_worker, "other"),
                            pool.submit(_worker, "dup"),
                            pool.submit(_worker, "dup"),
                        ]
                        got = [f.result() for f in futs]

                dup_indices = sorted(item["idx"] for item in got if item["label"] == "dup")
                self.assertEqual(dup_indices, [0, 1])
                self.assertEqual(
                    [item["idx"] for item in got if item["label"] == "other"],
                    [2],
                )
                vcr.verify_complete()

    def test_missing_extra_drifted_and_out_of_window_raise_strict_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cdir = Path(tmp)
            _record_sequence(cdir, "bounds", ["a", "b", "c", "d"])

            # 1. Missing call (consumed 2 of expected size=3) -> CassetteDriftError on exit
            vcr_missing = CassetteVCR("bounds", cassette_dir=cdir, mode="strict")
            with self.assertRaises(CassetteDriftError):
                with vcr_missing.unordered_group(size=3):
                    vcr_missing.interact("http.fetch", "http", _http_req("b"), lambda: {})
                    vcr_missing.interact("http.fetch", "http", _http_req("a"), lambda: {})
            with self.assertRaises(CassetteDriftError):
                vcr_missing.verify_complete()

            # 2. Non-contiguous block when size is omitted (consumed "a" and "c", skipping "b")
            vcr_gap = CassetteVCR("bounds", cassette_dir=cdir, mode="strict")
            with self.assertRaises(CassetteDriftError):
                with vcr_gap.unordered_group():
                    vcr_gap.interact("http.fetch", "http", _http_req("c"), lambda: {})
                    vcr_gap.interact("http.fetch", "http", _http_req("a"), lambda: {})

            # 3. Extra / out-of-window call ("c" is at index 2, outside size=2 window [0..2))
            vcr_window = CassetteVCR("bounds", cassette_dir=cdir, mode="strict")
            with self.assertRaises(CassetteDriftError):
                with vcr_window.unordered_group(size=2):
                    vcr_window.interact("http.fetch", "http", _http_req("c"), lambda: {})

            # 4. Drifted request inside group raises CassetteDriftError
            vcr_drift = CassetteVCR("bounds", cassette_dir=cdir, mode="strict")
            with self.assertRaises(CassetteDriftError):
                with vcr_drift.unordered_group(size=2):
                    vcr_drift.interact("http.fetch", "http", _http_req("a"), lambda: {})
                    vcr_drift.interact("http.fetch", "http", _http_req("unknown"), lambda: {})

            # 5. Extra call after all slots in size=2 window are consumed raises CassetteDriftError
            vcr_extra = CassetteVCR("bounds", cassette_dir=cdir, mode="strict")
            with self.assertRaises(CassetteDriftError):
                with vcr_extra.unordered_group(size=2):
                    vcr_extra.interact("http.fetch", "http", _http_req("b"), lambda: {})
                    vcr_extra.interact("http.fetch", "http", _http_req("a"), lambda: {})
                    vcr_extra.interact("http.fetch", "http", _http_req("a"), lambda: {})

    def test_nesting_and_size_validation_and_transparent_non_strict_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cdir = Path(tmp)
            # Transparent in record mode
            with CassetteVCR("modes", cassette_dir=cdir, mode="record") as vcr:
                with vcr.unordered_group(size=2):
                    vcr.interact(
                        "http.fetch",
                        "http",
                        _http_req("x"),
                        lambda: {"response": {"status": 200, "body": "x"}},
                    )
                    vcr.interact(
                        "http.fetch",
                        "http",
                        _http_req("y"),
                        lambda: {"response": {"status": 200, "body": "y"}},
                    )

            # Transparent in replay mode
            with CassetteVCR("modes", cassette_dir=cdir, mode="replay") as vcr:
                with vcr.unordered_group(size=2):
                    r_y = vcr.interact("http.fetch", "http", _http_req("y"), lambda: {})
                    r_x = vcr.interact("http.fetch", "http", _http_req("x"), lambda: {})
                self.assertEqual(r_y["response"]["body"], "y")
                self.assertEqual(r_x["response"]["body"], "x")

                # Nested unordered_group rejected with RuntimeError
                with self.assertRaises(RuntimeError):
                    with vcr.unordered_group():
                        with vcr.unordered_group():
                            pass

                # Invalid sizes rejected with ValueError
                for bad_size in (-1, True, False, 1.5, "2"):
                    with self.assertRaises(ValueError):
                        with vcr.unordered_group(size=bad_size):  # type: ignore[arg-type]
                            pass

            # size=0 empty group succeeds cleanly and leaves cursor unchanged
            with CassetteVCR("modes", cassette_dir=cdir, mode="strict") as vcr:
                with vcr.unordered_group(size=0):
                    pass
                r_x = vcr.interact("http.fetch", "http", _http_req("x"), lambda: {})
                r_y = vcr.interact("http.fetch", "http", _http_req("y"), lambda: {})
                self.assertEqual((r_x["response"]["body"], r_y["response"]["body"]), ("x", "y"))
                vcr.verify_complete()

    def test_unordered_group_with_replay_fault_and_trailing_verify_complete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cdir = Path(tmp)
            _record_sequence(cdir, "fault-group", ["first", "second", "third"])

            with CassetteVCR(
                "fault-group",
                cassette_dir=cdir,
                mode="strict",
                faults=[
                    rate_limit_fault(
                        {"targetIncludes": "/second"},
                        rule_id="rl-second",
                        consume_interaction=True,
                    )
                ],
            ) as vcr:
                with vcr.unordered_group(size=2):
                    r2 = vcr.interact("http.fetch", "http", _http_req("second"), lambda: {})
                    r1 = vcr.interact("http.fetch", "http", _http_req("first"), lambda: {})
                self.assertEqual(r2["response"]["status"], 429)
                self.assertEqual(r1["response"]["body"]["label"], "first")
                # Trailing interaction still unconsumed -> verify_complete must fail
                with self.assertRaises(CassetteDriftError):
                    vcr.verify_complete()
                r3 = vcr.interact("http.fetch", "http", _http_req("third"), lambda: {})
                self.assertEqual(r3["response"]["body"]["label"], "third")
                vcr.verify_complete()

            # Default consume_interaction=False preserves the slot so retry inside the group succeeds
            with CassetteVCR(
                "fault-group",
                cassette_dir=cdir,
                mode="strict",
                faults=[rate_limit_fault({"targetIncludes": "/second"}, rule_id="rl-retry")],
            ) as vcr:
                with vcr.unordered_group(size=2):
                    r2_fault = vcr.interact("http.fetch", "http", _http_req("second"), lambda: {})
                    r2_retry = vcr.interact("http.fetch", "http", _http_req("second"), lambda: {})
                    r1_ok = vcr.interact("http.fetch", "http", _http_req("first"), lambda: {})
                self.assertEqual(r2_fault["response"]["status"], 429)
                self.assertEqual(r2_retry["response"]["status"], 200)
                self.assertEqual(r2_retry["response"]["body"]["label"], "second")
                self.assertEqual(r1_ok["response"]["body"]["label"], "first")
                r3_ok = vcr.interact("http.fetch", "http", _http_req("third"), lambda: {})
                self.assertEqual(r3_ok["response"]["body"]["label"], "third")
                vcr.verify_complete()

    def test_runner_strict_profile_forwards_to_cassette_vcr(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cdir = Path(tmp) / "cassettes"
            clear_registered_suites()
            try:
                define_eval(
                    "py-strict-profile-suite",
                    data=[{"name": "case-1", "input": "go", "expected": "alpha"}],
                    task=lambda _inp, ctx: ctx.vcr.interact(
                        "http.fetch",
                        "http",
                        _http_req("alpha"),
                        lambda: {"response": {"status": 200, "body": {"label": "alpha"}}},
                    )["response"]["body"]["label"],
                    scorers=[create_scorer("exact", lambda s: 1.0 if s.output == s.expected else 0.0)],
                )
                rec = run_evals(mode="record", profile="strict", cassette_dir=cdir)
                self.assertEqual(rec["status"], "passed")

                files = list(cdir.glob("*.json"))
                self.assertEqual(len(files), 1)
                raw = json.loads(files[0].read_text(encoding="utf-8"))
                raw.pop("integrity", None)
                files[0].write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8")

                std_rep = run_evals(mode="strict", profile="standard", cassette_dir=cdir)
                self.assertEqual(std_rep["status"], "passed")

                with self.assertRaisesRegex(Exception, r"integrity"):
                    run_evals(mode="strict", profile="strict", cassette_dir=cdir)

                clear_registered_suites()
                key1 = "sk" + "-proj-" + ("a" * 36)
                key2 = "sk" + "-proj-" + ("b" * 36)

                def _colliding_task(_inp: Any, ctx: Any) -> str:
                    ctx.vcr.interact(
                        "http.fetch",
                        "http",
                        {"method": "POST", "target": "https://api.example.test/auth", "body": {"token": key1}},
                        lambda: {"response": {"status": 200, "body": {"ok": True}}},
                    )
                    ctx.vcr.interact(
                        "http.fetch",
                        "http",
                        {"method": "POST", "target": "https://api.example.test/auth", "body": {"token": key2}},
                        lambda: {"response": {"status": 200, "body": {"ok": True}}},
                    )
                    return "ok"

                define_eval(
                    "py-strict-collision-suite",
                    data=[{"name": "collision-case", "input": "go"}],
                    task=_colliding_task,
                    scorers=[create_scorer("ok", lambda _s: 1.0)],
                )
                col_rep = run_evals(mode="record", profile="strict", cassette_dir=cdir)
                self.assertNotEqual(col_rep["status"], "passed")
                err_txt = col_rep["suites"][0]["cases"][0]["trials"][0].get("error") or ""
                self.assertRegex(err_txt.lower(), r"collision")
            finally:
                clear_registered_suites()


if __name__ == "__main__":
    unittest.main()
