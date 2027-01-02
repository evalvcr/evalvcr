# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/tests/test_multiwriter_cassette.py
# language: Python >= 3.10 | unittest suite for PR-G EV-10 multiwriter cassette lock & CAS/merge

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from evalvcr import (  # noqa: E402
    CassetteConcurrentWriteError,
    CassetteVCR,
    compute_cassette_integrity_digest,
    validate_cassette_v1,
    verify_artifact_file,
    with_vcr,
)
from evalvcr.cassette import _file_lock  # noqa: E402

_SUBPROCESS_WORKER_CODE = r"""
import json, sys
from pathlib import Path
from evalvcr import with_vcr

cpath = Path(sys.argv[1])
worker_id = int(sys.argv[2])
policy = sys.argv[3]

def _work(vcr):
    vcr.interact(
        "http.fetch",
        "multiwriter-test",
        {
            "method": "POST",
            "target": f"https://api.example.test/workers/{worker_id}",
            "body": {"worker": worker_id, "contact": f"user{worker_id}@example.com"},
        },
        lambda: {"response": {"status": 200, "body": {"worker": worker_id}}},
    )

with_vcr(
    "multiwriter-subproc",
    _work,
    cassette_path=cpath,
    mode="record",
    on_concurrent_write=policy,
)
"""


def _leftover_artifacts(directory: Path) -> list[str]:
    return [
        p.name
        for p in directory.iterdir()
        if p.name.endswith(".lock") or p.name.endswith(".tmp")
    ]


class TestMultiwriterCassette(unittest.TestCase):
    def test_invalid_policy_and_top_level_export(self) -> None:
        self.assertTrue(issubclass(CassetteConcurrentWriteError, RuntimeError))
        with tempfile.TemporaryDirectory() as tmp:
            cpath = Path(tmp) / "invalid-policy.evalvcr.json"
            with self.assertRaises(ValueError):
                CassetteVCR("bad", cassette_path=cpath, mode="record", on_concurrent_write="bogus")
            with self.assertRaises(ValueError):
                with_vcr("bad", lambda _v: None, cassette_path=cpath, mode="record", on_concurrent_write="bogus")

    def test_default_cas_error_preserves_valid_cassette_and_strict_integrity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cpath = tmp_path / "cas-conflict.evalvcr.json"

            # Conflict from non-existent initial file
            vcr_a = CassetteVCR("cas-conflict", cassette_path=cpath, mode="record")
            vcr_b = CassetteVCR("cas-conflict", cassette_path=cpath, mode="record")

            vcr_a.interact(
                "http.fetch",
                "api",
                {"method": "GET", "target": "https://api.example.test/from-a"},
                lambda: {"response": {"status": 200, "body": {"owner": "a"}}},
            )
            vcr_b.interact(
                "http.fetch",
                "api",
                {"method": "GET", "target": "https://api.example.test/from-b"},
                lambda: {"response": {"status": 200, "body": {"owner": "b"}}},
            )

            vcr_a.save()
            with self.assertRaises(CassetteConcurrentWriteError) as ctx:
                vcr_b.save()
            self.assertEqual(ctx.exception.cassette_name, "cas-conflict")
            self.assertIn("cas-conflict.evalvcr.json", ctx.exception.cassette_path)

            # Disk file still valid, intact, passes verify and strict integrity load
            saved = json.loads(cpath.read_text(encoding="utf-8"))
            self.assertTrue(validate_cassette_v1(saved).valid)
            self.assertEqual(len(saved["interactions"]), 1)
            self.assertEqual(saved["interactions"][0]["response"]["body"]["owner"], "a")
            self.assertEqual(saved["integrity"]["digest"], compute_cassette_integrity_digest(saved))
            self.assertTrue(verify_artifact_file(cpath, tmp_path)["ok"])
            with CassetteVCR("cas-conflict", cassette_path=cpath, mode="strict", profile="strict") as rep:
                out = rep.interact(
                    "http.fetch",
                    "api",
                    {"method": "GET", "target": "https://api.example.test/from-a"},
                    lambda: self.fail("must replay"),
                )
                self.assertEqual(out["response"]["body"]["owner"], "a")
            self.assertEqual(_leftover_artifacts(tmp_path), [])

            # Single-writer sequential re-record of an existing cassette still succeeds under default CAS
            with CassetteVCR("cas-conflict", cassette_path=cpath, mode="record") as vcr_seq:
                vcr_seq.interact(
                    "http.fetch",
                    "api",
                    {"method": "GET", "target": "https://api.example.test/seq"},
                    lambda: {"response": {"status": 200, "body": {"owner": "seq"}}},
                )
            saved_seq = json.loads(cpath.read_text(encoding="utf-8"))
            self.assertEqual(saved_seq["interactions"][0]["response"]["body"]["owner"], "seq")

            # Conflict starting from an existing file
            vcr_c = CassetteVCR("cas-conflict", cassette_path=cpath, mode="record")
            vcr_d = CassetteVCR("cas-conflict", cassette_path=cpath, mode="record")
            vcr_c.interact(
                "http.fetch",
                "api",
                {"method": "GET", "target": "https://api.example.test/from-c"},
                lambda: {"response": {"status": 200, "body": {"owner": "c"}}},
            )
            vcr_d.interact(
                "http.fetch",
                "api",
                {"method": "GET", "target": "https://api.example.test/from-d"},
                lambda: {"response": {"status": 200, "body": {"owner": "d"}}},
            )
            vcr_c.save()
            with self.assertRaises(CassetteConcurrentWriteError):
                vcr_d.save()
            self.assertEqual(_leftover_artifacts(tmp_path), [])

    def test_merge_policy_concurrent_threads_2_8_32(self) -> None:
        for worker_count in (2, 8, 32):
            with self.subTest(workers=worker_count), tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                cpath = tmp_path / f"threads-{worker_count}.evalvcr.json"
                barrier = threading.Barrier(worker_count)
                errors: list[BaseException] = []
                err_lock = threading.Lock()

                def _worker(idx: int) -> None:
                    try:
                        header_opt = ["accept-language"] if idx % 2 == 0 else ["x-tenant-mode"]
                        vcr = CassetteVCR(
                            f"threads-{worker_count}",
                            cassette_path=cpath,
                            mode="record",
                            on_concurrent_write="merge",
                            semantic_header_allowlist=header_opt,
                        )
                        vcr.interact(
                            "http.fetch",
                            "api",
                            {
                                "method": "POST",
                                "target": f"https://api.example.test/t/{idx}",
                                "headers": (
                                    {"Accept-Language": "en-US"}
                                    if idx % 2 == 0
                                    else {"X-Tenant-Mode": "pro"}
                                ),
                                "body": {"idx": idx, "email": f"w{idx}@example.com"},
                            },
                            lambda i=idx: {"response": {"status": 200, "body": {"idx": i}}},
                        )
                        barrier.wait(timeout=10)
                        vcr.save()
                    except BaseException as exc:
                        with err_lock:
                            errors.append(exc)

                threads = [
                    threading.Thread(target=_worker, args=(i,))
                    for i in range(worker_count)
                ]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=30)

                self.assertEqual(errors, [])
                self.assertEqual(_leftover_artifacts(tmp_path), [])

                saved = json.loads(cpath.read_text(encoding="utf-8"))
                self.assertTrue(validate_cassette_v1(saved).valid)
                self.assertEqual(len(saved["interactions"]), worker_count)
                self.assertEqual(
                    [ix["seq"] for ix in saved["interactions"]],
                    list(range(worker_count)),
                )
                seen_ids = {ix["response"]["body"]["idx"] for ix in saved["interactions"]}
                self.assertEqual(seen_ids, set(range(worker_count)))
                self.assertEqual(
                    saved["integrity"]["digest"],
                    compute_cassette_integrity_digest(saved),
                )
                self.assertEqual(
                    saved["matching"]["semanticHeaderAllowlist"],
                    ["accept-language", "x-tenant-mode"],
                )
                self.assertGreaterEqual(saved["scrubbing"]["redactedCount"], worker_count)
                self.assertIn("email-address", saved["scrubbing"]["rulesApplied"])
                self.assertTrue(verify_artifact_file(cpath, tmp_path)["ok"])

                # Strict integrity load succeeds
                with CassetteVCR(
                    f"threads-{worker_count}",
                    cassette_path=cpath,
                    mode="replay",
                    profile="strict",
                    verify_integrity="strict",
                ) as rep:
                    self.assertEqual(rep.get_stats()["recordedCount"], worker_count)

    def test_merge_policy_spawned_subprocesses_2_8_32(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(SRC_DIR)

        for worker_count in (2, 8, 32):
            with self.subTest(subprocesses=worker_count), tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                cpath = tmp_path / f"subproc-{worker_count}.evalvcr.json"
                procs = [
                    subprocess.Popen(
                        [
                            sys.executable,
                            "-c",
                            _SUBPROCESS_WORKER_CODE,
                            str(cpath),
                            str(idx),
                            "merge",
                        ],
                        env=env,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                    )
                    for idx in range(worker_count)
                ]
                failures: list[tuple[int, int, str]] = []
                for idx, proc in enumerate(procs):
                    _out, err = proc.communicate(timeout=45)
                    if proc.returncode != 0:
                        failures.append((idx, proc.returncode, err))

                self.assertEqual(failures, [])
                self.assertEqual(_leftover_artifacts(tmp_path), [])

                saved = json.loads(cpath.read_text(encoding="utf-8"))
                self.assertTrue(validate_cassette_v1(saved).valid)
                self.assertEqual(len(saved["interactions"]), worker_count)
                self.assertEqual(
                    [ix["seq"] for ix in saved["interactions"]],
                    list(range(worker_count)),
                )
                seen_workers = {
                    ix["response"]["body"]["worker"] for ix in saved["interactions"]
                }
                self.assertEqual(seen_workers, set(range(worker_count)))
                self.assertEqual(
                    saved["integrity"]["digest"],
                    compute_cassette_integrity_digest(saved),
                )
                vres = verify_artifact_file(cpath, tmp_path)
                self.assertTrue(vres["ok"], vres["issues"])

    def test_overwrite_policy_serialized_under_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cpath = tmp_path / "overwrite.evalvcr.json"

            vcr_a = CassetteVCR("ow", cassette_path=cpath, mode="record", on_concurrent_write="overwrite")
            vcr_b = CassetteVCR("ow", cassette_path=cpath, mode="record", on_concurrent_write="overwrite")
            vcr_a.interact(
                "http.fetch",
                "api",
                {"method": "GET", "target": "https://api.example.test/a"},
                lambda: {"response": {"status": 200, "body": {"v": "a"}}},
            )
            vcr_b.interact(
                "http.fetch",
                "api",
                {"method": "GET", "target": "https://api.example.test/b"},
                lambda: {"response": {"status": 200, "body": {"v": "b"}}},
            )
            vcr_a.save()
            vcr_b.save()

            saved = json.loads(cpath.read_text(encoding="utf-8"))
            self.assertEqual(len(saved["interactions"]), 1)
            self.assertEqual(saved["interactions"][0]["response"]["body"]["v"], "b")
            self.assertEqual(saved["integrity"]["digest"], compute_cassette_integrity_digest(saved))
            self.assertEqual(_leftover_artifacts(tmp_path), [])

    def test_stale_lock_recovery_and_live_lock_respected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cpath = tmp_path / "stale-lock.evalvcr.json"
            lock_path = Path(f"{cpath}.lock")

            # Obtain a guaranteed-dead PID by spawning and waiting on a trivial subprocess.
            short_proc = subprocess.Popen([sys.executable, "-c", "pass"])
            short_proc.wait(timeout=10)
            dead_pid = short_proc.pid

            # Stale lock with dead PID + old mtime -> automatically recovered on save()
            lock_path.write_text(
                json.dumps({"pid": dead_pid, "token": "dead-token", "createdAt": "2020-01-01T00:00:00.000Z"}),
                encoding="utf-8",
            )
            old_ts = time.time() - 120.0
            os.utime(lock_path, (old_ts, old_ts))

            with CassetteVCR("stale-lock", cassette_path=cpath, mode="record") as vcr:
                vcr.interact(
                    "http.fetch",
                    "api",
                    {"method": "GET", "target": "https://api.example.test/recovered"},
                    lambda: {"response": {"status": 200, "body": {"recovered": True}}},
                )
            self.assertTrue(cpath.is_file())
            self.assertEqual(_leftover_artifacts(tmp_path), [])

            # Live PID lock with old mtime -> must NOT be stolen; times out cleanly
            lock_path.write_text(
                json.dumps({"pid": os.getpid(), "token": "live-token", "createdAt": "2020-01-01T00:00:00.000Z"}),
                encoding="utf-8",
            )
            os.utime(lock_path, (old_ts, old_ts))
            try:
                with self.assertRaises(TimeoutError):
                    with _file_lock(cpath, timeout_s=0.12, stale_s=0.01):
                        pass
                self.assertEqual(json.loads(lock_path.read_text(encoding="utf-8"))["token"], "live-token")
            finally:
                lock_path.unlink(missing_ok=True)

    def test_failed_write_atomic_safety_preserves_existing_cassette(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cpath = tmp_path / "atomic-safety.evalvcr.json"

            with CassetteVCR("atomic-safety", cassette_path=cpath, mode="record") as vcr1:
                vcr1.interact(
                    "http.fetch",
                    "api",
                    {"method": "GET", "target": "https://api.example.test/original"},
                    lambda: {"response": {"status": 200, "body": {"version": 1}}},
                )
            original_bytes = cpath.read_bytes()
            original_hash = hashlib.sha256(original_bytes).hexdigest()

            vcr2 = CassetteVCR(
                "atomic-safety",
                cassette_path=cpath,
                mode="record",
                on_concurrent_write="overwrite",
            )
            vcr2.interact(
                "http.fetch",
                "api",
                {"method": "GET", "target": "https://api.example.test/replacement"},
                lambda: {"response": {"status": 200, "body": {"version": 2}}},
            )
            with patch("evalvcr.cassette.os.replace", side_effect=OSError(28, "No space left on device")):
                with self.assertRaises(OSError):
                    vcr2.save()

            after_bytes = cpath.read_bytes()
            self.assertEqual(hashlib.sha256(after_bytes).hexdigest(), original_hash)
            self.assertEqual(_leftover_artifacts(tmp_path), [])
            self.assertTrue(verify_artifact_file(cpath, tmp_path)["ok"])


if __name__ == "__main__":
    unittest.main()
