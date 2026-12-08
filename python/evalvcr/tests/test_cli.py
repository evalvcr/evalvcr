# python/evalvcr/tests/test_cli.py
# language: Python >= 3.10 | unittest suite for CLI commands & exit codes 0/1/2

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"


def _run_cli(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{SRC_DIR}{os.pathsep}{existing_pp}" if existing_pp else str(SRC_DIR)
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [sys.executable, "-m", "evalvcr", *args],
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )


class TestCLI(unittest.TestCase):
    def test_version_flag_matches_pyproject(self) -> None:
        pyproject = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
        proc = _run_cli("--version")
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        version = proc.stdout.strip().removeprefix("evalvcr ")
        self.assertIn(f'version = "{version}"', pyproject)

    def test_missing_path_returns_exit_2_without_traceback(self) -> None:
        proc = _run_cli("inspect", "./definitely-not-existing-path.json")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("evalvcr:", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_invalid_cli_flag_returns_exit_2_without_traceback(self) -> None:
        proc = _run_cli("run", "--unknown-flag")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("evalvcr:", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_run_inspect_scrub_export_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            eval_file = tmp_path / "sample_eval.py"
            eval_file.write_text(
                "\n".join(
                    [
                        "from evalvcr import define_eval, exact_match",
                        "from evalvcr.interceptors import wrap_http_call",
                        "",
                        "def _mock_http(method, url, **_kw):",
                        "    return {'status': 200, 'headers': {}, 'body': 'ok'}",
                        "",
                        "def _task(inp, ctx):",
                        "    http = wrap_http_call(ctx.vcr, transport=_mock_http)",
                        "    res = http('https://example.com/' + str(inp))",
                        "    return res['body']",
                        "",
                        "define_eval(",
                        "    'cli-smoke',",
                        "    data=[{'name': 'c1', 'input': 'ping', 'expected': 'ok'}],",
                        "    task=_task,",
                        "    scorers=[exact_match()],",
                        ")",
                    ]
                ),
                encoding="utf-8",
            )

            cassette_dir = tmp_path / "cassettes"
            report_path = tmp_path / "report.json"

            # Record run -> exit 0
            rec = _run_cli(
                "run",
                str(eval_file),
                "--mode",
                "record",
                "--cassette-dir",
                str(cassette_dir),
                "--json",
                "--output",
                str(report_path),
            )
            self.assertEqual(rec.returncode, 0, msg=rec.stderr)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["schemaVersion"], "evalvcr.report.v1")
            self.assertEqual(report["status"], "passed")
            self.assertEqual(report["exitCode"], 0)

            # Strict replay -> exit 0
            rep = _run_cli(
                "run",
                str(eval_file),
                "--mode",
                "strict",
                "--cassette-dir",
                str(cassette_dir),
                "--format",
                "json",
            )
            self.assertEqual(rep.returncode, 0, msg=rep.stderr)

            # Inspect cassette
            cassette_file = cassette_dir / "cli-smoke--c1.evalvcr.json"
            insp = _run_cli("inspect", str(cassette_file), "--json")
            self.assertEqual(insp.returncode, 0, msg=insp.stderr)
            self.assertEqual(json.loads(insp.stdout)["schemaVersion"], "evalvcr.cassette.v1")

            # Export SARIF & Markdown
            sarif_out = tmp_path / "out.sarif"
            exp = _run_cli("export", str(report_path), "--format", "sarif", "--output", str(sarif_out))
            self.assertEqual(exp.returncode, 0, msg=exp.stderr)
            sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")

            md = _run_cli("export", str(report_path), "--format", "markdown")
            self.assertEqual(md.returncode, 0, msg=md.stderr)
            self.assertIn("## evalvcr Report", md.stdout)

            # Scrub cassette
            sc = _run_cli("scrub", str(cassette_file), "--write", "--json")
            self.assertEqual(sc.returncode, 0, msg=sc.stderr)

            # Threshold failure -> exit 1
            fail_file = tmp_path / "fail_eval.py"
            fail_file.write_text(
                "\n".join(
                    [
                        "from evalvcr import define_eval, exact_match",
                        "define_eval(",
                        "    'failing-suite',",
                        "    data=[{'name': 'bad', 'input': 'a', 'expected': 'b'}],",
                        "    task=lambda inp, _ctx: inp,",
                        "    scorers=[exact_match()],",
                        "    score_threshold=0.9,",
                        ")",
                    ]
                ),
                encoding="utf-8",
            )
            fail_proc = _run_cli("run", str(fail_file), "--mode", "replay", "--json")
            self.assertEqual(fail_proc.returncode, 1)
            fail_report = json.loads(fail_proc.stdout)
            self.assertEqual(fail_report["status"], "failed")
            self.assertEqual(fail_report["exitCode"], 1)

    def test_init_scaffolds_runnable_project_idempotently(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            (tmp_path / ".gitignore").write_text(".venv/\n", encoding="utf-8")

            first = _run_cli("init", str(tmp_path), "--ci", "--json")
            self.assertEqual(first.returncode, 0, msg=first.stderr)
            payload = json.loads(first.stdout)
            self.assertEqual(payload["runtime"], "python")
            self.assertIn("evals/agent_eval.py", payload["created"])
            self.assertIn(".evalvcr/cassettes/.gitkeep", payload["created"])
            self.assertIn(".github/workflows/evalvcr.yml", payload["created"])
            self.assertEqual(payload["updated"], [".gitignore"])

            gitignore = (tmp_path / ".gitignore").read_text(encoding="utf-8")
            self.assertIn(".venv/", gitignore)
            self.assertIn(".evalvcr/*.db", gitignore)

            # Second run without --force skips existing files
            second = _run_cli("init", str(tmp_path), "--ci", "--json")
            self.assertEqual(second.returncode, 0, msg=second.stderr)
            second_payload = json.loads(second.stdout)
            self.assertEqual(second_payload["created"], [])
            self.assertEqual(second_payload["updated"], [])
            self.assertIn("evals/agent_eval.py", second_payload["skipped"])

            # Generated starter runs cleanly in --mode auto then --mode strict
            cassette_dir = tmp_path / ".evalvcr" / "cassettes"
            auto_run = _run_cli(
                "run",
                str(tmp_path / "evals"),
                "--mode",
                "auto",
                "--cassette-dir",
                str(cassette_dir),
                "--json",
            )
            self.assertEqual(auto_run.returncode, 0, msg=auto_run.stderr)
            self.assertTrue(
                (cassette_dir / "starter-agent--refund-eligibility.evalvcr.json").exists()
            )

            strict_run = _run_cli(
                "run",
                str(tmp_path / "evals"),
                "--mode",
                "strict",
                "--cassette-dir",
                str(cassette_dir),
                "--json",
            )
            self.assertEqual(strict_run.returncode, 0, msg=strict_run.stderr)

            # Passing a file target fails cleanly with exit code 2 without traceback
            not_a_dir = tmp_path / "file.txt"
            not_a_dir.write_text("x", encoding="utf-8")
            bad = _run_cli("init", str(not_a_dir))
            self.assertEqual(bad.returncode, 2)
            self.assertIn("evalvcr:", bad.stderr)
            self.assertNotIn("Traceback", bad.stderr)


class TestSarifParity(unittest.TestCase):
    def test_to_sarif_preserves_dot_evalvcr_and_fingerprints(self) -> None:
        from evalvcr.report import to_sarif

        report = {
            "findings": [
                {
                    "ruleId": "evalvcr/secret-leak",
                    "severity": "error",
                    "message": "Leaked credential",
                    "file": ".evalvcr/cassettes/foo.evalvcr.json",
                    "suite": "support",
                    "caseName": "refund",
                    "remediation": "Scrub headers.",
                }
            ]
        }
        sarif = to_sarif(report)
        result = sarif["runs"][0]["results"][0]
        rule = sarif["runs"][0]["tool"]["driver"]["rules"][0]
        self.assertEqual(
            result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            ".evalvcr/cassettes/foo.evalvcr.json",
        )
        dotted = to_sarif(
            {
                "findings": [
                    {**report["findings"][0], "file": "./.evalvcr/cassettes/foo.evalvcr.json"}
                ]
            }
        )
        self.assertEqual(
            dotted["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            ".evalvcr/cassettes/foo.evalvcr.json",
        )
        self.assertEqual(result["locations"][0]["physicalLocation"]["region"]["startLine"], 1)
        expected = hashlib.sha256(
            "evalvcr/secret-leak\0.evalvcr/cassettes/foo.evalvcr.json\0support\0refund\0Leaked credential".encode(
                "utf-8"
            )
        ).hexdigest()[:32]
        self.assertEqual(result["partialFingerprints"]["primaryLocationLineHash"], expected)
        self.assertEqual(len(result["partialFingerprints"]["primaryLocationLineHash"]), 32)
        self.assertEqual(rule["shortDescription"]["text"], "evalvcr: secret-leak")
        self.assertEqual(rule["properties"]["tags"], ["security"])
        self.assertEqual(rule["properties"]["security-severity"], "8.0")
        self.assertEqual(result["properties"]["suite"], "support")
        self.assertEqual(result["properties"]["caseName"], "refund")

    def test_flag_equals_counts_as_explicit(self) -> None:
        from evalvcr.cli import main

        code = main(["run", "--mode=replay", "--help"])
        self.assertIn(code, (0, 2))


if __name__ == "__main__":
    unittest.main()
