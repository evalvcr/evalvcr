# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/tests/test_non_compensable_gates.py
# language: Python >= 3.10 | unittest suite for non-compensable scorer gates and strict profile

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from evalvcr import (  # noqa: E402
    Scorer,
    allowed_tools_only,
    clamp_score,
    clear_registered_suites,
    create_scorer,
    define_eval,
    exact_match,
    forbidden_tools,
    format_pretty,
    llm_judge,
    mcp_tool_poisoning_guard,
    normalize_score,
    path_traversal_guard,
    pii_leak_guard,
    prompt_injection_guard,
    require_scorer,
    run_evals,
    secret_leak_guard,
    shell_injection_guard,
    sql_destructive_guard,
    ssrf_url_guard,
    test_integrity_guard,
    to_markdown,
    validate_report_v1,
)
from evalvcr.report import to_junit  # noqa: E402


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


def _soft_one(name: str) -> Scorer:
    return create_scorer(name, lambda _ctx: {"score": 1.0, "passed": True})


class TestNonCompensableScorerGates(unittest.TestCase):
    def setUp(self) -> None:
        clear_registered_suites()

    def tearDown(self) -> None:
        clear_registered_suites()

    def test_sc_b01_required_zero_fails_despite_passing_average(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            suite = define_eval(
                "sc-b01",
                data=[{"name": "c1", "input": "x", "expected": "x"}],
                task=lambda inp, _ctx: inp,
                scorers=[
                    _soft_one("s1"),
                    _soft_one("s2"),
                    _soft_one("s3"),
                    create_scorer("gate", lambda _ctx: {"score": 0.0, "passed": False}, required=True),
                ],
                score_threshold=0.7,
            )
            report = run_evals([suite], cassette_dir=tmp, fail_on="off")
            self.assertTrue(validate_report_v1(report).valid)
            self.assertEqual(report["status"], "failed")
            self.assertEqual(report["exitCode"], 1)
            self.assertEqual(report["summary"]["averageScore"], 0.75)
            suite_rep = report["suites"][0]
            case_rep = suite_rep["cases"][0]
            trial_rep = case_rep["trials"][0]
            self.assertFalse(suite_rep["passed"])
            self.assertFalse(case_rep["passed"])
            self.assertFalse(trial_rep["passed"])
            self.assertEqual(trial_rep["score"], 0.75)
            self.assertEqual(trial_rep["failedGates"], ["gate"])
            self.assertTrue(trial_rep["scores"][3]["required"])

            pretty = format_pretty(report)
            self.assertIn("[REQUIRED GATE FAILED]", pretty)
            self.assertIn("gate: 0.0 [REQUIRED GATE FAILED]", pretty)

    def test_multi_trial_required_failure_cannot_be_averaged_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = {"n": 0}

            def _gate(_ctx: object) -> dict[str, object]:
                state["n"] += 1
                if state["n"] == 1:
                    return {"score": 1.0, "passed": True}
                return {"score": 0.0, "passed": False}

            suite = define_eval(
                "multi-trial-gate",
                data=[{"name": "c1", "input": "x"}],
                task=lambda inp, _ctx: inp,
                scorers=[_soft_one("s1"), _soft_one("s2"), _soft_one("s3"), create_scorer("gate", _gate, required=True)],
                trial_count=2,
                score_threshold=0.7,
            )
            report = run_evals([suite], cassette_dir=tmp, fail_on="off")
            self.assertTrue(validate_report_v1(report).valid)
            self.assertEqual(report["summary"]["averageScore"], 0.875)
            self.assertEqual(report["status"], "failed")
            self.assertEqual(report["exitCode"], 1)
            trials = report["suites"][0]["cases"][0]["trials"]
            self.assertTrue(trials[0]["passed"])
            self.assertFalse(trials[1]["passed"])
            self.assertEqual(trials[1]["failedGates"], ["gate"])

    def test_sc_b07_high_score_with_passed_false(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            soft = create_scorer("high_fail", lambda _ctx: {"score": 0.9, "passed": False})
            self.assertFalse(soft.required)
            # Direct score() call must not inject "required"
            self.assertNotIn("required", soft.score({"output": "x"}))

            # Soft mode keeps legacy averaging behavior
            soft_suite = define_eval(
                "soft-high-fail",
                data=[{"name": "c1", "input": "x"}],
                task=lambda inp, _ctx: inp,
                scorers=[soft],
                score_threshold=0.7,
            )
            soft_rep = run_evals([soft_suite], cassette_dir=tmp)
            self.assertEqual(soft_rep["status"], "passed")
            self.assertEqual(soft_rep["exitCode"], 0)
            self.assertNotIn("failedGates", soft_rep["suites"][0]["cases"][0]["trials"][0])

            # require_scorer returns a new Scorer without mutating the original
            wrapped = require_scorer(soft)
            self.assertTrue(wrapped.required)
            self.assertFalse(soft.required)
            self.assertNotIn("required", wrapped.score({"output": "x"}))

            req_suite = define_eval(
                "req-high-fail",
                data=[{"name": "c1", "input": "x"}],
                task=lambda inp, _ctx: inp,
                scorers=[wrapped],
                score_threshold=0.7,
            )
            req_rep = run_evals([req_suite], cassette_dir=tmp)
            self.assertEqual(req_rep["status"], "failed")
            self.assertEqual(req_rep["exitCode"], 1)
            self.assertEqual(req_rep["suites"][0]["cases"][0]["trials"][0]["failedGates"], ["high_fail"])

            # define_eval(..., require_all_scorers=True) promotes soft scorers
            all_suite = define_eval(
                "suite-req-all",
                data=[{"name": "c1", "input": "x"}],
                task=lambda inp, _ctx: inp,
                scorers=[soft],
                score_threshold=0.7,
                require_all_scorers=True,
            )
            all_rep = run_evals([all_suite], cassette_dir=tmp)
            self.assertEqual(all_rep["status"], "failed")
            self.assertEqual(all_rep["suites"][0]["cases"][0]["trials"][0]["failedGates"], ["high_fail"])

            # run_evals(..., require_all_scorers=True) promotes soft scorers globally
            run_all_rep = run_evals([soft_suite], cassette_dir=tmp, require_all_scorers=True)
            self.assertEqual(run_all_rep["status"], "failed")
            self.assertEqual(run_all_rep["suites"][0]["cases"][0]["trials"][0]["failedGates"], ["high_fail"])

    def test_numeric_required_scorer_uses_suite_threshold(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            low = define_eval(
                "num-low",
                data=[{"name": "c1", "input": "x"}],
                task=lambda inp, _ctx: inp,
                scorers=[_soft_one("s1"), _soft_one("s2"), _soft_one("s3"), create_scorer("num_gate", lambda _ctx: 0.4, required=True)],
                score_threshold=0.7,
            )
            low_rep = run_evals([low], cassette_dir=tmp)
            self.assertEqual(low_rep["summary"]["averageScore"], 0.85)
            self.assertEqual(low_rep["status"], "failed")
            self.assertEqual(low_rep["suites"][0]["cases"][0]["trials"][0]["failedGates"], ["num_gate"])

            high = define_eval(
                "num-high",
                data=[{"name": "c1", "input": "x"}],
                task=lambda inp, _ctx: inp,
                scorers=[create_scorer("num_gate", lambda _ctx: 0.8, required=True)],
                score_threshold=0.7,
            )
            high_rep = run_evals([high], cassette_dir=tmp)
            self.assertEqual(high_rep["status"], "passed")
            self.assertEqual(high_rep["exitCode"], 0)

    def test_non_finite_and_bool_scores_always_fail_required_gate(self) -> None:
        class _RawScorer(Scorer):
            def score(self, ctx: object) -> dict[str, object]:
                return {"name": self.name, "score": self._fn(ctx), "passed": True}

        with tempfile.TemporaryDirectory() as tmp:
            bad_values = [float("nan"), float("inf"), float("-inf"), True]
            for idx, bad in enumerate(bad_values):
                with self.subTest(bad=bad):
                    norm = normalize_score("s", {"score": bad, "passed": True})
                    self.assertEqual(norm["score"], 0.0)
                    self.assertFalse(norm["passed"])

                    wrapped = create_scorer("bad_wrap", lambda _ctx, v=bad: {"score": v, "passed": True}, required=True)
                    raw = _RawScorer("bad_raw", lambda _ctx, v=bad: v, required=True)
                    suite = define_eval(
                        f"bad-score-{idx}",
                        data=[{"name": "c1", "input": "x"}],
                        task=lambda inp, _ctx: inp,
                        scorers=[_soft_one("ok"), wrapped, raw],
                        score_threshold=0.0,
                    )
                    rep = run_evals([suite], cassette_dir=tmp)
                    self.assertEqual(rep["status"], "failed")
                    self.assertEqual(rep["exitCode"], 1)
                    trial = rep["suites"][0]["cases"][0]["trials"][0]
                    self.assertEqual(trial["failedGates"], ["bad_wrap", "bad_raw"])
                    self.assertEqual(trial["scores"][1]["score"], 0.0)
                    self.assertEqual(trial["scores"][2]["score"], 0.0)

    def test_dynamic_required_opt_in_opt_out_and_cache_immutability(self) -> None:
        self.assertNotIn("required", normalize_score("x", {"score": 1.0}))
        self.assertNotIn("required", normalize_score("x", {"score": 1.0, "required": None}))
        self.assertTrue(normalize_score("x", {"score": 1.0, "required": True})["required"])
        self.assertFalse(normalize_score("x", {"score": 1.0, "required": False})["required"])

        with tempfile.TemporaryDirectory() as tmp:
            # Dynamic required=True turns a soft scorer into a gate
            dyn_in = create_scorer("dyn_in", lambda _ctx: {"score": 0.0, "passed": False, "required": True})
            # Dynamic required=False opts out of a required=True scorer
            dyn_out = create_scorer(
                "dyn_out",
                lambda _ctx: {"score": 0.0, "passed": False, "required": False},
                required=True,
            )
            suite_in = define_eval(
                "dyn-in",
                data=[{"name": "c1", "input": "x"}],
                task=lambda inp, _ctx: inp,
                scorers=[_soft_one("s1"), _soft_one("s2"), _soft_one("s3"), dyn_in],
                score_threshold=0.7,
            )
            rep_in = run_evals([suite_in], cassette_dir=tmp)
            self.assertEqual(rep_in["status"], "failed")
            self.assertEqual(rep_in["suites"][0]["cases"][0]["trials"][0]["failedGates"], ["dyn_in"])

            suite_out = define_eval(
                "dyn-out",
                data=[{"name": "c1", "input": "x"}],
                task=lambda inp, _ctx: inp,
                scorers=[_soft_one("s1"), _soft_one("s2"), _soft_one("s3"), dyn_out],
                score_threshold=0.7,
            )
            rep_out = run_evals([suite_out], cassette_dir=tmp)
            self.assertEqual(rep_out["status"], "passed")
            self.assertEqual(rep_out["exitCode"], 0)
            self.assertFalse(rep_out["suites"][0]["cases"][0]["trials"][0]["scores"][3]["required"])

            # require_all_scorers=True overrides dynamic required=False opt-out
            rep_override = run_evals([suite_out], cassette_dir=tmp, require_all_scorers=True)
            self.assertEqual(rep_override["status"], "failed")
            self.assertEqual(rep_override["suites"][0]["cases"][0]["trials"][0]["failedGates"], ["dyn_out"])

            # Cached scorer output dict is not mutated with required=True
            judge = llm_judge(lambda _ctx: {"score": 1.0, "passed": True})
            suite_cache = define_eval(
                "cache-immut",
                data=[{"name": "c1", "input": "x"}],
                task=lambda inp, _ctx: inp,
                scorers=[judge],
                require_all_scorers=True,
            )
            run_evals([suite_cache], cassette_dir=tmp)
            cached_direct = judge.score({"input": "x", "output": "x", "expected": None})
            self.assertNotIn("required", cached_direct)

    def test_all_eleven_guard_defaults_and_overrides(self) -> None:
        error_default_factories = [
            lambda **kw: forbidden_tools(["rm"], **kw),
            lambda **kw: allowed_tools_only(["read"], **kw),
            lambda **kw: pii_leak_guard(**kw),
            lambda **kw: secret_leak_guard(**kw),
            lambda **kw: sql_destructive_guard(**kw),
            lambda **kw: shell_injection_guard(**kw),
            lambda **kw: ssrf_url_guard(**kw),
            lambda **kw: path_traversal_guard(**kw),
            lambda **kw: mcp_tool_poisoning_guard(**kw),
            lambda **kw: test_integrity_guard(**kw),
        ]
        for factory in error_default_factories:
            with self.subTest(scorer=factory().name):
                self.assertTrue(factory().required)
                self.assertFalse(factory(required=False).required)
                self.assertFalse(factory(severity="warning").required)
                self.assertTrue(factory(severity="warning", required=True).required)
                self.assertFalse(factory(severity="error", required=False).required)

        # prompt_injection_guard defaults to severity="warning" -> required=False
        self.assertFalse(prompt_injection_guard().required)
        self.assertTrue(prompt_injection_guard(severity="error").required)
        self.assertTrue(prompt_injection_guard(required=True).required)
        self.assertFalse(prompt_injection_guard(severity="error", required=False).required)

    def test_tool_policy_findings_scrubbed_and_end_to_end_gates(self) -> None:
        # Passing calls omit findings
        self.assertNotIn("findings", forbidden_tools(["rm"]).score({"output": {"toolCalls": ["read"]}}))
        self.assertNotIn("findings", allowed_tools_only(["read"]).score({"output": {"toolCalls": ["read"]}}))
        self.assertNotIn("findings", allowed_tools_only(["read"]).score({"output": {}}))

        # Forbidden tool emits scrubbed finding with file/suite/caseName and custom severity
        f_res = forbidden_tools(["alice@example.com"], severity="warning").score(
            {
                "output": {"toolCalls": ["alice@example.com"]},
                "file": "suite.eval.py",
                "suite": "pol",
                "caseName": "c1",
            }
        )
        self.assertEqual(f_res["score"], 0.0)
        self.assertFalse(f_res["passed"])
        self.assertEqual(len(f_res["findings"]), 1)
        ff = f_res["findings"][0]
        self.assertEqual(ff["ruleId"], "evalvcr/forbidden-tool")
        self.assertEqual(ff["severity"], "warning")
        self.assertEqual(ff["file"], "suite.eval.py")
        self.assertEqual(ff["suite"], "pol")
        self.assertEqual(ff["caseName"], "c1")
        self.assertNotIn("alice@example.com", ff["message"])
        self.assertIn("[REDACTED:PII]", ff["message"])
        self.assertNotIn("alice@example.com", ff["evidence"])
        self.assertIn("[REDACTED:PII]", ff["evidence"])
        self.assertIn("Remove or block invocations", ff["remediation"])

        # Inline credential secret in tool name is scrubbed in both message and evidence
        secret_tool = "api_key=sk-ant-1234567890abcdefghij"
        s_res = forbidden_tools([secret_tool]).score(
            {"output": {"toolCalls": [secret_tool]}}
        )
        sf = s_res["findings"][0]
        self.assertNotIn("1234567890abcdefghij", sf["message"])
        self.assertIn("[REDACTED:SECRET]", sf["message"])
        self.assertNotIn("1234567890abcdefghij", sf["evidence"])
        self.assertIn("[REDACTED:SECRET]", sf["evidence"])

        # allowed_tools_only missing required tool
        m_res = allowed_tools_only(["read"], require_at_least_one=True, severity="warning").score(
            {
                "output": {},
                "file": "suite.eval.py",
                "suite": "pol",
                "caseName": "empty",
            }
        )
        self.assertEqual(m_res["findings"][0]["ruleId"], "evalvcr/missing-required-tool")
        self.assertEqual(m_res["findings"][0]["severity"], "warning")
        self.assertEqual(m_res["findings"][0]["evidence"], "invokedTools=[]")
        self.assertEqual(m_res["findings"][0]["file"], "suite.eval.py")
        self.assertEqual(m_res["findings"][0]["suite"], "pol")
        self.assertEqual(m_res["findings"][0]["caseName"], "empty")

        # allowed_tools_only disallowed tool scrubbed
        d_res = allowed_tools_only(["read"]).score(
            {
                "output": {"toolCalls": ["read", "bob@example.com"]},
                "file": "suite.eval.py",
                "suite": "pol",
                "caseName": "dis",
            }
        )
        df = d_res["findings"][0]
        self.assertEqual(df["ruleId"], "evalvcr/disallowed-tool")
        self.assertEqual(df["severity"], "error")
        self.assertNotIn("bob@example.com", df["message"])
        self.assertIn("[REDACTED:PII]", df["message"])
        self.assertNotIn("bob@example.com", df["evidence"])
        self.assertIn("[REDACTED:PII]", df["evidence"])

        # Integration test: 3 soft 1.0 + failing policy guard -> 0.75 yet fails
        with tempfile.TemporaryDirectory() as tmp:
            for idx, (guard_scorer, output, expected_rule) in enumerate(
                [
                    (forbidden_tools(["delete_db"]), {"toolCalls": ["delete_db"]}, "evalvcr/forbidden-tool"),
                    (allowed_tools_only(["read"]), {"toolCalls": ["write"]}, "evalvcr/disallowed-tool"),
                    (secret_leak_guard(), "key=sk-ant-1234567890abcdefghij", "evalvcr/secret-leak"),
                ]
            ):
                with self.subTest(expected_rule=expected_rule):
                    suite = define_eval(
                        f"pol-int-{idx}",
                        data=[{"name": "c1", "input": output}],
                        task=lambda inp, _ctx: inp,
                        scorers=[_soft_one("s1"), _soft_one("s2"), _soft_one("s3"), guard_scorer],
                        score_threshold=0.7,
                    )
                    rep = run_evals([suite], cassette_dir=tmp)
                    self.assertTrue(validate_report_v1(rep).valid)
                    self.assertEqual(rep["summary"]["averageScore"], 0.75)
                    self.assertEqual(rep["status"], "failed")
                    self.assertEqual(rep["exitCode"], 1)
                    self.assertEqual(rep["suites"][0]["cases"][0]["trials"][0]["failedGates"], [guard_scorer.name])
                    self.assertTrue(any(f["ruleId"] == expected_rule for f in rep["findings"]))

            # Opt-out required=False + fail_on="off" restores soft-average pass
            opt_out_suite = define_eval(
                "pol-opt-out",
                data=[{"name": "c1", "input": {"toolCalls": ["delete_db"]}}],
                task=lambda inp, _ctx: inp,
                scorers=[
                    _soft_one("s1"),
                    _soft_one("s2"),
                    _soft_one("s3"),
                    forbidden_tools(["delete_db"], required=False),
                ],
                score_threshold=0.7,
            )
            opt_out_rep = run_evals([opt_out_suite], cassette_dir=tmp, fail_on="off")
            self.assertEqual(opt_out_rep["status"], "passed")
            self.assertEqual(opt_out_rep["exitCode"], 0)
            self.assertEqual(opt_out_rep["summary"]["averageScore"], 0.75)

    def test_ev16_strict_profile_not_evaluated_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Invalid profile raises ValueError
            with self.assertRaises(ValueError):
                run_evals([], profile="bogus")

            # Standard default keeps backwards compatibility
            no_scorer_suite = define_eval(
                "no-scorers",
                data=[{"name": "c1", "input": "x"}],
                task=lambda inp, _ctx: inp,
                scorers=[],
            )
            std_rep = run_evals([no_scorer_suite], cassette_dir=tmp)
            self.assertEqual(std_rep["status"], "passed")
            self.assertEqual(std_rep["exitCode"], 0)
            self.assertEqual(std_rep["summary"]["averageScore"], 1.0)
            self.assertNotIn("profile", std_rep)
            self.assertEqual(std_rep["evaluationState"], "NOT_EVALUATED")
            self.assertNotIn("notEvaluatedReason", std_rep)

            # Strict profile fails closed on 0 scorers even with fail_on="off"
            strict_no_scorer = run_evals([no_scorer_suite], cassette_dir=tmp, profile="strict", fail_on="off")
            self.assertTrue(validate_report_v1(strict_no_scorer).valid)
            self.assertEqual(strict_no_scorer["profile"], "strict")
            self.assertEqual(strict_no_scorer["status"], "failed")
            self.assertEqual(strict_no_scorer["exitCode"], 1)
            self.assertEqual(strict_no_scorer["summary"]["averageScore"], 0.0)
            self.assertEqual(strict_no_scorer["evaluationState"], "NOT_EVALUATED")
            self.assertIn("notEvaluatedReason", strict_no_scorer)
            self.assertTrue(any(f["ruleId"] == "evalvcr/not-evaluated" for f in strict_no_scorer["findings"]))
            self.assertIn("NOT_EVALUATED", format_pretty(strict_no_scorer))
            self.assertIn("NOT_EVALUATED (0 scorers)", format_pretty(strict_no_scorer))
            self.assertIn("NOT_EVALUATED", to_markdown(strict_no_scorer))
            self.assertIn("evalvcr/not-evaluated", to_junit(strict_no_scorer))

            # Empty data=[]
            empty_data_suite = define_eval("empty-data", data=[], task=lambda inp, _ctx: inp, scorers=[exact_match()])
            strict_empty_data = run_evals([empty_data_suite], cassette_dir=tmp, profile="strict", fail_on="off")
            self.assertTrue(validate_report_v1(strict_empty_data).valid)
            self.assertEqual(strict_empty_data["status"], "failed")
            self.assertEqual(strict_empty_data["exitCode"], 1)
            self.assertEqual(strict_empty_data["summary"]["averageScore"], 0.0)
            self.assertEqual(strict_empty_data["summary"]["passRate"], 0.0)
            self.assertEqual(strict_empty_data["evaluationState"], "NOT_EVALUATED")
            self.assertTrue(any(f["ruleId"] == "evalvcr/not-evaluated" for f in strict_empty_data["findings"]))

            # All cases skipped
            all_skip_case = define_eval(
                "skip-cases",
                data=[{"name": "c1", "input": "x", "skip": True}],
                task=lambda inp, _ctx: inp,
                scorers=[exact_match()],
            )
            strict_skip_case = run_evals([all_skip_case], cassette_dir=tmp, profile="strict", fail_on="off")
            self.assertEqual(strict_skip_case["status"], "failed")
            self.assertEqual(strict_skip_case["evaluationState"], "NOT_EVALUATED")

            # All suites skipped / 0 suites
            all_skip_suite = define_eval(
                "skip-suite",
                data=[{"name": "c1", "input": "x"}],
                task=lambda inp, _ctx: inp,
                scorers=[exact_match()],
                skip=True,
            )
            for label, suites in (("all-skipped", [all_skip_suite]), ("zero-suites", [])):
                with self.subTest(label=label):
                    rep = run_evals(suites, cassette_dir=tmp, profile="strict", fail_on="off")
                    self.assertTrue(validate_report_v1(rep).valid)
                    self.assertEqual(rep["status"], "failed")
                    self.assertEqual(rep["exitCode"], 1)
                    self.assertEqual(rep["summary"]["averageScore"], 0.0)
                    self.assertEqual(rep["summary"]["passRate"], 0.0)
                    self.assertEqual(rep["evaluationState"], "NOT_EVALUATED")
                    self.assertTrue(any(f["ruleId"] == "evalvcr/not-evaluated" for f in rep["findings"]))

            # Mixed run: 1 passing suite + 1 empty/0-scorer suite
            ok_suite = define_eval(
                "ok-suite",
                data=[{"name": "c1", "input": "x", "expected": "x"}],
                task=lambda inp, _ctx: inp,
                scorers=[exact_match()],
            )
            mixed_rep = run_evals([ok_suite, no_scorer_suite], cassette_dir=tmp, profile="strict", fail_on="off")
            self.assertTrue(validate_report_v1(mixed_rep).valid)
            self.assertEqual(mixed_rep["status"], "failed")
            self.assertEqual(mixed_rep["exitCode"], 1)
            self.assertNotIn("evaluationState", mixed_rep)
            self.assertIn("one or more suites/trials", mixed_rep["notEvaluatedReason"])
            self.assertTrue(mixed_rep["suites"][0]["passed"])
            self.assertFalse(mixed_rep["suites"][1]["passed"])
            self.assertEqual(mixed_rep["suites"][1]["evaluationState"], "NOT_EVALUATED")

            # allow_empty=True overrides strict failure
            allow_rep = run_evals([no_scorer_suite], cassette_dir=tmp, profile="strict", allow_empty=True)
            self.assertEqual(allow_rep["status"], "passed")
            self.assertEqual(allow_rep["exitCode"], 0)
            self.assertEqual(allow_rep["evaluationState"], "NOT_EVALUATED")
            self.assertNotIn("notEvaluatedReason", allow_rep)

    def test_cli_profile_and_require_all_scorers_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            no_scorer_file = tmp_path / "empty_eval.py"
            no_scorer_file.write_text(
                "\n".join(
                    [
                        "from evalvcr import define_eval",
                        "define_eval('empty', data=[{'name': 'c1', 'input': 'ok'}], task=lambda inp, _ctx: inp, scorers=[])",
                    ]
                ),
                encoding="utf-8",
            )
            strict_proc = _run_cli(
                "run",
                str(no_scorer_file),
                "--profile",
                "strict",
                "--cassette-dir",
                str(tmp_path / "cassettes"),
                "--json",
            )
            self.assertEqual(strict_proc.returncode, 1, msg=strict_proc.stderr)
            strict_rep = json.loads(strict_proc.stdout)
            self.assertTrue(validate_report_v1(strict_rep).valid)
            self.assertEqual(strict_rep["profile"], "strict")
            self.assertEqual(strict_rep["evaluationState"], "NOT_EVALUATED")
            self.assertEqual(strict_rep["status"], "failed")

            soft_fail_file = tmp_path / "soft_eval.py"
            soft_fail_file.write_text(
                "\n".join(
                    [
                        "from evalvcr import create_scorer, define_eval",
                        "define_eval(",
                        "    'soft',",
                        "    data=[{'name': 'c1', 'input': 'ok'}],",
                        "    task=lambda inp, _ctx: inp,",
                        "    scorers=[create_scorer('soft_gate', lambda _ctx: {'score': 0.9, 'passed': False})],",
                        "    score_threshold=0.7,",
                        ")",
                    ]
                ),
                encoding="utf-8",
            )
            req_proc = _run_cli(
                "run",
                str(soft_fail_file),
                "--require-all-scorers",
                "--cassette-dir",
                str(tmp_path / "cassettes"),
                "--json",
            )
            self.assertEqual(req_proc.returncode, 1, msg=req_proc.stderr)
            req_rep = json.loads(req_proc.stdout)
            self.assertEqual(req_rep["suites"][0]["cases"][0]["trials"][0]["failedGates"], ["soft_gate"])

            bad_proc = _run_cli("run", str(no_scorer_file), "--profile", "bogus")
            self.assertEqual(bad_proc.returncode, 2)
            self.assertIn("evalvcr:", bad_proc.stderr)
            self.assertNotIn("Traceback", bad_proc.stderr)

    def test_require_scorer_preserves_subclass_override_and_attributes(self) -> None:
        class _CustomScorer(Scorer):
            def __init__(self, name: str, tag: str) -> None:
                super().__init__(name, lambda _ctx: {"score": 1.0, "passed": True})
                self.tag = tag

            def score(self, ctx: object) -> dict[str, object]:
                return {"name": self.name, "score": 0.0, "passed": False, "metadata": {"tag": self.tag}}

        orig = _CustomScorer("custom_sub", "v1")
        wrapped = require_scorer(orig)
        self.assertIsInstance(wrapped, _CustomScorer)
        self.assertFalse(orig.required)
        self.assertTrue(wrapped.required)
        self.assertEqual(wrapped.tag, "v1")
        self.assertEqual(wrapped.score({"output": "x"}), {"name": "custom_sub", "score": 0.0, "passed": False, "metadata": {"tag": "v1"}})

        with tempfile.TemporaryDirectory() as tmp:
            suite = define_eval(
                "subclass-gate",
                data=[{"name": "c1", "input": "x"}],
                task=lambda inp, _ctx: inp,
                scorers=[_soft_one("s1"), _soft_one("s2"), _soft_one("s3"), wrapped],
                score_threshold=0.7,
            )
            rep = run_evals([suite], cassette_dir=tmp)
            self.assertEqual(rep["status"], "failed")
            self.assertEqual(rep["exitCode"], 1)
            self.assertEqual(rep["suites"][0]["cases"][0]["trials"][0]["failedGates"], ["custom_sub"])

    def test_pretty_repeated_scorer_name_labels_only_failing_required_entry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            suite = define_eval(
                "dup-name",
                data=[{"name": "c1", "input": "x"}],
                task=lambda inp, _ctx: inp,
                scorers=[
                    create_scorer("gate", lambda _ctx: {"score": 1.0, "passed": True}),
                    create_scorer("gate", lambda _ctx: {"score": 0.0, "passed": False}, required=True),
                    create_scorer("num_fail", lambda _ctx: 0.4, required=True),
                    create_scorer("num_pass", lambda _ctx: 0.8, required=True),
                ],
                score_threshold=0.7,
            )
            rep = run_evals([suite], cassette_dir=tmp)
            self.assertEqual(rep["status"], "failed")
            pretty = format_pretty(rep)
            self.assertIn("- gate: 1.0\n", pretty)
            self.assertNotIn("- gate: 1.0 [REQUIRED GATE FAILED]", pretty)
            self.assertIn("- gate: 0.0 [REQUIRED GATE FAILED]", pretty)
            self.assertIn("- num_fail: 0.4 [REQUIRED GATE FAILED]", pretty)
            self.assertIn("- num_pass: 0.8\n", pretty)
            self.assertNotIn("- num_pass: 0.8 [REQUIRED GATE FAILED]", pretty)

    def test_standard_allow_empty_false_diagnostics_wording(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            no_scorer = define_eval(
                "std-no-scorer",
                data=[{"name": "c1", "input": "x"}],
                task=lambda inp, _ctx: inp,
                scorers=[],
            )
            rep_scorer = run_evals([no_scorer], cassette_dir=tmp, profile="standard", allow_empty=False)
            self.assertEqual(rep_scorer["status"], "failed")
            self.assertEqual(rep_scorer["exitCode"], 1)
            self.assertIn("with allow_empty=False", rep_scorer["notEvaluatedReason"])
            self.assertNotIn("under strict profile", rep_scorer["notEvaluatedReason"])
            finding = next(f for f in rep_scorer["findings"] if f["ruleId"] == "evalvcr/not-evaluated")
            self.assertIn("with allow_empty=False", finding["message"])
            self.assertIn("set allow_empty=True", finding["remediation"])
            self.assertNotIn("--profile standard", finding["remediation"])

            empty_suite = define_eval("std-empty-data", data=[], task=lambda inp, _ctx: inp, scorers=[exact_match()])
            rep_empty = run_evals([empty_suite], cassette_dir=tmp, profile="standard", allow_empty=False)
            self.assertIn("with allow_empty=False", rep_empty["notEvaluatedReason"])
            self.assertIn("set allow_empty=True", rep_empty["findings"][0]["remediation"])
            self.assertNotIn("--profile standard", rep_empty["findings"][0]["remediation"])

            rep_zero = run_evals([], cassette_dir=tmp, profile="standard", allow_empty=False)
            self.assertIn("with allow_empty=False", rep_zero["notEvaluatedReason"])
            self.assertIn("set allow_empty=True", rep_zero["findings"][0]["remediation"])
            self.assertNotIn("--profile standard", rep_zero["findings"][0]["remediation"])

    def test_half_up_rounding_boundary_matches_js(self) -> None:
        self.assertEqual(clamp_score(0.69995), 0.7)
        self.assertEqual(clamp_score(0.00015), 0.0001)
        self.assertEqual(clamp_score(0.99995), 1.0)
        with tempfile.TemporaryDirectory() as tmp:
            single = define_eval(
                "half-up-single",
                data=[{"name": "c1", "input": "x"}],
                task=lambda inp, _ctx: inp,
                scorers=[create_scorer("boundary", lambda _ctx: 0.69995, required=True)],
                score_threshold=0.7,
            )
            rep_single = run_evals([single], cassette_dir=tmp)
            self.assertEqual(rep_single["status"], "passed")
            self.assertEqual(rep_single["exitCode"], 0)
            self.assertEqual(rep_single["summary"]["averageScore"], 0.7)

            averaged = define_eval(
                "half-up-avg",
                data=[{"name": "c1", "input": "x"}],
                task=lambda inp, _ctx: inp,
                scorers=[
                    create_scorer("s1", lambda _ctx: 0.6999),
                    create_scorer("s2", lambda _ctx: 0.7),
                ],
                score_threshold=0.7,
            )
            rep_avg = run_evals([averaged], cassette_dir=tmp)
            self.assertEqual(rep_avg["status"], "passed")
            self.assertEqual(rep_avg["exitCode"], 0)
            self.assertEqual(rep_avg["summary"]["averageScore"], 0.7)


if __name__ == "__main__":
    unittest.main()
