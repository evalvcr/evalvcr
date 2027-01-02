# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/src/evalvcr/runner.py
# language: Python >= 3.10 | zero external deps | deterministic eval runner & suite registry

from __future__ import annotations

import asyncio
import contextvars
import copy
import fnmatch
import importlib.util
import inspect
import math
import os
import sys
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Sequence

from evalvcr.cassette import (
    CassetteDriftError,
    CassetteMissError,
    CassetteVCR,
    sanitize_cassette_name,
)
from evalvcr.faults import (
    DEFAULT_FAULT_SEED,
    create_seeded_rng,
    validate_fault_rules,
)
from evalvcr.normalizers import RequestNormalizer
from evalvcr.report import build_report
from evalvcr.scorers import Scorer, ScorerInput
from evalvcr.scrub import sanitize_report_for_persistence, scrub_text

_active_traces_var: contextvars.ContextVar[list[dict[str, Any]] | None] = (
    contextvars.ContextVar("evalvcr_active_traces", default=None)
)

_registered_suites: list[dict[str, Any]] = []

_EVAL_GLOBS: tuple[str, ...] = ("*_eval.py", "eval_*.py", "*.eval.py")
_PRUNE_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".venv",
        "venv",
        ".git",
        "__pycache__",
        "node_modules",
        "dist",
        "build",
        ".evalvcr",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        "site-packages",
    }
)


def report_trace(span: dict[str, Any]) -> None:
    traces = _active_traces_var.get()
    if traces is None:
        return
    entry = dict(span)
    if not entry.get("spanId"):
        entry["spanId"] = str(uuid.uuid4())
    traces.append(entry)


@dataclass
class EvalContext:
    vcr: CassetteVCR
    trial_index: int
    _traces: list[dict[str, Any]] = field(default_factory=list)

    def report_trace(self, span: dict[str, Any]) -> None:
        entry = dict(span)
        if not entry.get("spanId"):
            entry["spanId"] = str(uuid.uuid4())
        self._traces.append(entry)


def get_registered_suites() -> list[dict[str, Any]]:
    return list(_registered_suites)


def clear_registered_suites() -> None:
    _registered_suites.clear()


def define_eval(
    name: str,
    *,
    data: list[dict[str, Any]] | Callable[[], list[dict[str, Any]]],
    task: Callable[[Any, EvalContext], Any],
    scorers: list[Scorer] | None = None,
    trial_count: int = 1,
    score_threshold: float = 0.7,
    only: bool = False,
    skip: bool = False,
    cassette: str | None = None,
    cassette_dir: str | None = None,
    mode: str | None = None,
    request_normalizers: Sequence[RequestNormalizer] | None = None,
    faults: Sequence[dict[str, Any]] | None = None,
    fault_seed: int = DEFAULT_FAULT_SEED,
    columns: Callable[[dict[str, Any]], list[dict[str, Any]]] | None = None,
    file: str | None = None,
    require_all_scorers: bool = False,
) -> dict[str, Any]:
    if trial_count < 1:
        raise ValueError("trial_count must be >= 1")
    if faults is not None:
        validate_fault_rules(faults)
    create_seeded_rng(fault_seed)
    suite_def = {
        "id": str(uuid.uuid4()),
        "name": name,
        "file": file or "",
        "options": {
            "data": data,
            "task": task,
            "scorers": list(scorers or []),
            "trialCount": trial_count,
            "scoreThreshold": float(score_threshold),
            "only": only,
            "skip": skip,
            "cassette": cassette,
            "cassetteDir": cassette_dir,
            "mode": mode,
            "requestNormalizers": list(request_normalizers) if request_normalizers else None,
            "faults": copy.deepcopy(list(faults)) if faults is not None else None,
            "faultSeed": fault_seed,
            "columns": columns,
            "requireAllScorers": bool(require_all_scorers),
        },
    }
    _registered_suites.append(suite_def)
    return suite_def


def _matches_eval_name(name: str) -> bool:
    return any(fnmatch.fnmatch(name, pattern) for pattern in _EVAL_GLOBS)


def _discover_eval_files(paths: list[str | Path]) -> list[Path]:
    targets: list[Path] = []
    search_roots = [Path(p) for p in paths] if paths else [Path(".")]
    for root in search_roots:
        if not root.exists():
            raise FileNotFoundError(f"Path does not exist: {root}")
        if root.is_file():
            targets.append(root)
            continue
        if not root.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(
                name for name in dirnames if name not in _PRUNE_DIR_NAMES
            )
            for filename in sorted(filenames):
                if not _matches_eval_name(filename):
                    continue
                match = Path(dirpath) / filename
                if match not in targets:
                    targets.append(match)
    return targets


def _trace_kind(interaction_kind: str) -> str:
    if interaction_kind.startswith("llm."):
        return "llm"
    if interaction_kind.startswith("mcp."):
        return "mcp"
    if interaction_kind.startswith("tool."):
        return "tool"
    return "custom"


def _auto_trace_span(interaction: dict[str, Any]) -> dict[str, Any]:
    kind = str(interaction.get("kind") or "")
    request = interaction.get("request") if isinstance(interaction.get("request"), dict) else {}
    sdk = request.get("sdk") if isinstance(request.get("sdk"), dict) else {}
    mcp = request.get("mcp") if isinstance(request.get("mcp"), dict) else {}
    mcp_params = mcp.get("params") if isinstance(mcp.get("params"), dict) else {}
    body = request.get("body") if isinstance(request.get("body"), dict) else {}
    usage = interaction.get("usage") if isinstance(interaction.get("usage"), dict) else {}
    response = interaction.get("response") if isinstance(interaction.get("response"), dict) else {}
    attributes: dict[str, Any] = {
        "provider": interaction.get("provider"),
        "target": request.get("target"),
    }
    model = sdk.get("model") or body.get("model")
    if model is not None:
        attributes["model"] = model
    tool_name = mcp_params.get("name") or mcp.get("method") or body.get("name") or body.get("tool")
    if tool_name is not None:
        attributes["toolName"] = tool_name
    arguments = mcp_params.get("arguments")
    if arguments is None:
        arguments = mcp.get("params")
    if arguments is None and "arguments" in body:
        arguments = body.get("arguments")
    if arguments is not None:
        attributes["arguments"] = arguments
    if usage:
        attributes["tokens"] = {
            key: usage.get(key)
            for key in ("inputTokens", "outputTokens", "totalTokens")
            if key in usage
        }
    status = "ok"
    http_status = response.get("status")
    if isinstance(http_status, int) and not isinstance(http_status, bool) and http_status >= 400:
        status = "error"
    mcp_body = response.get("mcp") if isinstance(response.get("mcp"), dict) else {}
    if mcp_body.get("error") is not None:
        status = "error"
    return {
        "spanId": str(uuid.uuid4()),
        "name": kind or "interaction",
        "kind": _trace_kind(kind),
        "startMs": 0,
        "durationMs": interaction.get("durationMs", 0),
        "status": status,
        "attributes": attributes,
    }


def _fault_trace_span(fault_event: dict[str, Any]) -> dict[str, Any]:
    return {
        "spanId": str(uuid.uuid4()),
        "name": f"{fault_event['kind']} {fault_event['provider']}",
        "kind": _trace_kind(str(fault_event["kind"])),
        "startMs": 0,
        "durationMs": 0,
        "status": "error",
        "attributes": {
            "provider": fault_event["provider"],
            "target": fault_event["target"],
            "evalvcr.fault.injected": True,
            "evalvcr.fault.type": fault_event["faultType"],
            "evalvcr.fault.id": fault_event["ruleId"],
            "evalvcr.fault.attempt": fault_event["attempt"],
            "evalvcr.fault.consumedInteraction": fault_event["consumedInteraction"],
        },
    }


def _trial_interactions(vcr: CassetteVCR) -> list[dict[str, Any]]:
    if vcr.is_recording_effective_mode():
        return [item for item in vcr._captured if isinstance(item, dict)]
    return [
        vcr._recorded[idx]
        for idx in sorted(vcr._consumed_indices)
        if idx < len(vcr._recorded) and idx not in vcr._fault_consumed_indices
    ]


def _sum_trial_usage(vcr: CassetteVCR) -> tuple[dict[str, Any], bool]:
    usage_totals = {
        "inputTokens": 0,
        "outputTokens": 0,
        "totalTokens": 0,
        "costUsd": 0.0,
    }
    has_usage = False
    for interaction in _trial_interactions(vcr):
        usage = interaction.get("usage")
        if isinstance(usage, dict):
            has_usage = True
            usage_totals["inputTokens"] += int(usage.get("inputTokens") or 0)
            usage_totals["outputTokens"] += int(usage.get("outputTokens") or 0)
            usage_totals["totalTokens"] += int(usage.get("totalTokens") or 0)
            usage_totals["costUsd"] += float(usage.get("costUsd") or 0.0)
    return usage_totals, has_usage


def load_eval_files(paths: list[str | Path]) -> list[Path]:
    files = _discover_eval_files(paths)
    for idx, file_path in enumerate(files):
        module_name = f"_evalvcr_user_suite_{idx}_{file_path.stem}"
        spec = importlib.util.spec_from_file_location(module_name, file_path)
        if spec is None or spec.loader is None:
            raise RuntimeError(f"Unable to load eval file: {file_path}")
        module = importlib.util.module_from_spec(spec)
        parent = str(file_path.parent)
        if parent not in sys.path:
            sys.path.insert(0, parent)
        sys.modules[module_name] = module
        before_count = len(_registered_suites)
        spec.loader.exec_module(module)
        for suite in _registered_suites[before_count:]:
            if not suite.get("file"):
                suite["file"] = str(file_path)
    return files


def _round4(value: float) -> float:
    if not math.isfinite(value):
        return 0.0
    return math.floor(float(f"{float(value):.15g}") * 10000.0 + 0.5) / 10000.0


def _run_case(
    suite_def: dict[str, Any],
    case_data: dict[str, Any],
    case_index: int,
    *,
    effective_mode: str,
    cassette_dir: str,
    case_count: int = 1,
    require_all_scorers: bool = False,
    allow_empty_effective: bool = True,
    strict_profile: bool = False,
) -> tuple[dict[str, Any], bool, bool, bool, list[dict[str, Any]]]:
    opts = suite_def["options"]
    case_name = str(case_data.get("name") or f"case-{case_index + 1}")
    trial_count = int(opts["trialCount"])
    scorers: list[Scorer] = opts["scorers"]
    suite_threshold = float(opts["scoreThreshold"])
    effective_require_all = bool(require_all_scorers or opts.get("requireAllScorers"))
    resolved_cassette_dir = cassette_dir

    if case_data.get("cassette"):
        base_cassette_name = case_data["cassette"]
    elif opts.get("cassette"):
        base_cassette_name = str(opts["cassette"])
        if case_count > 1:
            base_cassette_name = f"{base_cassette_name}--{case_name}"
    else:
        base_cassette_name = f"{suite_def['name']}--{case_name}"

    trials: list[dict[str, Any]] = []
    case_start = time.perf_counter()
    last_cassette_path: str | None = None
    has_unhandled = False
    has_cassette_fail = False
    has_not_evaluated_failure = False
    not_evaluated_findings: list[dict[str, Any]] = []

    for trial_idx in range(trial_count):
        trial_cassette_name = (
            base_cassette_name
            if trial_count == 1
            else f"{base_cassette_name}-trial-{trial_idx + 1}"
        )
        vcr = CassetteVCR(
            sanitize_cassette_name(trial_cassette_name),
            cassette_dir=resolved_cassette_dir,
            mode=effective_mode,
            profile="strict" if strict_profile else "standard",
            request_normalizers=opts.get("requestNormalizers"),
            faults=opts.get("faults"),
            fault_seed=opts.get("faultSeed", DEFAULT_FAULT_SEED),
        )
        last_cassette_path = str(vcr.cassette_path)

        traces: list[dict[str, Any]] = []
        ctx = EvalContext(vcr=vcr, trial_index=trial_idx, _traces=traces)
        token = _active_traces_var.set(traces)
        trial_start = time.perf_counter()
        output: Any = None
        error_msg: str | None = None
        trial_drift: dict[str, Any] | None = None

        events_before = len(vcr._trace_events)
        try:
            task = opts["task"]
            if inspect.iscoroutinefunction(task):
                output = asyncio.run(task(case_data.get("input"), ctx))
            else:
                output = task(case_data.get("input"), ctx)
                if inspect.iscoroutine(output):
                    output = asyncio.run(output)
            vcr.save_if_dirty()
            vcr.verify_complete()
        except (CassetteDriftError, CassetteMissError) as exc:
            has_cassette_fail = True
            error_msg = scrub_text(str(exc))
            drift: dict[str, Any] = {}
            if isinstance(exc.cassette_name, str) and exc.cassette_name:
                clean_cassette = scrub_text(exc.cassette_name)
                if clean_cassette:
                    drift["cassette"] = clean_cassette
            if (
                isinstance(exc, CassetteDriftError)
                and isinstance(exc.seq, int)
                and not isinstance(exc.seq, bool)
                and 0 <= exc.seq <= (2**53 - 1)
            ):
                drift["seq"] = exc.seq
            if isinstance(exc.diffs, list) and exc.diffs and isinstance(exc.diffs[0], dict):
                raw_path = exc.diffs[0].get("path")
                if isinstance(raw_path, str) and raw_path:
                    clean_path = scrub_text(raw_path)
                    if clean_path:
                        drift["firstDiffPath"] = clean_path
            if drift:
                trial_drift = drift
        except Exception as exc:
            has_unhandled = True
            error_msg = scrub_text(f"{type(exc).__name__}: {exc}")
        finally:
            vcr.clear_ephemeral_state()
            for ev_kind, ev_payload in vcr._trace_events[events_before:]:
                if ev_kind == "fault":
                    traces.append(_fault_trace_span(ev_payload))
                else:
                    traces.append(_auto_trace_span(ev_payload))
            _active_traces_var.reset(token)

        trial_duration = round((time.perf_counter() - trial_start) * 1000.0, 2)
        usage_totals, has_usage = _sum_trial_usage(vcr)

        scorer_results: list[dict[str, Any]] = []
        failed_gates: list[str] = []
        trial_eval_state: str | None = None
        if error_msg is not None:
            trial_score = 0.0
            trial_passed = False
        elif len(scorers) == 0:
            trial_eval_state = "NOT_EVALUATED"
            if not allow_empty_effective:
                trial_score = 0.0
                trial_passed = False
                has_not_evaluated_failure = True
                policy_label = "under strict profile" if strict_profile else "with allow_empty=False"
                policy_hint = (
                    "or run with --profile standard."
                    if strict_profile
                    else "or set allow_empty=True."
                )
                not_evaluated_findings.append(
                    {
                        "ruleId": "evalvcr/not-evaluated",
                        "severity": "error",
                        "message": f"NOT_EVALUATED: trial ran with 0 scorers {policy_label}.",
                        "file": suite_def.get("file") or "inline",
                        "suite": suite_def["name"],
                        "caseName": case_name,
                        "remediation": f"Attach at least one scorer to the suite {policy_hint}",
                    }
                )
            else:
                trial_score = 1.0
                trial_passed = True
        else:
            for scorer in scorers:
                scorer_ctx = ScorerInput(
                    input=case_data.get("input"),
                    output=output,
                    expected=case_data.get("expected"),
                    traces=traces,
                    usage=usage_totals if has_usage else None,
                    duration_ms=trial_duration,
                    metadata=case_data.get("metadata"),
                    file=suite_def.get("file") or None,
                    suite=suite_def["name"],
                    case_name=case_name,
                )
                try:
                    raw_res = scorer.score(scorer_ctx)
                except Exception as exc:
                    error_msg = scrub_text(f"{type(exc).__name__}: {exc}")
                    scorer_results.append(
                        {
                            "name": getattr(scorer, "name", type(scorer).__name__),
                            "score": 0.0,
                            "passed": False,
                            "error": error_msg,
                        }
                    )
                    has_unhandled = True
                    break
                res = dict(raw_res)
                raw_score = res.get("score")
                valid_score = (
                    isinstance(raw_score, (int, float))
                    and not isinstance(raw_score, bool)
                    and math.isfinite(float(raw_score))
                )
                clamped_score = min(1.0, max(0.0, float(raw_score))) if valid_score else 0.0
                res["score"] = clamped_score
                is_required = res.get("required") is True or (
                    res.get("required") is not False and getattr(scorer, "required", False) is True
                )
                is_gate = is_required or effective_require_all
                normalized_passed = (
                    False
                    if not valid_score
                    else (
                        bool(res["passed"])
                        if "passed" in res and res["passed"] is not None
                        else None
                    )
                )
                if normalized_passed is not None:
                    res["passed"] = normalized_passed
                elif "passed" in res:
                    del res["passed"]
                scorer_passed = (
                    False
                    if not valid_score
                    else (
                        normalized_passed
                        if normalized_passed is not None
                        else clamped_score >= suite_threshold
                    )
                )
                if is_gate:
                    res["required"] = True
                if is_gate and not scorer_passed:
                    failed_gates.append(
                        str(res.get("name") or getattr(scorer, "name", type(scorer).__name__))
                    )
                scorer_results.append(res)
            if error_msg is not None:
                trial_score = 0.0
                trial_passed = False
            else:
                trial_score = _round4(
                    sum(float(s["score"]) for s in scorer_results) / len(scorer_results)
                )
                trial_passed = (
                    error_msg is None
                    and len(failed_gates) == 0
                    and trial_score >= suite_threshold
                )

        trial_entry: dict[str, Any] = {
            "trialIndex": trial_idx,
            "score": trial_score,
            "passed": trial_passed,
            "durationMs": trial_duration,
            "output": output,
            "scores": scorer_results,
            "traces": traces,
        }
        if failed_gates:
            trial_entry["failedGates"] = failed_gates
        if trial_eval_state is not None:
            trial_entry["evaluationState"] = trial_eval_state
        if error_msg is not None:
            trial_entry["error"] = error_msg
        if trial_drift is not None:
            trial_entry["drift"] = trial_drift
        if has_usage:
            usage_totals["costUsd"] = round(usage_totals["costUsd"], 6)
            trial_entry["usage"] = usage_totals
        trials.append(trial_entry)

    case_duration = round((time.perf_counter() - case_start) * 1000.0, 2)
    case_eval_state: str | None = None
    if not trials:
        avg_score = 1.0 if allow_empty_effective else 0.0
        case_passed = allow_empty_effective
        case_eval_state = "NOT_EVALUATED"
        if not allow_empty_effective:
            has_not_evaluated_failure = True
    else:
        avg_score = _round4(sum(float(t["score"]) for t in trials) / len(trials))
        case_passed = (
            avg_score >= suite_threshold
            and all(t["passed"] for t in trials)
            and all("error" not in t for t in trials)
        )
        if all(t.get("evaluationState") == "NOT_EVALUATED" for t in trials):
            case_eval_state = "NOT_EVALUATED"

    case_entry: dict[str, Any] = {
        "id": str(uuid.uuid4()),
        "name": case_name,
        "input": case_data.get("input"),
        "averageScore": avg_score,
        "passed": case_passed,
        "durationMs": case_duration,
        "trials": trials,
    }
    if case_eval_state is not None:
        case_entry["evaluationState"] = case_eval_state
    if "expected" in case_data:
        case_entry["expected"] = case_data["expected"]
    if trials:
        case_entry["output"] = trials[-1]["output"]
    if last_cassette_path is not None:
        case_entry["cassettePath"] = last_cassette_path
    if opts.get("columns") is not None and trials:
        last_scores = trials[-1]["scores"]
        try:
            case_entry["columns"] = opts["columns"](
                {
                    "input": case_data.get("input"),
                    "output": trials[-1]["output"],
                    "expected": case_data.get("expected"),
                    "scores": last_scores,
                }
            )
        except Exception as exc:
            case_entry["columnsError"] = scrub_text(f"{type(exc).__name__}: {exc}")
            if trials and "error" not in trials[-1]:
                trials[-1]["error"] = case_entry["columnsError"]
                trials[-1]["passed"] = False
                trials[-1]["score"] = 0.0
            case_entry["passed"] = False
            case_entry["averageScore"] = 0.0
            has_unhandled = True
    return case_entry, has_unhandled, has_cassette_fail, has_not_evaluated_failure, not_evaluated_findings


def run_evals(
    suites: list[dict[str, Any]] | None = None,
    *,
    mode: str = "replay",
    threshold: float | None = None,
    fail_on: str = "error",
    cassette_dir: str = ".evalvcr/cassettes",
    run_id: str | None = None,
    mode_explicit: bool = False,
    cassette_dir_explicit: bool = False,
    filter_pattern: str | None = None,
    profile: str = "standard",
    require_all_scorers: bool = False,
    allow_empty: bool | None = None,
    sanitize_report: bool = True,
) -> dict[str, Any]:
    if profile not in ("standard", "strict"):
        raise ValueError(f'Invalid eval profile "{profile}". Expected standard|strict.')
    strict_profile = profile == "strict"
    allow_empty_effective = (not strict_profile) if allow_empty is None else bool(allow_empty)

    run_start = time.perf_counter()
    target_suites = list(suites if suites is not None else _registered_suites)
    if filter_pattern:
        def _matches(name: str) -> bool:
            if any(ch in filter_pattern for ch in "*?[]"):
                return fnmatch.fnmatch(name.lower(), filter_pattern.lower())
            return filter_pattern.lower() in name.lower()

        filtered: list[dict[str, Any]] = []
        for suite in target_suites:
            opts = suite.get("options") if isinstance(suite.get("options"), dict) else {}
            if opts.get("skip"):
                continue
            name_hit = _matches(str(suite.get("name", ""))) or _matches(str(suite.get("file", "")))
            raw_data = opts.get("data")
            if name_hit:
                filtered.append(suite)
                continue
            if callable(raw_data):
                resolved_cases = list(raw_data())
            else:
                resolved_cases = list(raw_data or [])
            matched_cases = [
                case
                for case in resolved_cases
                if isinstance(case, dict) and _matches(str(case.get("name", "")))
            ]
            if matched_cases:
                filtered.append({**suite, "options": {**opts, "data": matched_cases}})
        target_suites = filtered

    eligible_suites = [s for s in target_suites if not s["options"].get("skip")]
    has_only = any(s["options"].get("only") for s in eligible_suites)
    selected_suites = [
        s for s in eligible_suites if not has_only or s["options"].get("only")
    ]

    report_suites: list[dict[str, Any]] = []
    effective_global_threshold = float(threshold) if threshold is not None else 0.7
    has_unhandled_exception = False
    has_cassette_failure = False
    has_not_evaluated_failure = False
    extra_findings: list[dict[str, Any]] = []

    prepared_suites: list[tuple[dict[str, Any], str, str, float, list[tuple[int, dict[str, Any]]], int]] = []
    seen_cassette_paths: dict[str, tuple[str, str, bool, str]] = {}

    for suite_def in selected_suites:
        opts = suite_def["options"]
        suite_mode = mode if mode_explicit else (opts.get("mode") or mode)
        resolved_dir = (
            cassette_dir
            if cassette_dir_explicit
            else str(opts.get("cassetteDir") or cassette_dir)
        )
        suite_threshold = (
            float(threshold)
            if threshold is not None
            else float(opts.get("scoreThreshold", 0.7))
        )
        trial_count = int(opts["trialCount"])

        raw_data = opts["data"]
        cases_data: list[dict[str, Any]] = (
            list(raw_data()) if callable(raw_data) else list(raw_data or [])
        )
        indexed_cases = list(enumerate(cases_data))
        eligible_cases = [(i, c) for i, c in indexed_cases if not c.get("skip")]
        case_has_only = any(c.get("only") for _, c in eligible_cases)
        selected_entries = [
            (i, c) for i, c in eligible_cases if not case_has_only or c.get("only")
        ]

        seen_case_names: set[str] = set()
        for raw_index, case_data in selected_entries:
            case_name = str(case_data.get("name") or f"case-{raw_index + 1}")
            if case_name in seen_case_names:
                raise ValueError(
                    f'Duplicate eval case name "{case_name}" in suite "{suite_def["name"]}". '
                    "Case names must be unique to avoid cassette collisions."
                )
            seen_case_names.add(case_name)

            explicit = bool(case_data.get("cassette"))
            if explicit:
                base_cassette_name = str(case_data["cassette"])
            elif opts.get("cassette"):
                base_cassette_name = str(opts["cassette"])
                if len(cases_data) > 1:
                    base_cassette_name = f"{base_cassette_name}--{case_name}"
            else:
                base_cassette_name = f"{suite_def['name']}--{case_name}"

            for trial_idx in range(trial_count):
                trial_cassette_name = (
                    base_cassette_name
                    if trial_count == 1
                    else f"{base_cassette_name}-trial-{trial_idx + 1}"
                )
                sanitized = sanitize_cassette_name(trial_cassette_name)
                resolved_path = (Path(resolved_dir) / f"{sanitized}.evalvcr.json").resolve()
                path_key = os.path.normcase(str(resolved_path))
                prev = seen_cassette_paths.get(path_key)
                if prev is not None:
                    prev_suite, prev_case, prev_explicit, prev_mode = prev
                    allow_shared_ro = (
                        prev_explicit
                        and explicit
                        and prev_mode not in ("record", "auto")
                        and suite_mode not in ("record", "auto")
                    )
                    if not allow_shared_ro:
                        raise ValueError(
                            f'Colliding cassette path "{sanitized}.evalvcr.json" between '
                            f'"{prev_suite} / {prev_case}" and "{suite_def["name"]} / {case_name}". '
                            "Use distinct case or cassette names."
                        )
                else:
                    seen_cassette_paths[path_key] = (
                        str(suite_def["name"]),
                        case_name,
                        explicit,
                        str(suite_mode),
                    )

        prepared_suites.append(
            (suite_def, suite_mode, resolved_dir, suite_threshold, selected_entries, len(cases_data))
        )

    for suite_def, suite_mode, resolved_dir, suite_threshold, selected_entries, total_case_count in prepared_suites:
        opts = suite_def["options"]
        suite_start = time.perf_counter()
        report_cases: list[dict[str, Any]] = []
        suite_copy = dict(suite_def)
        suite_copy["options"] = dict(opts, scoreThreshold=suite_threshold)

        for raw_index, case_data in selected_entries:
            (
                case_entry,
                case_unhandled,
                case_cassette_fail,
                case_not_evaluated,
                case_findings,
            ) = _run_case(
                suite_copy,
                case_data,
                raw_index,
                effective_mode=suite_mode,
                cassette_dir=resolved_dir,
                case_count=total_case_count,
                require_all_scorers=require_all_scorers,
                allow_empty_effective=allow_empty_effective,
                strict_profile=strict_profile,
            )
            if case_unhandled:
                has_unhandled_exception = True
            if case_cassette_fail:
                has_cassette_failure = True
            if case_not_evaluated:
                has_not_evaluated_failure = True
            if case_findings:
                extra_findings.extend(case_findings)
            report_cases.append(case_entry)

        suite_duration = round((time.perf_counter() - suite_start) * 1000.0, 2)
        suite_eval_state: str | None = None
        if not report_cases:
            suite_eval_state = "NOT_EVALUATED"
            if not allow_empty_effective:
                suite_avg = 0.0
                suite_passed = False
                has_not_evaluated_failure = True
                policy_label = "under strict profile" if strict_profile else "with allow_empty=False"
                policy_hint = (
                    "or run with --profile standard."
                    if strict_profile
                    else "or set allow_empty=True."
                )
                extra_findings.append(
                    {
                        "ruleId": "evalvcr/not-evaluated",
                        "severity": "error",
                        "message": f'NOT_EVALUATED: suite "{suite_def["name"]}" ran 0 cases {policy_label}.',
                        "file": suite_def.get("file") or "inline",
                        "suite": suite_def["name"],
                        "remediation": f"Provide at least one non-skipped eval case {policy_hint}",
                    }
                )
            else:
                suite_avg = 1.0
                suite_passed = True
        else:
            suite_avg = _round4(
                sum(c["averageScore"] for c in report_cases) / len(report_cases)
            )
            suite_passed = suite_avg >= suite_threshold and all(
                c["passed"] for c in report_cases
            )
            if all(c.get("evaluationState") == "NOT_EVALUATED" for c in report_cases):
                suite_eval_state = "NOT_EVALUATED"

        suite_entry: dict[str, Any] = {
            "id": suite_def["id"],
            "name": suite_def["name"],
            "file": suite_def.get("file", ""),
            "threshold": suite_threshold,
            "averageScore": suite_avg,
            "passed": suite_passed,
            "durationMs": suite_duration,
            "cases": report_cases,
        }
        if suite_eval_state is not None:
            suite_entry["evaluationState"] = suite_eval_state
        report_suites.append(suite_entry)

    total_duration = round((time.perf_counter() - run_start) * 1000.0, 2)
    branch = os.environ.get("EVALVCR_BRANCH") or os.environ.get("GITHUB_HEAD_REF") or os.environ.get("GITHUB_REF_NAME")
    git_sha = os.environ.get("GITHUB_SHA") or os.environ.get("EVALVCR_GIT_SHA")
    cases_total = sum(len(suite.get("cases") or []) for suite in report_suites)
    has_filter_miss = bool(filter_pattern) and cases_total == 0
    report_eval_state: str | None = None
    not_evaluated_reason: str | None = None
    policy_label = "under strict profile" if strict_profile else "with allow_empty=False"
    policy_hint = (
        "or run with --profile standard."
        if strict_profile
        else "or set allow_empty=True."
    )
    if cases_total == 0:
        report_eval_state = "NOT_EVALUATED"
        if not allow_empty_effective:
            has_not_evaluated_failure = True
            not_evaluated_reason = f"NOT_EVALUATED: 0 cases evaluated {policy_label}"
            if not any(f.get("ruleId") == "evalvcr/not-evaluated" for f in extra_findings):
                extra_findings.append(
                    {
                        "ruleId": "evalvcr/not-evaluated",
                        "severity": "error",
                        "message": f"NOT_EVALUATED: run executed 0 suites/cases {policy_label}.",
                        "remediation": f"Ensure at least one non-skipped eval suite with cases and scorers is discovered, {policy_hint}",
                    }
                )
    elif report_suites and all(s.get("evaluationState") == "NOT_EVALUATED" for s in report_suites):
        report_eval_state = "NOT_EVALUATED"
        if not allow_empty_effective:
            not_evaluated_reason = f"NOT_EVALUATED: all evaluated suites/trials lacked scorers {policy_label}"
    elif has_not_evaluated_failure:
        not_evaluated_reason = f"NOT_EVALUATED: one or more suites/trials ran with 0 cases or 0 scorers {policy_label}"

    report = build_report(
        suites=report_suites,
        mode=mode,
        threshold=effective_global_threshold,
        fail_on=fail_on,
        duration_ms=total_duration,
        run_id=run_id,
        git_sha=git_sha,
        branch=branch,
        has_unhandled_exception=has_unhandled_exception,
        has_cassette_failure=has_cassette_failure or has_filter_miss,
        profile=profile,
        evaluation_state=report_eval_state,
        not_evaluated_reason=not_evaluated_reason,
        extra_findings=extra_findings or None,
        has_not_evaluated_failure=has_not_evaluated_failure,
    )
    return sanitize_report_for_persistence(report) if sanitize_report else report
