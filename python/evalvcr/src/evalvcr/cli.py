# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/src/evalvcr/cli.py
# language: Python >= 3.10 | zero external deps | CLI entrypoint (`evalvcr` / `python -m evalvcr`)

from __future__ import annotations

import argparse
import json
import math
import os
import re
import signal
import sys
import threading
from pathlib import Path
from typing import Any, NoReturn, Sequence

from evalvcr._version import __version__
from evalvcr.diff import diff_cassettes, diff_reports, format_cassette_diff, format_report_diff
from evalvcr.init_project import init_project
from evalvcr.mcp_server import run_mcp_stdio_server
from evalvcr.cassette import (
    VALID_MODES,
    validate_cassette_v1,
    validate_report_v1,
)
from evalvcr.report import (
    cassette_to_otlp,
    format_pretty,
    report_to_otlp,
    to_json_pretty,
    to_junit,
    to_markdown,
    to_sarif,
)
from evalvcr.runner import (
    clear_registered_suites,
    load_eval_files,
    run_evals,
)
from evalvcr.scrub import scrub_cassette, scrub_cassette_detailed, scrub_text
from evalvcr.verify import (
    _is_symlink_or_junction,
    discover_verify_targets,
    format_verify_pretty,
    verify_artifacts,
    verify_summary_to_sarif,
)
from evalvcr.doctor import (
    doctor_cassettes,
    doctor_summary_to_sarif,
    format_doctor_pretty,
)


class EvalVCRCLIError(Exception):
    """Expected user/usage/path error mapped cleanly to exit code 2."""


class _StrictArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise EvalVCRCLIError(message)


def _resolve_cli_path(path_str: str) -> Path:
    if not path_str or not path_str.strip() or "\x00" in path_str:
        raise EvalVCRCLIError(f"Invalid file path: {path_str!r}")
    try:
        return Path(path_str).resolve()
    except (OSError, RuntimeError) as exc:
        raise EvalVCRCLIError(f"Invalid file path {path_str!r}: {exc}") from exc


def _normalize_comparable_path(path_str: str) -> str:
    if sys.platform != "win32":
        return path_str
    parts = path_str.replace("/", "\\").split("\\")
    cleaned: list[str] = []
    for idx, seg in enumerate(parts):
        if idx == 0 and len(seg) == 2 and seg[1] == ":" and seg[0].isalpha():
            cleaned.append(seg)
        elif seg in ("", ".", ".."):
            cleaned.append(seg)
        else:
            cleaned.append(seg.rstrip(". "))
    return os.path.normcase("\\".join(cleaned))


def _is_same_file_path(a: Path, b: Path) -> bool:
    if (
        a == b
        or os.path.normcase(str(a)) == os.path.normcase(str(b))
        or _normalize_comparable_path(str(a)) == _normalize_comparable_path(str(b))
    ):
        return True
    try:
        if a.exists() and b.exists():
            return a.samefile(b)
    except OSError:
        return False
    return False


def _read_json_file(path_str: str) -> tuple[Path, dict[str, Any]]:
    path = _resolve_cli_path(path_str)
    if not path.exists():
        raise EvalVCRCLIError(f"File not found: {path_str}")
    if path.is_dir():
        raise EvalVCRCLIError(f"Expected a file but got directory: {path_str}")
    try:
        raw = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise EvalVCRCLIError(f"Unable to read file {path_str}: {exc}") from exc
    try:
        parsed = json.loads(raw)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise EvalVCRCLIError(f"Invalid JSON in {path_str}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise EvalVCRCLIError(f"Expected JSON object in {path_str}")
    return path, parsed


def _write_or_print(
    text: str,
    output_path: str | None,
    *,
    forbid_paths: Sequence[Path] = (),
) -> None:
    if output_path is not None:
        out = _resolve_cli_path(output_path)
        for src in forbid_paths:
            if _is_same_file_path(out, src):
                raise EvalVCRCLIError(
                    f"Refusing to overwrite input file {src} with --output {output_path!r}"
                )
        try:
            payload = text.replace("\r\n", "\n").encode("utf-8")
        except UnicodeEncodeError as exc:
            raise EvalVCRCLIError(
                f"Unable to encode output as UTF-8 for {output_path}: {exc}"
            ) from exc
        try:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(payload)
        except OSError as exc:
            raise EvalVCRCLIError(f"Unable to write output file {output_path}: {exc}") from exc
    else:
        sys.stdout.write(text)


def _parse_threshold(raw: str | None) -> float | None:
    if raw is None:
        return None
    try:
        val = float(raw)
    except ValueError as exc:
        raise EvalVCRCLIError(f"Invalid threshold value: {raw!r}") from exc
    if not math.isfinite(val) or val < 0.0 or val > 1.0:
        raise EvalVCRCLIError(f"Threshold must be a finite number between 0 and 1, got {raw!r}")
    return val


def _handle_init(args: argparse.Namespace) -> int:
    fmt = "json" if args.json else args.format
    target = args.dir_opt if args.dir_opt is not None else args.dir
    try:
        result = init_project(target, ci=bool(args.ci), force=bool(args.force))
    except (ValueError, OSError) as exc:
        raise EvalVCRCLIError(str(exc)) from exc

    if fmt == "json":
        sys.stdout.write(to_json_pretty(result))
        return 0

    lines = [f"Initialized evalvcr in {result['rootDir']}"]
    for item in result["created"]:
        lines.append(f"  created  {item}")
    for item in result["updated"]:
        lines.append(f"  updated  {item}")
    for item in result["skipped"]:
        lines.append(f"  skipped  {item} (already exists)")
    lines.extend(["", "Next steps:"])
    for step in result["nextSteps"]:
        lines.append(f"  {step}")
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


def _handle_run(args: argparse.Namespace, argv: Sequence[str]) -> int:
    fmt = "json" if args.json else args.format
    threshold = _parse_threshold(args.threshold)
    clear_registered_suites()
    try:
        files = load_eval_files(args.paths)
    except FileNotFoundError as exc:
        raise EvalVCRCLIError(str(exc)) from exc
    except Exception as exc:
        raise EvalVCRCLIError(f"Failed to load eval file: {exc}") from exc

    if not files:
        raise EvalVCRCLIError(
            "No eval files found matching *_eval.py / eval_*.py / *.eval.py"
        )

    report = run_evals(
        mode=args.mode,
        threshold=threshold,
        fail_on=args.fail_on,
        cassette_dir=args.cassette_dir,
        mode_explicit=any(arg == "--mode" or arg.startswith("--mode=") for arg in argv),
        cassette_dir_explicit=any(
            arg == "--cassette-dir" or arg.startswith("--cassette-dir=") for arg in argv
        ),
        filter_pattern=args.filter,
        profile=args.profile,
        require_all_scorers=bool(args.require_all_scorers),
    )

    if fmt == "json":
        rendered = to_json_pretty(report)
    elif fmt == "sarif":
        rendered = to_json_pretty(to_sarif(report))
    elif fmt == "markdown":
        rendered = to_markdown(report)
    elif fmt == "junit":
        rendered = to_junit(report)
    elif fmt == "otlp":
        rendered = to_json_pretty(report_to_otlp(report))
    else:
        rendered = format_pretty(report)

    _write_or_print(rendered, args.output)
    return int(report["exitCode"])


def _handle_inspect(args: argparse.Namespace) -> int:
    fmt = "json" if args.json else args.format
    input_path, data = _read_json_file(args.file)
    schema_version = data.get("schemaVersion")
    if schema_version == "evalvcr.cassette.v1":
        res = validate_cassette_v1(data)
        if not res.valid:
            raise EvalVCRCLIError(f"Invalid Cassette v1: {'; '.join(res.errors)}")
    elif schema_version == "evalvcr.report.v1":
        res = validate_report_v1(data)
        if not res.valid:
            raise EvalVCRCLIError(f"Invalid Report v1: {'; '.join(res.errors)}")
    else:
        raise EvalVCRCLIError(
            f"Unsupported or missing schemaVersion: {schema_version!r}"
        )

    rendered = to_json_pretty(data) if fmt == "json" else format_pretty(data)
    _write_or_print(rendered, args.output, forbid_paths=(input_path,))
    return 0


def _parse_budget_float(
    raw: str | None,
    *,
    flag: str,
    min_value: float,
    max_value: float | None = None,
) -> float | None:
    if raw is None:
        return None
    if not re.fullmatch(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?", raw.strip()):
        bound = f"{min_value:g}..{max_value:g}" if max_value is not None else f">= {min_value:g}"
        raise EvalVCRCLIError(f'Invalid {flag} "{raw}". Expected finite number {bound}.')
    try:
        val = float(raw)
    except ValueError as exc:
        bound = f"{min_value:g}..{max_value:g}" if max_value is not None else f">= {min_value:g}"
        raise EvalVCRCLIError(f'Invalid {flag} "{raw}". Expected finite number {bound}.') from exc
    if not math.isfinite(val) or val < min_value or (max_value is not None and val > max_value):
        bound = f"{min_value:g}..{max_value:g}" if max_value is not None else f">= {min_value:g}"
        raise EvalVCRCLIError(f'Invalid {flag} "{raw}". Expected finite number {bound}.')
    return val


def _handle_diff(args: argparse.Namespace) -> int:
    fmt = "json" if args.json else args.format
    max_score_drop = _parse_budget_float(
        args.max_score_drop,
        flag="--max-score-drop",
        min_value=0.0,
        max_value=1.0,
    )
    max_latency_increase_pct = _parse_budget_float(
        args.max_latency_increase_pct, flag="--max-latency-increase-pct", min_value=0.0,
    )
    max_token_increase_pct = _parse_budget_float(
        args.max_token_increase_pct, flag="--max-token-increase-pct", min_value=0.0,
    )
    max_cost_increase_usd = _parse_budget_float(
        args.max_cost_increase_usd,
        flag="--max-cost-increase-usd",
        min_value=0.0,
    )
    fail_on_new_finding: str | None = None
    if args.fail_on_new_finding is not None:
        lvl = args.fail_on_new_finding.lower()
        if lvl not in ("error", "warning", "info", "off"):
            raise EvalVCRCLIError(
                f'Invalid --fail-on-new-finding "{args.fail_on_new_finding}". Expected error|warning|info|off.'
            )
        fail_on_new_finding = lvl

    has_budget_flags = (
        max_score_drop is not None
        or max_latency_increase_pct is not None
        or max_token_increase_pct is not None
        or max_cost_increase_usd is not None
        or fail_on_new_finding is not None
    )

    baseline_path, baseline_data = _read_json_file(args.baseline)
    actual_path, actual_data = _read_json_file(args.actual)

    base_cas = validate_cassette_v1(baseline_data)
    act_cas = validate_cassette_v1(actual_data)
    if base_cas.valid and act_cas.valid:
        if has_budget_flags:
            raise EvalVCRCLIError(
                "Regression budget flags apply only to Report v1 diffs."
            )
        report = diff_cassettes(
            baseline_data,
            actual_data,
            ignore_response=bool(args.ignore_response),
        )
        rendered = format_cassette_diff(report, fmt, compact=bool(args.compact))
        _write_or_print(
            rendered,
            args.output,
            forbid_paths=(baseline_path, actual_path),
        )
        return 1 if report["hasDrift"] else 0

    base_rep = validate_report_v1(baseline_data)
    act_rep = validate_report_v1(actual_data)
    if base_rep.valid and act_rep.valid:
        if bool(args.ignore_response):
            raise EvalVCRCLIError(
                "Option --ignore-response applies only to Cassette v1 diffs."
            )
        report_diff = diff_reports(
            baseline_data,
            actual_data,
            max_score_drop=max_score_drop,
            max_latency_increase_pct=max_latency_increase_pct,
            max_token_increase_pct=max_token_increase_pct,
            max_cost_increase_usd=max_cost_increase_usd,
            fail_on_new_finding=fail_on_new_finding,
        )
        rendered = format_report_diff(report_diff, fmt, compact=bool(args.compact))
        _write_or_print(
            rendered,
            args.output,
            forbid_paths=(baseline_path, actual_path),
        )
        return 1 if report_diff["hasRegression"] else 0

    if not base_cas.valid and act_cas.valid:
        raise EvalVCRCLIError(
            f"Invalid baseline Cassette v1 {args.baseline}: {'; '.join(base_cas.errors)}"
        )
    if base_cas.valid and not act_cas.valid:
        raise EvalVCRCLIError(
            f"Invalid actual Cassette v1 {args.actual}: {'; '.join(act_cas.errors)}"
        )
    if not base_rep.valid and act_rep.valid:
        raise EvalVCRCLIError(
            f"Invalid baseline Report v1 {args.baseline}: {'; '.join(base_rep.errors)}"
        )
    if base_rep.valid and not act_rep.valid:
        raise EvalVCRCLIError(
            f"Invalid actual Report v1 {args.actual}: {'; '.join(act_rep.errors)}"
        )
    raise EvalVCRCLIError(
        f"Invalid baseline Cassette v1 or Report v1 {args.baseline}: {'; '.join(base_cas.errors)}"
    )


def _cassette_has_redactions(data: dict[str, Any]) -> bool:
    scrubbing = data.get("scrubbing")
    if isinstance(scrubbing, dict):
        count = scrubbing.get("redactedCount")
        if isinstance(count, (int, float)) and not isinstance(count, bool) and count > 0:
            return True
    blob = json.dumps(data, ensure_ascii=False)
    return "[REDACTED:" in blob


_SCRUB_SKIP_DIRS: frozenset[str] = frozenset(
    {
        "node_modules",
        ".git",
        "dist",
        ".venv",
        "venv",
        "__pycache__",
        "build",
        "coverage",
    }
)


def _iter_scrub_targets(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    if not path.is_dir():
        raise EvalVCRCLIError(f"File not found: {path}")
    out: list[Path] = []
    seen: set[Path] = set()
    for root, dirs, files in os.walk(path, followlinks=False):
        root_path = Path(root)
        dirs[:] = sorted(
            d
            for d in dirs
            if d not in _SCRUB_SKIP_DIRS and not _is_symlink_or_junction(root_path / d)
        )
        for name in sorted(files):
            if name.endswith(".evalvcr.json"):
                candidate = root_path / name
                if _is_symlink_or_junction(candidate):
                    continue
                resolved = candidate.resolve()
                if resolved not in seen:
                    seen.add(resolved)
                    out.append(candidate)
    return out


def _cassette_is_dirty(parsed: dict[str, Any], scrubbed: dict[str, Any], delta: int) -> bool:
    scrubbing = parsed.get("scrubbing")
    if isinstance(scrubbing, dict) and scrubbing.get("enabled") is False:
        return True
    if delta > 0:
        return True
    for original, updated in zip(parsed.get("interactions") or [], scrubbed.get("interactions") or []):
        if isinstance(original, dict) and isinstance(updated, dict) and original.get("fingerprint") != updated.get("fingerprint"):
            return True
    return False


def _handle_scrub(args: argparse.Namespace) -> int:
    if args.check and args.write:
        raise EvalVCRCLIError("Cannot combine --check with --write.")
    fmt = "json" if args.json else args.format
    raw_paths = list(args.files or [])
    if getattr(args, "file", None):
        raw_paths.append(args.file)
    if not raw_paths:
        raise EvalVCRCLIError("scrub requires at least one cassette path")

    if args.check:
        dirty: list[str] = []
        results: list[dict[str, Any]] = []
        seen_inputs: set[Path] = set()
        for raw in raw_paths:
            root = _resolve_cli_path(raw)
            if not root.exists():
                raise EvalVCRCLIError(f"File not found: {raw}")
            for path in _iter_scrub_targets(root):
                resolved_path = path.resolve()
                if resolved_path in seen_inputs:
                    continue
                seen_inputs.add(resolved_path)
                try:
                    parsed = json.loads(path.read_text(encoding="utf-8-sig"))
                except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
                    raise EvalVCRCLIError(f"Invalid JSON in {path}: {exc}") from exc
                if not isinstance(parsed, dict):
                    raise EvalVCRCLIError(f"Expected JSON object in {path}")
                res = validate_cassette_v1(parsed)
                if not res.valid:
                    raise EvalVCRCLIError(
                        f"Invalid Cassette v1 {path}: {'; '.join(res.errors)}"
                    )
                scrubbed, delta = scrub_cassette_detailed(parsed)
                is_dirty = _cassette_is_dirty(parsed, scrubbed, delta)
                if is_dirty:
                    dirty.append(str(path))
                scrubbing_meta = scrubbed.get("scrubbing")
                redacted_count = (
                    int(scrubbing_meta.get("redactedCount", 0))
                    if isinstance(scrubbing_meta, dict)
                    else 0
                )
                results.append(
                    {
                        "file": str(path),
                        "changed": is_dirty,
                        "redactedCount": redacted_count,
                    }
                )
        if dirty:
            payload = {"changed": dirty, "files": results}
            if fmt == "json":
                sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
            else:
                sys.stderr.write("evalvcr: remaining redactions in:\n")
                for item in dirty:
                    sys.stderr.write(f"  {item}\n")
            return 1
        if fmt == "json":
            sys.stdout.write(
                json.dumps({"changed": [], "files": results}, indent=2, ensure_ascii=False) + "\n"
            )
        else:
            sys.stdout.write("evalvcr: scrub check clean\n")
        return 0

    if len(raw_paths) == 1:
        single_root = _resolve_cli_path(raw_paths[0])
        if not single_root.exists():
            raise EvalVCRCLIError(f"File not found: {raw_paths[0]}")
        if single_root.is_file():
            try:
                parsed = json.loads(single_root.read_text(encoding="utf-8-sig"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
                raise EvalVCRCLIError(f"Invalid JSON in {single_root}: {exc}") from exc
            if not isinstance(parsed, dict):
                raise EvalVCRCLIError(f"Expected JSON object in {single_root}")
            res = validate_cassette_v1(parsed)
            if not res.valid:
                raise EvalVCRCLIError(f"Invalid Cassette v1: {'; '.join(res.errors)}")
            scrubbed = scrub_cassette(parsed)
            serialized = to_json_pretty(scrubbed)
            if args.write:
                single_root.write_text(serialized, encoding="utf-8", newline="\n")
            sys.stdout.write(serialized if fmt == "json" else format_pretty(scrubbed))
            return 0

    pending: list[tuple[Path, str]] = []
    results = []
    seen_inputs = set()
    for raw in raw_paths:
        root = _resolve_cli_path(raw)
        if not root.exists():
            raise EvalVCRCLIError(f"File not found: {raw}")
        for path in _iter_scrub_targets(root):
            resolved_path = path.resolve()
            if resolved_path in seen_inputs:
                continue
            seen_inputs.add(resolved_path)
            try:
                parsed = json.loads(path.read_text(encoding="utf-8-sig"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
                raise EvalVCRCLIError(f"Invalid JSON in {path}: {exc}") from exc
            if not isinstance(parsed, dict):
                raise EvalVCRCLIError(f"Expected JSON object in {path}")
            res = validate_cassette_v1(parsed)
            if not res.valid:
                raise EvalVCRCLIError(f"Invalid Cassette v1: {'; '.join(res.errors)}")
            original = to_json_pretty(parsed)
            scrubbed = scrub_cassette(parsed)
            serialized = to_json_pretty(scrubbed)
            changed = serialized != original
            scrubbing_meta = scrubbed.get("scrubbing")
            redacted_count = (
                int(scrubbing_meta.get("redactedCount", 0))
                if isinstance(scrubbing_meta, dict)
                else 0
            )
            results.append(
                {
                    "file": str(path),
                    "changed": changed,
                    "redactedCount": redacted_count,
                }
            )
            if args.write and changed:
                pending.append((path, serialized))
    for path, serialized in pending:
        path.write_text(serialized, encoding="utf-8", newline="\n")
    if fmt == "json":
        sys.stdout.write(json.dumps({"files": results}, indent=2, ensure_ascii=False) + "\n")
    else:
        lines = [
            f"{'changed' if item['changed'] else 'clean'}  {item['file']}"
            for item in results
        ]
        sys.stdout.write(("\n".join(lines) + "\n") if lines else "")
    return 0


def _handle_verify(args: argparse.Namespace) -> int:
    fmt = "json" if args.json else args.format
    try:
        targets = discover_verify_targets(args.paths)
        summary = verify_artifacts(args.paths, pre_discovered_targets=targets)
    except (FileNotFoundError, ValueError, OSError) as exc:
        raise EvalVCRCLIError(str(exc)) from exc
    if fmt == "json":
        rendered = json.dumps(summary, indent=2, ensure_ascii=False) + "\n"
    elif fmt == "sarif":
        rendered = json.dumps(verify_summary_to_sarif(summary), indent=2, ensure_ascii=False) + "\n"
    else:
        rendered = format_verify_pretty(summary)
    _write_or_print(rendered, args.output, forbid_paths=targets)
    return 0 if summary["ok"] else 1


def _parse_positive_int(raw: str | None, *, flag: str) -> int | None:
    if raw is None:
        return None
    if not re.fullmatch(r"[0-9]+", raw):
        raise EvalVCRCLIError(
            f'Invalid {flag} "{raw}". Expected a positive finite integer.'
        )
    val = int(raw)
    if val < 1 or val > 2**53 - 1:
        raise EvalVCRCLIError(
            f'Invalid {flag} "{raw}". Expected a positive finite integer.'
        )
    return val


def _handle_doctor(args: argparse.Namespace) -> int:
    fmt = "json" if args.json else args.format
    max_bytes = _parse_positive_int(args.max_bytes, flag="--max-bytes")
    max_interactions = _parse_positive_int(
        args.max_interactions, flag="--max-interactions"
    )
    max_age_days = _parse_positive_int(args.max_age_days, flag="--max-age-days")
    try:
        targets = discover_verify_targets(args.paths)
        summary = doctor_cassettes(
            args.paths,
            fail_on=args.fail_on,
            max_bytes=max_bytes,
            max_interactions=max_interactions,
            max_age_days=max_age_days,
            pre_discovered_targets=targets,
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        raise EvalVCRCLIError(str(exc)) from exc
    if fmt == "json":
        rendered = json.dumps(summary, indent=2, ensure_ascii=False) + "\n"
    elif fmt == "sarif":
        rendered = json.dumps(doctor_summary_to_sarif(summary), indent=2, ensure_ascii=False) + "\n"
    else:
        rendered = format_doctor_pretty(summary)
    _write_or_print(rendered, args.output, forbid_paths=targets)
    return 0 if summary["ok"] else 1


def _handle_export(args: argparse.Namespace) -> int:
    fmt = "json" if args.json else args.format
    _, data = _read_json_file(args.file)
    include_content = bool(getattr(args, "include_content", False))
    if fmt == "otlp" and isinstance(data, dict) and data.get("schemaVersion") == "evalvcr.cassette.v1":
        res_c = validate_cassette_v1(data)
        if not res_c.valid:
            raise EvalVCRCLIError(f"Invalid Cassette v1: {'; '.join(res_c.errors)}")
        rendered = to_json_pretty(cassette_to_otlp(data, include_content=include_content))
        _write_or_print(rendered, args.output, forbid_paths=(_resolve_cli_path(args.file),))
        return 0

    res = validate_report_v1(data)
    if not res.valid:
        raise EvalVCRCLIError(f"Invalid Report v1: {'; '.join(res.errors)}")

    if fmt == "sarif":
        rendered = to_json_pretty(to_sarif(data))
    elif fmt == "markdown":
        rendered = to_markdown(data)
    elif fmt == "junit":
        rendered = to_junit(data)
    elif fmt == "otlp":
        rendered = to_json_pretty(report_to_otlp(data, include_content=include_content))
    else:
        rendered = to_json_pretty(data)

    _write_or_print(rendered, args.output, forbid_paths=(_resolve_cli_path(args.file),))
    return 0


def _handle_mcp(args: argparse.Namespace) -> int:
    root_flag: str | None = args.root
    root_dir: str | Path = Path.cwd()
    if root_flag is not None:
        if not root_flag.strip() or "\x00" in root_flag:
            raise EvalVCRCLIError(f'Invalid --root path: "{root_flag}"')
        try:
            abs_root = Path(root_flag).resolve()
        except (OSError, RuntimeError) as exc:
            raise EvalVCRCLIError(f'Invalid --root path: "{root_flag}": {exc}') from exc
        if not abs_root.exists():
            raise EvalVCRCLIError(f"Root directory not found: {root_flag}")
        if not abs_root.is_dir():
            raise EvalVCRCLIError(
                f"Expected a directory for --root but got: {root_flag}"
            )
        root_dir = abs_root

    prev_sigterm = None
    installed_sigterm = False
    if hasattr(signal, "SIGTERM") and threading.current_thread() is threading.main_thread():
        def _on_sigterm(_signum: int, _frame: Any) -> NoReturn:
            raise KeyboardInterrupt

        try:
            prev_sigterm = signal.signal(signal.SIGTERM, _on_sigterm)
            installed_sigterm = True
        except (OSError, ValueError):
            installed_sigterm = False

    try:
        return run_mcp_stdio_server(root_dir=root_dir)
    finally:
        if installed_sigterm and prev_sigterm is not None:
            try:
                signal.signal(signal.SIGTERM, prev_sigterm)
            except (OSError, ValueError):
                pass


def build_parser() -> _StrictArgumentParser:
    parser = _StrictArgumentParser(
        prog="evalvcr",
        description="Local-first AI-agent & MCP evaluation and deterministic VCR cassette CLI",
    )
    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=f"evalvcr {__version__}",
    )
    sub = parser.add_subparsers(dest="command")

    init_p = sub.add_parser("init", help="Scaffold starter evals, cassettes directory, and optional CI workflow")
    init_p.add_argument("dir", nargs="?", default=".", help="Target directory (default: .)")
    init_p.add_argument("--dir", dest="dir_opt", default=None, help="Target directory override")
    init_p.add_argument("--ci", action="store_true", help="Also generate .github/workflows/evalvcr.yml")
    init_p.add_argument("--force", action="store_true", help="Overwrite existing scaffolded files")
    init_p.add_argument("--format", choices=("pretty", "json"), default="pretty")
    init_p.add_argument("--json", action="store_true", help="Alias for --format json")

    run_p = sub.add_parser("run", help="Run Python eval suites")
    run_p.add_argument("paths", nargs="*", help="Eval file or directory paths")
    run_p.add_argument(
        "--format",
        choices=("pretty", "json", "sarif", "markdown", "junit", "otlp"),
        default="pretty",
    )
    run_p.add_argument("--json", action="store_true", help="Alias for --format json")
    run_p.add_argument("--mode", choices=sorted(VALID_MODES), default="replay")
    run_p.add_argument("--threshold", default=None)
    run_p.add_argument(
        "--fail-on",
        choices=("error", "warning", "off"),
        default="error",
    )
    run_p.add_argument(
        "--profile",
        choices=("standard", "strict"),
        default="standard",
        help="Evaluation profile: standard (default) or strict (fail closed on empty/0-scorer runs as NOT_EVALUATED).",
    )
    run_p.add_argument(
        "--require-all-scorers",
        action="store_true",
        help="Treat every scorer in every suite as a non-compensable required gate.",
    )
    run_p.add_argument("--cassette-dir", default=".evalvcr/cassettes")
    run_p.add_argument(
        "--filter",
        default=None,
        help="Match a suite name, file path, or case name by substring or glob (case-insensitive).",
    )
    run_p.add_argument("--output", default=None)

    inspect_p = sub.add_parser("inspect", help="Inspect a Cassette v1 or Report v1 JSON file")
    inspect_p.add_argument("file", help="Path to cassette or report JSON file")
    inspect_p.add_argument("--format", choices=("pretty", "json"), default="pretty")
    inspect_p.add_argument("--json", action="store_true", help="Alias for --format json")
    inspect_p.add_argument("--output", default=None, help="Write formatted output to file")

    diff_p = sub.add_parser("diff", help="Diff two Cassette v1 or Report v1 JSON files")
    diff_p.add_argument("baseline", help="Path to baseline Cassette v1 or Report v1 JSON file")
    diff_p.add_argument("actual", help="Path to actual Cassette v1 or Report v1 JSON file")
    diff_p.add_argument(
        "--format",
        choices=("pretty", "json", "markdown"),
        default="pretty",
    )
    diff_p.add_argument("--json", action="store_true", help="Alias for --format json")
    diff_p.add_argument(
        "--compact",
        action="store_true",
        help="Show totals and only drifted, missing, or extra interactions (or regressions on reports)",
    )
    diff_p.add_argument(
        "--ignore-response",
        action="store_true",
        help="Compare request envelopes and fingerprints only (Cassette v1 diffs)",
    )
    diff_p.add_argument(
        "--max-score-drop",
        default=None,
        help="Report diff budget: maximum allowed average score drop (0..1)",
    )
    diff_p.add_argument(
        "--max-latency-increase-pct",
        help="Report diff budget: maximum total duration increase (%%)",
    )
    diff_p.add_argument(
        "--max-token-increase-pct",
        help="Report diff budget: maximum total token increase (%%)",
    )
    diff_p.add_argument(
        "--max-cost-increase-usd",
        default=None,
        help="Report diff budget: maximum allowed total USD cost increase (>= 0)",
    )
    diff_p.add_argument(
        "--fail-on-new-finding",
        default=None,
        help="Report diff budget: minimum severity of new findings that fails (error|warning|info|off)",
    )
    diff_p.add_argument("--output", default=None, help="Write formatted diff to file")

    scrub_p = sub.add_parser("scrub", help="Scrub secrets and PII from a Cassette v1 file")
    scrub_p.add_argument("files", nargs="*", help="Cassette JSON files or directories")
    scrub_p.add_argument("file", nargs="?", default=None, help=argparse.SUPPRESS)
    scrub_p.add_argument("--write", action="store_true", help="Overwrite file in place")
    scrub_p.add_argument(
        "--check",
        action="store_true",
        help="Recursively scan *.evalvcr.json and exit 1 if secrets remain",
    )
    scrub_p.add_argument("--format", choices=("pretty", "json"), default="pretty")
    scrub_p.add_argument("--json", action="store_true", help="Alias for --format json")

    verify_p = sub.add_parser(
        "verify",
        help="Read-only verification of Cassette v1 and Report v1 artifacts",
    )
    verify_p.add_argument("paths", nargs="*", help="Cassette/report files or directories")
    verify_p.add_argument("--format", choices=("pretty", "json", "sarif"), default="pretty")
    verify_p.add_argument("--json", action="store_true", help="Alias for --format json")
    verify_p.add_argument("--output", default=None, help="Write formatted output to file")

    doctor_p = sub.add_parser(
        "doctor",
        help="Read-only cassette hygiene and volatility linter",
    )
    doctor_p.add_argument("paths", nargs="*", help="Cassette files or directories")
    doctor_p.add_argument("--format", choices=("pretty", "json", "sarif"), default="pretty")
    doctor_p.add_argument("--json", action="store_true", help="Alias for --format json")
    doctor_p.add_argument(
        "--fail-on",
        choices=("error", "warning", "off"),
        default="error",
    )
    doctor_p.add_argument("--max-bytes", default=None)
    doctor_p.add_argument("--max-interactions", default=None)
    doctor_p.add_argument("--max-age-days", default=None)
    doctor_p.add_argument("--output", default=None, help="Write formatted output to file")

    export_p = sub.add_parser("export", help="Export Report v1 or Cassette v1 JSON to SARIF/Markdown/JSON/JUnit/OTLP")
    export_p.add_argument("file", help="Path to report or cassette JSON file")
    export_p.add_argument(
        "--format",
        choices=("sarif", "markdown", "json", "junit", "otlp"),
        default="sarif",
    )
    export_p.add_argument("--include-content", action="store_true", help="Include scrubbed content in OTLP spans")
    export_p.add_argument("--json", action="store_true", help="Alias for --format json")
    export_p.add_argument("--output", default=None)

    mcp_p = sub.add_parser(
        "mcp",
        help="Start read-only local MCP stdio server for cassettes and reports",
    )
    mcp_p.add_argument(
        "--root",
        default=None,
        help="Workspace root directory for MCP stdio server (default: cwd)",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace", newline="\n")
            except Exception:
                pass
    parser = build_parser()
    try:
        parsed = list(argv) if argv is not None else sys.argv[1:]
        args = parser.parse_args(parsed)
        if args.command is None:
            parser.print_help()
            return 0
        if args.command == "init":
            return _handle_init(args)
        if args.command == "run":
            return _handle_run(args, parsed)
        if args.command == "inspect":
            return _handle_inspect(args)
        if args.command == "diff":
            return _handle_diff(args)
        if args.command == "scrub":
            return _handle_scrub(args)
        if args.command == "verify":
            return _handle_verify(args)
        if args.command == "doctor":
            return _handle_doctor(args)
        if args.command == "export":
            return _handle_export(args)
        if args.command == "mcp":
            return _handle_mcp(args)
        raise EvalVCRCLIError(f"Unknown command: {args.command}")
    except EvalVCRCLIError as exc:
        sys.stderr.write(f"evalvcr: {scrub_text(str(exc))}\n")
        return 2
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return code
    except (OSError, ValueError, RuntimeError) as exc:
        sys.stderr.write(f"evalvcr: {scrub_text(str(exc))}\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())
