# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/src/evalvcr/verify.py
# language: Python >= 3.10 | zero external deps | read-only artifact verification for cassettes and reports

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any, NoReturn, Sequence

from evalvcr.cassette import (
    _HEX64_RE,
    compute_cassette_integrity_digest,
    validate_cassette_v1,
    validate_report_v1,
)
from evalvcr.scrub import scrub_cassette_detailed, scrub_text, scrub_value_detailed


def _reject_json_constant(token: str) -> NoReturn:
    raise ValueError(f"Unexpected JSON constant: {token}")

_PRUNE_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "dist",
        "build",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        "site-packages",
    }
)


def _safe_realpath(path: Path) -> str:
    try:
        return os.path.realpath(str(path))
    except (OSError, RuntimeError):
        return os.path.abspath(str(path))


def _is_symlink_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junc = getattr(os.path, "isjunction", None)
    if callable(is_junc):
        try:
            if is_junc(path):
                return True
        except OSError:
            pass
    try:
        st = os.lstat(path)
        if getattr(st, "st_reparse_tag", 0):
            return True
    except OSError:
        pass
    return False


def _is_within_root(root_real: str, target_real: str) -> bool:
    norm_root = root_real.lower() if sys.platform == "win32" else root_real
    norm_target = target_real.lower() if sys.platform == "win32" else target_real
    if norm_target == norm_root:
        return True
    try:
        rel = os.path.relpath(norm_target, norm_root)
    except ValueError:
        return False
    if rel in ("", ".."):
        return False
    if rel.startswith(f"..{os.sep}") or rel.startswith("../") or rel.startswith("..\\"):
        return False
    return not os.path.isabs(rel)


def _collect_cassettes_recursive(
    dir_path: Path,
    visited_dirs: set[str],
    results: list[Path],
    root_real: str | None = None,
) -> None:
    real_dir = _safe_realpath(dir_path)
    base_root = root_real if root_real is not None else real_dir
    if not _is_within_root(base_root, real_dir) or real_dir in visited_dirs:
        return
    visited_dirs.add(real_dir)

    for root, dirnames, filenames in os.walk(dir_path, followlinks=False):
        root_path = Path(root)
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            prune_name = d.lower() if sys.platform == "win32" else d
            if prune_name in _PRUNE_DIRS:
                continue
            child = root_path / d
            if _is_symlink_or_junction(child):
                continue
            child_real = _safe_realpath(child)
            if not _is_within_root(base_root, child_real) or child_real in visited_dirs:
                continue
            visited_dirs.add(child_real)
            kept_dirs.append(d)
        dirnames[:] = kept_dirs
        for name in sorted(filenames):
            if not name.endswith(".evalvcr.json"):
                continue
            candidate = root_path / name
            if _is_symlink_or_junction(candidate):
                continue
            if _is_within_root(base_root, _safe_realpath(candidate)):
                results.append(candidate)


def discover_verify_targets(paths: Sequence[str | Path]) -> list[Path]:
    inputs = list(paths) if paths else [".evalvcr/cassettes"]
    collected: list[Path] = []
    visited_dirs: set[str] = set()

    for raw in inputs:
        raw_str = str(raw)
        if not raw_str or not raw_str.strip() or "\x00" in raw_str:
            raise ValueError(f"Invalid path: {raw_str!r}")
        p = Path(raw_str)
        if not p.exists():
            raise FileNotFoundError(f"Path not found: {raw_str}")
        if p.is_dir():
            _collect_cassettes_recursive(p, visited_dirs, collected)
        elif p.is_file():
            collected.append(p)
        else:
            raise ValueError(f"Unsupported path type: {raw_str}")

    deduped: dict[str, Path] = {}
    for item in collected:
        key = _safe_realpath(item)
        if key not in deduped:
            deduped[key] = item

    out = sorted(deduped.values(), key=lambda p: str(p))
    if not out:
        joined = ", ".join(str(x) for x in inputs)
        raise FileNotFoundError(f"No cassette or report files found in: {joined}")
    return out


def _display_verify_path(file_path: Path, cwd: Path) -> str:
    try:
        rel = file_path.resolve().relative_to(cwd.resolve())
        return scrub_text(rel.as_posix())
    except (ValueError, OSError, RuntimeError):
        return scrub_text(str(file_path).replace("\\", "/"))


def verify_artifact_file(
    file_path: str | Path,
    cwd: str | Path | None = None,
) -> dict[str, Any]:
    path = Path(file_path)
    base_cwd = Path(cwd) if cwd is not None else Path.cwd()
    display = _display_verify_path(path, base_cwd)

    try:
        raw_text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        return {
            "file": display,
            "kind": "unknown",
            "ok": False,
            "issues": [scrub_text(f"Failed to read file: {exc}")],
        }

    try:
        parsed = json.loads(raw_text, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        return {
            "file": display,
            "kind": "unknown",
            "ok": False,
            "issues": [scrub_text(f"Invalid JSON: {exc}")],
        }

    if not isinstance(parsed, dict):
        return {
            "file": display,
            "kind": "unknown",
            "ok": False,
            "issues": ["Root JSON value must be an object"],
        }

    schema_version = parsed.get("schemaVersion")
    if schema_version == "evalvcr.cassette.v1":
        validated = validate_cassette_v1(parsed)
        issues: list[str] = (
            [] if validated.valid else [scrub_text(e) for e in validated.errors]
        )
        raw_interactions = parsed.get("interactions")
        interactions_count = (
            len(raw_interactions) if isinstance(raw_interactions, list) else 0
        )

        if validated.valid and validated.data is not None:
            scrub_meta = validated.data.get("scrubbing")
            if isinstance(scrub_meta, dict) and scrub_meta.get("enabled") is False:
                issues.append(
                    "Cassette scrubbing is disabled (scrubbing.enabled is false); run 'evalvcr scrub <path> --write'"
                )
            scrubbed, delta = scrub_cassette_detailed(validated.data)
            if delta > 0:
                issues.append(
                    f"Unscrubbed secret or PII detected ({delta} new redaction(s)); run 'evalvcr scrub <path> --write'"
                )
            orig_list = validated.data.get("interactions", [])
            scrub_list = scrubbed.get("interactions", [])
            prev_seq = -1
            for idx, (orig_item, scrub_item) in enumerate(zip(orig_list, scrub_list)):
                seq_val = orig_item.get("seq")
                if isinstance(seq_val, int) and not isinstance(seq_val, bool):
                    if seq_val <= prev_seq:
                        issues.append(
                            f"interactions[{idx}].seq ({seq_val}) must be strictly monotonic (previous seq={prev_seq})"
                        )
                    prev_seq = seq_val
                if scrub_item.get("fingerprint") != orig_item.get("fingerprint"):
                    issues.append(
                        f"interactions[{idx}].fingerprint does not match canonical request envelope; run 'evalvcr scrub <path> --write'"
                    )
            if "integrity" in parsed:
                raw_integrity = parsed["integrity"]
                if (
                    not isinstance(raw_integrity, dict)
                    or raw_integrity.get("algorithm") != "sha256"
                    or not isinstance(raw_integrity.get("digest"), str)
                    or not _HEX64_RE.fullmatch(raw_integrity["digest"])
                ):
                    issues.append(
                        'integrity must be an object with algorithm "sha256" and 64-char hex digest'
                    )
                else:
                    expected_digest = compute_cassette_integrity_digest(validated.data)
                    if raw_integrity["digest"] != expected_digest:
                        issues.append(
                            "Cassette integrity digest mismatch (cassette content may have been tampered)"
                        )

        return {
            "file": display,
            "kind": "cassette",
            "ok": len(issues) == 0,
            "interactions": interactions_count,
            "issues": issues,
        }

    if schema_version == "evalvcr.report.v1":
        validated = validate_report_v1(parsed)
        issues = [] if validated.valid else [scrub_text(e) for e in validated.errors]
        if validated.valid and validated.data is not None:
            for idx, finding in enumerate(validated.data.get("findings", [])):
                if not isinstance(finding, dict):
                    issues.append(f"findings[{idx}] must be an object")
                    continue
                for field in ("evidence", "message", "remediation", "file", "suite", "caseName"):
                    val = finding.get(field)
                    if isinstance(val, str) and scrub_text(val) != val:
                        issues.append(
                            f"findings[{idx}].{field} contains unscrubbed secret or PII"
                        )
            for s_idx, suite in enumerate(validated.data.get("suites", [])):
                if not isinstance(suite, dict):
                    continue
                cases = suite.get("cases")
                if not isinstance(cases, list):
                    continue
                for c_idx, tc in enumerate(cases):
                    if not isinstance(tc, dict):
                        continue
                    for field in ("output", "input", "expected"):
                        if field in tc and tc[field] is not None:
                            if scrub_value_detailed(tc[field]).redacted_count > 0:
                                issues.append(
                                    f"suites[{s_idx}].cases[{c_idx}].{field} contains unscrubbed secret or PII"
                                )
                    trials = tc.get("trials")
                    if not isinstance(trials, list):
                        continue
                    for t_idx, tr in enumerate(trials):
                        if not isinstance(tr, dict):
                            continue
                        for field in ("output", "error"):
                            if field in tr and tr[field] is not None:
                                if scrub_value_detailed(tr[field]).redacted_count > 0:
                                    issues.append(
                                        f"suites[{s_idx}].cases[{c_idx}].trials[{t_idx}].{field} contains unscrubbed secret or PII"
                                    )

        return {
            "file": display,
            "kind": "report",
            "ok": len(issues) == 0,
            "issues": issues,
        }

    return {
        "file": display,
        "kind": "unknown",
        "ok": False,
        "issues": [
            'Unsupported or missing schemaVersion (expected "evalvcr.cassette.v1" or "evalvcr.report.v1")'
        ],
    }


def verify_artifacts(
    paths: Sequence[str | Path],
    cwd: str | Path | None = None,
) -> dict[str, Any]:
    base_cwd = Path(cwd) if cwd is not None else Path.cwd()
    targets = discover_verify_targets(paths)
    files = [verify_artifact_file(target, base_cwd) for target in targets]
    passed = sum(1 for f in files if f["ok"])
    failed = len(files) - passed
    return {
        "schemaVersion": "evalvcr.verify.v1",
        "ok": failed == 0,
        "checked": len(files),
        "passed": passed,
        "failed": failed,
        "files": files,
    }


def format_verify_pretty(summary: dict[str, Any]) -> str:
    lines: list[str] = []
    for entry in summary.get("files", []):
        status = "PASS" if entry.get("ok") else "FAIL"
        kind = entry.get("kind", "unknown")
        detail = (
            f"cassette ({entry.get('interactions', 0)} interactions)"
            if kind == "cassette"
            else str(kind)
        )
        lines.append(f"{status} {entry.get('file', '')} [{detail}]")
        for issue in entry.get("issues", []):
            lines.append(f"  - {issue}")
    lines.append(
        f"evalvcr verify: {summary.get('passed', 0)}/{summary.get('checked', 0)} passed, {summary.get('failed', 0)} failed"
    )
    return "\n".join(lines) + "\n"
