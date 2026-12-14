# python/evalvcr/src/evalvcr/verify.py
# language: Python >= 3.10 | zero external deps | read-only artifact verification for cassettes and reports

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Sequence

from evalvcr.cassette import validate_cassette_v1, validate_report_v1
from evalvcr.scrub import scrub_cassette, scrub_text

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
        return str(path.resolve())
    except (OSError, RuntimeError):
        return os.path.abspath(str(path))


def _collect_cassettes_recursive(
    dir_path: Path,
    visited_dirs: set[str],
    results: list[Path],
) -> None:
    real_dir = _safe_realpath(dir_path)
    if real_dir in visited_dirs:
        return
    visited_dirs.add(real_dir)

    for root, dirnames, filenames in os.walk(dir_path, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in _PRUNE_DIRS)
        root_path = Path(root)
        for name in sorted(filenames):
            if name.endswith(".evalvcr.json"):
                results.append(root_path / name)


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
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        return {
            "file": display,
            "kind": "unknown",
            "ok": False,
            "issues": [scrub_text(f"Failed to read file: {exc}")],
        }

    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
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
            scrubbed = scrub_cassette(validated.data)
            old_count = int(
                (validated.data.get("scrubbing") or {}).get("redactedCount", 0)
            )
            new_count = int(
                (scrubbed.get("scrubbing") or {}).get("redactedCount", 0)
            )
            delta = new_count - old_count
            if delta > 0:
                issues.append(
                    f"Unscrubbed secret or PII detected ({delta} new redaction(s)); run 'evalvcr scrub <path> --write'"
                )
            orig_list = validated.data.get("interactions", [])
            scrub_list = scrubbed.get("interactions", [])
            for idx, (orig_item, scrub_item) in enumerate(zip(orig_list, scrub_list)):
                if scrub_item.get("fingerprint") != orig_item.get("fingerprint"):
                    issues.append(
                        f"interactions[{idx}].fingerprint does not match canonical request envelope; run 'evalvcr scrub <path> --write'"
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
                ev = finding.get("evidence")
                if isinstance(ev, str) and scrub_text(ev) != ev:
                    issues.append(
                        f"findings[{idx}].evidence contains unscrubbed secret or PII"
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
