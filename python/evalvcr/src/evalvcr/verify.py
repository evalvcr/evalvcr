# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/src/evalvcr/verify.py
# language: Python >= 3.10 | zero external deps | read-only artifact verification for cassettes and reports

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, NoReturn, Sequence

from evalvcr._version import __version__
from evalvcr.cassette import (
    _HEX64_RE,
    compute_cassette_integrity_digest,
    fingerprint_from_scrubbed,
    normalize_semantic_header_allowlist,
    validate_cassette_v1,
    validate_report_v1,
)
from evalvcr.report import SARIF_SCHEMA_URL, _primary_location_line_hash, _sarif_artifact_uri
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


_MAX_REPORT_REDACTION_ISSUES: int = 50


def _collect_unscrubbed_paths(
    original: Any,
    scrubbed: Any,
    max_issues: int = _MAX_REPORT_REDACTION_ISSUES,
) -> tuple[list[str], bool]:
    paths: list[str] = []
    truncated = False
    stack: list[tuple[Any, Any, str]] = [(original, scrubbed, "")]

    while stack:
        orig, clean, path = stack.pop()
        if type(orig) is type(clean) and orig == clean:
            continue

        if isinstance(orig, list) and isinstance(clean, list):
            if len(orig) != len(clean):
                if len(paths) >= max_issues:
                    truncated = True
                    break
                paths.append(scrub_text(path or "report"))
                continue
            for idx in range(len(orig) - 1, -1, -1):
                child_path = f"{path}[{idx}]" if path else f"[{idx}]"
                stack.append((orig[idx], clean[idx], child_path))
            continue

        if isinstance(orig, dict) and isinstance(clean, dict):
            keys = list(orig.keys())
            scrubbed_keys = [scrub_text(str(k)) for k in keys]
            scrubbed_key_counts: dict[str, int] = {}
            for sk in scrubbed_keys:
                scrubbed_key_counts[sk] = scrubbed_key_counts.get(sk, 0) + 1
            for idx in range(len(keys) - 1, -1, -1):
                key = keys[idx]
                key_str = str(key)
                scrubbed_key = scrubbed_keys[idx]
                key_dirty = scrubbed_key != key_str
                child_path = f"{path}.{scrubbed_key}" if path else scrubbed_key
                if key_dirty:
                    if len(paths) >= max_issues:
                        truncated = True
                        break
                    paths.append(scrub_text(child_path))
                if scrubbed_key_counts[scrubbed_key] > 1:
                    self_clean = scrub_value_detailed(orig[key]).value
                    stack.append((orig[key], self_clean, child_path))
                else:
                    has_clean = scrubbed_key in clean
                    if not key_dirty or has_clean:
                        stack.append((orig[key], clean.get(scrubbed_key), child_path))
            continue

        if len(paths) >= max_issues:
            truncated = True
            break
        paths.append(scrub_text(path or "report"))

    return paths, truncated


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
            allowlist: list[str] = []
            raw_matching = validated.data.get("matching")
            if (
                isinstance(raw_matching, dict)
                and raw_matching.get("semanticHeaderAllowlist") is not None
            ):
                try:
                    allowlist = normalize_semantic_header_allowlist(
                        raw_matching.get("semanticHeaderAllowlist")
                    )
                except ValueError as exc:
                    issues.append(
                        scrub_text(f"Invalid matching.semanticHeaderAllowlist: {exc}")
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
                expected_fp = (
                    fingerprint_from_scrubbed(
                        str(orig_item.get("kind") or ""),
                        str(orig_item.get("provider") or ""),
                        scrub_item.get("request")
                        if isinstance(scrub_item.get("request"), dict)
                        else {},
                        allowlist,
                    )
                    if allowlist
                    else scrub_item.get("fingerprint")
                )
                if expected_fp != orig_item.get("fingerprint"):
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
            for s_idx, suite in enumerate(validated.data.get("suites", [])):
                if not isinstance(suite, dict):
                    issues.append(f"suites[{s_idx}] must be an object")
                    continue
                cases = suite.get("cases")
                if not isinstance(cases, list):
                    continue
                for c_idx, tc in enumerate(cases):
                    if not isinstance(tc, dict):
                        issues.append(f"suites[{s_idx}].cases[{c_idx}] must be an object")
                        continue
                    trials = tc.get("trials")
                    if not isinstance(trials, list):
                        continue
                    for t_idx, tr in enumerate(trials):
                        if not isinstance(tr, dict):
                            issues.append(
                                f"suites[{s_idx}].cases[{c_idx}].trials[{t_idx}] must be an object"
                            )
                            continue
                        scores = tr.get("scores")
                        if not isinstance(scores, list):
                            continue
                        for sc_idx, sc in enumerate(scores):
                            if not isinstance(sc, dict):
                                issues.append(
                                    f"suites[{s_idx}].cases[{c_idx}].trials[{t_idx}].scores[{sc_idx}] must be an object"
                                )

            scrub_res = scrub_value_detailed(validated.data)
            unscrubbed_paths, truncated = _collect_unscrubbed_paths(
                validated.data, scrub_res.value
            )
            if unscrubbed_paths:
                for path_str in unscrubbed_paths:
                    issues.append(
                        f"{path_str} contains unscrubbed secret or PII"
                    )
                if truncated:
                    issues.append(
                        f"Additional unscrubbed secret or PII occurrences omitted (showing first {_MAX_REPORT_REDACTION_ISSUES})"
                    )
            elif scrub_res.redacted_count > 0:
                issues.append(
                    f"Report contains unscrubbed secret or PII ({scrub_res.redacted_count} redaction(s))"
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
    pre_discovered_targets: Sequence[Path] | None = None,
) -> dict[str, Any]:
    base_cwd = Path(cwd) if cwd is not None else Path.cwd()
    targets = list(pre_discovered_targets) if pre_discovered_targets is not None else discover_verify_targets(paths)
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


def _classify_verify_issue(issue: str) -> tuple[str, str, list[str], str]:
    if re.search(r"unscrubbed secret or pii|scrubbing is disabled", issue, re.IGNORECASE):
        return (
            "evalvcr/verify-unscrubbed-secret",
            "8.5",
            ["security", "secrets"],
            "Run 'evalvcr scrub <path> --write' to redact sensitive values before committing cassettes or reports.",
        )
    if re.search(r"fingerprint does not match|integrity digest mismatch", issue, re.IGNORECASE):
        return (
            "evalvcr/verify-fingerprint-mismatch",
            "6.5",
            ["security", "integrity"],
            "Run 'evalvcr scrub <path> --write' to recompute canonical SHA-256 request fingerprints or inspect the cassette diff.",
        )
    if re.match(r"^Failed to read file:", issue, re.IGNORECASE):
        return (
            "evalvcr/verify-read-error",
            "4.0",
            ["correctness"],
            "Ensure the target artifact path exists, is readable UTF-8, and has valid filesystem permissions.",
        )
    return (
        "evalvcr/verify-schema-invalid",
        "5.0",
        ["correctness", "schema"],
        "Fix or re-record the artifact so it conforms to evalvcr.cassette.v1 or evalvcr.report.v1.",
    )


def verify_summary_to_sarif(
    summary: dict[str, Any],
    version: str | None = None,
) -> dict[str, Any]:
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for entry in summary.get("files", []):
        if not isinstance(entry, dict):
            continue
        raw_file = scrub_text(entry["file"]) if isinstance(entry.get("file"), str) else None
        uri = _sarif_artifact_uri(raw_file)
        raw_kind = entry.get("kind")
        kind = scrub_text(raw_kind) if isinstance(raw_kind, str) else "unknown"
        for raw_issue in entry.get("issues", []):
            clean_msg = scrub_text(str(raw_issue))
            rule_id, sec_sev, tags, help_text = _classify_verify_issue(clean_msg)
            if rule_id not in rules_by_id:
                rules_by_id[rule_id] = {
                    "id": rule_id,
                    "name": rule_id,
                    "shortDescription": {"text": f"evalvcr: {rule_id.removeprefix('evalvcr/')}"},
                    "help": {"text": help_text},
                    "defaultConfiguration": {"level": "error"},
                    "properties": {
                        "tags": tags,
                        "security-severity": sec_sev,
                    },
                }
            line_hash = _primary_location_line_hash(
                rule_id,
                uri,
                "verify",
                kind,
                clean_msg,
            )
            results.append(
                {
                    "ruleId": rule_id,
                    "level": "error",
                    "message": {"text": clean_msg},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": uri},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                    "partialFingerprints": {"primaryLocationLineHash": line_hash},
                    "properties": {"kind": kind},
                }
            )

    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "evalvcr",
                        "version": version or __version__,
                        "informationUri": "https://github.com/evalvcr/evalvcr",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
