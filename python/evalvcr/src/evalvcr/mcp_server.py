# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/src/evalvcr/mcp_server.py
# language: Python >= 3.10 | zero external deps | read-only MCP stdio server

from __future__ import annotations

import codecs
import copy
from decimal import Decimal, ROUND_HALF_UP
import io
import json
import math
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any, Callable, NoReturn, Sequence

from evalvcr._version import __version__
from evalvcr.cassette import (
    _HEX64_RE,
    compute_cassette_integrity_digest,
    validate_cassette_v1,
    validate_report_v1,
)
from evalvcr.scrub import scrub_cassette_detailed, scrub_text

MCP_PROTOCOL_VERSION: str = "2025-11-25"

SUPPORTED_MCP_PROTOCOL_VERSIONS: tuple[str, ...] = (
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
)

JSONRPC_PARSE_ERROR: int = -32700
JSONRPC_INVALID_REQUEST: int = -32600
JSONRPC_METHOD_NOT_FOUND: int = -32601
JSONRPC_INVALID_PARAMS: int = -32602
JSONRPC_INTERNAL_ERROR: int = -32603

DEFAULT_MAX_FILE_BYTES: int = 50 * 1024 * 1024
DEFAULT_MAX_MESSAGE_BYTES: int = 4 * 1024 * 1024
MAX_PATH_LENGTH: int = 4096
_STDIO_CHUNK_SIZE: int = 65536

_PRUNE_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "dist",
        "build",
        "coverage",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        "site-packages",
    }
)

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_UNC_PATH_RE = re.compile(r"^(?:\\\\|//)")
_WINDOWS_DRIVE_RE = re.compile(r"^[a-zA-Z]:")
_WINDOWS_DRIVE_ABS_RE = re.compile(r"^[a-zA-Z]:[\\/]")
_URI_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
_PATH_SEP_SPLIT_RE = re.compile(r"[\\/]")
_WINDOWS_DEVICE_RE = re.compile(
    r"\A(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|\Z)",
    re.I | re.ASCII,
)

_READ_ONLY_ANNOTATIONS: dict[str, bool] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

EVALVCR_MCP_TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "evalvcr_inspect_cassette",
        "title": "Inspect Cassette",
        "description": (
            "Read a single local evalvcr Cassette v1 (.evalvcr.json) file and return its "
            "schema metadata, runtime info, interaction summaries, SHA-256 fingerprints, "
            "and scrubbing status. Use this to explore what interactions a cassette contains; "
            "use evalvcr_verify_cassette to validate integrity/schema compliance or "
            "evalvcr_scrub_check to scan directories for leaks. Read-only, makes no network "
            "calls, and only reads files inside the configured workspace root."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": (
                        "Relative or workspace-contained path to a single local Cassette v1 "
                        "(.evalvcr.json) file."
                    ),
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": dict(_READ_ONLY_ANNOTATIONS),
    },
    {
        "name": "evalvcr_verify_cassette",
        "title": "Verify Cassette",
        "description": (
            "Verify a single local evalvcr Cassette v1 (.evalvcr.json) file against Cassette "
            "v1 schema rules, RFC 8785 canonical SHA-256 fingerprint integrity, and secret/PII "
            "scrubbing status, returning structured pass/fail diagnostics. Use this before "
            "trusting or replaying a cassette in CI; use evalvcr_inspect_cassette for metadata "
            "summaries or evalvcr_scrub_check to audit an entire directory. Read-only, makes no "
            "network calls, and rejects paths outside the configured workspace root."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": (
                        "Relative or workspace-contained path to a single local Cassette v1 "
                        "(.evalvcr.json) file to validate."
                    ),
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": dict(_READ_ONLY_ANNOTATIONS),
    },
    {
        "name": "evalvcr_scrub_check",
        "title": "Scrub Check",
        "description": (
            "Audit a local Cassette v1 file or recursively scan a directory of .evalvcr.json "
            "cassettes for unscrubbed secrets, PII, or unnormalized redactions without modifying "
            "any file on disk. Use this for pre-commit or PR secret-hygiene audits across "
            "cassette folders; use evalvcr_verify_cassette to check schema and SHA-256 "
            "fingerprint integrity on a single file. Read-only, makes no network calls, and "
            "skips symlinks or paths outside the configured workspace root."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": (
                        "Relative or workspace-contained path to a local Cassette v1 file or "
                        "directory containing .evalvcr.json cassettes."
                    ),
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": dict(_READ_ONLY_ANNOTATIONS),
    },
    {
        "name": "evalvcr_diff_reports",
        "title": "Diff Reports",
        "description": (
            "Compare a baseline and current evalvcr Report v1 JSON file and return a "
            "deterministic regression diff covering pass rate, average score, per-case "
            "regressions/improvements, and new or resolved security findings. Use this to "
            "evaluate CI evaluation runs after code or prompt changes; use the cassette tools "
            "for raw .evalvcr.json recordings. Read-only, makes no network calls, and only "
            "reads files inside the configured workspace root."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "baselinePath": {
                    "type": "string",
                    "description": (
                        "Relative or workspace-contained path to the baseline evalvcr Report v1 "
                        "JSON file."
                    ),
                },
                "currentPath": {
                    "type": "string",
                    "description": (
                        "Relative or workspace-contained path to the current evalvcr Report v1 "
                        "JSON file to compare against baselinePath."
                    ),
                },
            },
            "required": ["baselinePath", "currentPath"],
            "additionalProperties": False,
        },
        "annotations": dict(_READ_ONLY_ANNOTATIONS),
    },
)


class McpRpcError(Exception):
    """Protocol-level JSON-RPC error with a scrubbed message."""

    def __init__(self, code: int, message: str) -> None:
        super().__init__(scrub_text(message))
        self.code = code


class McpToolExecutionError(Exception):
    """Tool execution error mapped to an MCP tool result with isError=True."""

    def __init__(self, message: str) -> None:
        super().__init__(scrub_text(message))


def _reject_json_constant(token: str) -> NoReturn:
    raise ValueError(f"Unexpected JSON constant: {token}")


_LONE_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")


def _escape_lone_surrogates(text: str) -> str:
    if _LONE_SURROGATE_RE.search(text):
        return _LONE_SURROGATE_RE.sub(lambda m: f"\\u{ord(m.group(0)):04x}", text)
    return text


def _dumps_compact(payload: Any) -> str:
    return _escape_lone_surrogates(
        json.dumps(payload, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    )


def _dumps_pretty(payload: Any) -> str:
    return _escape_lone_surrogates(
        json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False)
    )


def _ordinal_key(value: str) -> bytes:
    """Match JavaScript UTF-16 code unit ordering."""
    return value.encode("utf-16-be", errors="surrogatepass")


def _round_delta(value: float) -> int | float:
    rounded = math.floor(value * 1_000_000 + 0.5) / 1_000_000
    if not rounded:
        return 0
    if rounded.is_integer():
        return int(rounded)
    return rounded


def _format_fixed(value: int | float, digits: int = 4) -> str:
    num = float(value)
    if not math.isfinite(num):
        return str(num)
    quant = Decimal(10) ** -digits
    dec = Decimal(0) if not num else Decimal.from_float(num)
    return str(dec.quantize(quant, rounding=ROUND_HALF_UP))


def _is_valid_rpc_id(value: Any) -> bool:
    if value is None or isinstance(value, str):
        return True
    if isinstance(value, bool):
        return False
    if isinstance(value, (int, float)):
        return math.isfinite(value)
    return False


def _make_rpc_error(rpc_id: Any, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": rpc_id,
        "error": {
            "code": code,
            "message": scrub_text(message),
        },
    }


def _make_rpc_result(rpc_id: Any, result: Any) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": rpc_id,
        "result": result,
    }


def _safe_realpath(target_path: str) -> str:
    try:
        return os.path.realpath(target_path)
    except (OSError, RuntimeError):
        return os.path.abspath(target_path)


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


def _nearest_existing_realpath(abs_path: str) -> str:
    cursor = abs_path
    while True:
        if os.path.exists(cursor):
            return _safe_realpath(cursor)
        parent = os.path.dirname(cursor)
        if parent == cursor:
            return cursor
        cursor = parent


def _display_relative_path(root_real: str, abs_path: str) -> str:
    try:
        rel = os.path.relpath(abs_path, root_real)
    except ValueError:
        return scrub_text(abs_path.replace("\\", "/"))
    if rel in ("", "."):
        return "."
    if (
        rel != ".."
        and not rel.startswith(f"..{os.sep}")
        and not rel.startswith("../")
        and not rel.startswith("..\\")
        and not os.path.isabs(rel)
    ):
        return scrub_text(rel.replace("\\", "/"))
    return scrub_text(abs_path.replace("\\", "/"))


def _validate_and_resolve_path(
    raw_value: Any,
    field_name: str,
    root_real: str,
) -> str:
    if not isinstance(raw_value, str):
        raise McpRpcError(
            JSONRPC_INVALID_PARAMS,
            f'Invalid parameter "{field_name}": expected a non-empty string path.',
        )
    if len(raw_value) == 0 or len(raw_value.strip()) == 0:
        raise McpRpcError(
            JSONRPC_INVALID_PARAMS,
            f'Invalid parameter "{field_name}": path must not be empty.',
        )
    if len(raw_value) > MAX_PATH_LENGTH:
        raise McpRpcError(
            JSONRPC_INVALID_PARAMS,
            f'Invalid parameter "{field_name}": path exceeds maximum length of {MAX_PATH_LENGTH} characters.',
        )
    if _CONTROL_CHAR_RE.search(raw_value):
        raise McpRpcError(
            JSONRPC_INVALID_PARAMS,
            f'Invalid parameter "{field_name}": null bytes and control characters are not allowed.',
        )

    trimmed = raw_value.strip()

    if _UNC_PATH_RE.match(trimmed):
        raise McpRpcError(
            JSONRPC_INVALID_PARAMS,
            f'Invalid parameter "{field_name}": UNC and network paths are not allowed.',
        )

    has_windows_drive = bool(_WINDOWS_DRIVE_RE.match(trimmed))
    if has_windows_drive and not _WINDOWS_DRIVE_ABS_RE.match(trimmed):
        raise McpRpcError(
            JSONRPC_INVALID_PARAMS,
            f'Invalid parameter "{field_name}": drive-relative paths are not allowed.',
        )
    if not has_windows_drive and _URI_SCHEME_RE.match(trimmed):
        raise McpRpcError(
            JSONRPC_INVALID_PARAMS,
            f'Invalid parameter "{field_name}": URI schemes are not allowed.',
        )
    if has_windows_drive and sys.platform != "win32":
        raise McpRpcError(
            JSONRPC_INVALID_PARAMS,
            f'Invalid parameter "{field_name}": path escapes workspace root.',
        )
    if sys.platform == "win32" and ":" in trimmed[2 if has_windows_drive else 0 :]:
        raise McpRpcError(
            JSONRPC_INVALID_PARAMS,
            f'Invalid parameter "{field_name}": colon characters outside a Windows drive prefix are not allowed.',
        )

    segments = _PATH_SEP_SPLIT_RE.split(trimmed)
    if ".." in segments:
        raise McpRpcError(
            JSONRPC_INVALID_PARAMS,
            f'Invalid parameter "{field_name}": path traversal ("..") is not allowed.',
        )
    if sys.platform == "win32":
        raw_segments = _PATH_SEP_SPLIT_RE.split(raw_value)
        for idx, seg in enumerate(raw_segments):
            if idx == 0 and has_windows_drive:
                continue
            if seg in ("", ".", ".."):
                continue
            if seg.endswith(".") or seg.endswith(" "):
                raise McpRpcError(
                    JSONRPC_INVALID_PARAMS,
                    f'Invalid parameter "{field_name}": trailing dots or spaces in path segments are not allowed on Windows.',
                )
        for idx, seg in enumerate(segments):
            if idx == 0 and has_windows_drive:
                continue
            if seg in ("", "."):
                continue
            if _WINDOWS_DEVICE_RE.match(seg):
                raise McpRpcError(
                    JSONRPC_INVALID_PARAMS,
                    f'Invalid parameter "{field_name}": Windows reserved device names are not allowed.',
                )

    resolved = (
        os.path.abspath(trimmed)
        if os.path.isabs(trimmed)
        else os.path.abspath(os.path.join(root_real, trimmed))
    )

    if not _is_within_root(root_real, resolved):
        raise McpRpcError(
            JSONRPC_INVALID_PARAMS,
            f'Invalid parameter "{field_name}": path escapes workspace root.',
        )

    exists_resolved = os.path.exists(resolved)
    if exists_resolved or os.path.lexists(resolved):
        real_target = _safe_realpath(resolved)
    else:
        real_target = _nearest_existing_realpath(resolved)

    if not _is_within_root(root_real, real_target):
        raise McpRpcError(
            JSONRPC_INVALID_PARAMS,
            f'Invalid parameter "{field_name}": resolved symlink target escapes workspace root.',
        )

    return real_target if exists_resolved else resolved


def _assert_allowed_keys(args: dict[str, Any], allowed: Sequence[str]) -> None:
    allowed_set = set(allowed)
    unexpected = [k for k in args.keys() if k not in allowed_set]
    if unexpected:
        unexpected.sort(key=_ordinal_key)
        raise McpRpcError(
            JSONRPC_INVALID_PARAMS,
            f"Unexpected argument(s): {', '.join(unexpected)}",
        )


def _read_local_text_file(
    abs_path: str,
    display_path: str,
    max_file_bytes: int,
) -> str:
    if not os.path.exists(abs_path):
        raise McpToolExecutionError(f"File not found: {display_path}")
    try:
        st = os.stat(abs_path)
    except OSError as exc:
        raise McpToolExecutionError(f'Cannot stat file "{display_path}": {exc}') from exc
    if stat.S_ISDIR(st.st_mode):
        raise McpToolExecutionError(f"Expected a file but got directory: {display_path}")
    if not stat.S_ISREG(st.st_mode):
        raise McpToolExecutionError(f"Unsupported path type: {display_path}")
    if st.st_size > max_file_bytes:
        raise McpToolExecutionError(
            f'File "{display_path}" exceeds maximum allowed size ({max_file_bytes} bytes).'
        )
    try:
        with open(abs_path, "rb") as handle:
            raw_bytes = handle.read(max_file_bytes + 1)
    except OSError as exc:
        raise McpToolExecutionError(f'Unable to read file "{display_path}": {exc}') from exc
    if len(raw_bytes) > max_file_bytes:
        raise McpToolExecutionError(
            f'File "{display_path}" exceeds maximum allowed size ({max_file_bytes} bytes).'
        )
    try:
        return raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise McpToolExecutionError(f'Unable to read file "{display_path}": {exc}') from exc


def _read_local_json_file(
    abs_path: str,
    display_path: str,
    max_file_bytes: int,
) -> Any:
    raw = _read_local_text_file(abs_path, display_path, max_file_bytes)
    try:
        return json.loads(raw, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise McpToolExecutionError(f'Malformed JSON in "{display_path}": {exc}') from exc


def _collect_scrub_targets(
    target_path: str,
    display_path: str,
    root_real: str,
) -> list[str]:
    if not os.path.exists(target_path):
        raise McpToolExecutionError(f"Path not found: {display_path}")
    try:
        st = os.stat(target_path)
    except OSError as exc:
        raise McpToolExecutionError(f'Cannot stat path "{display_path}": {exc}') from exc
    if stat.S_ISREG(st.st_mode):
        return [target_path]
    if not stat.S_ISDIR(st.st_mode):
        raise McpToolExecutionError(f"Unsupported path type: {display_path}")

    out: list[str] = []
    visited_dirs: set[str] = set()
    seen_files: set[str] = set()

    def _norm_key(p: str) -> str:
        return p.lower() if sys.platform == "win32" else p

    def _walk(dir_path: str) -> None:
        real_dir = _safe_realpath(dir_path)
        norm_dir = _norm_key(real_dir)
        if not _is_within_root(root_real, real_dir) or norm_dir in visited_dirs:
            return
        visited_dirs.add(norm_dir)

        try:
            with os.scandir(real_dir) as it:
                entries = sorted(it, key=lambda entry: _ordinal_key(entry.name))
        except OSError as exc:
            raise McpToolExecutionError(
                f'Unable to read directory "{_display_relative_path(root_real, real_dir)}": {exc}'
            ) from exc

        for entry in entries:
            prune_name = entry.name.lower() if sys.platform == "win32" else entry.name
            if prune_name in _PRUNE_DIRS:
                continue
            full = os.path.join(real_dir, entry.name)
            try:
                os.lstat(full)
            except OSError:
                continue
            real_full = _safe_realpath(full)
            if not _is_within_root(root_real, real_full):
                continue
            try:
                target_stat = os.stat(real_full)
            except OSError:
                continue
            if stat.S_ISDIR(target_stat.st_mode):
                _walk(real_full)
            elif stat.S_ISREG(target_stat.st_mode) and entry.name.endswith(".evalvcr.json"):
                norm_file = _norm_key(real_full)
                if norm_file not in seen_files:
                    seen_files.add(norm_file)
                    out.append(real_full)

    _walk(target_path)
    out.sort(key=_ordinal_key)
    return out


def _inspect_cassette_file(
    abs_path: str,
    root_real: str,
    max_file_bytes: int,
) -> dict[str, Any]:
    display = _display_relative_path(root_real, abs_path)
    parsed = _read_local_json_file(abs_path, display, max_file_bytes)
    validated = validate_cassette_v1(parsed)
    if not validated.valid or validated.data is None:
        raise McpToolExecutionError(
            f'Invalid Cassette v1 "{display}": {"; ".join(validated.errors)}'
        )

    cassette = validated.data
    scrubbed, delta_redacted = scrub_cassette_detailed(cassette)

    kind_counts: dict[str, int] = {}
    provider_set: set[str] = set()
    fingerprints: list[str] = []
    interactions: list[dict[str, Any]] = []

    raw_interactions = cassette["interactions"]
    scrubbed_interactions = scrubbed["interactions"]
    for i, ix in enumerate(raw_interactions):
        scrubbed_ix = scrubbed_interactions[i] if i < len(scrubbed_interactions) else ix
        kind = ix["kind"]
        kind_counts[kind] = kind_counts.get(kind, 0) + 1
        safe_provider = scrub_text(ix["provider"])
        provider_set.add(safe_provider)
        fingerprints.append(ix["fingerprint"])
        interactions.append(
            {
                "seq": ix["seq"],
                "kind": kind,
                "provider": safe_provider,
                "target": scrub_text(scrubbed_ix["request"]["target"]),
                "fingerprint": ix["fingerprint"],
                "durationMs": ix["durationMs"],
            }
        )

    kinds = {k: kind_counts[k] for k in sorted(kind_counts.keys(), key=_ordinal_key)}

    rt_raw = cassette["runtime"]
    runtime: dict[str, Any] = {
        "language": rt_raw["language"],
        "sdkVersion": scrub_text(rt_raw["sdkVersion"]),
    }
    if "nodeVersion" in rt_raw and rt_raw["nodeVersion"] is not None:
        runtime["nodeVersion"] = scrub_text(str(rt_raw["nodeVersion"]))
    if "pythonVersion" in rt_raw and rt_raw["pythonVersion"] is not None:
        runtime["pythonVersion"] = scrub_text(str(rt_raw["pythonVersion"]))

    scrub_meta = cassette["scrubbing"]
    return {
        "path": display,
        "schemaVersion": cassette["schemaVersion"],
        "id": scrub_text(cassette["id"]),
        "name": scrub_text(scrubbed["name"]),
        "createdAt": scrub_text(cassette["createdAt"]),
        "updatedAt": scrub_text(cassette["updatedAt"]),
        "runtime": runtime,
        "interactionCount": len(raw_interactions),
        "kinds": kinds,
        "providers": sorted(provider_set, key=_ordinal_key),
        "fingerprints": fingerprints,
        "interactions": interactions,
        "scrubbing": {
            "enabled": scrub_meta["enabled"],
            "redactedCount": scrub_meta["redactedCount"],
            "rulesApplied": [scrub_text(str(r)) for r in scrub_meta["rulesApplied"]],
            "clean": delta_redacted == 0 and bool(scrub_meta["enabled"]),
            "unscrubbedCount": delta_redacted,
        },
    }


def _verify_cassette_file(
    abs_path: str,
    root_real: str,
    max_file_bytes: int,
) -> dict[str, Any]:
    display = _display_relative_path(root_real, abs_path)
    try:
        raw_text = _read_local_text_file(abs_path, display, max_file_bytes)
    except McpToolExecutionError as exc:
        if str(exc).startswith(f'Unable to read file "{display}":'):
            return {
                "path": display,
                "schemaVersion": None,
                "valid": False,
                "schemaValid": False,
                "fingerprintsValid": False,
                "scrubbedClean": False,
                "interactionCount": 0,
                "unscrubbedCount": 0,
                "mismatchedFingerprints": [],
                "issues": [scrub_text(str(exc))],
            }
        raise

    try:
        parsed = json.loads(raw_text, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        return {
            "path": display,
            "schemaVersion": None,
            "valid": False,
            "schemaValid": False,
            "fingerprintsValid": False,
            "scrubbedClean": False,
            "interactionCount": 0,
            "unscrubbedCount": 0,
            "mismatchedFingerprints": [],
            "issues": [scrub_text(f"Invalid JSON: {exc}")],
        }

    schema_version = (
        scrub_text(parsed["schemaVersion"])
        if isinstance(parsed, dict) and isinstance(parsed.get("schemaVersion"), str)
        else None
    )

    validated = validate_cassette_v1(parsed)
    if not validated.valid or validated.data is None:
        interaction_count = (
            len(parsed["interactions"])
            if isinstance(parsed, dict) and isinstance(parsed.get("interactions"), list)
            else 0
        )
        return {
            "path": display,
            "schemaVersion": schema_version,
            "valid": False,
            "schemaValid": False,
            "fingerprintsValid": False,
            "scrubbedClean": False,
            "interactionCount": interaction_count,
            "unscrubbedCount": 0,
            "mismatchedFingerprints": [],
            "issues": [scrub_text(e) for e in validated.errors],
        }

    cassette = validated.data
    scrubbed, delta_redacted = scrub_cassette_detailed(cassette)
    issues: list[str] = []
    mismatched_fingerprints: list[dict[str, Any]] = []

    if not cassette["scrubbing"]["enabled"]:
        issues.append(
            "Cassette scrubbing is disabled (scrubbing.enabled is false); "
            "run 'evalvcr scrub <path> --write'"
        )

    if delta_redacted > 0:
        issues.append(
            f"Unscrubbed secret or PII detected ({delta_redacted} new redaction(s)); "
            "run 'evalvcr scrub <path> --write'"
        )

    orig_interactions = cassette["interactions"]
    scrubbed_interactions = scrubbed["interactions"]
    prev_seq = -1
    for i, actual in enumerate(orig_interactions):
        seq_val = actual["seq"]
        if seq_val <= prev_seq:
            issues.append(
                f"interactions[{i}].seq ({seq_val}) must be strictly monotonic (previous seq={prev_seq})"
            )
        prev_seq = seq_val
        expected = scrubbed_interactions[i] if i < len(scrubbed_interactions) else None
        if expected is not None and actual["fingerprint"] != expected["fingerprint"]:
            mismatched_fingerprints.append(
                {
                    "index": i,
                    "seq": actual["seq"],
                    "recorded": actual["fingerprint"],
                    "expected": expected["fingerprint"],
                }
            )
            issues.append(
                f"interactions[{i}].fingerprint does not match canonical request envelope; "
                "run 'evalvcr scrub <path> --write'"
            )

    if isinstance(parsed, dict) and "integrity" in parsed:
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
        elif raw_integrity["digest"] != compute_cassette_integrity_digest(cassette):
            issues.append(
                "Cassette integrity digest mismatch (cassette content may have been tampered)"
            )

    fingerprints_valid = len(mismatched_fingerprints) == 0
    scrubbed_clean = delta_redacted == 0 and bool(cassette["scrubbing"]["enabled"])
    valid = fingerprints_valid and scrubbed_clean and len(issues) == 0

    return {
        "path": display,
        "schemaVersion": cassette["schemaVersion"],
        "valid": valid,
        "schemaValid": True,
        "fingerprintsValid": fingerprints_valid,
        "scrubbedClean": scrubbed_clean,
        "interactionCount": len(orig_interactions),
        "unscrubbedCount": delta_redacted,
        "mismatchedFingerprints": mismatched_fingerprints,
        "issues": issues,
    }


def _run_scrub_check(
    abs_path: str,
    root_real: str,
    max_file_bytes: int,
) -> dict[str, Any]:
    display = _display_relative_path(root_real, abs_path)
    is_directory_target = os.path.exists(abs_path) and os.path.isdir(abs_path)
    targets = _collect_scrub_targets(abs_path, display, root_real)
    files: list[dict[str, Any]] = []
    dirty_files = 0
    issue_count = 0

    for file_path in targets:
        rel = _display_relative_path(root_real, file_path)
        try:
            parsed = _read_local_json_file(file_path, rel, max_file_bytes)
        except McpToolExecutionError as exc:
            if not is_directory_target:
                raise
            dirty_files += 1
            issue_count += 1
            files.append(
                {
                    "file": rel,
                    "clean": False,
                    "changed": False,
                    "newRedactions": 0,
                    "totalRedactedCount": 0,
                    "rulesApplied": [],
                    "error": scrub_text(str(exc)),
                }
            )
            continue
        validated = validate_cassette_v1(parsed)
        if not validated.valid or validated.data is None:
            msg = f'Invalid Cassette v1 "{rel}": {"; ".join(validated.errors)}'
            if not is_directory_target:
                raise McpToolExecutionError(msg)
            dirty_files += 1
            issue_count += 1
            files.append(
                {
                    "file": rel,
                    "clean": False,
                    "changed": False,
                    "newRedactions": 0,
                    "totalRedactedCount": 0,
                    "rulesApplied": [],
                    "error": scrub_text(msg),
                }
            )
            continue
        original = f"{_dumps_pretty(validated.data)}\n"
        scrubbed, delta_redacted = scrub_cassette_detailed(validated.data)
        serialized = f"{_dumps_pretty(scrubbed)}\n"
        changed = serialized != original or delta_redacted > 0
        file_clean = (not changed) and delta_redacted == 0
        if not file_clean:
            dirty_files += 1
            issue_count += delta_redacted if delta_redacted > 0 else 1
        files.append(
            {
                "file": rel,
                "clean": file_clean,
                "changed": changed,
                "newRedactions": delta_redacted,
                "totalRedactedCount": scrubbed["scrubbing"]["redactedCount"],
                "rulesApplied": [scrub_text(str(r)) for r in scrubbed["scrubbing"]["rulesApplied"]],
            }
        )

    return {
        "path": display,
        "clean": dirty_files == 0 and issue_count == 0,
        "checkedFiles": len(files),
        "dirtyFiles": dirty_files,
        "issueCount": issue_count,
        "files": files,
    }


def _status_severity_rank(status: str) -> int:
    if status == "passed":
        return 0
    if status == "failed":
        return 1
    return 2


def _severity_count(report: dict[str, Any], sev: str) -> int | float:
    summary = report.get("summary")
    by_sev = summary.get("findingsBySeverity") if isinstance(summary, dict) else None
    if isinstance(by_sev, dict):
        val = by_sev.get(sev)
        if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val):
            return val
    findings = report.get("findings")
    if isinstance(findings, list):
        return sum(1 for f in findings if isinstance(f, dict) and f.get("severity") == sev)
    return 0


def _index_report_cases(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    suites = report.get("suites")
    if not isinstance(suites, list):
        return out
    for s_idx, suite in enumerate(suites):
        if not isinstance(suite, dict):
            continue
        raw_sid = suite.get("id")
        raw_sname = suite.get("name")
        if isinstance(raw_sid, str) and len(raw_sid) > 0:
            suite_id = raw_sid
        elif isinstance(raw_sname, str) and len(raw_sname) > 0:
            suite_id = raw_sname
        else:
            suite_id = f"suite-{s_idx}"
        suite_display = scrub_text(
            raw_sname if isinstance(raw_sname, str) and len(raw_sname) > 0 else suite_id
        )
        cases = suite.get("cases")
        if not isinstance(cases, list):
            continue
        for c_idx, tc in enumerate(cases):
            if not isinstance(tc, dict):
                continue
            raw_cid = tc.get("id")
            raw_cname = tc.get("name")
            if isinstance(raw_cid, str) and len(raw_cid) > 0:
                case_id = raw_cid
            elif isinstance(raw_cname, str) and len(raw_cname) > 0:
                case_id = raw_cname
            else:
                case_id = f"case-{c_idx}"
            case_display = scrub_text(
                raw_cname if isinstance(raw_cname, str) and len(raw_cname) > 0 else case_id
            )
            base_key = f"{suite_id}\0{case_id}"
            unique_key = base_key
            dup = 1
            while unique_key in out:
                unique_key = f"{base_key}#{dup}"
                dup += 1
            raw_score = tc.get("averageScore")
            score: int | float = (
                raw_score
                if isinstance(raw_score, (int, float))
                and not isinstance(raw_score, bool)
                and math.isfinite(raw_score)
                else 0
            )
            out[unique_key] = {
                "key": unique_key,
                "suite": suite_display,
                "caseName": case_display,
                "passed": bool(tc.get("passed")),
                "score": score,
            }
    return out


def _normalize_finding(finding: dict[str, Any]) -> dict[str, Any]:
    raw_sev = finding.get("severity")
    severity = raw_sev if raw_sev in ("error", "warning", "info") else "info"
    raw_rule = finding.get("ruleId")
    raw_msg = finding.get("message")
    raw_rem = finding.get("remediation")
    item: dict[str, Any] = {
        "ruleId": scrub_text("evalvcr/finding" if raw_rule is None else str(raw_rule)),
        "severity": severity,
        "message": scrub_text("" if raw_msg is None else str(raw_msg)),
    }
    if isinstance(finding.get("file"), str):
        item["file"] = scrub_text(finding["file"])
    if isinstance(finding.get("suite"), str):
        item["suite"] = scrub_text(finding["suite"])
    if isinstance(finding.get("caseName"), str):
        item["caseName"] = scrub_text(finding["caseName"])
    if isinstance(finding.get("evidence"), str):
        item["evidence"] = scrub_text(finding["evidence"])
    item["remediation"] = scrub_text("" if raw_rem is None else str(raw_rem))
    return item


def _finding_identity_key(item: dict[str, Any]) -> str:
    return "\0".join(
        (
            item["ruleId"],
            item["severity"],
            item.get("file", ""),
            item.get("suite", ""),
            item.get("caseName", ""),
            item["message"],
        )
    )


def _summarize_report_side(report: dict[str, Any]) -> dict[str, Any]:
    summary = report["summary"]
    return {
        "runId": scrub_text(report["runId"]),
        "createdAt": scrub_text(report["createdAt"]),
        "mode": report["mode"],
        "status": report["status"],
        "averageScore": summary["averageScore"],
        "passRate": summary["passRate"],
        "casesTotal": summary["casesTotal"],
        "casesPassed": summary["casesPassed"],
        "casesFailed": summary["casesFailed"],
        "findingsCount": summary["findingsCount"],
    }


def diff_reports(
    baseline: dict[str, Any],
    current: dict[str, Any],
    *,
    max_score_drop: float | None = None,
    max_cost_increase_usd: float | None = None,
    fail_on_new_finding: str | None = None,
) -> dict[str, Any]:
    """Compare baseline and current Report v1 payloads and return a deterministic diff."""
    if max_score_drop is not None:
        if (
            isinstance(max_score_drop, bool)
            or not isinstance(max_score_drop, (int, float))
            or not math.isfinite(float(max_score_drop))
            or float(max_score_drop) < 0.0
            or float(max_score_drop) > 1.0
        ):
            raise ValueError(
                f"Invalid max_score_drop: expected finite number in 0..1, got {max_score_drop!r}"
            )
        max_score_drop = float(max_score_drop)

    if max_cost_increase_usd is not None:
        if (
            isinstance(max_cost_increase_usd, bool)
            or not isinstance(max_cost_increase_usd, (int, float))
            or not math.isfinite(float(max_cost_increase_usd))
            or float(max_cost_increase_usd) < 0.0
        ):
            raise ValueError(
                f"Invalid max_cost_increase_usd: expected finite number >= 0, got {max_cost_increase_usd!r}"
            )
        max_cost_increase_usd = float(max_cost_increase_usd)

    normalized_finding_gate: str | None = None
    if fail_on_new_finding is not None:
        if not isinstance(fail_on_new_finding, str) or fail_on_new_finding.lower() not in (
            "error",
            "warning",
            "info",
            "off",
        ):
            raise ValueError(
                f"Invalid fail_on_new_finding: expected error|warning|info|off, got {fail_on_new_finding!r}"
            )
        normalized_finding_gate = fail_on_new_finding.lower()

    base_cases = _index_report_cases(baseline)
    curr_cases = _index_report_cases(current)

    all_case_keys = sorted(set(base_cases.keys()) | set(curr_cases.keys()), key=_ordinal_key)

    regressions: list[dict[str, Any]] = []
    improvements: list[dict[str, Any]] = []
    added_cases: list[dict[str, Any]] = []
    removed_cases: list[dict[str, Any]] = []
    unchanged_cases = 0

    for key in all_case_keys:
        base = base_cases.get(key)
        curr = curr_cases.get(key)

        if base is not None and curr is None:
            removed_cases.append(
                {
                    "suite": base["suite"],
                    "caseName": base["caseName"],
                    "passed": base["passed"],
                    "score": base["score"],
                }
            )
            continue

        if base is None and curr is not None:
            added_cases.append(
                {
                    "suite": curr["suite"],
                    "caseName": curr["caseName"],
                    "passed": curr["passed"],
                    "score": curr["score"],
                }
            )
            continue

        if base is not None and curr is not None:
            score_delta = _round_delta(float(curr["score"]) - float(base["score"]))
            status_changed = base["passed"] != curr["passed"]
            item: dict[str, Any] = {
                "suite": curr["suite"],
                "caseName": curr["caseName"],
                "baselinePassed": base["passed"],
                "currentPassed": curr["passed"],
                "baselineScore": base["score"],
                "currentScore": curr["score"],
                "scoreDelta": score_delta,
                "statusChanged": status_changed,
            }
            if (base["passed"] and not curr["passed"]) or score_delta < 0:
                regressions.append(item)
            elif (not base["passed"] and curr["passed"]) or score_delta > 0:
                improvements.append(item)
            else:
                unchanged_cases += 1

    raw_base_findings = baseline.get("findings")
    raw_curr_findings = current.get("findings")
    base_findings = [
        _normalize_finding(f)
        for f in (raw_base_findings if isinstance(raw_base_findings, list) else [])
        if isinstance(f, dict)
    ]
    curr_findings = [
        _normalize_finding(f)
        for f in (raw_curr_findings if isinstance(raw_curr_findings, list) else [])
        if isinstance(f, dict)
    ]

    base_finding_counts: dict[str, int] = {}
    for item in base_findings:
        fkey = _finding_identity_key(item)
        base_finding_counts[fkey] = base_finding_counts.get(fkey, 0) + 1

    curr_finding_counts: dict[str, int] = {}
    for item in curr_findings:
        fkey = _finding_identity_key(item)
        curr_finding_counts[fkey] = curr_finding_counts.get(fkey, 0) + 1

    new_findings: list[dict[str, Any]] = []
    remaining_base = dict(base_finding_counts)
    for item in curr_findings:
        fkey = _finding_identity_key(item)
        left = remaining_base.get(fkey, 0)
        if left > 0:
            remaining_base[fkey] = left - 1
        else:
            new_findings.append(item)

    resolved_findings: list[dict[str, Any]] = []
    remaining_curr = dict(curr_finding_counts)
    for item in base_findings:
        fkey = _finding_identity_key(item)
        left = remaining_curr.get(fkey, 0)
        if left > 0:
            remaining_curr[fkey] = left - 1
        else:
            resolved_findings.append(item)

    new_findings.sort(key=lambda item: _ordinal_key(_finding_identity_key(item)))
    resolved_findings.sort(key=lambda item: _ordinal_key(_finding_identity_key(item)))

    base_summary = baseline["summary"]
    curr_summary = current["summary"]

    average_score_delta = _round_delta(
        float(curr_summary["averageScore"]) - float(base_summary["averageScore"])
    )
    pass_rate_delta = _round_delta(
        float(curr_summary["passRate"]) - float(base_summary["passRate"])
    )
    cases_passed_delta = curr_summary["casesPassed"] - base_summary["casesPassed"]
    cases_failed_delta = curr_summary["casesFailed"] - base_summary["casesFailed"]
    findings_count_delta = curr_summary["findingsCount"] - base_summary["findingsCount"]
    findings_by_severity_delta = {
        "error": _severity_count(current, "error") - _severity_count(baseline, "error"),
        "warning": _severity_count(current, "warning") - _severity_count(baseline, "warning"),
        "info": _severity_count(current, "info") - _severity_count(baseline, "info"),
    }
    total_duration_ms_delta = _round_delta(
        float(curr_summary["totalDurationMs"]) - float(base_summary["totalDurationMs"])
    )
    total_tokens_delta = curr_summary["totalTokens"] - base_summary["totalTokens"]
    total_cost_usd_delta = _round_delta(
        float(curr_summary["totalCostUsd"]) - float(base_summary["totalCostUsd"])
    )

    has_budget = (
        max_score_drop is not None
        or max_cost_increase_usd is not None
        or normalized_finding_gate is not None
    )

    has_regression = (
        _status_severity_rank(current["status"]) > _status_severity_rank(baseline["status"])
        or average_score_delta < 0
        or pass_rate_delta < 0
        or len(regressions) > 0
        or findings_by_severity_delta["error"] > 0
        or any(f["severity"] in ("error", "warning") for f in new_findings)
    )

    budget: dict[str, Any] | None = None
    if has_budget:
        breaches: list[str] = []
        if max_score_drop is not None:
            score_drop = _round_delta(
                float(base_summary["averageScore"]) - float(curr_summary["averageScore"])
            )
            if score_drop > max_score_drop:
                breaches.append(
                    f"Average score dropped by {_format_fixed(score_drop, 4)} (max allowed: {_format_fixed(max_score_drop, 4)})"
                )
            if current["status"] == "error" and baseline["status"] != "error":
                breaches.append(
                    f"Run status degraded from {baseline['status']} to error"
                )
        else:
            if _status_severity_rank(current["status"]) > _status_severity_rank(baseline["status"]):
                breaches.append(
                    f"Run status degraded from {baseline['status']} to {current['status']}"
                )
            if average_score_delta < 0:
                breaches.append(
                    f"Average score regressed by {_format_fixed(abs(float(average_score_delta)), 4)}"
                )
            if pass_rate_delta < 0:
                breaches.append(
                    f"Pass rate regressed by {_format_fixed(abs(float(pass_rate_delta)) * 100, 1)}%"
                )
            if len(regressions) > 0:
                breaches.append(f"{len(regressions)} regressed case(s) detected")

        if max_cost_increase_usd is not None:
            if total_cost_usd_delta > max_cost_increase_usd:
                breaches.append(
                    f"Total cost increased by ${_format_fixed(total_cost_usd_delta, 4)} (max allowed: ${_format_fixed(max_cost_increase_usd, 4)})"
                )

        finding_gate = (
            normalized_finding_gate if normalized_finding_gate is not None else "warning"
        )
        if finding_gate != "off":
            matching_new = [
                f
                for f in new_findings
                if (
                    f["severity"] == "error"
                    if finding_gate == "error"
                    else f["severity"] in ("error", "warning")
                    if finding_gate == "warning"
                    else True
                )
            ]
            if len(matching_new) > 0:
                breaches.append(
                    f"{len(matching_new)} new finding(s) at severity >= {finding_gate}"
                )
            elif findings_by_severity_delta["error"] > 0:
                breaches.append(
                    f"Error finding count increased by {findings_by_severity_delta['error']}"
                )

        budget = {
            "passed": len(breaches) == 0,
            "breaches": breaches,
        }
        if max_score_drop is not None:
            budget["maxScoreDrop"] = max_score_drop
        if max_cost_increase_usd is not None:
            budget["maxCostIncreaseUsd"] = max_cost_increase_usd
        if normalized_finding_gate is not None:
            budget["failOnNewFinding"] = normalized_finding_gate
        has_regression = not budget["passed"]

    out: dict[str, Any] = {
        "schemaVersion": "evalvcr.report-diff.v1",
        "hasRegression": has_regression,
    }
    if budget is not None:
        out["budget"] = budget
    out.update(
        {
            "baseline": _summarize_report_side(baseline),
            "current": _summarize_report_side(current),
            "deltas": {
                "averageScore": average_score_delta,
                "passRate": pass_rate_delta,
                "casesPassed": cases_passed_delta,
                "casesFailed": cases_failed_delta,
                "findingsCount": findings_count_delta,
                "findingsBySeverity": findings_by_severity_delta,
                "totalDurationMs": total_duration_ms_delta,
                "totalTokens": total_tokens_delta,
                "totalCostUsd": total_cost_usd_delta,
            },
            "counts": {
                "regressedCases": len(regressions),
                "improvedCases": len(improvements),
                "unchangedCases": unchanged_cases,
                "addedCases": len(added_cases),
                "removedCases": len(removed_cases),
                "newFindings": len(new_findings),
                "resolvedFindings": len(resolved_findings),
            },
            "regressions": regressions,
            "improvements": improvements,
            "addedCases": added_cases,
            "removedCases": removed_cases,
            "newFindings": new_findings,
            "resolvedFindings": resolved_findings,
        }
    )
    return out


def _diff_report_files(
    baseline_abs_path: str,
    current_abs_path: str,
    root_real: str,
    max_file_bytes: int,
) -> dict[str, Any]:
    baseline_display = _display_relative_path(root_real, baseline_abs_path)
    current_display = _display_relative_path(root_real, current_abs_path)

    baseline_parsed = _read_local_json_file(baseline_abs_path, baseline_display, max_file_bytes)
    baseline_checked = validate_report_v1(baseline_parsed)
    if not baseline_checked.valid or baseline_checked.data is None:
        raise McpToolExecutionError(
            f'Invalid baseline Report v1 "{baseline_display}": {"; ".join(baseline_checked.errors)}'
        )

    current_parsed = _read_local_json_file(current_abs_path, current_display, max_file_bytes)
    current_checked = validate_report_v1(current_parsed)
    if not current_checked.valid or current_checked.data is None:
        raise McpToolExecutionError(
            f'Invalid current Report v1 "{current_display}": {"; ".join(current_checked.errors)}'
        )

    return diff_reports(baseline_checked.data, current_checked.data)


def _format_tool_success(payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "content": [
            {
                "type": "text",
                "text": _dumps_pretty(payload),
            }
        ],
        "structuredContent": payload,
        "isError": False,
    }


def _format_tool_error(message: str) -> dict[str, Any]:
    return {
        "content": [
            {
                "type": "text",
                "text": scrub_text(message),
            }
        ],
        "isError": True,
    }


class McpServer:
    """Zero-dependency read-only JSON-RPC 2.0 MCP server for evalvcr."""

    def __init__(
        self,
        root_dir: str | Path | None = None,
        *,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    ) -> None:
        raw_root = os.getcwd() if root_dir is None else os.fspath(root_dir)
        self._root_dir = _safe_realpath(os.path.abspath(raw_root))
        self._max_file_bytes = max_file_bytes
        self._tool_handlers: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
            "evalvcr_inspect_cassette": self._tool_inspect_cassette,
            "evalvcr_verify_cassette": self._tool_verify_cassette,
            "evalvcr_scrub_check": self._tool_scrub_check,
            "evalvcr_diff_reports": self._tool_diff_reports,
        }

    @property
    def root_dir(self) -> str:
        return self._root_dir

    def get_tools(self) -> list[dict[str, Any]]:
        return copy.deepcopy(list(EVALVCR_MCP_TOOLS))

    def _tool_inspect_cassette(self, args: dict[str, Any]) -> dict[str, Any]:
        _assert_allowed_keys(args, ("path",))
        abs_path = _validate_and_resolve_path(args.get("path"), "path", self._root_dir)
        result = _inspect_cassette_file(abs_path, self._root_dir, self._max_file_bytes)
        return _format_tool_success(result)

    def _tool_verify_cassette(self, args: dict[str, Any]) -> dict[str, Any]:
        _assert_allowed_keys(args, ("path",))
        abs_path = _validate_and_resolve_path(args.get("path"), "path", self._root_dir)
        result = _verify_cassette_file(abs_path, self._root_dir, self._max_file_bytes)
        return _format_tool_success(result)

    def _tool_scrub_check(self, args: dict[str, Any]) -> dict[str, Any]:
        _assert_allowed_keys(args, ("path",))
        abs_path = _validate_and_resolve_path(args.get("path"), "path", self._root_dir)
        result = _run_scrub_check(abs_path, self._root_dir, self._max_file_bytes)
        return _format_tool_success(result)

    def _tool_diff_reports(self, args: dict[str, Any]) -> dict[str, Any]:
        _assert_allowed_keys(args, ("baselinePath", "currentPath"))
        baseline_abs = _validate_and_resolve_path(
            args.get("baselinePath"), "baselinePath", self._root_dir
        )
        current_abs = _validate_and_resolve_path(
            args.get("currentPath"), "currentPath", self._root_dir
        )
        result = _diff_report_files(
            baseline_abs, current_abs, self._root_dir, self._max_file_bytes
        )
        return _format_tool_success(result)

    def handle_message(self, raw: Any) -> dict[str, Any] | None:
        if not isinstance(raw, dict):
            return _make_rpc_error(
                None,
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: JSON-RPC message must be an object.",
            )

        has_id = "id" in raw
        if has_id and not _is_valid_rpc_id(raw["id"]):
            return _make_rpc_error(
                None,
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: id must be a string, finite number, or null.",
            )
        rpc_id = raw["id"] if has_id else None

        method = raw.get("method")
        if raw.get("jsonrpc") != "2.0" or not isinstance(method, str) or len(method) == 0:
            return _make_rpc_error(
                rpc_id,
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: expected jsonrpc '2.0' and non-empty string method.",
            )

        has_params = "params" in raw
        params = raw.get("params")

        if not has_id:
            # JSON-RPC 2.0 notifications never receive a response.
            return None

        try:
            if method == "initialize":
                if has_params and not isinstance(params, dict):
                    raise McpRpcError(
                        JSONRPC_INVALID_PARAMS,
                        "Invalid params for initialize: expected an object.",
                    )
                params_obj = params if isinstance(params, dict) else {}
                requested_version = params_obj.get("protocolVersion")
                if "protocolVersion" in params_obj and not isinstance(requested_version, str):
                    raise McpRpcError(
                        JSONRPC_INVALID_PARAMS,
                        'Invalid params for initialize: "protocolVersion" must be a string.',
                    )
                negotiated_version = (
                    requested_version
                    if isinstance(requested_version, str)
                    and requested_version in SUPPORTED_MCP_PROTOCOL_VERSIONS
                    else MCP_PROTOCOL_VERSION
                )
                return _make_rpc_result(
                    rpc_id,
                    {
                        "protocolVersion": negotiated_version,
                        "capabilities": {
                            "tools": {
                                "listChanged": False,
                            },
                        },
                        "serverInfo": {
                            "name": "evalvcr",
                            "title": "evalvcr",
                            "version": __version__,
                        },
                        "instructions": (
                            "Read-only local MCP server for inspecting, verifying, and "
                            "scrub-checking evalvcr Cassette v1 files and diffing Report v1 "
                            "evaluation reports."
                        ),
                    },
                )

            if method == "notifications/initialized":
                return _make_rpc_result(rpc_id, {})

            if method == "ping":
                return _make_rpc_result(rpc_id, {})

            if method == "tools/list":
                if has_params:
                    if not isinstance(params, dict):
                        raise McpRpcError(
                            JSONRPC_INVALID_PARAMS,
                            "Invalid params for tools/list: expected an object.",
                        )
                    if "cursor" in params and not isinstance(params["cursor"], str):
                        raise McpRpcError(
                            JSONRPC_INVALID_PARAMS,
                            'Invalid params for tools/list: "cursor" must be a string.',
                        )
                return _make_rpc_result(rpc_id, {"tools": self.get_tools()})

            if method == "tools/call":
                if not has_params or not isinstance(params, dict):
                    raise McpRpcError(
                        JSONRPC_INVALID_PARAMS,
                        "Invalid params for tools/call: expected an object.",
                    )
                tool_name = params.get("name")
                if not isinstance(tool_name, str) or len(tool_name) == 0:
                    raise McpRpcError(
                        JSONRPC_INVALID_PARAMS,
                        'Invalid params for tools/call: "name" must be a non-empty string.',
                    )
                handler = self._tool_handlers.get(tool_name)
                if handler is None:
                    raise McpRpcError(
                        JSONRPC_INVALID_PARAMS,
                        f"Unknown tool: {tool_name}",
                    )
                if "arguments" in params:
                    raw_args = params["arguments"]
                    if not isinstance(raw_args, dict):
                        raise McpRpcError(
                            JSONRPC_INVALID_PARAMS,
                            'Invalid params for tools/call: "arguments" must be an object.',
                        )
                    tool_args = raw_args
                else:
                    tool_args = {}
                try:
                    tool_result = handler(tool_args)
                    return _make_rpc_result(rpc_id, tool_result)
                except McpRpcError:
                    raise
                except Exception as exc:
                    return _make_rpc_result(rpc_id, _format_tool_error(str(exc)))

            return _make_rpc_error(
                rpc_id,
                JSONRPC_METHOD_NOT_FOUND,
                f"Method not found: {method}",
            )
        except McpRpcError as exc:
            return _make_rpc_error(rpc_id, exc.code, str(exc))
        except Exception as exc:
            return _make_rpc_error(rpc_id, JSONRPC_INTERNAL_ERROR, f"Internal error: {exc}")

    def handle_line(self, line: str) -> str | None:
        trimmed = line.strip()
        if not trimmed:
            return None
        try:
            parsed = json.loads(trimmed, parse_constant=_reject_json_constant)
        except (json.JSONDecodeError, ValueError, RecursionError):
            return _dumps_compact(
                _make_rpc_error(None, JSONRPC_PARSE_ERROR, "Parse error: invalid JSON.")
            )
        resp = self.handle_message(parsed)
        if resp is None:
            return None
        return _dumps_compact(resp)


def create_mcp_server(
    root_dir: str | Path | None = None,
    *,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> McpServer:
    """Create a read-only evalvcr MCP server scoped to root_dir."""
    return McpServer(root_dir=root_dir, max_file_bytes=max_file_bytes)


def _is_binary_stream(stream: Any) -> bool:
    if isinstance(stream, (io.BufferedIOBase, io.RawIOBase)):
        return True
    if isinstance(stream, io.TextIOBase):
        return False
    mode = getattr(stream, "mode", "")
    return isinstance(mode, str) and "b" in mode


def run_mcp_stdio_server(
    root_dir: str | Path | None = None,
    *,
    input_stream: Any = None,
    output_stream: Any = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES,
) -> int:
    """Run the newline-delimited JSON-RPC 2.0 MCP server over stdio until EOF."""
    in_stream = (
        input_stream
        if input_stream is not None
        else getattr(sys.stdin, "buffer", sys.stdin)
    )
    out_stream = (
        output_stream
        if output_stream is not None
        else getattr(sys.stdout, "buffer", sys.stdout)
    )
    server = create_mcp_server(root_dir=root_dir, max_file_bytes=max_file_bytes)
    binary_in = _is_binary_stream(in_stream)
    binary_out = _is_binary_stream(out_stream)

    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    pending_chunks: list[str] = []
    pending_bytes = 0
    discarding_oversized = False
    closed = False

    def _write_line(serialized: str) -> None:
        nonlocal closed
        if closed:
            return
        line_out = f"{_escape_lone_surrogates(serialized)}\n"
        try:
            if binary_out:
                out_stream.write(line_out.encode("utf-8", errors="replace"))
            else:
                out_stream.write(line_out)
            flush_fn = getattr(out_stream, "flush", None)
            if callable(flush_fn):
                flush_fn()
        except UnicodeEncodeError:
            # Never close the server loop due to encoding errors on a single line.
            fallback = f"{line_out.encode('ascii', errors='backslashreplace').decode('ascii')}"
            try:
                if binary_out:
                    out_stream.write(fallback.encode("utf-8"))
                else:
                    out_stream.write(fallback)
                flush_fn = getattr(out_stream, "flush", None)
                if callable(flush_fn):
                    flush_fn()
            except (BrokenPipeError, OSError, ValueError):
                closed = True
        except (BrokenPipeError, OSError, ValueError):
            closed = True

    def _emit_oversized_error() -> None:
        err_resp = _make_rpc_error(
            None,
            JSONRPC_INVALID_REQUEST,
            f"Invalid Request: message exceeds maximum size of {max_message_bytes} bytes.",
        )
        _write_line(_dumps_compact(err_resp))

    def _dispatch_line(line: str) -> None:
        if closed:
            return
        serialized = server.handle_line(line)
        if serialized is not None:
            _write_line(serialized)

    def _process_decoded_text(text: str) -> None:
        nonlocal pending_bytes, discarding_oversized
        start = 0
        while True:
            nl = text.find("\n", start)
            if nl == -1:
                break
            segment = text[start:nl]
            start = nl + 1

            if discarding_oversized:
                discarding_oversized = False
                pending_chunks.clear()
                pending_bytes = 0
                _emit_oversized_error()
                continue

            segment_bytes = len(segment.encode("utf-8"))
            if pending_bytes + segment_bytes > max_message_bytes:
                pending_chunks.clear()
                pending_bytes = 0
                _emit_oversized_error()
                continue

            if pending_chunks:
                pending_chunks.append(segment)
                full_line = "".join(pending_chunks)
                pending_chunks.clear()
            else:
                full_line = segment
            pending_bytes = 0
            _dispatch_line(full_line)

        if start < len(text):
            tail = text[start:]
            if not discarding_oversized:
                tail_bytes = len(tail.encode("utf-8"))
                if pending_bytes + tail_bytes > max_message_bytes:
                    discarding_oversized = True
                    pending_chunks.clear()
                    pending_bytes = 0
                else:
                    pending_chunks.append(tail)
                    pending_bytes += tail_bytes

    chunk_size = min(_STDIO_CHUNK_SIZE, max(1, max_message_bytes + 1))
    read_binary_fn = getattr(in_stream, "read1", None) or getattr(in_stream, "read")
    read_text_fn = getattr(in_stream, "readline", None) or getattr(in_stream, "read")

    try:
        while not closed:
            chunk = read_binary_fn(chunk_size) if binary_in else read_text_fn(chunk_size)
            if not chunk:
                break
            decoded = (
                decoder.decode(bytes(chunk), final=False)
                if isinstance(chunk, (bytes, bytearray, memoryview))
                else str(chunk)
            )
            if decoded:
                _process_decoded_text(decoded)
    except (KeyboardInterrupt, BrokenPipeError, OSError, ValueError):
        closed = True

    if not closed:
        trailing = decoder.decode(b"", final=True)
        if trailing:
            _process_decoded_text(trailing)
        if discarding_oversized:
            discarding_oversized = False
            _emit_oversized_error()
        elif pending_chunks:
            remainder = "".join(pending_chunks)
            pending_chunks.clear()
            pending_bytes = 0
            if remainder.strip():
                _dispatch_line(remainder)

    return 0
