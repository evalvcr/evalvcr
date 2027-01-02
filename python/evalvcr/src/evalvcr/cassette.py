# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/src/evalvcr/cassette.py
# language: Python >= 3.10 | zero external deps | JCS canonical JSON, SHA-256 fingerprint, VCR engine

from __future__ import annotations

import asyncio
import base64
from contextlib import contextmanager
import copy
import hashlib
import inspect
import json
import math
import os
import platform
import secrets
import re
import tempfile
import threading
import time
import uuid
import warnings
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Sequence

from evalvcr._version import __version__
from evalvcr.faults import (
    DEFAULT_FAULT_SEED,
    DEFAULT_MAX_TOTAL_DELAY_MS,
    AppliedFaultMeta,
    FaultEngine,
    FaultMatchOutcome,
    create_fault_error,
)
from evalvcr.normalizers import RequestNormalizer, apply_request_normalizers
from evalvcr.scrub import (
    SENSITIVE_HEADER_NAMES,
    is_sensitive_field_key,
    scrub_text,
    scrub_text_detailed,
    scrub_value,
    scrub_value_detailed,
)

VALID_INTERACTION_KINDS: frozenset[str] = frozenset(
    {
        "llm.chat",
        "llm.responses",
        "mcp.stdio",
        "mcp.http",
        "http.fetch",
        "agent.turn",
    }
)

VALID_MODES: frozenset[str] = frozenset({"record", "replay", "auto", "strict"})

VALID_PROFILES: frozenset[str] = frozenset({"standard", "strict"})

VALID_VERIFY_INTEGRITY_MODES: frozenset[str] = frozenset(
    {"if-present", "strict", "off"}
)

VALID_CONCURRENT_WRITE_POLICIES: frozenset[str] = frozenset(
    {"error", "merge", "overwrite"}
)

VALID_REPORT_STATUSES: frozenset[str] = frozenset({"passed", "failed", "error"})

_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
_SANITIZE_RE = re.compile(r"[^a-z0-9._-]+", re.ASCII)
_WINDOWS_RESERVED_RE = re.compile(
    r"\A(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|\Z)",
    re.ASCII,
)
_CASSETTE_NAME_MAX_LEN = 100
_LONE_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_MAX_SAFE_INT = 9007199254740991
_MISSING = object()


class InvalidCassetteError(ValueError):
    """Raised when a cassette file fails JSON or schema validation."""


class CassetteConcurrentWriteError(RuntimeError):
    """Raised when a cassette on disk was modified concurrently before save()."""

    def __init__(self, cassette_name: str, cassette_path: str | Path) -> None:
        self.cassette_name = scrub_text(str(cassette_name))
        self.cassette_path = scrub_text(str(cassette_path))
        super().__init__(
            f'Concurrent write conflict for cassette "{self.cassette_name}" at '
            f'"{self.cassette_path}": file on disk changed since it was loaded. '
            "Pass on_concurrent_write='merge' or 'overwrite' to override fail-closed CAS."
        )


_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_STILL_ACTIVE = 259
_WIN32_KERNEL32: Any = None


def _is_pid_alive(pid: int) -> bool:
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return False
    if os.name == "nt":
        global _WIN32_KERNEL32
        import ctypes
        from ctypes import wintypes

        if _WIN32_KERNEL32 is None:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            k32.OpenProcess.restype = wintypes.HANDLE
            k32.GetExitCodeProcess.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(wintypes.DWORD),
            ]
            k32.GetExitCodeProcess.restype = wintypes.BOOL
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            k32.CloseHandle.restype = wintypes.BOOL
            _WIN32_KERNEL32 = k32
        handle = _WIN32_KERNEL32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return ctypes.get_last_error() == 5
        try:
            exit_code = wintypes.DWORD(0)
            if not _WIN32_KERNEL32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return False
            return exit_code.value == _STILL_ACTIVE
        finally:
            _WIN32_KERNEL32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _is_transient_windows_fs_error(exc: OSError) -> bool:
    return (
        isinstance(exc, PermissionError)
        or getattr(exc, "winerror", None) in (5, 32, 33)
        or exc.errno in (13, 16)
    )


def _unlink_with_retry(path: Path) -> None:
    for attempt in range(8):
        try:
            path.unlink()
            return
        except FileNotFoundError:
            return
        except OSError as exc:
            if _is_transient_windows_fs_error(exc) and attempt < 7:
                time.sleep(0.005 + attempt * 0.003)
                continue
            return


def _try_break_stale_lock(lock_path: Path, stale_s: float) -> bool:
    try:
        st = lock_path.stat()
    except OSError:
        return False
    if (time.time() - st.st_mtime) <= stale_s:
        return False
    try:
        raw = lock_path.read_text(encoding="utf-8")
        meta = json.loads(raw) if raw.strip() else {}
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        meta = {}
    pid = meta.get("pid") if isinstance(meta, dict) else None
    if isinstance(pid, int) and not isinstance(pid, bool) and _is_pid_alive(pid):
        return False
    expected_token = meta.get("token") if isinstance(meta, dict) else None
    if expected_token is not None:
        try:
            cur_meta = json.loads(lock_path.read_text(encoding="utf-8"))
            if isinstance(cur_meta, dict) and cur_meta.get("token") != expected_token:
                return False
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            return False
    try:
        lock_path.unlink()
        return True
    except OSError:
        return False


@contextmanager
def _file_lock(
    target_path: Path,
    *,
    timeout_s: float = 10.0,
    stale_s: float = 30.0,
) -> Iterator[None]:
    """Cross-process advisory lock using O_CREAT|O_EXCL, stale recovery, and token-checked release."""
    lock_path = Path(f"{target_path}.lock")
    target_path.parent.mkdir(parents=True, exist_ok=True)
    token = uuid.uuid4().hex
    lock_payload = json.dumps(
        {"pid": os.getpid(), "token": token, "createdAt": _utc_now_iso()},
        separators=(",", ":"),
    ).encode("utf-8")
    deadline = time.monotonic() + timeout_s
    delay_s = 0.01
    acquired = False

    while True:
        try:
            fd = os.open(
                str(lock_path),
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                0o600,
            )
            try:
                os.write(fd, lock_payload)
            finally:
                os.close(fd)
            acquired = True
            break
        except FileExistsError:
            if _try_break_stale_lock(lock_path, stale_s):
                continue
        except OSError as exc:
            if not _is_transient_windows_fs_error(exc):
                raise
        if time.monotonic() >= deadline:
            raise TimeoutError(
                f'Timed out after {timeout_s:.1f}s waiting for cassette lock "{scrub_text(str(lock_path))}"'
            ) from None
        time.sleep(delay_s * (0.5 + secrets.randbelow(500) / 1000.0))
        delay_s = min(0.1, delay_s * 1.5)

    try:
        yield
    finally:
        if acquired:
            try:
                raw = lock_path.read_text(encoding="utf-8")
                meta = json.loads(raw)
                if isinstance(meta, dict) and meta.get("token") == token:
                    _unlink_with_retry(lock_path)
            except (OSError, json.JSONDecodeError, UnicodeDecodeError):
                pass


def _read_disk_bytes_and_digest(path: Path) -> tuple[bytes | None, str | None]:
    for attempt in range(8):
        try:
            raw = path.read_bytes()
            return raw, hashlib.sha256(raw).hexdigest()
        except FileNotFoundError:
            return None, None
        except OSError as exc:
            if _is_transient_windows_fs_error(exc) and attempt < 7:
                time.sleep(0.005 + attempt * 0.003)
                continue
            raise
    return None, None


def _atomic_write_bytes(target_path: Path, raw_bytes: bytes) -> None:
    target_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target_path.name}.",
        suffix=".tmp",
        dir=str(target_path.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw_bytes)
            handle.flush()
            os.fsync(handle.fileno())
        last_err: OSError | None = None
        for attempt in range(10):
            try:
                os.replace(tmp_path, target_path)
                last_err = None
                break
            except OSError as exc:
                if _is_transient_windows_fs_error(exc) and attempt < 9:
                    last_err = exc
                    time.sleep(0.01 + attempt * 0.002)
                    continue
                raise
        if last_err is not None:
            raise last_err
    except Exception:
        _unlink_with_retry(tmp_path)
        raise


def _atomic_write_text(target_path: Path, text: str) -> None:
    _atomic_write_bytes(target_path, text.encode("utf-8"))


def _merge_cassettes(
    existing_disk: dict[str, Any],
    incoming: dict[str, Any],
    new_interactions: list[dict[str, Any]],
    new_redacted_count: int,
) -> dict[str, Any]:
    merged_interactions = [
        copy.deepcopy(item) for item in existing_disk.get("interactions", [])
    ] + [copy.deepcopy(item) for item in new_interactions]
    for seq, item in enumerate(merged_interactions):
        item["seq"] = seq

    existing_scrub = existing_disk.get("scrubbing") or {}
    incoming_scrub = incoming.get("scrubbing") or {}
    rules_applied: list[str] = []
    for rule in [
        *(existing_scrub.get("rulesApplied") or []),
        *(incoming_scrub.get("rulesApplied") or []),
    ]:
        if isinstance(rule, str) and rule not in rules_applied:
            rules_applied.append(rule)

    existing_matching = existing_disk.get("matching")
    incoming_matching = incoming.get("matching")
    raw_allowlist: list[str] = []
    if isinstance(existing_matching, dict) and isinstance(
        existing_matching.get("semanticHeaderAllowlist"), list
    ):
        raw_allowlist.extend(existing_matching["semanticHeaderAllowlist"])
    if isinstance(incoming_matching, dict) and isinstance(
        incoming_matching.get("semanticHeaderAllowlist"), list
    ):
        raw_allowlist.extend(incoming_matching["semanticHeaderAllowlist"])
    merged_allowlist = normalize_semantic_header_allowlist(raw_allowlist)

    existing_created = existing_disk.get("createdAt")
    incoming_created = incoming.get("createdAt")
    if isinstance(existing_created, str) and isinstance(incoming_created, str):
        created_at = min(existing_created, incoming_created)
    elif isinstance(existing_created, str):
        created_at = existing_created
    else:
        created_at = incoming_created

    merged_metadata: dict[str, Any] | None = None
    if isinstance(existing_disk.get("metadata"), dict):
        merged_metadata = copy.deepcopy(existing_disk["metadata"])
    if isinstance(incoming.get("metadata"), dict):
        if merged_metadata is None:
            merged_metadata = copy.deepcopy(incoming["metadata"])
        else:
            merged_metadata.update(copy.deepcopy(incoming["metadata"]))

    merged: dict[str, Any] = {
        "schemaVersion": "evalvcr.cassette.v1",
        "id": existing_disk["id"],
        "name": incoming["name"],
        "createdAt": created_at,
        "updatedAt": incoming["updatedAt"],
        "runtime": copy.deepcopy(incoming["runtime"]),
        "scrubbing": {
            "enabled": bool(existing_scrub.get("enabled", True))
            and bool(incoming_scrub.get("enabled", True)),
            "redactedCount": int(existing_scrub.get("redactedCount", 0))
            + max(0, int(new_redacted_count)),
            "rulesApplied": rules_applied,
        },
        "interactions": merged_interactions,
    }
    if merged_allowlist:
        merged["matching"] = {"semanticHeaderAllowlist": merged_allowlist}
    if merged_metadata is not None:
        merged["metadata"] = merged_metadata
    merged["integrity"] = {
        "algorithm": "sha256",
        "digest": compute_cassette_integrity_digest(merged),
    }
    return merged


def _walk_non_finite(value: Any, path: str, errors: list[str]) -> None:
    if isinstance(value, float) and not math.isfinite(value):
        errors.append(f"{path} must be a finite number")
        return
    if isinstance(value, list):
        for idx, item in enumerate(value):
            _walk_non_finite(item, f"{path}[{idx}]", errors)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            next_path = f"{path}.{key}" if path else str(key)
            _walk_non_finite(item, next_path, errors)


def _diagnostic_string(value: Any, *, canonical: bool = False) -> str:
    try:
        if canonical:
            return canonical_json(value)
        return json.dumps(value, ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError, OverflowError, RecursionError):
        return "[unserializable]"


def _slice_centered_around(raw: str, diff_idx: int, max_len: int) -> str:
    if len(raw) <= max_len:
        return raw
    if diff_idx < max_len - 12:
        return raw[: max_len - 3] + "..."
    inner_len = max(16, max_len - 6)
    context_before = inner_len // 3
    start = max(0, min(diff_idx - context_before, len(raw) - inner_len))
    end = min(len(raw), start + inner_len)
    prefix = "..." if start > 0 else ""
    suffix = "..." if end < len(raw) else ""
    return f"{prefix}{raw[start:end]}{suffix}"


def _format_centered_diff_pair(expected: Any, actual: Any, max_len: int = 80) -> tuple[str, str]:
    exp_raw = scrub_text(_diagnostic_string(scrub_value(expected)))
    act_raw = scrub_text(_diagnostic_string(scrub_value(actual)))
    if len(exp_raw) <= max_len and len(act_raw) <= max_len:
        return exp_raw, act_raw
    min_len = min(len(exp_raw), len(act_raw))
    diff_idx = 0
    while diff_idx < min_len and exp_raw[diff_idx] == act_raw[diff_idx]:
        diff_idx += 1
    return (
        _slice_centered_around(exp_raw, diff_idx, max_len),
        _slice_centered_around(act_raw, diff_idx, max_len),
    )


def _format_miss_diff(diff: dict[str, Any]) -> str:
    path = diff.get("path") or "<root>"
    expected, actual = _format_centered_diff_pair(diff.get("expected"), diff.get("actual"), 80)
    return f"{path}: expected={expected} actual={actual}"


class CassetteMissError(RuntimeError):
    def __init__(
        self,
        *,
        cassette_name: str,
        kind: str,
        provider: str,
        target: str,
        fingerprint: str,
        candidate_index: int | None = None,
        diffs: list[dict[str, Any]] | None = None,
        message: str | None = None,
    ) -> None:
        self.candidate_index = candidate_index
        self.diffs = [
            {
                "path": scrub_text(d.get("path") or "<root>"),
                "expected": scrub_value(d.get("expected")),
                "actual": scrub_value(d.get("actual")),
            }
            for d in (diffs or [])
        ]
        diff_summary = "; ".join(_format_miss_diff(d) for d in self.diffs[:3])
        candidate_tag = (
            f" [closest candidate index={candidate_index}]"
            if candidate_index is not None
            else ""
        )
        msg = message or (
            f'Cassette miss in "{cassette_name}" for {kind} ({provider}) '
            f'target "{scrub_text(target)}" [fingerprint={fingerprint}]{candidate_tag}'
        )
        if diff_summary and (message is None or diff_summary not in msg):
            msg = f"{msg}: {diff_summary}"
        super().__init__(msg)
        self.cassette_name = cassette_name
        self.kind = kind
        self.provider = provider
        self.target = scrub_text(target)
        self.fingerprint = fingerprint


class CassetteDriftError(RuntimeError):
    def __init__(
        self,
        *,
        cassette_name: str,
        seq: int,
        diffs: list[dict[str, Any]],
        message: str | None = None,
    ) -> None:
        summary_parts: list[str] = []
        for d in diffs[:5]:
            exp_s, act_s = _format_centered_diff_pair(d.get("expected"), d.get("actual"), 160)
            summary_parts.append(f"{d['path']}: expected={exp_s} actual={act_s}")
        summary = "; ".join(summary_parts)
        msg = message or (
            f'Cassette strict drift in "{cassette_name}" at seq={seq}: {summary}'
        )
        super().__init__(msg)
        self.cassette_name = cassette_name
        self.seq = seq
        self.diffs = diffs


class CassetteScrubCollisionError(RuntimeError):
    """Raised during recording when distinct pre-scrub requests collapse to the same post-scrub fingerprint."""

    def __init__(self, cassette_name: str, event: dict[str, Any]) -> None:
        self.cassette_name = cassette_name
        self.event = dict(event)
        super().__init__(
            f'Cassette scrub collision in "{scrub_text(cassette_name)}" at seq={event["seq"]} '
            f'(matches earlier seq={event["firstSeq"]}): distinct pre-scrub requests collapsed '
            f'to identical post-scrub fingerprint={event["fingerprint"]} for '
            f'{event["kind"]} ({event["provider"]}) target "{scrub_text(str(event["target"]))}"'
        )


@dataclass
class ValidationResult:
    valid: bool
    errors: list[str]
    data: dict[str, Any] | None = None


def _utc_now_iso() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def _utf16_sort_key(key: str) -> bytes:
    return key.encode("utf-16-be", errors="surrogatepass")


def _encode_jcs_string(value: str) -> str:
    encoded = json.dumps(value, ensure_ascii=False)
    if _LONE_SURROGATE_RE.search(encoded):
        encoded = _LONE_SURROGATE_RE.sub(lambda m: f"\\u{ord(m.group(0)):04x}", encoded)
    return encoded


def _encode_jcs_int(value: int) -> str:
    if abs(value) > _MAX_SAFE_INT:
        try:
            fval = float(value)
        except OverflowError:
            return "null"
        if not math.isfinite(fval):
            return "null"
        return _json_stringify_float(fval)
    return str(value)


def _normalize_canonical(value: Any, ancestors: set[int] | None = None) -> Any:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            return None
        if not value and math.copysign(1.0, value) < 0:
            return 0
        return value
    if isinstance(value, datetime):
        dt = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace(
            "+00:00", "Z"
        )
    if isinstance(value, (list, tuple, dict)):
        if ancestors is None:
            ancestors = set()
        identity = id(value)
        if identity in ancestors:
            return "[CIRCULAR]"
        ancestors.add(identity)
        try:
            if isinstance(value, (list, tuple)):
                return [_normalize_canonical(item, ancestors) for item in value]
            raw_by_str = {str(k): v for k, v in value.items()}
            return {
                k: _normalize_canonical(raw_by_str[k], ancestors)
                for k in sorted(raw_by_str, key=_utf16_sort_key)
            }
        finally:
            ancestors.remove(identity)
    return None


def Object_is_neg_zero(value: float) -> bool:
    return not value and math.copysign(1.0, value) < 0


def _es_shortest_digits(abs_value: float) -> tuple[str, int]:
    raw = repr(abs_value).lower()
    if "e" in raw:
        mantissa, exponent_text = raw.split("e", 1)
        exponent = int(exponent_text)
        if "." in mantissa:
            whole, frac = mantissa.split(".", 1)
        else:
            whole, frac = mantissa, ""
        digits = f"{whole}{frac}".replace("-", "").lstrip("0") or "0"
        exp = exponent - len(frac) if frac else exponent
        return digits, exp
    if "." in raw:
        whole, frac = raw.split(".", 1)
    else:
        whole, frac = raw, ""
    if whole.lstrip("0"):
        digits = f"{whole.lstrip('0')}{frac}".rstrip("0") or "0"
        exp = -len(digits) + len(whole.lstrip("0"))
        return digits, exp
    stripped = frac.lstrip("0").rstrip("0") or "0"
    exp = -(len(frac) - len(frac.lstrip("0")) + len(stripped))
    return stripped, exp


def _json_stringify_float(value: float) -> str:
    """RFC 8785 / ECMAScript JSON.stringify shortest round-trip."""
    if not math.isfinite(value) or not value:
        return "0"
    sign = "-" if math.copysign(1.0, value) < 0 else ""
    digits, exp = _es_shortest_digits(abs(value))
    n = len(digits)
    k = n + exp
    if 1 <= k <= 21:
        if k <= n:
            body = digits[:k] + ("." + digits[k:] if k < n else "")
        else:
            body = digits + ("0" * (k - n))
        return sign + body
    if -6 < k <= 0:
        return sign + "0." + ("0" * -k) + digits
    mantissa = digits[0] + ("." + digits[1:] if n > 1 else "")
    return f"{sign}{mantissa}e{k - 1:+d}"


class _CanonicalEncoder(json.JSONEncoder):
    def iterencode(self, o: Any, _one_shot: bool = False) -> Any:
        return super().iterencode(o, _one_shot)

    def encode(self, o: Any) -> str:
        return _encode_canonical(o)


def _encode_canonical(value: Any) -> str:
    """Iterative RFC 8785 JCS serializer immune to deep-nesting RecursionError."""
    out: list[str] = []
    ancestors: set[int] = set()
    # Stack items: (0, value) -> encode value; (1, text) -> literal token; (2, obj_id) -> pop ancestor
    stack: list[tuple[int, Any]] = [(0, value)]
    while stack:
        tag, cur = stack.pop()
        if tag == 1:
            out.append(cur)
            continue
        if tag == 2:
            ancestors.discard(cur)
            continue
        if cur is None:
            out.append("null")
        elif isinstance(cur, bool):
            out.append("true" if cur else "false")
        elif isinstance(cur, int):
            out.append(_encode_jcs_int(cur))
        elif isinstance(cur, float):
            if not math.isfinite(cur):
                out.append("null")
            elif not cur:
                out.append("0")
            else:
                out.append(_json_stringify_float(cur))
        elif isinstance(cur, str):
            out.append(_encode_jcs_string(cur))
        elif isinstance(cur, datetime):
            dt = cur if cur.tzinfo is not None else cur.replace(tzinfo=timezone.utc)
            iso = dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace(
                "+00:00", "Z"
            )
            out.append(_encode_jcs_string(iso))
        elif isinstance(cur, (list, tuple)):
            obj_id = id(cur)
            if obj_id in ancestors:
                out.append('"[CIRCULAR]"')
                continue
            ancestors.add(obj_id)
            out.append("[")
            stack.append((2, obj_id))
            stack.append((1, "]"))
            for idx in range(len(cur) - 1, -1, -1):
                stack.append((0, cur[idx]))
                if idx > 0:
                    stack.append((1, ","))
        elif isinstance(cur, dict):
            obj_id = id(cur)
            if obj_id in ancestors:
                out.append('"[CIRCULAR]"')
                continue
            ancestors.add(obj_id)
            out.append("{")
            stack.append((2, obj_id))
            stack.append((1, "}"))
            raw_by_str = {str(k): v for k, v in cur.items()}
            ordered_keys = sorted(raw_by_str, key=_utf16_sort_key)
            for idx in range(len(ordered_keys) - 1, -1, -1):
                k = ordered_keys[idx]
                stack.append((0, raw_by_str[k]))
                stack.append((1, _encode_jcs_string(k) + ":"))
                if idx > 0:
                    stack.append((1, ","))
        else:
            out.append("null")
    return "".join(out)


def canonical_json(value: Any) -> str:
    return _encode_canonical(value)


def compute_cassette_integrity_digest(cassette: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 integrity digest over schemaVersion and interactions."""
    payload = {
        "schemaVersion": cassette["schemaVersion"],
        "interactions": [
            {
                "seq": ix["seq"],
                "kind": ix["kind"],
                "provider": ix["provider"],
                "fingerprint": ix["fingerprint"],
                "request": ix["request"],
                "response": ix["response"],
            }
            for ix in cassette["interactions"]
        ],
    }
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def normalize_semantic_header_allowlist(
    allowlist: Sequence[str] | None,
) -> list[str]:
    """Normalize and validate an opt-in semantic header allowlist.

    Lowercases, strips whitespace, drops empty entries, deduplicates, and sorts
    lexicographically. Raises ValueError if any header is sensitive (auth,
    cookies, API keys, tokens, or secrets).
    """
    if allowlist is None:
        return []
    if isinstance(allowlist, (str, bytes)):
        raise ValueError(
            "semantic_header_allowlist must be a sequence of header names, not a string"
        )
    normalized: set[str] = set()
    for entry in allowlist:
        if not isinstance(entry, str):
            raise ValueError(
                f"semantic_header_allowlist entries must be strings, got {type(entry).__name__}"
            )
        name = entry.strip().lower()
        if not name:
            continue
        if name in SENSITIVE_HEADER_NAMES or is_sensitive_field_key(name):
            raise ValueError(
                f'Sensitive header "{name}" is not allowed in semantic_header_allowlist'
            )
        normalized.add(name)
    return sorted(normalized)


def _extract_semantic_headers(
    headers: Any,
    allowlist: Sequence[str],
) -> dict[str, Any]:
    if not allowlist or headers is None:
        return {}
    allow_set = set(allowlist)
    matched: dict[str, Any] = {}
    if isinstance(headers, Mapping):
        for raw_key, raw_val in headers.items():
            if not isinstance(raw_key, str) or raw_val is None:
                continue
            key_lower = raw_key.lower()
            if key_lower in allow_set:
                matched[key_lower] = raw_val
    elif isinstance(headers, (list, tuple)):
        for pair in headers:
            if (
                isinstance(pair, (list, tuple))
                and len(pair) == 2
                and isinstance(pair[0], str)
                and pair[1] is not None
            ):
                key_lower = pair[0].lower()
                if key_lower in allow_set:
                    matched[key_lower] = pair[1]
    if not matched:
        return {}
    return {k: matched[k] for k in allowlist if k in matched}


def _envelope_from_scrubbed(
    kind: str,
    provider: str,
    scrubbed_req: dict[str, Any],
    semantic_header_allowlist: Sequence[str] | None = None,
) -> dict[str, Any]:
    normalized_allowlist = normalize_semantic_header_allowlist(
        semantic_header_allowlist
    )
    method_val = scrubbed_req.get("method")
    body_val = scrubbed_req.get("body")
    mcp_val = scrubbed_req.get("mcp")
    sdk_val = scrubbed_req.get("sdk")
    envelope: dict[str, Any] = {
        "kind": kind,
        "provider": provider,
        "method": method_val if method_val is not None else "",
        "target": scrubbed_req["target"],
        "body": body_val if body_val is not None else None,
        "mcp": (
            {
                "jsonrpc": "2.0",
                "method": mcp_val["method"],
                "params": mcp_val["params"] if mcp_val.get("params") is not None else None,
                "transport": mcp_val["transport"],
            }
            if mcp_val is not None
            else None
        ),
        "sdk": (
            {
                "adapter": sdk_val["adapter"],
                "model": sdk_val["model"] if sdk_val.get("model") is not None else None,
                "operation": (
                    sdk_val["operation"] if sdk_val.get("operation") is not None else None
                ),
            }
            if sdk_val is not None
            else None
        ),
    }
    if normalized_allowlist:
        semantic_headers = _extract_semantic_headers(
            scrubbed_req.get("headers"),
            normalized_allowlist,
        )
        if semantic_headers:
            envelope["headers"] = semantic_headers
    return envelope


def build_fingerprint_envelope_from_scrubbed(
    kind: str,
    provider: str,
    scrubbed_req: dict[str, Any],
    semantic_header_allowlist: Sequence[str] | None = None,
) -> dict[str, Any]:
    return _envelope_from_scrubbed(
        kind,
        provider,
        scrubbed_req,
        semantic_header_allowlist,
    )


def build_fingerprint_envelope(
    kind: str,
    provider: str,
    request: dict[str, Any],
    semantic_header_allowlist: Sequence[str] | None = None,
) -> dict[str, Any]:
    normalized_allowlist = normalize_semantic_header_allowlist(
        semantic_header_allowlist
    )
    return _envelope_from_scrubbed(
        kind,
        provider,
        scrub_value(request),
        normalized_allowlist,
    )


def compute_fingerprint(
    kind: str,
    provider: str,
    request: dict[str, Any],
    semantic_header_allowlist: Sequence[str] | None = None,
) -> str:
    envelope = build_fingerprint_envelope(
        kind,
        provider,
        request,
        semantic_header_allowlist,
    )
    serialized = canonical_json(envelope)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def fingerprint_from_scrubbed(
    kind: str,
    provider: str,
    scrubbed_request: dict[str, Any],
    semantic_header_allowlist: Sequence[str] | None = None,
) -> str:
    """SHA-256 of an already-scrubbed request. Must match ``compute_fingerprint``."""
    envelope = _envelope_from_scrubbed(
        kind,
        provider,
        scrubbed_request,
        semantic_header_allowlist,
    )
    return hashlib.sha256(canonical_json(envelope).encode("utf-8")).hexdigest()


compute_fingerprint_from_scrubbed = fingerprint_from_scrubbed


def sanitize_cassette_name(name: str) -> str:
    has_non_ascii = any(ord(ch) > 127 for ch in name)
    cleaned = _SANITIZE_RE.sub("-", name.strip().lower()).strip("-.")
    base = cleaned or "default"
    is_reserved = bool(_WINDOWS_RESERVED_RE.match(base))
    if is_reserved:
        base = f"cassette-{base}"
    if has_non_ascii or is_reserved or len(base) > _CASSETTE_NAME_MAX_LEN:
        digest = hashlib.sha256(name.encode("utf-8", errors="replace")).hexdigest()[:8]
        prefix = base[: _CASSETTE_NAME_MAX_LEN - 9].rstrip("-.") or "default"
        return f"{prefix}-{digest}"
    return base


def _diff_side(value: Any, ancestors: dict[int, int]) -> Any:
    """Recursively replace ancestor cycles with [CIRCULAR] while keeping other values."""
    if not isinstance(value, (list, tuple, dict)):
        return value
    identity = id(value)
    if identity in ancestors:
        return "[CIRCULAR]"
    ancestors[identity] = len(ancestors)
    try:
        if isinstance(value, list):
            return [_diff_side(item, ancestors) for item in value]
        if isinstance(value, tuple):
            return tuple(_diff_side(item, ancestors) for item in value)
        return {k: _diff_side(v, ancestors) for k, v in value.items()}
    finally:
        ancestors.pop(identity, None)


def diff_values(expected: Any, actual: Any, path: str = "") -> list[dict[str, Any]]:
    return _compare_diff_values(expected, actual, path, {}, {}, 0)


def _compare_diff_values(
    expected: Any,
    actual: Any,
    path: str,
    exp_ancestors: dict[int, int],
    act_ancestors: dict[int, int],
    depth: int,
) -> list[dict[str, Any]]:
    exp_depth = (
        exp_ancestors.get(id(expected))
        if isinstance(expected, (list, tuple, dict))
        else None
    )
    act_depth = (
        act_ancestors.get(id(actual))
        if isinstance(actual, (list, tuple, dict))
        else None
    )
    if exp_depth is not None or act_depth is not None:
        if exp_depth is not None and act_depth is not None and exp_depth == act_depth:
            return []
        safe_exp = "[CIRCULAR]" if exp_depth is not None else _diff_side(expected, exp_ancestors)
        safe_act = "[CIRCULAR]" if act_depth is not None else _diff_side(actual, act_ancestors)
        return [{"path": path or "<root>", "expected": safe_exp, "actual": safe_act}]

    if isinstance(expected, (list, tuple)) and isinstance(actual, (list, tuple)):
        diffs: list[dict[str, Any]] = []
        max_len = max(len(expected), len(actual))
        if len(expected) != len(actual):
            diffs.append(
                {
                    "path": f"{path}.length",
                    "expected": len(expected),
                    "actual": len(actual),
                }
            )
        exp_ancestors[id(expected)] = depth
        act_ancestors[id(actual)] = depth
        try:
            for idx in range(max_len):
                child = f"{path}[{idx}]"
                if idx >= len(expected):
                    diffs.append(
                        {
                            "path": child,
                            "expected": None,
                            "actual": _diff_side(actual[idx], act_ancestors),
                        }
                    )
                elif idx >= len(actual):
                    diffs.append(
                        {
                            "path": child,
                            "expected": _diff_side(expected[idx], exp_ancestors),
                            "actual": None,
                        }
                    )
                else:
                    diffs.extend(
                        _compare_diff_values(
                            expected[idx], actual[idx], child, exp_ancestors, act_ancestors, depth + 1
                        )
                    )
        finally:
            exp_ancestors.pop(id(expected), None)
            act_ancestors.pop(id(actual), None)
        return diffs

    if isinstance(expected, dict) and isinstance(actual, dict):
        diffs = []
        exp_by_str = {str(k): v for k, v in expected.items()}
        act_by_str = {str(k): v for k, v in actual.items()}
        keys = sorted(
            set(exp_by_str.keys()) | set(act_by_str.keys()),
            key=_utf16_sort_key,
        )
        exp_ancestors[id(expected)] = depth
        act_ancestors[id(actual)] = depth
        try:
            for key in keys:
                next_path = f"{path}.{key}" if path else key
                exp_has = key in exp_by_str
                act_has = key in act_by_str
                if not exp_has:
                    diffs.append(
                        {
                            "path": next_path,
                            "expected": None,
                            "actual": _diff_side(act_by_str[key], act_ancestors),
                        }
                    )
                elif not act_has:
                    diffs.append(
                        {
                            "path": next_path,
                            "expected": _diff_side(exp_by_str[key], exp_ancestors),
                            "actual": None,
                        }
                    )
                else:
                    diffs.extend(
                        _compare_diff_values(
                            exp_by_str[key], act_by_str[key], next_path, exp_ancestors, act_ancestors, depth + 1
                        )
                    )
        finally:
            exp_ancestors.pop(id(expected), None)
            act_ancestors.pop(id(actual), None)
        return diffs

    if expected is not _MISSING and actual is not _MISSING:
        try:
            if canonical_json(expected) == canonical_json(actual):
                return []
        except (TypeError, ValueError, OverflowError, RecursionError):
            # Keep the diff when canonical equality cannot be established.
            pass

    return [
        {
            "path": path or "<root>",
            "expected": None if expected is _MISSING else _diff_side(expected, exp_ancestors),
            "actual": None if actual is _MISSING else _diff_side(actual, act_ancestors),
        }
    ]


def validate_cassette_v1(data: Any) -> ValidationResult:
    errors: list[str] = []
    if not isinstance(data, dict):
        return ValidationResult(valid=False, errors=["Cassette must be a JSON object"])

    if data.get("schemaVersion") != "evalvcr.cassette.v1":
        errors.append('schemaVersion must equal "evalvcr.cassette.v1"')
    if not isinstance(data.get("id"), str) or not data["id"]:
        errors.append("id must be a non-empty string")
    if not isinstance(data.get("name"), str) or not data["name"]:
        errors.append("name must be a non-empty string")
    if not isinstance(data.get("createdAt"), str):
        errors.append("createdAt must be an ISO-8601 string")
    if not isinstance(data.get("updatedAt"), str):
        errors.append("updatedAt must be an ISO-8601 string")

    runtime = data.get("runtime")
    if not isinstance(runtime, dict):
        errors.append("runtime must be an object")
    else:
        if runtime.get("language") not in ("typescript", "python"):
            errors.append('runtime.language must be "typescript" or "python"')
        if not isinstance(runtime.get("sdkVersion"), str):
            errors.append("runtime.sdkVersion must be a string")

    scrubbing = data.get("scrubbing")
    if not isinstance(scrubbing, dict):
        errors.append("scrubbing must be an object")
    else:
        if not isinstance(scrubbing.get("enabled"), bool):
            errors.append("scrubbing.enabled must be a boolean")
        redacted_count = scrubbing.get("redactedCount")
        if (
            isinstance(redacted_count, bool)
            or not isinstance(redacted_count, int)
            or redacted_count < 0
            or redacted_count > 9007199254740991
        ):
            errors.append("scrubbing.redactedCount must be a non-negative safe integer")
        if not isinstance(scrubbing.get("rulesApplied"), list):
            errors.append("scrubbing.rulesApplied must be an array")

    if "matching" in data and data["matching"] is not None:
        matching = data["matching"]
        if not isinstance(matching, dict):
            errors.append("matching must be an object")
        else:
            raw_allowlist = matching.get("semanticHeaderAllowlist")
            if raw_allowlist is not None:
                if not isinstance(raw_allowlist, list) or not all(
                    isinstance(header, str) and bool(header.strip())
                    for header in raw_allowlist
                ):
                    errors.append(
                        "matching.semanticHeaderAllowlist must be an array of non-empty strings"
                    )

    interactions = data.get("interactions")
    if not isinstance(interactions, list):
        errors.append("interactions must be an array")
    else:
        for idx, item in enumerate(interactions):
            prefix = f"interactions[{idx}]"
            if not isinstance(item, dict):
                errors.append(f"{prefix} must be an object")
                continue
            seq = item.get("seq")
            if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
                errors.append(f"{prefix}.seq must be a non-negative integer")
            kind = item.get("kind")
            if not isinstance(kind, str) or kind not in VALID_INTERACTION_KINDS:
                errors.append(f"{prefix}.kind is invalid")
            provider = item.get("provider")
            if not isinstance(provider, str) or not provider:
                errors.append(f"{prefix}.provider must be a non-empty string")
            fp = item.get("fingerprint")
            if not isinstance(fp, str) or not _HEX64_RE.fullmatch(fp):
                errors.append(f"{prefix}.fingerprint must be a 64-char lowercase hex SHA-256")
            if not isinstance(item.get("timestamp"), str):
                errors.append(f"{prefix}.timestamp must be a string")
            dur = item.get("durationMs")
            if isinstance(dur, bool) or not isinstance(dur, (int, float)) or dur < 0:
                errors.append(f"{prefix}.durationMs must be a non-negative number")
            req = item.get("request")
            if not isinstance(req, dict) or not isinstance(req.get("target"), str):
                errors.append(f"{prefix}.request.target must be a string")
            if not isinstance(item.get("response"), dict):
                errors.append(f"{prefix}.response must be an object")

    if errors:
        return ValidationResult(valid=False, errors=errors)
    _walk_non_finite(data, "", errors)
    if errors:
        return ValidationResult(valid=False, errors=errors)
    return ValidationResult(valid=True, errors=[], data=data)


def validate_report_v1(data: Any) -> ValidationResult:
    errors: list[str] = []
    if not isinstance(data, dict):
        return ValidationResult(valid=False, errors=["Report must be a JSON object"])

    if data.get("schemaVersion") != "evalvcr.report.v1":
        errors.append('schemaVersion must equal "evalvcr.report.v1"')
    if not isinstance(data.get("runId"), str) or not data["runId"]:
        errors.append("runId must be a non-empty string")
    if not isinstance(data.get("createdAt"), str):
        errors.append("createdAt must be an ISO-8601 string")
    dur = data.get("durationMs")
    if isinstance(dur, bool) or not isinstance(dur, (int, float)) or dur < 0:
        errors.append("durationMs must be a non-negative number")
    if data.get("mode") not in VALID_MODES:
        errors.append("mode must be one of record|replay|auto|strict")

    runtime = data.get("runtime")
    if not isinstance(runtime, dict):
        errors.append("runtime must be an object")
    else:
        if runtime.get("language") not in ("typescript", "python"):
            errors.append('runtime.language must be "typescript" or "python"')
        if not isinstance(runtime.get("version"), str):
            errors.append("runtime.version must be a string")

    thresh = data.get("threshold")
    if isinstance(thresh, bool) or not isinstance(thresh, (int, float)):
        errors.append("threshold must be a number")
    if data.get("status") not in VALID_REPORT_STATUSES:
        errors.append('status must be "passed", "failed", or "error"')
    if data.get("exitCode") not in (0, 1, 2) or isinstance(data.get("exitCode"), bool):
        errors.append("exitCode must be 0, 1, or 2")

    summary = data.get("summary")
    if not isinstance(summary, dict):
        errors.append("summary must be an object")
    else:
        required_nums = (
            "suitesTotal",
            "suitesPassed",
            "casesTotal",
            "casesPassed",
            "casesFailed",
            "trialsTotal",
            "averageScore",
            "passRate",
            "totalDurationMs",
            "totalTokens",
            "totalCostUsd",
            "findingsCount",
        )
        for key in required_nums:
            val = summary.get(key)
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                errors.append(f"summary.{key} must be a number")
        if not isinstance(summary.get("findingsBySeverity"), dict):
            errors.append("summary.findingsBySeverity must be an object")

    if not isinstance(data.get("suites"), list):
        errors.append("suites must be an array")
    if not isinstance(data.get("findings"), list):
        errors.append("findings must be an array")

    if errors:
        return ValidationResult(valid=False, errors=errors)
    _walk_non_finite(data, "", errors)
    if errors:
        return ValidationResult(valid=False, errors=errors)
    return ValidationResult(valid=True, errors=[], data=data)


class CassetteVCR:
    """Deterministic VCR cassette engine supporting record, replay, auto, and strict modes."""

    def __init__(
        self,
        name: str,
        *,
        cassette_path: str | Path | None = None,
        cassette_dir: str | Path = ".evalvcr/cassettes",
        mode: str = "replay",
        profile: str = "standard",
        scrub: bool = True,
        allow_fallback_match: bool = False,
        on_scrub_collision: str | None = None,
        semantic_header_allowlist: Sequence[str] | None = None,
        verify_integrity: str | None = None,
        on_concurrent_write: str = "error",
        save_on_error: bool = False,
        request_normalizers: Sequence[RequestNormalizer] | None = None,
        faults: Sequence[dict[str, Any]] | None = None,
        fault_seed: int = DEFAULT_FAULT_SEED,
        max_total_delay_ms: float = DEFAULT_MAX_TOTAL_DELAY_MS,
        sdk_version: str = __version__,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        if mode not in VALID_MODES:
            raise ValueError(f"Invalid VCR mode: {mode!r}")
        if profile not in VALID_PROFILES:
            raise ValueError(
                f"Invalid VCR profile: {profile!r} (expected 'standard' or 'strict')"
            )
        resolved_collision = (
            ("error" if profile == "strict" else "warn")
            if on_scrub_collision is None
            else on_scrub_collision
        )
        if resolved_collision not in ("warn", "error", "ignore"):
            raise ValueError(
                f"Invalid on_scrub_collision policy: {resolved_collision!r} "
                "(expected 'warn', 'error', or 'ignore')"
            )
        resolved_verify_integrity = (
            ("strict" if profile == "strict" else "if-present")
            if verify_integrity is None
            else verify_integrity
        )
        if resolved_verify_integrity not in VALID_VERIFY_INTEGRITY_MODES:
            raise ValueError(
                f"Invalid verify_integrity mode: {resolved_verify_integrity!r} "
                "(expected 'if-present', 'strict', or 'off')"
            )
        if on_concurrent_write not in VALID_CONCURRENT_WRITE_POLICIES:
            raise ValueError(
                f"Invalid on_concurrent_write policy: {on_concurrent_write!r} "
                "(expected 'error', 'merge', or 'overwrite')"
            )
        self.name = name
        self.mode = mode
        self.profile = profile
        self.scrub_enabled = scrub
        self.allow_fallback_match = allow_fallback_match
        self.on_scrub_collision = resolved_collision
        self.verify_integrity = resolved_verify_integrity
        self.on_concurrent_write = on_concurrent_write
        self._explicit_semantic_header_allowlist = semantic_header_allowlist is not None
        self.semantic_header_allowlist: list[str] = normalize_semantic_header_allowlist(
            semantic_header_allowlist
        )
        self.save_on_error = save_on_error
        self._request_normalizers: tuple[RequestNormalizer, ...] = tuple(
            request_normalizers or ()
        )
        self._fault_engine = FaultEngine(
            faults,
            seed=fault_seed,
            max_total_delay_ms=max_total_delay_ms,
        )
        self.sdk_version = sdk_version
        self.metadata = metadata

        if cassette_path is not None:
            raw_path = str(cassette_path)
            if "\x00" in raw_path:
                raise ValueError("Cassette path must not contain null bytes")
            self.cassette_path = Path(raw_path).resolve()
        else:
            raw_dir = str(cassette_dir)
            if "\x00" in raw_dir:
                raise ValueError("Cassette directory must not contain null bytes")
            base_dir = Path(raw_dir).resolve()
            safe_stem = sanitize_cassette_name(name)
            candidate = (base_dir / f"{safe_stem}.evalvcr.json").resolve()
            if not candidate.is_relative_to(base_dir):
                raise ValueError(
                    f"Resolved cassette path escapes cassette directory: {name!r}"
                )
            self.cassette_path = candidate

        self._file_existed_on_load = False
        self.had_existing_file = False
        self._loaded_disk_digest: str | None = None
        self._loaded_cassette: dict[str, Any] | None = None
        self._recorded: list[dict[str, Any]] = []
        self._captured: list[dict[str, Any]] = []
        self._saved_captured_count = 0
        self._saved_redacted_count = 0
        self._consumed_indices: set[int] = set()
        self._fault_consumed_indices: set[int] = set()
        self._trace_events: list[tuple[str, dict[str, Any]]] = []
        self._first_strict_drift: CassetteDriftError | None = None
        self._cursor = 0
        self._unordered_group_lock = threading.Lock()
        self._active_unordered_group: dict[str, Any] | None = None
        self._dirty = False
        self._total_redacted_count = 0
        self._rules_applied: list[str] = []
        # Ephemeral in-RAM map (never persisted): post-scrub fp -> (first_seq, accepted pre-scrub normalized envelope digests)
        self._recorded_raw_by_fp: dict[str, tuple[int, set[str]]] = {}
        self._pending_raw_snapshots: dict[int, dict[str, Any]] = {}
        self._scrub_collisions: list[dict[str, Any]] = []
        self._fallback_matches: list[dict[str, Any]] = []

        self._load_from_disk()

    def get_profile(self) -> str:
        return self.profile

    def _verify_loaded_integrity(self, cassette: dict[str, Any]) -> None:
        if self.verify_integrity == "off":
            return
        safe_path = scrub_text(str(self.cassette_path))
        raw_integrity = cassette.get("integrity")
        if raw_integrity is None:
            if self.verify_integrity == "strict":
                raise InvalidCassetteError(
                    f'Cassette "{safe_path}" is missing required integrity.digest '
                    "in strict verification mode"
                )
            return
        if (
            not isinstance(raw_integrity, dict)
            or raw_integrity.get("algorithm") != "sha256"
            or not isinstance(raw_integrity.get("digest"), str)
            or not _HEX64_RE.fullmatch(raw_integrity["digest"])
        ):
            raise InvalidCassetteError(
                f'Cassette "{safe_path}" has invalid integrity metadata '
                '(expected algorithm "sha256" and 64-char hex digest)'
            )
        expected_digest = compute_cassette_integrity_digest(cassette)
        if raw_integrity["digest"] != expected_digest:
            raise InvalidCassetteError(
                f'Cassette "{safe_path}" failed integrity verification '
                f'(expected {expected_digest}, got {raw_integrity["digest"]})'
            )

    def _load_from_disk(self) -> None:
        raw_bytes, disk_digest = _read_disk_bytes_and_digest(self.cassette_path)
        self.had_existing_file = raw_bytes is not None
        if raw_bytes is None:
            self._file_existed_on_load = False
            self._loaded_disk_digest = None
            self._recorded = []
            return

        self._loaded_disk_digest = disk_digest
        if self.mode == "record":
            # Record mode starts a fresh capture, but still remembers the file
            # existed so an aborted interact() cannot wipe it via save_if_dirty().
            self._file_existed_on_load = True
            self._recorded = []
            return

        try:
            raw_text = raw_bytes.decode("utf-8-sig")
            parsed = json.loads(raw_text)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise InvalidCassetteError(
                f'Invalid JSON in cassette file "{self.cassette_path}": {exc}'
            ) from exc

        validated = validate_cassette_v1(parsed)
        if not validated.valid or validated.data is None:
            raise InvalidCassetteError(
                f'Invalid cassette file "{self.cassette_path}": {"; ".join(validated.errors)}'
            )

        self._verify_loaded_integrity(validated.data)

        raw_matching = validated.data.get("matching")
        if (
            isinstance(raw_matching, dict)
            and raw_matching.get("semanticHeaderAllowlist") is not None
        ):
            try:
                loaded_allowlist = normalize_semantic_header_allowlist(
                    raw_matching.get("semanticHeaderAllowlist")
                )
            except ValueError as exc:
                raise InvalidCassetteError(
                    f'Invalid cassette file "{scrub_text(str(self.cassette_path))}": {scrub_text(str(exc))}'
                ) from exc
            if not self._explicit_semantic_header_allowlist and loaded_allowlist:
                self.semantic_header_allowlist = loaded_allowlist

        self._file_existed_on_load = True
        self._loaded_cassette = validated.data
        self._recorded = list(validated.data["interactions"])

    def is_recording_effective_mode(self) -> bool:
        if self.mode == "record":
            return True
        if self.mode == "auto" and not self._file_existed_on_load:
            return True
        return False

    def _normalize_request_for_matching(
        self,
        kind: str,
        provider: str,
        request: dict[str, Any],
    ) -> dict[str, Any]:
        if not self._request_normalizers:
            return request
        normalized = apply_request_normalizers(
            request,
            self._request_normalizers,
            {"kind": kind, "provider": provider},
        )
        return scrub_value(normalized) if self.scrub_enabled else normalized

    def _recorded_comparison(
        self,
        recorded_item: dict[str, Any],
    ) -> tuple[dict[str, Any], str]:
        if not self._request_normalizers:
            return recorded_item["request"], recorded_item["fingerprint"]
        base_req = (
            scrub_value(recorded_item["request"])
            if self.scrub_enabled
            else recorded_item["request"]
        )
        normalized = self._normalize_request_for_matching(
            recorded_item["kind"],
            recorded_item["provider"],
            base_req,
        )
        fp = fingerprint_from_scrubbed(
            recorded_item["kind"],
            recorded_item["provider"],
            normalized,
            self.semantic_header_allowlist,
        )
        return normalized, fp

    def _snapshot_request(self, request: dict[str, Any]) -> dict[str, Any]:
        try:
            return copy.deepcopy(request)
        except Exception:
            try:
                return json.loads(json.dumps(request))
            except Exception:
                return request

    @classmethod
    def _normalize_pre_scrub_value(
        cls,
        value: Any,
        ancestors: set[int] | None = None,
        depth: int = 0,
    ) -> Any:
        if value is None or isinstance(value, (bool, int, float, str, datetime)):
            return value
        if isinstance(value, (bytes, bytearray)):
            return base64.b64encode(bytes(value)).decode("ascii")
        if isinstance(value, BaseException):
            return {"name": type(value).__name__, "message": str(value)}
        if not isinstance(value, (dict, list, tuple, set, frozenset)):
            return value
        if depth >= 64:
            sub_hash = hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()
            return f"[MAX_DEPTH:{sub_hash}]"
        seen = set() if ancestors is None else ancestors
        obj_id = id(value)
        if obj_id in seen:
            return "[CIRCULAR]"
        seen.add(obj_id)
        try:
            if isinstance(value, (list, tuple)):
                return [cls._normalize_pre_scrub_value(item, seen, depth + 1) for item in value]
            if isinstance(value, (set, frozenset)):
                normalized_items = [
                    cls._normalize_pre_scrub_value(item, seen, depth + 1) for item in value
                ]
                return sorted(normalized_items, key=canonical_json)
            return {
                k: cls._normalize_pre_scrub_value(v, seen, depth + 1)
                for k, v in value.items()
            }
        finally:
            seen.discard(obj_id)

    def _compute_pre_scrub_normalized_digest(
        self,
        kind: str,
        provider: str,
        raw_request: dict[str, Any],
    ) -> str:
        normalized_pre_scrub = (
            apply_request_normalizers(
                raw_request,
                self._request_normalizers,
                {"kind": kind, "provider": provider},
            )
            if self._request_normalizers
            else raw_request
        )
        raw_env = _envelope_from_scrubbed(
            kind,
            provider,
            self._normalize_pre_scrub_value(normalized_pre_scrub),
            self.semantic_header_allowlist,
        )
        return hashlib.sha256(canonical_json(raw_env).encode("utf-8")).hexdigest()

    def _check_record_scrub_collision(
        self,
        *,
        slot: int,
        kind: str,
        provider: str,
        raw_request: dict[str, Any],
        effective_req: dict[str, Any],
        fingerprint: str,
        scrubbed_fields: list[str],
    ) -> None:
        if not self.scrub_enabled:
            return
        raw_digest = self._compute_pre_scrub_normalized_digest(kind, provider, raw_request)
        prev = self._recorded_raw_by_fp.get(fingerprint)
        if prev is None:
            self._recorded_raw_by_fp[fingerprint] = (slot, {raw_digest})
            return
        first_seq, accepted_digests = prev
        if raw_digest in accepted_digests:
            # Identical pre-scrub (post-normalizer) request: valid retry/polling or opt-in normalizer collapse.
            return
        event: dict[str, Any] = {
            "seq": slot,
            "firstSeq": first_seq,
            "kind": kind,
            "provider": provider,
            "target": scrub_text(str(effective_req.get("target", ""))),
            "fingerprint": fingerprint,
            "scrubbedFields": list(scrubbed_fields),
        }
        self._scrub_collisions.append(event)
        if self.on_scrub_collision == "error":
            raise CassetteScrubCollisionError(self.name, event)
        accepted_digests.add(raw_digest)
        if self.on_scrub_collision == "warn":
            warnings.warn(
                f'[evalvcr] Record-time scrub collision in "{scrub_text(self.name)}" '
                f'at seq={slot} (matches seq={first_seq}, fingerprint={fingerprint[:12]}...). '
                "Distinct pre-scrub requests collapsed after redaction; replay cannot distinguish "
                "them under zero-secret Cassette v1.",
                UserWarning,
                stacklevel=3,
            )

    def _prepare_interaction_request(
        self,
        kind: str,
        provider: str,
        request: dict[str, Any],
    ) -> tuple[Any, str]:
        if self.scrub_enabled:
            scrubbed_req: Any = scrub_value_detailed(request, "request")
            base_req = scrubbed_req.value
        else:
            snap = self._snapshot_request(request)
            scrubbed_req = snap
            base_req = snap
        effective_req = self._normalize_request_for_matching(kind, provider, base_req)
        if self._request_normalizers:
            fingerprint = fingerprint_from_scrubbed(
                kind, provider, effective_req, self.semantic_header_allowlist
            )
        elif self.scrub_enabled and hasattr(scrubbed_req, "value"):
            fingerprint = fingerprint_from_scrubbed(
                kind, provider, scrubbed_req.value, self.semantic_header_allowlist
            )
        else:
            fingerprint = compute_fingerprint(
                kind, provider, request, self.semantic_header_allowlist
            )
        if self._request_normalizers:
            if hasattr(scrubbed_req, "value"):
                scrubbed_req.value = effective_req
            else:
                scrubbed_req = effective_req
        return scrubbed_req, fingerprint

    def _record_interaction(
        self,
        kind: str,
        provider: str,
        request: dict[str, Any],
        scrubbed_req: Any,
        fingerprint: str,
        result: dict[str, Any],
        duration_ms: float,
    ) -> dict[str, Any]:
        if self.scrub_enabled and hasattr(scrubbed_req, "value"):
            req_value = scrubbed_req.value
            req_count = scrubbed_req.redacted_count
            req_rules = scrubbed_req.rules_applied
            req_fields = scrubbed_req.scrubbed_fields
        else:
            req_value = scrubbed_req if scrubbed_req is not None else request
            req_count = 0
            req_rules = []
            req_fields = []

        raw_response = result.get("response", {})
        if self.scrub_enabled:
            scrubbed_resp = scrub_value_detailed(raw_response, "response")
            resp_value = scrubbed_resp.value
            resp_count = scrubbed_resp.redacted_count
            resp_rules = scrubbed_resp.rules_applied
            resp_fields = scrubbed_resp.scrubbed_fields
        else:
            resp_value = raw_response
            resp_count = 0
            resp_rules = []
            resp_fields = []

        self._total_redacted_count += req_count + resp_count
        for rule in [*req_rules, *resp_rules]:
            if rule not in self._rules_applied:
                self._rules_applied.append(rule)

        scrubbed_fields: list[str] = []
        for field in [*req_fields, *resp_fields]:
            if field not in scrubbed_fields:
                scrubbed_fields.append(field)

        interaction: dict[str, Any] = {
            "seq": 0,
            "kind": kind,
            "provider": provider,
            "fingerprint": fingerprint,
            "timestamp": _utc_now_iso(),
            "durationMs": duration_ms,
            "request": req_value,
            "response": resp_value,
        }
        if result.get("usage") is not None:
            interaction["usage"] = result["usage"]
        if scrubbed_fields:
            interaction["scrubbedFields"] = scrubbed_fields

        self._dirty = True
        return interaction

    def _scrubbed_target(
        self,
        request: dict[str, Any],
        scrubbed_req: Any,
    ) -> str:
        if self.scrub_enabled and hasattr(scrubbed_req, "value"):
            return str(scrubbed_req.value.get("target", request.get("target", "")))
        if isinstance(scrubbed_req, dict) and "target" in scrubbed_req:
            return str(scrubbed_req["target"])
        return str(request.get("target", ""))

    @staticmethod
    def _collect_leaf_fields(
        value: Any,
        prefix: str,
        out: dict[str, str],
        ancestors: set[int] | None = None,
        depth: int = 0,
    ) -> None:
        if depth > 32:
            if prefix:
                out[prefix] = '"[MAX_DEPTH]"'
            return
        if not isinstance(value, (dict, list, tuple)):
            if prefix:
                out[prefix] = _diagnostic_string(value, canonical=True)
            return
        seen = set() if ancestors is None else ancestors
        obj_id = id(value)
        if obj_id in seen:
            if prefix:
                out[prefix] = '"[CIRCULAR]"'
            return
        seen.add(obj_id)
        try:
            if isinstance(value, (list, tuple)):
                for idx, item in enumerate(value):
                    CassetteVCR._collect_leaf_fields(
                        item, f"{prefix}[{idx}]", out, seen, depth + 1
                    )
            else:
                for key, item in value.items():
                    next_path = f"{prefix}.{key}" if prefix else str(key)
                    CassetteVCR._collect_leaf_fields(
                        item, next_path, out, seen, depth + 1
                    )
        finally:
            seen.remove(obj_id)

    def _closest_unconsumed(
        self,
        kind: str,
        provider: str,
        target: str,
        actual_env: dict[str, Any],
    ) -> tuple[int, dict[str, Any], dict[str, Any], str] | None:
        """Select closest unused candidate: kind -> provider -> target -> field overlap."""
        unconsumed = [
            (idx, item)
            for idx, item in enumerate(self._recorded)
            if idx not in self._consumed_indices
        ]
        if not unconsumed:
            return None
        same_kind = [(idx, item) for idx, item in unconsumed if item.get("kind") == kind]
        pool = same_kind if same_kind else unconsumed

        actual_leaves: dict[str, str] = {}
        self._collect_leaf_fields(actual_env, "", actual_leaves)

        ranked: list[tuple[int, int, int, int, int, int, dict[str, Any], dict[str, Any], str]] = []
        for idx, item in pool:
            comp_req, comp_fp = self._recorded_comparison(item)
            item_env = scrub_value(
                _envelope_from_scrubbed(
                    item["kind"],
                    item["provider"],
                    comp_req,
                    self.semantic_header_allowlist,
                )
                if self._request_normalizers
                else build_fingerprint_envelope(
                    item["kind"],
                    item["provider"],
                    comp_req,
                    self.semantic_header_allowlist,
                )
            )
            item_leaves: dict[str, str] = {}
            self._collect_leaf_fields(item_env, "", item_leaves)
            exact_matches = 0
            key_matches = 0
            for path, act_val in actual_leaves.items():
                exp_val = item_leaves.get(path)
                if exp_val is not None:
                    key_matches += 1
                    if exp_val == act_val:
                        exact_matches += 1
            prov_match = 1 if item.get("provider") == provider else 0
            item_target = str(comp_req.get("target", "")) if isinstance(comp_req, dict) else ""
            target_match = 1 if item_target == target else 0
            ranked.append(
                (
                    -prov_match,
                    -target_match,
                    -exact_matches,
                    -key_matches,
                    idx,
                    idx,
                    item,
                    item_env,
                    comp_fp,
                )
            )
        ranked.sort(key=lambda row: (row[0], row[1], row[2], row[3], row[4]))
        _, _, _, _, _, idx, item, item_env, comp_fp = ranked[0]
        return idx, item, item_env, comp_fp

    def _raise_replay_miss(
        self,
        kind: str,
        provider: str,
        request: dict[str, Any],
        scrubbed_req: Any,
        fingerprint: str,
    ) -> None:
        target = str(self._scrubbed_target(request, scrubbed_req))
        effective_req = (
            scrubbed_req.value
            if hasattr(scrubbed_req, "value")
            else (scrubbed_req if isinstance(scrubbed_req, dict) else request)
        )
        actual_env = scrub_value(
            _envelope_from_scrubbed(
                kind, provider, effective_req, self.semantic_header_allowlist
            )
            if self._request_normalizers
            else build_fingerprint_envelope(
                kind, provider, effective_req, self.semantic_header_allowlist
            )
        )
        diffs: list[dict[str, Any]] = []
        candidate_index: int | None = None
        closest = self._closest_unconsumed(kind, provider, target, actual_env)
        if closest is not None:
            candidate_index, _recorded_item, expected_env, comp_fp = closest
            diffs = [
                {
                    "path": scrub_text(d.get("path") or "<root>"),
                    "expected": scrub_value(d.get("expected")),
                    "actual": scrub_value(d.get("actual")),
                }
                for d in diff_values(expected_env, actual_env)
            ]
            if not diffs:
                diffs.append(
                    {
                        "path": "fingerprint",
                        "expected": comp_fp,
                        "actual": fingerprint,
                    }
                )
        raise CassetteMissError(
            cassette_name=self.name,
            kind=kind,
            provider=provider,
            target=target,
            fingerprint=fingerprint,
            candidate_index=candidate_index,
            diffs=diffs,
        )

    def _evaluate_replay_fault(
        self,
        *,
        slot_index: int,
        kind: str,
        provider: str,
        effective_req: dict[str, Any],
        recorded_item: dict[str, Any],
        strict: bool,
    ) -> tuple[dict[str, Any] | None, FaultMatchOutcome | None]:
        outcome = self._fault_engine.evaluate(
            slot_index=slot_index,
            kind=kind,
            provider=provider,
            request=effective_req,
            recorded=recorded_item,
        )
        if outcome is None:
            return None, None
        self._trace_events.append(("fault", dict(outcome.event)))
        if outcome.consume_interaction:
            if strict and not (self._active_unordered_group is not None):
                self._cursor += 1
            self._consumed_indices.add(slot_index)
            self._fault_consumed_indices.add(slot_index)
        if outcome.action["type"] == "timeout":
            return None, outcome
        return outcome.synthetic_interaction, None

    @staticmethod
    def _raise_timeout_fault(timeout_outcome: FaultMatchOutcome) -> None:
        raise create_fault_error(
            AppliedFaultMeta(
                event=timeout_outcome.event,
                action=timeout_outcome.action,
            )
        )

    def _record_strict_drift(self, err: CassetteDriftError) -> CassetteDriftError:
        if self._first_strict_drift is None:
            self._first_strict_drift = err
        return err

    @contextmanager
    def unordered_group(self, *, size: int | None = None) -> Iterator[None]:
        """Allow concurrent interactions in strict mode to match in any order within a contiguous block."""
        if size is not None:
            if isinstance(size, bool) or not isinstance(size, int) or size < 0:
                raise ValueError(
                    f"unordered_group size must be a non-negative integer, got {size!r}"
                )
        with self._unordered_group_lock:
            if self._active_unordered_group is not None:
                raise RuntimeError("Nested unordered_group() calls are not supported")
            group_start = self._cursor
            group_end = (
                min(len(self._recorded), group_start + size)
                if size is not None
                else len(self._recorded)
            )
            group_state: dict[str, Any] = {
                "start": group_start,
                "end": group_end,
                "expected_size": size,
                "consumed": 0,
                "max_index": group_start - 1,
            }
            self._active_unordered_group = group_state

        succeeded = False
        try:
            yield
            succeeded = True
        finally:
            drift_err: CassetteDriftError | None = None
            with self._unordered_group_lock:
                self._active_unordered_group = None
                if succeeded and self.mode == "strict":
                    consumed = int(group_state["consumed"])
                    max_index = int(group_state["max_index"])
                    expected_size = group_state["expected_size"]
                    missing_in_block = [
                        k
                        for k in range(group_start, group_start + consumed)
                        if k not in self._consumed_indices
                    ]
                    size_mismatch = (
                        expected_size is not None and consumed != expected_size
                    )
                    not_contiguous = (
                        bool(missing_in_block)
                        or (consumed > 0 and max_index != group_start + consumed - 1)
                    )
                    if size_mismatch or not_contiguous:
                        diffs: list[dict[str, Any]] = []
                        if size_mismatch:
                            diffs.append(
                                {
                                    "path": f"unorderedGroup[{group_start}..{group_end}).size",
                                    "expected": expected_size,
                                    "actual": consumed,
                                }
                            )
                        for idx in missing_in_block:
                            item = self._recorded[idx] if idx < len(self._recorded) else None
                            diffs.append(
                                {
                                    "path": f"interactions[{idx}]",
                                    "expected": (
                                        {
                                            "kind": item["kind"],
                                            "provider": item["provider"],
                                            "target": item["request"]["target"],
                                        }
                                        if isinstance(item, dict)
                                        else None
                                    ),
                                    "actual": None,
                                }
                            )
                        if not diffs:
                            diffs.append(
                                {
                                    "path": f"unorderedGroup[{group_start}..{group_end}).contiguity",
                                    "expected": group_start + consumed - 1,
                                    "actual": max_index,
                                }
                            )
                        drift_err = self._record_strict_drift(
                            CassetteDriftError(
                                cassette_name=self.name,
                                seq=group_start,
                                diffs=diffs,
                                message=(
                                    f'Cassette strict drift in "{self.name}" at unordered_group '
                                    f"starting at seq={group_start}: "
                                    + (
                                        f"expected {expected_size} interaction(s), consumed {consumed}"
                                        if size_mismatch
                                        else "consumed interactions did not form a contiguous block"
                                    )
                                ),
                            )
                        )
                    else:
                        self._cursor = group_start + consumed
                elif not succeeded and self.mode == "strict":
                    consumed = int(group_state["consumed"])
                    if consumed > 0:
                        max_index = int(group_state["max_index"])
                        expected_size = group_state["expected_size"]
                        contiguous = group_start
                        while contiguous < group_end and contiguous in self._consumed_indices:
                            contiguous += 1
                        self._cursor = contiguous
                        partial_bad = (
                            max_index >= contiguous
                            or (contiguous - group_start) != consumed
                            or (expected_size is not None and consumed > int(expected_size))
                        )
                        if partial_bad and self._first_strict_drift is None:
                            self._record_strict_drift(
                                CassetteDriftError(
                                    cassette_name=self.name,
                                    seq=group_start,
                                    diffs=[
                                        {
                                            "path": f"unorderedGroup[{group_start}..{group_end}).partial",
                                            "expected": group_start + consumed - 1,
                                            "actual": max_index,
                                        }
                                    ],
                                    message=(
                                        f'Cassette strict drift in "{self.name}" at unordered_group '
                                        f"starting at seq={group_start}: non-contiguous partial consumption "
                                        f"(consumed={consumed}, max_index={max_index})"
                                    ),
                                )
                            )
            if drift_err is not None:
                raise drift_err

    def _replay_strict_unordered(
        self,
        group: dict[str, Any],
        kind: str,
        provider: str,
        request: dict[str, Any],
        effective_req: dict[str, Any],
        fingerprint: str,
    ) -> tuple[dict[str, Any] | None, FaultMatchOutcome | None]:
        group_start = int(group["start"])
        group_end = int(group["end"])
        matched_index = -1
        for idx in range(group_start, group_end):
            if idx not in self._consumed_indices:
                _comp_req, comp_fp = self._recorded_comparison(self._recorded[idx])
                if comp_fp == fingerprint:
                    matched_index = idx
                    break

        if matched_index == -1:
            actual_env = (
                _envelope_from_scrubbed(
                    kind, provider, effective_req, self.semantic_header_allowlist
                )
                if self._request_normalizers
                else build_fingerprint_envelope(
                    kind, provider, request, self.semantic_header_allowlist
                )
            )
            diffs: list[dict[str, Any]] = []
            first_unconsumed = next(
                (i for i in range(group_start, group_end) if i not in self._consumed_indices),
                None,
            )
            if first_unconsumed is not None:
                cand = self._recorded[first_unconsumed]
                cand_req, cand_fp = self._recorded_comparison(cand)
                cand_env = (
                    _envelope_from_scrubbed(
                        cand["kind"],
                        cand["provider"],
                        cand_req,
                        self.semantic_header_allowlist,
                    )
                    if self._request_normalizers
                    else build_fingerprint_envelope(
                        cand["kind"],
                        cand["provider"],
                        cand_req,
                        self.semantic_header_allowlist,
                    )
                )
                diffs = diff_values(cand_env, actual_env)
                if not diffs:
                    diffs.append(
                        {
                            "path": "fingerprint",
                            "expected": cand_fp,
                            "actual": fingerprint,
                        }
                    )
            else:
                diffs.append(
                    {
                        "path": f"interactions[{group_end}]",
                        "expected": None,
                        "actual": actual_env,
                    }
                )
            err = self._record_strict_drift(
                CassetteDriftError(
                    cassette_name=self.name,
                    seq=first_unconsumed if first_unconsumed is not None else group_end,
                    diffs=diffs,
                    message=(
                        f'Cassette strict drift in "{self.name}" inside unordered_group '
                        f"[{group_start}..{group_end}): no matching unconsumed interaction"
                    ),
                )
            )
            raise err

        recorded_item = self._recorded[matched_index]
        self._consumed_indices.add(matched_index)
        group["consumed"] = int(group["consumed"]) + 1
        if matched_index > int(group["max_index"]):
            group["max_index"] = matched_index

        fault_resp, timeout_outcome = self._evaluate_replay_fault(
            slot_index=matched_index,
            kind=kind,
            provider=provider,
            effective_req=effective_req,
            recorded_item=recorded_item,
            strict=True,
        )
        if timeout_outcome is not None or fault_resp is not None:
            if matched_index not in self._fault_consumed_indices:
                self._consumed_indices.discard(matched_index)
                group["consumed"] = max(0, int(group["consumed"]) - 1)
                max_idx = group_start - 1
                for i in range(group_start, group_end):
                    if i in self._consumed_indices:
                        max_idx = i
                group["max_index"] = max_idx
        if timeout_outcome is not None:
            return None, timeout_outcome
        if fault_resp is not None:
            return fault_resp, None

        self._trace_events.append(("interaction", recorded_item))
        return recorded_item, None

    def _replay_interaction_with_fault(
        self,
        kind: str,
        provider: str,
        request: dict[str, Any],
        scrubbed_req: Any,
        fingerprint: str,
    ) -> tuple[dict[str, Any] | None, FaultMatchOutcome | None]:
        effective_req = (
            scrubbed_req.value
            if hasattr(scrubbed_req, "value")
            else (scrubbed_req if isinstance(scrubbed_req, dict) else request)
        )
        if not self._file_existed_on_load:
            raise CassetteMissError(
                cassette_name=self.name,
                kind=kind,
                provider=provider,
                target=self._scrubbed_target(request, scrubbed_req),
                fingerprint=fingerprint,
                message=(
                    f"Cassette file not found on disk: {self.cassette_path}. "
                    "Use --mode auto or --mode record to create it."
                ),
            )
        if self.mode == "strict":
            with self._unordered_group_lock:
                active_group = self._active_unordered_group
                if active_group is not None:
                    return self._replay_strict_unordered(
                        active_group, kind, provider, request, effective_req, fingerprint
                    )
            seq = self._cursor

            if seq >= len(self._recorded):
                self._cursor += 1
                err = self._record_strict_drift(
                    CassetteDriftError(
                        cassette_name=self.name,
                        seq=seq,
                        diffs=[
                            {
                                "path": f"interactions[{seq}]",
                                "expected": None,
                                "actual": (
                                    _envelope_from_scrubbed(
                                        kind,
                                        provider,
                                        effective_req,
                                        self.semantic_header_allowlist,
                                    )
                                    if self._request_normalizers
                                    else build_fingerprint_envelope(
                                        kind,
                                        provider,
                                        effective_req,
                                        self.semantic_header_allowlist,
                                    )
                                ),
                            }
                        ],
                        message=(
                            f'Cassette strict drift in "{self.name}" at seq={seq}: '
                            f"unexpected interaction beyond {len(self._recorded)} recorded interaction(s)"
                        ),
                    )
                )
                raise err

            recorded_item = self._recorded[seq]
            expected_req, expected_fp = self._recorded_comparison(recorded_item)

            if expected_fp != fingerprint:
                self._cursor += 1
                expected_env = (
                    _envelope_from_scrubbed(
                        recorded_item["kind"],
                        recorded_item["provider"],
                        expected_req,
                        self.semantic_header_allowlist,
                    )
                    if self._request_normalizers
                    else build_fingerprint_envelope(
                        recorded_item["kind"],
                        recorded_item["provider"],
                        expected_req,
                        self.semantic_header_allowlist,
                    )
                )
                actual_env = (
                    _envelope_from_scrubbed(
                        kind, provider, effective_req, self.semantic_header_allowlist
                    )
                    if self._request_normalizers
                    else build_fingerprint_envelope(
                        kind, provider, request, self.semantic_header_allowlist
                    )
                )
                diffs = diff_values(expected_env, actual_env)
                if not diffs:
                    diffs.append(
                        {
                            "path": "fingerprint",
                            "expected": expected_fp,
                            "actual": fingerprint,
                        }
                    )
                err = CassetteDriftError(
                    cassette_name=self.name,
                    seq=seq,
                    diffs=diffs,
                )
                if self._first_strict_drift is None:
                    self._first_strict_drift = err
                raise err

            fault_resp, timeout_outcome = self._evaluate_replay_fault(
                slot_index=seq,
                kind=kind,
                provider=provider,
                effective_req=effective_req,
                recorded_item=recorded_item,
                strict=True,
            )
            if timeout_outcome is not None:
                return None, timeout_outcome
            if fault_resp is not None:
                return fault_resp, None

            self._cursor += 1
            self._consumed_indices.add(seq)
            self._trace_events.append(("interaction", recorded_item))
            return recorded_item, None

        # replay or auto (when cassette existed on disk): FIFO unconsumed match
        matched_index = -1
        for idx, item in enumerate(self._recorded):
            if idx not in self._consumed_indices:
                _comp_req, comp_fp = self._recorded_comparison(item)
                if comp_fp == fingerprint:
                    matched_index = idx
                    break

        used_fallback_match = False
        if matched_index == -1 and self.allow_fallback_match:
            scrubbed_target = scrub_value(effective_req["target"])
            for idx, item in enumerate(self._recorded):
                if idx not in self._consumed_indices and item["kind"] == kind:
                    comp_req, _comp_fp = self._recorded_comparison(item)
                    if comp_req["target"] == scrubbed_target:
                        matched_index = idx
                        used_fallback_match = True
                        break

        if matched_index == -1:
            self._raise_replay_miss(kind, provider, request, scrubbed_req, fingerprint)

        if used_fallback_match:
            matched_item = self._recorded[matched_index]
            _matched_req, matched_fp = self._recorded_comparison(matched_item)
            fallback_event: dict[str, Any] = {
                "seq": matched_item["seq"],
                "matchedIndex": matched_index,
                "kind": kind,
                "provider": provider,
                "recordedProvider": matched_item["provider"],
                "target": scrub_text(str(scrub_value(effective_req["target"]))),
                "fingerprint": fingerprint,
                "recordedFingerprint": matched_fp,
                "degraded": True,
                "reason": "kind-and-target-fallback",
            }
            self._fallback_matches.append(fallback_event)
            warnings.warn(
                f'[evalvcr] Degraded fallback match in "{scrub_text(self.name)}" '
                f"({self.mode} mode, allow_fallback_match=True) matched recorded index={matched_index} "
                f'by (kind={kind}, target="{fallback_event["target"]}") ignoring provider/body/MCP params. '
                "Do not treat fallback-matched runs as assured replay.",
                UserWarning,
                stacklevel=3,
            )

        fault_resp, timeout_outcome = self._evaluate_replay_fault(
            slot_index=matched_index,
            kind=kind,
            provider=provider,
            effective_req=effective_req,
            recorded_item=self._recorded[matched_index],
            strict=False,
        )
        if timeout_outcome is not None:
            return None, timeout_outcome
        if fault_resp is not None:
            return fault_resp, None

        self._consumed_indices.add(matched_index)
        self._trace_events.append(("interaction", self._recorded[matched_index]))
        return self._recorded[matched_index], None

    def _replay_interaction(
        self,
        kind: str,
        provider: str,
        request: dict[str, Any],
        scrubbed_req: Any,
        fingerprint: str,
    ) -> dict[str, Any]:
        result, timeout_outcome = self._replay_interaction_with_fault(
            kind, provider, request, scrubbed_req, fingerprint
        )
        if timeout_outcome is not None:
            requested_delay_ms = float(timeout_outcome.action.get("delayMs", 0.0))
            delay_ms = self._fault_engine.consume_delay_budget(requested_delay_ms)
            if delay_ms > 0.0:
                time.sleep(delay_ms / 1000.0)
            self._raise_timeout_fault(timeout_outcome)
        if result is None:
            raise RuntimeError("Replay produced neither an interaction nor a timeout fault")
        return result

    def get_fault_history(self) -> list[dict[str, Any]]:
        return self._fault_engine.get_history()

    def get_scrub_collisions(self) -> list[dict[str, Any]]:
        return [
            {**event, "scrubbedFields": list(event["scrubbedFields"])}
            for event in self._scrub_collisions
        ]

    def get_fallback_matches(self) -> list[dict[str, Any]]:
        return [dict(event) for event in self._fallback_matches]

    def _discard_pending_recording(self, slot: int) -> None:
        self._pending_raw_snapshots.pop(slot, None)

    def _begin_recording(
        self,
        kind: str,
        provider: str,
        request: dict[str, Any],
    ) -> tuple[int, Any, str, float]:
        raw_snapshot = self._snapshot_request(request)
        scrubbed_req, fingerprint = self._prepare_interaction_request(
            kind, provider, raw_snapshot
        )
        slot = len(self._captured)
        self._captured.append(None)  # type: ignore[arg-type]
        if self.scrub_enabled:
            self._pending_raw_snapshots[slot] = raw_snapshot
        return slot, scrubbed_req, fingerprint, time.perf_counter()

    def _finalize_recorded_interaction(
        self,
        *,
        slot: int,
        kind: str,
        provider: str,
        raw_snapshot: dict[str, Any],
        scrubbed_req: Any,
        fingerprint: str,
        result: dict[str, Any],
        duration_ms: float,
    ) -> dict[str, Any]:
        req_value = (
            scrubbed_req.value
            if self.scrub_enabled and hasattr(scrubbed_req, "value")
            else (scrubbed_req if isinstance(scrubbed_req, dict) else raw_snapshot)
        )
        req_fields = (
            list(scrubbed_req.scrubbed_fields)
            if self.scrub_enabled and hasattr(scrubbed_req, "scrubbed_fields")
            else []
        )
        self._check_record_scrub_collision(
            slot=slot,
            kind=kind,
            provider=provider,
            raw_request=raw_snapshot,
            effective_req=req_value,
            fingerprint=fingerprint,
            scrubbed_fields=req_fields,
        )
        interaction = self._record_interaction(
            kind, provider, raw_snapshot, scrubbed_req, fingerprint, result, duration_ms
        )
        self._captured[slot] = interaction
        self._trace_events.append(("interaction", interaction))
        return interaction

    def _commit_recording(
        self,
        slot: int,
        kind: str,
        provider: str,
        request: dict[str, Any],
        scrubbed_req: Any,
        fingerprint: str,
        result: dict[str, Any],
        start_ts: float,
    ) -> dict[str, Any]:
        duration_ms = max(0.0, round((time.perf_counter() - start_ts) * 1000.0, 2))
        raw_snapshot = self._pending_raw_snapshots.pop(slot, request)
        return self._finalize_recorded_interaction(
            slot=slot,
            kind=kind,
            provider=provider,
            raw_snapshot=raw_snapshot,
            scrubbed_req=scrubbed_req,
            fingerprint=fingerprint,
            result=result,
            duration_ms=duration_ms,
        )

    def interact(
        self,
        kind: str,
        provider: str,
        request: dict[str, Any],
        execute: Callable[[], dict[str, Any]],
    ) -> dict[str, Any]:
        is_recording = self.is_recording_effective_mode()
        raw_snapshot = self._snapshot_request(request) if is_recording else request
        scrubbed_req, fingerprint = self._prepare_interaction_request(
            kind, provider, raw_snapshot
        )
        if is_recording:
            slot = len(self._captured)
            self._captured.append(None)  # type: ignore[arg-type]
            start = time.perf_counter()
            try:
                result = execute()
                if inspect.isawaitable(result):
                    if hasattr(result, "close"):
                        result.close()
                    raise TypeError(
                        "interact() received an awaitable; use ainteract() for async execute callbacks"
                    )
            except BaseException:
                # Leave the reserved None tombstone so concurrent captures keep their slots.
                raise
            duration_ms = max(0.0, round((time.perf_counter() - start) * 1000.0, 2))
            return self._finalize_recorded_interaction(
                slot=slot,
                kind=kind,
                provider=provider,
                raw_snapshot=raw_snapshot,
                scrubbed_req=scrubbed_req,
                fingerprint=fingerprint,
                result=result,
                duration_ms=duration_ms,
            )
        return self._replay_interaction(
            kind, provider, request, scrubbed_req, fingerprint
        )

    async def ainteract(
        self,
        kind: str,
        provider: str,
        request: dict[str, Any],
        execute: Callable[[], Any],
    ) -> dict[str, Any]:
        is_recording = self.is_recording_effective_mode()
        raw_snapshot = self._snapshot_request(request) if is_recording else request
        scrubbed_req, fingerprint = self._prepare_interaction_request(
            kind, provider, raw_snapshot
        )
        if is_recording:
            slot = len(self._captured)
            self._captured.append(None)  # type: ignore[arg-type]
            start = time.perf_counter()
            try:
                result = execute()
                if inspect.isawaitable(result):
                    result = await result
            except BaseException:
                # Leave the reserved None tombstone so concurrent captures keep their slots.
                raise
            duration_ms = max(0.0, round((time.perf_counter() - start) * 1000.0, 2))
            return self._finalize_recorded_interaction(
                slot=slot,
                kind=kind,
                provider=provider,
                raw_snapshot=raw_snapshot,
                scrubbed_req=scrubbed_req,
                fingerprint=fingerprint,
                result=result,
                duration_ms=duration_ms,
            )
        result, timeout_outcome = self._replay_interaction_with_fault(
            kind, provider, request, scrubbed_req, fingerprint
        )
        if timeout_outcome is not None:
            requested_delay_ms = float(timeout_outcome.action.get("delayMs", 0.0))
            delay_ms = self._fault_engine.consume_delay_budget(requested_delay_ms)
            if delay_ms > 0.0:
                await asyncio.sleep(delay_ms / 1000.0)
            self._raise_timeout_fault(timeout_outcome)
        if result is None:
            raise RuntimeError("Replay produced neither an interaction nor a timeout fault")
        return result

    def verify_complete(self) -> None:
        if self.mode != "strict":
            return
        if self._first_strict_drift is not None:
            raise self._first_strict_drift
        if len(self._consumed_indices) < len(self._recorded):
            unconsumed: list[dict[str, Any]] = []
            for idx, item in enumerate(self._recorded):
                if idx not in self._consumed_indices:
                    unconsumed.append(
                        {
                            "path": f"interactions[{idx}]",
                            "expected": {
                                "kind": item["kind"],
                                "provider": item["provider"],
                                "target": item["request"]["target"],
                            },
                            "actual": None,
                        }
                    )
            raise CassetteDriftError(
                cassette_name=self.name,
                seq=self._cursor,
                diffs=unconsumed,
                message=(
                    f'Cassette strict drift in "{self.name}": '
                    f"{len(unconsumed)} unconsumed trailing interaction(s)"
                ),
            )

    def get_cassette(self) -> dict[str, Any]:
        now = _utc_now_iso()
        raw_interactions = (
            self._captured if self.is_recording_effective_mode() else self._recorded
        )
        interactions = [copy.deepcopy(item) for item in raw_interactions if isinstance(item, dict)]
        for seq, item in enumerate(interactions):
            item["seq"] = seq
        cassette_name = self.name
        cassette_metadata = self.metadata
        redacted_count = self._total_redacted_count
        rules_applied = list(self._rules_applied)
        if self.scrub_enabled:
            name_res = scrub_text_detailed(self.name)
            cassette_name = name_res.text
            redacted_count += name_res.redacted_count
            for rule in name_res.rules_applied:
                if rule not in rules_applied:
                    rules_applied.append(rule)
            if self.metadata is not None:
                meta_res = scrub_value_detailed(self.metadata, "metadata")
                cassette_metadata = meta_res.value
                redacted_count += meta_res.redacted_count
                for rule in meta_res.rules_applied:
                    if rule not in rules_applied:
                        rules_applied.append(rule)

        cassette: dict[str, Any] = {
            "schemaVersion": "evalvcr.cassette.v1",
            "id": (
                self._loaded_cassette["id"]
                if self._loaded_cassette is not None
                else str(uuid.uuid4())
            ),
            "name": cassette_name,
            "createdAt": (
                self._loaded_cassette["createdAt"]
                if self._loaded_cassette is not None
                else now
            ),
            "updatedAt": now,
            "runtime": {
                "language": "python",
                "sdkVersion": self.sdk_version,
                "pythonVersion": platform.python_version(),
            },
            "scrubbing": {
                "enabled": self.scrub_enabled,
                "redactedCount": redacted_count,
                "rulesApplied": rules_applied,
            },
            "interactions": list(interactions),
        }
        if self.semantic_header_allowlist:
            cassette["matching"] = {
                "semanticHeaderAllowlist": list(self.semantic_header_allowlist),
            }
        if cassette_metadata is not None:
            cassette["metadata"] = cassette_metadata
        cassette["integrity"] = {
            "algorithm": "sha256",
            "digest": compute_cassette_integrity_digest(cassette),
        }
        return cassette

    def get_stats(self) -> dict[str, Any]:
        return {
            "recordedCount": len(self._recorded),
            "capturedCount": sum(1 for item in self._captured if item is not None),
            "consumedCount": len(self._consumed_indices),
            "cursor": self._cursor,
            "dirty": self._dirty,
        }

    def save(self) -> str:
        incoming = self.get_cassette()
        newly_captured = [
            copy.deepcopy(item)
            for item in self._captured[self._saved_captured_count :]
            if isinstance(item, dict)
        ]
        incoming_redacted = int(incoming.get("scrubbing", {}).get("redactedCount", 0))
        new_redacted_delta = max(0, incoming_redacted - self._saved_redacted_count)
        self.cassette_path.parent.mkdir(parents=True, exist_ok=True)
        with _file_lock(self.cassette_path):
            disk_bytes, disk_digest = _read_disk_bytes_and_digest(self.cassette_path)
            cassette_to_write = incoming
            if disk_digest != self._loaded_disk_digest and self.on_concurrent_write == "error":
                raise CassetteConcurrentWriteError(self.name, self.cassette_path)
            if self.on_concurrent_write == "merge" and disk_bytes is not None:
                try:
                    parsed_disk = json.loads(disk_bytes.decode("utf-8-sig"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise InvalidCassetteError(
                        f'Invalid JSON in cassette file "{scrub_text(str(self.cassette_path))}": {exc}'
                    ) from exc
                validated_disk = validate_cassette_v1(parsed_disk)
                if not validated_disk.valid or validated_disk.data is None:
                    raise InvalidCassetteError(
                        f'Invalid cassette file "{scrub_text(str(self.cassette_path))}": '
                        f'{"; ".join(validated_disk.errors)}'
                    )
                cassette_to_write = _merge_cassettes(
                    validated_disk.data,
                    incoming,
                    newly_captured,
                    new_redacted_delta,
                )

            payload = (
                json.dumps(
                    cassette_to_write, indent=2, ensure_ascii=False, allow_nan=False
                )
                + "\n"
            )
            written_bytes = payload.encode("utf-8")
            _atomic_write_bytes(self.cassette_path, written_bytes)
            new_digest = hashlib.sha256(written_bytes).hexdigest()

        self._loaded_disk_digest = new_digest
        self._loaded_cassette = cassette_to_write
        self._recorded = list(cassette_to_write["interactions"])
        self._saved_captured_count = len(self._captured)
        self._saved_redacted_count = incoming_redacted
        self._file_existed_on_load = True
        self.had_existing_file = True
        self._dirty = False
        return str(self.cassette_path)

    def clear_ephemeral_state(self) -> None:
        self._recorded_raw_by_fp.clear()
        self._pending_raw_snapshots.clear()

    def save_if_dirty(self) -> None:
        if self._dirty or (self.mode == "record" and not self.had_existing_file):
            self.save()

    def close(self) -> None:
        self.save_if_dirty()
        self.verify_complete()

    def __enter__(self) -> CassetteVCR:
        return self

    async def __aenter__(self) -> CassetteVCR:
        return self

    def __exit__(self, exc_type: Any, _exc_val: Any, _exc_tb: Any) -> None:
        try:
            if exc_type is None or self.save_on_error:
                self.save_if_dirty()
            if exc_type is None:
                self.verify_complete()
        finally:
            self.clear_ephemeral_state()

    async def __aexit__(self, exc_type: Any, _exc_val: Any, _exc_tb: Any) -> None:
        try:
            if exc_type is None or self.save_on_error:
                self.save_if_dirty()
            if exc_type is None:
                self.verify_complete()
        finally:
            self.clear_ephemeral_state()


VCREngine = CassetteVCR


def with_vcr(
    name: str,
    fn: Callable[[CassetteVCR], Any],
    *,
    profile: str = "standard",
    semantic_header_allowlist: Sequence[str] | None = None,
    verify_integrity: str | None = None,
    on_concurrent_write: str = "error",
    **options: Any,
) -> Any:
    with CassetteVCR(
        name,
        profile=profile,
        semantic_header_allowlist=semantic_header_allowlist,
        verify_integrity=verify_integrity,
        on_concurrent_write=on_concurrent_write,
        **options,
    ) as vcr:
        return fn(vcr)
