# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/src/evalvcr/normalizers.py
# language: Python >= 3.10 | zero external deps | opt-in shape-preserving request normalizers

from __future__ import annotations

import copy
import math
import re
from typing import Any, Callable, Sequence

RequestNormalizer = Callable[[dict[str, Any], dict[str, str]], dict[str, Any]]
ValueNormalizer = Callable[[Any, dict[str, str]], Any]

_MAX_WALK_DEPTH = 64

_UUID_EXACT_RE = re.compile(
    r"\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z",
    re.I | re.ASCII,
)
_UUID_INLINE_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.I | re.ASCII,
)

_ISO8601_EXACT_RE = re.compile(
    r"\A(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(?:[Zz]|[+-](\d{2}):(\d{2}))\Z",
    re.ASCII,
)
_ISO8601_INLINE_RE = re.compile(
    r"\b(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(?:[Zz]|[+-](\d{2}):(\d{2}))(?![0-9A-Za-z])",
    re.ASCII,
)

_UNIX_SECONDS_MIN = 1_000_000_000
_UNIX_SECONDS_MAX = 9_999_999_999
_UNIX_MILLIS_MIN = 1_000_000_000_000
_UNIX_MILLIS_MAX = 9_999_999_999_999


def _tokenize_path(path: str) -> list[str]:
    if not path:
        return []
    tokens: list[str] = []
    i = 0
    start = 0
    n = len(path)
    while i < n:
        ch = path[i]
        if ch == ".":
            if i > start:
                tokens.append(path[start:i])
            i += 1
            start = i
        elif ch == "[":
            if i > start:
                tokens.append(path[start:i])
            close = path.find("]", i + 1)
            if close == -1:
                tokens.append(path[i:])
                return tokens
            if close > i + 1:
                tokens.append(path[i + 1 : close])
            i = close + 1
            start = i
        else:
            i += 1
    if start < n:
        tokens.append(path[start:])
    return tokens


def matches_normalizer_path(
    path: str, patterns: Sequence[str] | None = None
) -> bool:
    if not patterns:
        return True
    path_tokens = _tokenize_path(path)
    for pattern in patterns:
        pattern_tokens = _tokenize_path(pattern)
        if len(pattern_tokens) != len(path_tokens):
            continue
        if all(
            pat == "*" or pat == seg
            for pat, seg in zip(pattern_tokens, path_tokens)
        ):
            return True
    return False


def _clone_and_walk_value(
    node: Any,
    path: str,
    depth: int,
    ancestors: set[int],
    context: dict[str, str],
    transform: ValueNormalizer,
    property_key: str | None = None,
) -> Any:
    if depth >= _MAX_WALK_DEPTH:
        return node
    ctx = {
        "kind": context["kind"],
        "provider": context["provider"],
        "path": path,
    }
    if property_key is not None:
        ctx["property_key"] = property_key
    if node is None or not isinstance(node, (list, tuple, dict)):
        return transform(node, ctx)

    node_id = id(node)
    if node_id in ancestors:
        return "[CIRCULAR]"

    ancestors.add(node_id)
    try:
        if isinstance(node, (list, tuple)):
            mapped = [
                _clone_and_walk_value(
                    item,
                    f"{path}[{idx}]",
                    depth + 1,
                    ancestors,
                    context,
                    transform,
                )
                for idx, item in enumerate(node)
            ]
            return transform(mapped, ctx)
        out: dict[Any, Any] = {}
        for key, val in node.items():
            key_str = str(key)
            next_path = f"{path}.{key_str}" if path else key_str
            out[key] = _clone_and_walk_value(
                val, next_path, depth + 1, ancestors, context, transform, key_str
            )
        return transform(out, ctx)
    finally:
        ancestors.discard(node_id)


def map_request_values(
    request: dict[str, Any],
    context: dict[str, str],
    transform: ValueNormalizer,
) -> dict[str, Any]:
    ancestors: set[int] = set()
    raw_target = _clone_and_walk_value(
        request.get("target", ""), "target", 0, ancestors, context, transform
    )
    if isinstance(raw_target, str):
        next_target = raw_target
    elif raw_target is None:
        next_target = str(request.get("target", ""))
    else:
        next_target = str(raw_target)

    out: dict[str, Any] = {}
    if "method" in request and request["method"] is not None:
        out["method"] = request["method"]
    out["target"] = next_target
    if "headers" in request and isinstance(request["headers"], dict):
        out["headers"] = dict(request["headers"])
    if "body" in request and request["body"] is not None:
        out["body"] = _clone_and_walk_value(
            request["body"], "body", 0, ancestors, context, transform
        )
    elif "body" in request:
        out["body"] = None
    if "mcp" in request and isinstance(request["mcp"], dict):
        mcp_copy = copy.deepcopy(request["mcp"])
        if "params" in mcp_copy and mcp_copy["params"] is not None:
            mcp_copy["params"] = _clone_and_walk_value(
                mcp_copy["params"], "mcp.params", 0, ancestors, context, transform
            )
        out["mcp"] = mcp_copy
    if "sdk" in request and isinstance(request["sdk"], dict):
        out["sdk"] = copy.deepcopy(request["sdk"])
    return out


def _is_leap_year(year: int) -> bool:
    return (year % 4 == 0 and year % 100 != 0) or (year % 400 == 0)


def _days_in_month(year: int, month: int) -> int:
    if month == 2:
        return 29 if _is_leap_year(year) else 28
    if month in (4, 6, 9, 11):
        return 30
    return 31


def _is_valid_iso_parts(match: re.Match[str]) -> bool:
    year = int(match.group(1))
    month = int(match.group(2))
    day = int(match.group(3))
    hour = int(match.group(4))
    minute = int(match.group(5))
    second = int(match.group(6))
    if month < 1 or month > 12:
        return False
    if day < 1 or day > _days_in_month(year, month):
        return False
    if hour < 0 or hour > 23 or minute < 0 or minute > 59 or second < 0 or second > 60:
        return False
    if match.group(7) is not None and match.group(8) is not None:
        off_hour = int(match.group(7))
        off_minute = int(match.group(8))
        if off_hour < 0 or off_hour > 23 or off_minute < 0 or off_minute > 59:
            return False
    return True


def is_exact_uuid(value: str) -> bool:
    return _UUID_EXACT_RE.fullmatch(value) is not None


def has_inline_uuid(value: str) -> bool:
    return _UUID_INLINE_RE.search(value) is not None


def is_exact_iso8601(value: str) -> bool:
    match = _ISO8601_EXACT_RE.fullmatch(value)
    return match is not None and _is_valid_iso_parts(match)


def has_inline_iso8601(value: str) -> bool:
    for match in _ISO8601_INLINE_RE.finditer(value):
        exact = _ISO8601_EXACT_RE.fullmatch(match.group(0))
        if exact is not None and _is_valid_iso_parts(exact):
            return True
    return False


def classify_unix_timestamp(value: Any) -> str | None:
    if not _is_safe_integral_number(value):
        return None
    if _UNIX_SECONDS_MIN <= value <= _UNIX_SECONDS_MAX:
        return "seconds"
    if _UNIX_MILLIS_MIN <= value <= _UNIX_MILLIS_MAX:
        return "milliseconds"
    return None


def uuid_normalizer(
    *,
    paths: Sequence[str] | None = None,
    placeholder: str = "<uuid>",
    inline: bool = False,
) -> RequestNormalizer:
    scoped = tuple(paths) if paths else None

    def normalize(request: dict[str, Any], context: dict[str, str]) -> dict[str, Any]:
        def transform(value: Any, ctx: dict[str, str]) -> Any:
            if not isinstance(value, str) or not matches_normalizer_path(
                ctx["path"], scoped
            ):
                return value
            if inline:
                return _UUID_INLINE_RE.sub(lambda _m: placeholder, value)
            return placeholder if _UUID_EXACT_RE.match(value) else value

        return map_request_values(request, context, transform)

    return normalize


def iso8601_normalizer(
    *,
    paths: Sequence[str] | None = None,
    placeholder: str = "<iso8601>",
    inline: bool = False,
) -> RequestNormalizer:
    scoped = tuple(paths) if paths else None

    def normalize(request: dict[str, Any], context: dict[str, str]) -> dict[str, Any]:
        def transform(value: Any, ctx: dict[str, str]) -> Any:
            if not isinstance(value, str) or not matches_normalizer_path(
                ctx["path"], scoped
            ):
                return value
            if inline:
                return _ISO8601_INLINE_RE.sub(
                    lambda m: placeholder if _is_valid_iso_parts(m) else m.group(0),
                    value,
                )
            match = _ISO8601_EXACT_RE.match(value)
            return placeholder if match and _is_valid_iso_parts(match) else value

        return map_request_values(request, context, transform)

    return normalize


def _is_safe_integral_number(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return abs(value) < 2**53
    if isinstance(value, float):
        return math.isfinite(value) and value.is_integer() and abs(value) < 2**53
    return False


def unix_timestamp_normalizer(
    *,
    paths: Sequence[str] | None = None,
    unit: str = "auto",
    seconds_placeholder: str = "<unix-s>",
    milliseconds_placeholder: str = "<unix-ms>",
) -> RequestNormalizer:
    if unit not in ("auto", "seconds", "milliseconds"):
        raise ValueError("unit must be 'auto', 'seconds', or 'milliseconds'")
    scoped = tuple(paths) if paths else None

    def normalize(request: dict[str, Any], context: dict[str, str]) -> dict[str, Any]:
        def transform(value: Any, ctx: dict[str, str]) -> Any:
            if (
                not _is_safe_integral_number(value)
                or not matches_normalizer_path(ctx["path"], scoped)
            ):
                return value
            if (
                unit in ("auto", "seconds")
                and _UNIX_SECONDS_MIN <= value <= _UNIX_SECONDS_MAX
            ):
                return seconds_placeholder
            if (
                unit in ("auto", "milliseconds")
                and _UNIX_MILLIS_MIN <= value <= _UNIX_MILLIS_MAX
            ):
                return milliseconds_placeholder
            return value

        return map_request_values(request, context, transform)

    return normalize


def pattern_normalizer(
    pattern: str | re.Pattern[str],
    placeholder: str,
    *,
    paths: Sequence[str] | None = None,
    inline: bool = False,
) -> RequestNormalizer:
    compiled = re.compile(pattern) if isinstance(pattern, str) else pattern
    if not isinstance(compiled, re.Pattern):
        raise TypeError("pattern_normalizer requires a regex string or re.Pattern")
    scoped = tuple(paths) if paths else None

    def normalize(request: dict[str, Any], context: dict[str, str]) -> dict[str, Any]:
        def transform(value: Any, ctx: dict[str, str]) -> Any:
            if not isinstance(value, str) or not matches_normalizer_path(
                ctx["path"], scoped
            ):
                return value
            if inline:
                return compiled.sub(lambda _m: placeholder, value)
            match = compiled.fullmatch(value)
            return placeholder if match is not None else value

        return map_request_values(request, context, transform)

    return normalize


def field_normalizer(
    paths: Sequence[str],
    transform: ValueNormalizer,
) -> RequestNormalizer:
    scoped = tuple(paths)
    if not scoped:
        raise TypeError("field_normalizer requires at least one path")

    def normalize(request: dict[str, Any], context: dict[str, str]) -> dict[str, Any]:
        def inner(value: Any, ctx: dict[str, str]) -> Any:
            if not matches_normalizer_path(ctx["path"], scoped):
                return value
            return transform(value, ctx)

        return map_request_values(request, context, inner)

    return normalize


DEFAULT_VOLATILE_KEYS: tuple[str, ...] = ("id", "created", "request_id", "timestamp")


def _normalize_volatile_scalar(value: Any) -> Any:
    if isinstance(value, str):
        if value in {"<uuid>", "<iso8601>", "<unix-s>", "<unix-ms>", "<int>", "<string>"}:
            return value
        if _UUID_EXACT_RE.fullmatch(value):
            return "<uuid>"
        iso_match = _ISO8601_EXACT_RE.fullmatch(value)
        if iso_match and _is_valid_iso_parts(iso_match):
            return "<iso8601>"
        return "<string>"
    if _is_safe_integral_number(value):
        if _UNIX_SECONDS_MIN <= value <= _UNIX_SECONDS_MAX:
            return "<unix-s>"
        if _UNIX_MILLIS_MIN <= value <= _UNIX_MILLIS_MAX:
            return "<unix-ms>"
        return "<int>"
    return value


def volatile_fields_preset(
    *,
    keys: Sequence[str] | None = None,
    extra_keys: Sequence[str] | None = None,
    paths: Sequence[str] | None = None,
) -> RequestNormalizer:
    active_keys = set(DEFAULT_VOLATILE_KEYS if keys is None else keys)
    if extra_keys:
        active_keys.update(extra_keys)
    scoped = tuple(paths) if paths else None

    def normalize(request: dict[str, Any], context: dict[str, str]) -> dict[str, Any]:
        def inner(value: Any, ctx: dict[str, str]) -> Any:
            leaf = ctx.get("property_key")
            if leaf is None or leaf not in active_keys:
                return value
            if not matches_normalizer_path(ctx["path"], scoped):
                return value
            return _normalize_volatile_scalar(value)

        return map_request_values(request, context, inner)

    return normalize


def apply_request_normalizers(
    request: dict[str, Any],
    normalizers: Sequence[RequestNormalizer],
    context: dict[str, str],
) -> dict[str, Any]:
    current = map_request_values(request, context, lambda val, _ctx: val)
    for normalizer in normalizers:
        current = normalizer(current, context)
    return current
