# python/evalvcr/src/evalvcr/scrub.py
# language: Python >= 3.10 | zero external deps | deterministic 7-step ASCII scrubber (100% TS parity)

from __future__ import annotations

import copy
import re
from dataclasses import dataclass
from typing import Any, TypeVar

T = TypeVar("T")

REDACTED_SECRET = "[REDACTED:SECRET]"
REDACTED_PII = "[REDACTED:PII]"

SENSITIVE_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "api-key",
        "anthropic-api-key",
        "openai-api-key",
        "cookie",
        "set-cookie",
        "x-auth-token",
    }
)

_PEM_BEGIN_PREFIX = "-----BEGIN "
_PEM_END_PREFIX = "-----END "
_PEM_KEY_SUFFIX = "PRIVATE KEY-----"
_MAX_PEM_LABEL_LENGTH = 48


def _is_pem_label_segment(segment: str) -> bool:
    if len(segment) > _MAX_PEM_LABEL_LENGTH:
        return False
    for ch in segment:
        code = ord(ch)
        if code != 32 and not (65 <= code <= 90):
            return False
    return True


def _find_pem_marker(text: str, prefix: str, from_index: int) -> tuple[int, int] | None:
    pos = from_index
    length = len(text)
    max_window = _MAX_PEM_LABEL_LENGTH + len(_PEM_KEY_SUFFIX)
    while pos < length:
        start = text.find(prefix, pos)
        if start == -1:
            return None
        label_start = start + len(prefix)
        window_end = min(length, label_start + max_window)
        suffix_idx = text.find(_PEM_KEY_SUFFIX, label_start, window_end)
        if suffix_idx != -1 and _is_pem_label_segment(text[label_start:suffix_idx]):
            return (start, suffix_idx + len(_PEM_KEY_SUFFIX))
        pos = label_start
    return None


def _redact_pem_private_keys(text: str) -> tuple[str, int]:
    if _PEM_BEGIN_PREFIX not in text:
        return text, 0
    parts: list[str] = []
    cursor = 0
    count = 0
    length = len(text)
    while cursor < length:
        begin = _find_pem_marker(text, _PEM_BEGIN_PREFIX, cursor)
        if begin is None:
            break
        end = _find_pem_marker(text, _PEM_END_PREFIX, begin[1])
        if end is None:
            break
        parts.append(text[cursor : begin[0]])
        parts.append(REDACTED_SECRET)
        cursor = end[1]
        count += 1
    if count == 0:
        return text, 0
    parts.append(text[cursor:])
    return "".join(parts), count

_DB_CONNECTION_RE = re.compile(
    r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss)://[^:\s/]+:)[^@\s]+(@)",
    re.ASCII,
)

_TOKEN_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"Bearer\s+[A-Za-z0-9._-]{16,}", re.ASCII),
    re.compile(r"sk-ant-[A-Za-z0-9_-]{16,}", re.ASCII),
    re.compile(r"sk-[A-Za-z0-9_-]{16,}", re.ASCII),
    re.compile(r"ghp_[A-Za-z0-9]{20,}", re.ASCII),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}", re.ASCII),
    re.compile(r"AKIA[0-9A-Z]{16}", re.ASCII),
    re.compile(r"AIza[0-9A-Za-z_-]{35}", re.ASCII),
)

_US_SSN_RE = re.compile(r"\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b", re.ASCII)

_CARD_CANDIDATE_RE = re.compile(r"\b[0-9](?:[ -]*[0-9]){12,18}\b", re.ASCII)

_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
    re.ASCII,
)

_LUHN_DIGITS_RE = re.compile(r"^[0-9]{13,19}$", re.ASCII)


@dataclass
class ScrubTextDetailedResult:
    text: str
    redacted_count: int
    rules_applied: list[str]


@dataclass
class ScrubDetailedResult:
    value: Any
    redacted_count: int
    rules_applied: list[str]
    scrubbed_fields: list[str]


def passes_luhn(digits: str) -> bool:
    if not _LUHN_DIGITS_RE.match(digits):
        return False
    total = 0
    should_double = False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if should_double:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        should_double = not should_double
    return total % 10 == 0


def _record_rule(rules: list[str], rule_id: str) -> None:
    if rule_id not in rules:
        rules.append(rule_id)


def scrub_text_detailed(text: str) -> ScrubTextDetailedResult:
    current = text
    redacted_count = 0
    rules_applied: list[str] = []

    # Step 2: PEM Private Keys (linear O(n) scan to prevent ReDoS on uncontrolled input)
    current, pem_count = _redact_pem_private_keys(current)
    if pem_count > 0:
        redacted_count += pem_count
        _record_rule(rules_applied, "pem-private-key")

    # Step 3: Database Connection Strings (password only)
    def _replace_db(match: re.Match[str]) -> str:
        nonlocal redacted_count
        redacted_count += 1
        _record_rule(rules_applied, "database-url")
        return f"{match.group(1)}{REDACTED_SECRET}{match.group(2)}"

    current = _DB_CONNECTION_RE.sub(_replace_db, current)

    # Step 4: Bearer & API Tokens
    def _replace_token(_match: re.Match[str]) -> str:
        nonlocal redacted_count
        redacted_count += 1
        _record_rule(rules_applied, "bearer-and-api-token")
        return REDACTED_SECRET

    for pattern in _TOKEN_PATTERNS:
        current = pattern.sub(_replace_token, current)

    # Step 5: US SSN
    def _replace_ssn(_match: re.Match[str]) -> str:
        nonlocal redacted_count
        redacted_count += 1
        _record_rule(rules_applied, "us-ssn")
        return REDACTED_PII

    current = _US_SSN_RE.sub(_replace_ssn, current)

    # Step 6: Payment Cards (Luhn-validated)
    def _replace_card(match: re.Match[str]) -> str:
        nonlocal redacted_count
        raw = match.group(0)
        digits = raw.replace(" ", "").replace("-", "")
        if not passes_luhn(digits):
            return raw
        redacted_count += 1
        _record_rule(rules_applied, "payment-card")
        return REDACTED_PII

    current = _CARD_CANDIDATE_RE.sub(_replace_card, current)

    # Step 7: Email Addresses
    def _replace_email(_match: re.Match[str]) -> str:
        nonlocal redacted_count
        redacted_count += 1
        _record_rule(rules_applied, "email-address")
        return REDACTED_PII

    current = _EMAIL_RE.sub(_replace_email, current)

    return ScrubTextDetailedResult(
        text=current,
        redacted_count=redacted_count,
        rules_applied=rules_applied,
    )


def scrub_text(text: str) -> str:
    return scrub_text_detailed(text).text


def scrub_headers_detailed(
    headers: dict[str, str] | None,
    field_prefix: str = "headers",
) -> ScrubDetailedResult:
    if headers is None:
        return ScrubDetailedResult(
            value=None,
            redacted_count=0,
            rules_applied=[],
            scrubbed_fields=[],
        )

    out: dict[str, Any] = {}
    redacted_count = 0
    rules_applied: list[str] = []
    scrubbed_fields: list[str] = []

    for key, val in headers.items():
        field_path = f"{field_prefix}.{key}"
        if key.lower() in SENSITIVE_HEADER_NAMES:
            if val != REDACTED_SECRET:
                redacted_count += 1
                _record_rule(rules_applied, "sensitive-header")
                scrubbed_fields.append(field_path)
            out[key] = REDACTED_SECRET
        elif isinstance(val, str):
            res = scrub_text_detailed(val)
            out[key] = res.text
            if res.redacted_count > 0:
                redacted_count += res.redacted_count
                for r in res.rules_applied:
                    _record_rule(rules_applied, r)
                scrubbed_fields.append(field_path)
        else:
            out[key] = val

    return ScrubDetailedResult(
        value=out,
        redacted_count=redacted_count,
        rules_applied=rules_applied,
        scrubbed_fields=scrubbed_fields,
    )


def scrub_headers(headers: dict[str, str] | None) -> dict[str, str] | None:
    return scrub_headers_detailed(headers).value


def scrub_value_detailed(value: T, field_prefix: str = "") -> ScrubDetailedResult:
    redacted_count = 0
    rules_applied: list[str] = []
    scrubbed_fields: list[str] = []

    def merge_meta(count: int, rules: list[str], fields: list[str]) -> None:
        nonlocal redacted_count
        redacted_count += count
        for r in rules:
            _record_rule(rules_applied, r)
        for f in fields:
            if f not in scrubbed_fields:
                scrubbed_fields.append(f)

    def walk(node: Any, path: str, inside_headers: bool) -> Any:
        if isinstance(node, str):
            res = scrub_text_detailed(node)
            if res.redacted_count > 0:
                merge_meta(res.redacted_count, res.rules_applied, [path or "<root>"])
            return res.text

        if isinstance(node, list):
            return [
                walk(item, f"{path}[{idx}]" if path else f"[{idx}]", False)
                for idx, item in enumerate(node)
            ]

        if isinstance(node, dict):
            out: dict[str, Any] = {}
            for key, val in node.items():
                next_path = f"{path}.{key}" if path else str(key)
                lower_key = str(key).lower()

                # Step 1: Sensitive Headers
                if lower_key in SENSITIVE_HEADER_NAMES:
                    if isinstance(val, str):
                        if val != REDACTED_SECRET:
                            merge_meta(1, ["sensitive-header"], [next_path])
                        out[key] = REDACTED_SECRET
                        continue
                    if isinstance(val, list):
                        changed = any(item != REDACTED_SECRET for item in val)
                        redacted_arr = [REDACTED_SECRET for _ in val]
                        if changed:
                            merge_meta(1, ["sensitive-header"], [next_path])
                        out[key] = redacted_arr
                        continue

                if lower_key == "headers" and isinstance(val, dict):
                    out[key] = walk(val, next_path, True)
                    continue

                if inside_headers and isinstance(val, str):
                    res = scrub_text_detailed(val)
                    if res.redacted_count > 0:
                        merge_meta(res.redacted_count, res.rules_applied, [next_path])
                    out[key] = res.text
                    continue

                out[key] = walk(val, next_path, False)
            return out

        return node

    scrubbed = walk(value, field_prefix, False)
    return ScrubDetailedResult(
        value=scrubbed,
        redacted_count=redacted_count,
        rules_applied=rules_applied,
        scrubbed_fields=scrubbed_fields,
    )


def scrub_value(value: T) -> T:
    return scrub_value_detailed(value).value


def scrub_cassette(cassette: dict[str, Any]) -> dict[str, Any]:
    total_redacted = 0
    all_rules: list[str] = []

    new_interactions: list[dict[str, Any]] = []
    for interaction in cassette.get("interactions", []):
        req_res = scrub_value_detailed(interaction.get("request"), "request")
        resp_res = scrub_value_detailed(interaction.get("response"), "response")
        total_redacted += req_res.redacted_count + resp_res.redacted_count
        for r in [*req_res.rules_applied, *resp_res.rules_applied]:
            _record_rule(all_rules, r)

        existing_fields = list(interaction.get("scrubbedFields") or [])
        merged_fields: list[str] = []
        for f in [*existing_fields, *req_res.scrubbed_fields, *resp_res.scrubbed_fields]:
            if f not in merged_fields:
                merged_fields.append(f)

        updated = copy.deepcopy(interaction)
        updated["request"] = req_res.value
        updated["response"] = resp_res.value
        if merged_fields:
            updated["scrubbedFields"] = merged_fields
        new_interactions.append(updated)

    scrub_meta = cassette.get("scrubbing") or {}
    for r in scrub_meta.get("rulesApplied") or []:
        _record_rule(all_rules, r)

    out = copy.deepcopy(cassette)
    out["scrubbing"] = {
        "enabled": True,
        "redactedCount": int(scrub_meta.get("redactedCount", 0)) + total_redacted,
        "rulesApplied": all_rules,
    }
    out["interactions"] = new_interactions
    return out
