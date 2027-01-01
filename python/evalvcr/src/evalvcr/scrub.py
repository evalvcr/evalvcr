# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/src/evalvcr/scrub.py
# language: Python >= 3.10 | zero external deps | deterministic 7-step ASCII scrubber (100% TS parity)

from __future__ import annotations

import copy
import dataclasses
import json
import re
import unicodedata
from collections.abc import Mapping, Sequence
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
        "apikey",
        "anthropic-api-key",
        "x-anthropic-api-key",
        "openai-api-key",
        "x-openai-api-key",
        "x-goog-api-key",
        "x-gemini-api-key",
        "google-api-key",
        "gemini-api-key",
        "cookie",
        "set-cookie",
        "x-auth-token",
        "x-access-token",
        "x-secret-key",
        "x-api-secret",
        "x-session-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-amz-security-token",
        "ocp-apim-subscription-key",
        "private-token",
        "x-gitlab-token",
        "x-github-token",
    }
)

_SENSITIVE_KEY_NAMES: frozenset[str] = frozenset(
    {
        "apikey",
        "password",
        "passwd",
        "pwd",
        "matkhau",
        "passphrase",
        "secret",
        "clientsecret",
        "appsecret",
        "webhooksecret",
        "signingsecret",
        "jwtsecret",
        "secretkey",
        "secretaccesskey",
        "awssecretaccesskey",
        "privatekey",
        "accesstoken",
        "refreshtoken",
        "idtoken",
        "authtoken",
        "sessiontoken",
        "awssessiontoken",
        "bearertoken",
        "apitoken",
        "csrftoken",
        "oauthtoken",
        "connectionstring",
        "databaseurl",
        "dburl",
        "openaiapikey",
        "anthropicapikey",
        "googleapikey",
        "geminiapikey",
        "dbpassword",
        "databasepassword",
        "userpassword",
        "stripesecret",
        "stripesecretkey",
        "githubtoken",
        "gitlabtoken",
    }
)

_DB_SCHEMES: frozenset[str] = frozenset(
    {
        "postgres",
        "postgresql",
        "mysql",
        "mariadb",
        "mongodb",
        "mongodb+srv",
        "redis",
        "rediss",
        "amqp",
        "amqps",
        "mssql",
        "clickhouse",
    }
)

_URL_CRED_SCHEMES: frozenset[str] = _DB_SCHEMES | frozenset(
    {"http", "https", "ftp", "ftps", "sftp", "ws", "wss", "smtps", "ldaps", "ssh"}
)

_PEM_BEGIN_PREFIX_LOWER = "-----begin "
_PEM_END_PREFIX_LOWER = "-----end "
_PEM_SUFFIXES_LOWER = ("private key block-----", "private key-----")
_MAX_PEM_LABEL_LENGTH = 48
_MAX_WALK_DEPTH = 64

_PEM_HEADER_LINE_RE = re.compile(r"\A(?:Proc-Type|DEK-Info|Version|Comment):", re.I | re.ASCII)
_PEM_B64_LINE_RE = re.compile(r"\A[A-Za-z0-9+/=]{16,}\Z", re.ASCII)
_TLD_RE = re.compile(r"\A[A-Za-z]+\Z", re.ASCII)


def _is_pem_label_segment(segment: str) -> bool:
    if len(segment) > _MAX_PEM_LABEL_LENGTH:
        return False
    for ch in segment:
        code = ord(ch)
        if not (code == 32 or code == 45 or 48 <= code <= 57 or 65 <= code <= 90 or 97 <= code <= 122):
            return False
    return True


def _find_pem_marker(
    lower_text: str,
    prefix_lower: str,
    from_index: int,
    limit: int | None = None,
) -> tuple[int, int, str] | None:
    pos = from_index
    end_limit = len(lower_text) if limit is None else limit
    while pos < end_limit:
        start = lower_text.find(prefix_lower, pos, end_limit)
        if start == -1:
            return None
        label_start = start + len(prefix_lower)
        window = lower_text[label_start : min(end_limit, label_start + _MAX_PEM_LABEL_LENGTH + 24)]
        for suffix in _PEM_SUFFIXES_LOWER:
            idx = window.find(suffix)
            if idx != -1 and _is_pem_label_segment(window[:idx]):
                return (start, label_start + idx + len(suffix), window[:idx] + suffix)
        pos = label_start
    return None


def _is_pem_body_line(line: str) -> bool:
    trimmed = line.strip()
    if not trimmed:
        return False
    return bool(_PEM_HEADER_LINE_RE.match(trimmed) or _PEM_B64_LINE_RE.fullmatch(trimmed))


def _find_unclosed_pem_end(text: str, after_begin: int, limit: int | None = None) -> int:
    pos = after_begin
    end_limit = len(text) if limit is None else limit
    if pos < end_limit and text[pos] in ("\r", "\n"):
        if text[pos] == "\r":
            pos += 1
        if pos >= end_limit or text[pos] != "\n":
            return -1
        pos += 1
        body_end = -1
        while pos < end_limit:
            nl = text.find("\n", pos, end_limit)
            line_end = end_limit if nl == -1 else nl
            line = text[pos:line_end]
            if not line.strip() and body_end != -1:
                pos = line_end + 1
                continue
            if not _is_pem_body_line(line):
                break
            body_end = line_end
            pos = line_end + 1
        return body_end

    if text.startswith("\\r\\n", pos, end_limit):
        pos += 4
    elif text.startswith("\\n", pos, end_limit):
        pos += 2
    else:
        return -1

    body_end = -1
    while pos < end_limit:
        line_end = end_limit
        sep_len = 0
        hit_quote = False
        j = pos
        while j < end_limit:
            ch = text[j]
            if ch == '"':
                line_end = j
                hit_quote = True
                break
            if ch == "\\" and j + 1 < end_limit:
                if (
                    text[j + 1] == "r"
                    and j + 3 < end_limit
                    and text[j + 2] == "\\"
                    and text[j + 3] == "n"
                ):
                    line_end = j
                    sep_len = 4
                    break
                if text[j + 1] == "n":
                    line_end = j
                    sep_len = 2
                    break
            j += 1
        line = text[pos:line_end]
        if not line.strip() and body_end != -1 and sep_len > 0:
            pos = line_end + sep_len
            continue
        if not _is_pem_body_line(line):
            break
        body_end = line_end
        if hit_quote or sep_len == 0:
            break
        pos = line_end + sep_len
    return body_end


def _redact_pem_private_keys(text: str) -> tuple[str, int]:
    lower_text = text.lower()
    if _PEM_BEGIN_PREFIX_LOWER not in lower_text:
        return text, 0
    parts: list[str] = []
    cursor = 0
    count = 0
    length = len(text)
    while cursor < length:
        begin = _find_pem_marker(lower_text, _PEM_BEGIN_PREFIX_LOWER, cursor)
        if begin is None:
            break
        next_begin = _find_pem_marker(lower_text, _PEM_BEGIN_PREFIX_LOWER, begin[1])
        limit = next_begin[0] if next_begin is not None else length
        matched_end: tuple[int, int, str] | None = None
        end_search = begin[1]
        while end_search < limit:
            candidate = _find_pem_marker(lower_text, _PEM_END_PREFIX_LOWER, end_search, limit)
            if candidate is None:
                break
            if candidate[2] == begin[2]:
                matched_end = candidate
                break
            end_search = candidate[1]
        if matched_end is not None:
            parts.append(text[cursor : begin[0]])
            parts.append(REDACTED_SECRET)
            cursor = matched_end[1]
            count += 1
            continue
        unclosed_end = _find_unclosed_pem_end(text, begin[1], limit)
        if unclosed_end != -1:
            parts.append(text[cursor : begin[0]])
            parts.append(REDACTED_SECRET)
            cursor = unclosed_end
            count += 1
            continue
        parts.append(text[cursor : begin[1]])
        cursor = begin[1]
    if count == 0:
        return text, 0
    parts.append(text[cursor:])
    return "".join(parts), count


def _is_ascii_scheme_char(code: int) -> bool:
    return (
        65 <= code <= 90
        or 97 <= code <= 122
        or 48 <= code <= 57
        or code in (43, 45, 46)
    )


def _is_url_boundary(code: int) -> bool:
    return code <= 32 or code in (47, 63, 35, 34, 39, 60, 62, 41, 125, 44, 59, 96, 92)


def _redact_url_credentials(text: str) -> tuple[str, int, int]:
    if "://" not in text or "@" not in text:
        return text, 0, 0
    parts: list[str] = []
    cursor = 0
    search_from = 0
    db_count = 0
    url_count = 0
    length = len(text)
    while search_from < length:
        sep = text.find("://", search_from)
        if sep == -1:
            break
        search_from = sep + 3
        s_start = sep
        while s_start > 0 and sep - s_start < 16 and _is_ascii_scheme_char(ord(text[s_start - 1])):
            s_start -= 1
        if s_start > 0 and _is_ascii_scheme_char(ord(text[s_start - 1])):
            continue
        scheme = text[s_start:sep].lower()
        if scheme not in _URL_CRED_SCHEMES:
            continue

        auth_end = sep + 3
        while auth_end < length:
            marker = next((m for m in (REDACTED_SECRET, REDACTED_PII) if text.startswith(m, auth_end)), None)
            if marker:
                auth_end += len(marker)
                continue
            if _is_url_boundary(ord(text[auth_end])):
                break
            auth_end += 1
        auth = text[sep + 3 : auth_end]
        at_idx = auth.rfind("@")
        if at_idx == -1:
            continue
        user_info = auth[:at_idx]
        colon_idx = -1
        pos = 0
        while pos < len(user_info):
            marker = next((m for m in (REDACTED_SECRET, REDACTED_PII) if user_info.startswith(m, pos)), None)
            if marker:
                pos += len(marker)
            elif user_info[pos] == ":":
                colon_idx = pos
                break
            else:
                pos += 1
        if colon_idx == -1 or colon_idx == len(user_info) - 1:
            continue
        pass_start = sep + 3 + colon_idx + 1
        pass_end = sep + 3 + at_idx
        if text[pass_start:pass_end] in (REDACTED_SECRET, REDACTED_PII):
            continue

        parts.append(text[cursor:pass_start])
        parts.append(REDACTED_SECRET)
        cursor = pass_end
        search_from = auth_end
        if scheme in _DB_SCHEMES:
            db_count += 1
        else:
            url_count += 1
    if db_count == 0 and url_count == 0:
        return text, 0, 0
    parts.append(text[cursor:])
    return "".join(parts), db_count, url_count


_URL_QUERY_SECRET_RE = re.compile(
    r"((?:^|[?&#;\n])(?:(?:api[_-]?key|access[_-]?key|private[_-]?key|secret[_-]?key|signing[_-]?secret|webhook[_-]?secret|secret|token|password|passwd|pwd|auth|sig|signature|x-amz-security-token|aws[_-]?session[_-]?token)|(?:key|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|session[_-]?token|oauth[_-]?token|bot[_-]?token|client[_-]?secret|x-amz-signature))(?:=|%3[Dd]))([^&# \t\r\n\"'<>]+)",
    re.I | re.ASCII | re.M,
)


def _trim_query_secret_value(value: str, followed_by_quote: bool) -> str:
    end = len(value)
    if end > 0 and followed_by_quote and value[end - 1] == "\\":
        end -= 1
    opens = value[:end].count("(")
    closes = value[:end].count(")")
    while end > 0 and value[end - 1] == ")" and opens < closes:
        end -= 1
        closes -= 1
    return value[:end]


_TOKEN_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bBearer[ \t]{1,8}[A-Za-z0-9._~+/=:-]{16,}", re.I | re.ASCII),
    re.compile(r"\bBasic[ \t]{1,8}[A-Za-z0-9+/]{12,}={0,2}", re.I | re.ASCII),
    re.compile(r"(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{16,}", re.ASCII),
    re.compile(r"(?<![A-Za-z0-9])sk-(?:proj-|svcacct-|admin-|live_|test_)?[A-Za-z0-9_-]{16,}", re.ASCII),
    re.compile(r"(?<![A-Za-z0-9_])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}", re.ASCII),
    re.compile(r"(?<![A-Za-z0-9_])whsec_[A-Za-z0-9]{16,}", re.ASCII),
    re.compile(r"(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{20,}", re.ASCII),
    re.compile(r"(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{20,}", re.ASCII),
    re.compile(r"(?<![A-Za-z0-9_])glpat-[A-Za-z0-9_-]{16,}", re.ASCII),
    re.compile(r"(?<![A-Za-z0-9_])lin_api_[A-Za-z0-9]{16,}", re.ASCII),
    re.compile(r"(?<![A-Za-z0-9_])sbp_[A-Za-z0-9]{16,}", re.ASCII),
    re.compile(r"(?<![A-Za-z0-9_])npg_[A-Za-z0-9]{16,}", re.ASCII),
    re.compile(r"(?<![A-Za-z0-9_])SG\.[A-Za-z0-9_-]{22,}\.[A-Za-z0-9_-]{22,}", re.ASCII),
    re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])", re.ASCII),
    re.compile(r"(?<![A-Za-z0-9_])(?:FwoGZXIvYXdz|IQoJb3JpZ2luX2Vj)[A-Za-z0-9+/=]{40,}", re.ASCII),
    re.compile(r"(?<![A-Za-z0-9_])AIza[0-9A-Za-z_-]{35,}", re.ASCII),
    re.compile(r"(?<![A-Za-z0-9_])ya29\.[0-9A-Za-z._-]{16,}", re.ASCII),
    re.compile(r"(?<![A-Za-z0-9_])xox[baprs]-[0-9A-Za-z-]{10,}", re.ASCII),
    re.compile(
        r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}={0,2}(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    re.compile(r"(?<![A-Za-z0-9_])(?:hf|gsk|npm)_[A-Za-z0-9]{20,}", re.ASCII),
    re.compile(r"(?<![A-Za-z0-9_])(?:pplx|xai|pypi)-[A-Za-z0-9_-]{20,}", re.ASCII),
)

_US_SSN_RE = re.compile(r"(?<![0-9])[0-9]{3}-[0-9]{2}-[0-9]{4}(?![0-9])", re.ASCII)

_CARD_CANDIDATE_RE = re.compile(
    r"(?<![0-9])(?:[0-9]{4}[ .-][0-9]{4}[ .-][0-9]{4}[ .-][0-9]{4}[ .-][0-9]{3}|[0-9]{4}[ .-][0-9]{4}[ .-][0-9]{4}[ .-][0-9]{4}|[0-9]{4}[ .-][0-9]{6}[ .-][0-9]{5}|[0-9]{13,19})(?![0-9])",
    re.ASCII,
)

_LUHN_DIGITS_RE = re.compile(r"\A[0-9]{13,19}\Z", re.ASCII)

_INLINE_COOKIE_RE = re.compile(
    r"(?<![A-Za-z0-9_-])((?:Set-Cookie|Cookie):[ \t]+)([^\r\n]+)",
    re.I | re.ASCII,
)
_INLINE_FREE_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(x-api-key|api[_-]?key|password|passwd|pwd|mat[_-]?khau)[ \t]*([:=])[ \t]*",
    re.I | re.ASCII,
)
_INLINE_EXCLUDE_WORDS: frozenset[str] = frozenset(
    {
        "required",
        "missing",
        "invalid",
        "string",
        "number",
        "boolean",
        "optional",
        "example",
        "placeholder",
        "redacted",
        "unchanged",
        "unknown",
        "masked",
        "hidden",
        "changeme",
        "true",
        "false",
        "null",
        "undefined",
        "none",
        "empty",
    }
)


@dataclass(frozen=True)
class ScrubRule:
    id: str
    pattern: re.Pattern[str] | str
    replacement: str = REDACTED_SECRET


_VI_VN_RULES: tuple[ScrubRule, ...] = (
    ScrubRule(
        id="vi-vn-phone",
        pattern=re.compile(
            r"(?<![0-9A-Za-z])(?:\+84[ .-]?|0)(?:3|5|7|8|9)[0-9](?:[ .-]?[0-9]){7}(?![0-9])",
            re.ASCII,
        ),
        replacement=REDACTED_PII,
    ),
    ScrubRule(
        id="vi-vn-phone",
        pattern=re.compile(
            r"(?<![0-9A-Za-z])84[ .-](?:3|5|7|8|9)[0-9](?:[ .-]?[0-9]){7}(?![0-9])",
            re.ASCII,
        ),
        replacement=REDACTED_PII,
    ),
    ScrubRule(
        id="vi-vn-cccd",
        pattern=re.compile(
            r"(?<![0-9])0(?:0[1-9]|[1-8][0-9]|9[0-6])[0-9]{9}(?![0-9])",
            re.ASCII,
        ),
        replacement=REDACTED_PII,
    ),
)


def get_scrub_preset_rules(preset: str) -> tuple[ScrubRule, ...]:
    if preset != "vi-VN":
        raise ValueError(f'Unknown scrub preset: "{preset}"')
    return _VI_VN_RULES


def _resolve_extra_rules(
    presets: Sequence[str] | None,
    custom_rules: Sequence[ScrubRule] | None,
) -> tuple[ScrubRule, ...]:
    resolved: list[ScrubRule] = []
    for preset in presets or ():
        resolved.extend(get_scrub_preset_rules(preset))
    if custom_rules:
        resolved.extend(custom_rules)
    return tuple(resolved)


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


def _is_known_card_iin(digits: str) -> bool:
    length = len(digits)
    p2 = int(digits[:2])
    p3 = int(digits[:3])
    p4 = int(digits[:4])
    if digits[0] == "4" and length in (13, 16, 19):
        return True
    if length == 16 and (51 <= p2 <= 55 or 2221 <= p4 <= 2720):
        return True
    if length == 15 and p2 in (34, 37):
        return True
    if 16 <= length <= 19 and (p4 == 6011 or p2 == 65 or 644 <= p3 <= 649):
        return True
    if 16 <= length <= 19 and 3528 <= p4 <= 3589:
        return True
    if 14 <= length <= 19 and (300 <= p3 <= 305 or p2 in (36, 38)):
        return True
    return 16 <= length <= 19 and p2 == 62


def _is_ascii_alnum(code: int) -> bool:
    return 48 <= code <= 57 or 65 <= code <= 90 or 97 <= code <= 122


def _is_email_local_char(ch: str) -> bool:
    if ord(ch) < 0x80:
        return ch in _EMAIL_LOCAL_CHARS
    return unicodedata.category(ch)[0] in ("L", "M", "N")


def _is_email_domain_char(code: int) -> bool:
    return _is_ascii_alnum(code) or code in (45, 46)


def _is_valid_email_domain(domain: str) -> bool:
    if len(domain) < 4 or len(domain) > 253:
        return False
    labels = domain.split(".")
    if len(labels) < 2:
        return False
    tld = labels[-1]
    if not (2 <= len(tld) <= 24) or not _TLD_RE.fullmatch(tld):
        return False
    for label in labels:
        if not (1 <= len(label) <= 63) or label.startswith("-") or label.endswith("-"):
            return False
    return True


_EMAIL_LOCAL_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._%+-"
)
_EMAIL_DOMAIN_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-"
)
_ASCII_ALNUM_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)


def _redact_emails(text: str) -> tuple[str, int]:
    if "@" not in text:
        return text, 0
    parts: list[str] = []
    cursor = 0
    search_from = 0
    count = 0
    length = len(text)
    domain_chars = _EMAIL_DOMAIN_CHARS
    alnum_chars = _ASCII_ALNUM_CHARS
    while search_from < length:
        at = text.find("@", search_from)
        if at == -1:
            break
        search_from = at + 1

        local_start = at
        while local_start > cursor and at - local_start < 64 and _is_email_local_char(text[local_start - 1]):
            local_start -= 1
        if local_start == at:
            continue
        if local_start > cursor and _is_email_local_char(text[local_start - 1]):
            continue
        local = text[local_start:at]
        if local[0] == "." or local[-1] == "." or ".." in local:
            continue

        dom_end = at + 1
        while dom_end < length and dom_end - (at + 1) < 253 and text[dom_end] in domain_chars:
            dom_end += 1
        while dom_end > at + 1 and text[dom_end - 1] in (".", "-"):
            dom_end -= 1
        if dom_end < length and text[dom_end] in alnum_chars:
            continue
        domain = text[at + 1 : dom_end]
        if not _is_valid_email_domain(domain):
            continue
        if local == "git" and dom_end < length and text[dom_end] == ":":
            continue
        tld = domain.rsplit(".", 1)[-1].lower()
        if tld in {"png", "jpg", "jpeg", "webp", "svg", "gif", "avif", "ico", "mp4", "pdf", "css", "js", "ts", "json"} and (
            local in {"2x", "3x"} or domain.startswith(("2x.", "3x."))
        ):
            continue

        parts.append(text[cursor:local_start])
        parts.append(REDACTED_PII)
        cursor = dom_end
        search_from = dom_end
        count += 1
    if count == 0:
        return text, 0
    parts.append(text[cursor:])
    return "".join(parts), count


def _redact_card_candidate(raw: str) -> tuple[str, bool]:
    digits = raw.replace(" ", "").replace("-", "").replace(".", "")
    if _is_known_card_iin(digits) and passes_luhn(digits):
        return REDACTED_PII, True
    for idx in range(len(raw) - 1, -1, -1):
        if raw[idx] not in (" ", "-", "."):
            continue
        prefix = raw[:idx]
        prefix_digits = prefix.replace(" ", "").replace("-", "").replace(".", "")
        if len(prefix_digits) < 13:
            break
        if _is_known_card_iin(prefix_digits) and passes_luhn(prefix_digits):
            return f"{REDACTED_PII}{raw[idx:]}", True
    return raw, False


def _is_inline_secret_value(raw_val: str) -> bool:
    if raw_val in (REDACTED_SECRET, REDACTED_PII):
        return False
    lower = raw_val.lower()
    if (
        len(raw_val) < 6
        or lower in _INLINE_EXCLUDE_WORDS
        or raw_val.startswith("${")
        or lower.startswith(("process.env", "os.environ", "os.getenv"))
    ):
        return False
    return not any(ch.isspace() for ch in raw_val)


def _redact_inline_free_text_credentials(text: str) -> tuple[str, int]:
    count = 0
    current = text

    # Cookie / Set-Cookie header lines with cookie pairs (linear scan)
    if ":" in current and ("cookie" in current.lower()):
        def _replace_cookie(match: re.Match[str]) -> str:
            nonlocal count
            val = match.group(2)
            stripped = val.strip()
            if (
                not stripped
                or stripped in (REDACTED_SECRET, REDACTED_PII)
                or "=" not in stripped
            ):
                return match.group(0)
            count += 1
            return f"{match.group(1)}{REDACTED_SECRET}"

        current = _INLINE_COOKIE_RE.sub(_replace_cookie, current)

    # Free-text keyed credentials (api_key, x-api-key, api-key, password, passwd, pwd, mat_khau, mat-khau, matkhau)
    if ":" in current or "=" in current:
        parts: list[str] = []
        cursor = 0
        pos = 0
        length = len(current)
        while pos < length:
            m = _INLINE_FREE_KEY_RE.search(current, pos)
            if m is None:
                break
            val_start = m.end()
            if val_start >= length:
                break
            first = current[val_start]
            if first in ('"', "'"):
                quote = first
                i = val_start + 1
                close_idx = -1
                while i < length:
                    ch = current[i]
                    if ch == "\\" and i + 1 < length:
                        i += 2
                        continue
                    if ch == quote:
                        close_idx = i
                        break
                    if ch in ("\r", "\n"):
                        break
                    i += 1
                if close_idx == -1:
                    pos = val_start + 1
                    continue
                inner = current[val_start + 1 : close_idx]
                if not _is_inline_secret_value(inner):
                    pos = close_idx + 1
                    continue
                parts.append(current[cursor : val_start + 1])
                parts.append(REDACTED_SECRET)
                parts.append(quote)
                cursor = close_idx + 1
                pos = cursor
                count += 1
                continue

            val_end = val_start
            while val_end < length and not current[val_end].isspace() and current[val_end] not in ('"', "'", ",", ";", "}", "{", "&", "#"):
                val_end += 1
            raw_val = current[val_start:val_end]
            if not _is_inline_secret_value(raw_val):
                pos = max(pos + 1, val_end, val_start + 1)
                continue
            parts.append(current[cursor:val_start])
            parts.append(REDACTED_SECRET)
            cursor = val_end
            pos = cursor
            count += 1
        if cursor > 0:
            parts.append(current[cursor:])
            current = "".join(parts)

    return current, count


def _apply_custom_rules(
    text: str,
    rules: Sequence[ScrubRule],
) -> tuple[str, int, list[str]]:
    current = text
    total = 0
    applied: list[str] = []
    for rule in rules:
        pattern = re.compile(rule.pattern) if isinstance(rule.pattern, str) else rule.pattern
        replacement = rule.replacement if rule.replacement is not None else REDACTED_SECRET
        parts: list[str] = []
        cursor = 0
        pos = 0
        matched = 0
        length = len(current)
        while pos <= length:
            m = pattern.search(current, pos)
            if m is None:
                break
            if m.start() == m.end():
                if m.end() >= length:
                    break
                pos = m.end() + 1
                continue
            if m.group(0) == replacement:
                pos = m.end()
                continue
            parts.append(current[cursor : m.start()])
            parts.append(replacement)
            cursor = m.end()
            pos = m.end()
            matched += 1
        if matched > 0:
            parts.append(current[cursor:])
            current = "".join(parts)
            total += matched
            _record_rule(applied, rule.id)
    return current, total, applied


def _record_rule(rules: list[str], rule_id: str) -> None:
    if rule_id not in rules:
        rules.append(rule_id)


def _is_ascii_hex_digit(ch: str) -> bool:
    code = ord(ch)
    return 48 <= code <= 57 or 65 <= code <= 70 or 97 <= code <= 102


def _redact_unicode_escaped_tokens(text: str) -> tuple[str, int]:
    if "\\u00" not in text:
        return text, 0
    chars: list[str] = []
    orig_starts: list[int] = []
    orig_ends: list[int] = []
    decoded_any = False
    i = 0
    length = len(text)
    while i < length:
        if (
            text[i] == "\\"
            and i + 5 < length
            and text[i + 1] == "u"
            and text[i + 2] == "0"
            and text[i + 3] == "0"
            and _is_ascii_hex_digit(text[i + 4])
            and _is_ascii_hex_digit(text[i + 5])
        ):
            backslashes = 0
            k = i - 1
            while k >= 0 and text[k] == "\\":
                backslashes += 1
                k -= 1
            if backslashes % 2 == 0:
                code = int(text[i + 4 : i + 6], 16)
                if 0x20 <= code <= 0x7E:
                    chars.append(chr(code))
                    orig_starts.append(i)
                    orig_ends.append(i + 6)
                    decoded_any = True
                    i += 6
                    continue
        chars.append(text[i])
        orig_starts.append(i)
        orig_ends.append(i + 1)
        i += 1
    if not decoded_any:
        return text, 0

    decoded = "".join(chars)
    raw_spans: list[tuple[int, int]] = []
    for pattern in _TOKEN_PATTERNS:
        for match in pattern.finditer(decoded):
            if match.start() == match.end():
                continue
            o_start = orig_starts[match.start()]
            o_end = orig_ends[match.end() - 1]
            if "\\u00" in text[o_start:o_end]:
                raw_spans.append((o_start, o_end))
    if not raw_spans:
        return text, 0
    raw_spans.sort(key=lambda item: (item[0], -item[1]))
    merged: list[list[int]] = []
    for s, e in raw_spans:
        if not merged or s >= merged[-1][1]:
            merged.append([s, e])
        elif e > merged[-1][1]:
            merged[-1][1] = e
    parts: list[str] = []
    cursor = 0
    for s, e in merged:
        parts.append(text[cursor:s])
        parts.append(REDACTED_SECRET)
        cursor = e
    parts.append(text[cursor:])
    return "".join(parts), len(merged)


def _scrub_text_once(
    text: str,
    extra_rules: tuple[ScrubRule, ...] = (),
) -> ScrubTextDetailedResult:
    current = text
    redacted_count = 0
    rules_applied: list[str] = []

    # Step 2: PEM Private Keys (linear O(n) scan)
    current, pem_count = _redact_pem_private_keys(current)
    if pem_count > 0:
        redacted_count += pem_count
        _record_rule(rules_applied, "pem-private-key")

    # Step 3: URL & Database Connection Strings (linear O(n) scan, password only)
    current, db_count, url_count = _redact_url_credentials(current)
    if db_count > 0 or url_count > 0:
        redacted_count += db_count + url_count
        if db_count > 0:
            _record_rule(rules_applied, "database-url")
        if url_count > 0:
            _record_rule(rules_applied, "url-credentials")

    # Step 3b: URL query / fragment secret parameters
    if "=" in current or "%3d" in current.lower():
        def _replace_query(match: re.Match[str]) -> str:
            nonlocal redacted_count
            followed = match.end() < len(current) and current[match.end()] == '"'
            raw_val = match.group(2)
            trimmed = _trim_query_secret_value(raw_val, followed)
            secret = trimmed or (raw_val if raw_val and raw_val not in (REDACTED_SECRET, REDACTED_PII) else "")
            if not secret or secret in (REDACTED_SECRET, REDACTED_PII):
                return match.group(0)
            redacted_count += 1
            _record_rule(rules_applied, "url-query-secret")
            return f"{match.group(1)}{REDACTED_SECRET}{match.group(2)[len(secret):]}"

        current = _URL_QUERY_SECRET_RE.sub(_replace_query, current)

    # Step 4: Bearer, Basic, JWT & Provider API Tokens
    def _replace_token(_match: re.Match[str]) -> str:
        nonlocal redacted_count
        redacted_count += 1
        _record_rule(rules_applied, "bearer-and-api-token")
        return REDACTED_SECRET

    for pattern in _TOKEN_PATTERNS:
        current = pattern.sub(_replace_token, current)

    # Step 4b: JSON \u00xx unicode-escaped API tokens
    current, uni_count = _redact_unicode_escaped_tokens(current)
    if uni_count > 0:
        redacted_count += uni_count
        _record_rule(rules_applied, "bearer-and-api-token")

    # Step 4c: Inline free-text credentials (Cookie / Set-Cookie / api_key / pwd / mat_khau)
    current, inline_count = _redact_inline_free_text_credentials(current)
    if inline_count > 0:
        redacted_count += inline_count
        _record_rule(rules_applied, "inline-credential")

    # Step 5: US SSN
    def _replace_ssn(match: re.Match[str]) -> str:
        nonlocal redacted_count
        raw = match.group(0)
        area, group, serial = raw.split("-")
        if area in {"000", "666"} or int(area) >= 900 or group == "00" or serial == "0000":
            return raw
        redacted_count += 1
        _record_rule(rules_applied, "us-ssn")
        return REDACTED_PII

    current = _US_SSN_RE.sub(_replace_ssn, current)

    # Step 6: Payment Cards (Luhn + IIN validated, with shorter grouped-prefix fallback)
    def _replace_card(match: re.Match[str]) -> str:
        nonlocal redacted_count
        raw = match.group(0)
        replaced, matched = _redact_card_candidate(raw)
        if not matched:
            return raw
        redacted_count += 1
        _record_rule(rules_applied, "payment-card")
        return replaced

    current = _CARD_CANDIDATE_RE.sub(_replace_card, current)

    # Step 7: Email Addresses (linear O(n) scan)
    current, email_count = _redact_emails(current)
    if email_count > 0:
        redacted_count += email_count
        _record_rule(rules_applied, "email-address")

    # Step 8: Opt-in presets & custom rules
    if extra_rules:
        current, custom_count, custom_applied = _apply_custom_rules(current, extra_rules)
        if custom_count > 0:
            redacted_count += custom_count
            for rule_id in custom_applied:
                _record_rule(rules_applied, rule_id)

    return ScrubTextDetailedResult(
        text=current,
        redacted_count=redacted_count,
        rules_applied=rules_applied,
    )


def _scrub_text_with_rules(
    text: str,
    extra_rules: tuple[ScrubRule, ...],
) -> ScrubTextDetailedResult:
    current = text
    count = 0
    rules: list[str] = []
    for _ in range(4):
        result = _scrub_text_once(current, extra_rules)
        count += result.redacted_count
        for rule in result.rules_applied:
            _record_rule(rules, rule)
        if result.text == current:
            break
        current = result.text
    return ScrubTextDetailedResult(text=current, redacted_count=count, rules_applied=rules)


def scrub_text_detailed(
    text: str,
    *,
    presets: Sequence[str] | None = None,
    custom_rules: Sequence[ScrubRule] | None = None,
) -> ScrubTextDetailedResult:
    extra_rules = _resolve_extra_rules(presets, custom_rules)
    return _scrub_text_with_rules(text, extra_rules)


def scrub_text(
    text: str,
    *,
    presets: Sequence[str] | None = None,
    custom_rules: Sequence[ScrubRule] | None = None,
) -> str:
    return scrub_text_detailed(text, presets=presets, custom_rules=custom_rules).text


def _normalize_sensitive_key(key: str) -> str:
    return key.lower().replace("_", "").replace("-", "")


def is_sensitive_field_key(key: str) -> bool:
    return key.lower() in SENSITIVE_HEADER_NAMES or _normalize_sensitive_key(key) in _SENSITIVE_KEY_NAMES


def _redact_sensitive_value(
    val: Any,
    ancestors: set[int],
    depth: int,
) -> tuple[Any, bool]:
    if isinstance(val, str):
        if val == "":
            return val, False
        if val == REDACTED_SECRET:
            return REDACTED_SECRET, False
        return REDACTED_SECRET, True
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return REDACTED_SECRET, True
    if isinstance(val, (set, frozenset)):
        changed = any(item != REDACTED_SECRET for item in val)
        return [REDACTED_SECRET for _ in val], changed
    if isinstance(val, (list, tuple)):
        changed = any(item != REDACTED_SECRET for item in val)
        return [REDACTED_SECRET for _ in val], changed
    if isinstance(val, Mapping):
        if depth >= _MAX_WALK_DEPTH or id(val) in ancestors:
            return REDACTED_SECRET, True
        ancestors.add(id(val))
        try:
            changed = False
            out: dict[str, Any] = {}
            for k, v in val.items():
                rv, ch = _redact_sensitive_value(v, ancestors, depth + 1)
                if ch:
                    changed = True
                out[k] = rv
            return out, changed
        finally:
            ancestors.discard(id(val))
    if isinstance(val, (bytes, bytearray, memoryview)):
        raw_bytes = bytes(val)
        if raw_bytes == REDACTED_SECRET.encode("utf-8"):
            return REDACTED_SECRET, False
        return REDACTED_SECRET, True
    coerced = _coerce_object_to_mapping(val)
    if coerced is not None:
        if depth >= _MAX_WALK_DEPTH or id(val) in ancestors:
            return REDACTED_SECRET, True
        ancestors.add(id(val))
        try:
            return _redact_sensitive_value(coerced, ancestors, depth + 1)
        finally:
            ancestors.discard(id(val))
    if val is None or isinstance(val, bool):
        return val, False
    return REDACTED_SECRET, True


def scrub_headers_detailed(
    headers: Mapping[Any, Any] | None,
    field_prefix: str = "headers",
    *,
    presets: Sequence[str] | None = None,
    custom_rules: Sequence[ScrubRule] | None = None,
) -> ScrubDetailedResult:
    extra_rules = _resolve_extra_rules(presets, custom_rules)
    if headers is None:
        return ScrubDetailedResult(value=None, redacted_count=0, rules_applied=[], scrubbed_fields=[])

    out: dict[Any, Any] = {}
    redacted_count = 0
    rules_applied: list[str] = []
    scrubbed_fields: list[str] = []

    for key, val in headers.items():
        field_path = f"{field_prefix}.{key}"
        if str(key).lower() in SENSITIVE_HEADER_NAMES:
            if isinstance(val, (list, tuple, set, frozenset)):
                changed = any(item != REDACTED_SECRET for item in val)
                if changed:
                    redacted_count += 1
                    _record_rule(rules_applied, "sensitive-header")
                    scrubbed_fields.append(field_path)
                out[key] = [REDACTED_SECRET for _ in val]
            else:
                if val != "" and val != REDACTED_SECRET:
                    redacted_count += 1
                    _record_rule(rules_applied, "sensitive-header")
                    scrubbed_fields.append(field_path)
                out[key] = REDACTED_SECRET
            continue
        if isinstance(val, (list, tuple, set, frozenset)):
            scrubbed_items: list[Any] = []
            for item in val:
                if isinstance(item, str):
                    res = _scrub_text_with_rules(item, extra_rules)
                    scrubbed_items.append(res.text)
                    if res.redacted_count > 0:
                        redacted_count += res.redacted_count
                        for r in res.rules_applied:
                            _record_rule(rules_applied, r)
                        if field_path not in scrubbed_fields:
                            scrubbed_fields.append(field_path)
                else:
                    scrubbed_items.append(item)
            out[key] = scrubbed_items
        elif isinstance(val, str):
            res = _scrub_text_with_rules(val, extra_rules)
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


def scrub_headers(
    headers: dict[str, str] | None,
    *,
    presets: Sequence[str] | None = None,
    custom_rules: Sequence[ScrubRule] | None = None,
) -> dict[str, str] | None:
    return scrub_headers_detailed(headers, presets=presets, custom_rules=custom_rules).value


def _is_header_pair_seq(val: Any) -> bool:
    return (
        isinstance(val, (list, tuple))
        and len(val) > 0
        and all(
            isinstance(item, (list, tuple)) and len(item) == 2 and isinstance(item[0], str)
            for item in val
        )
    )


def _coerce_object_to_mapping(node: Any) -> Any:
    if callable(getattr(node, "model_dump", None)):
        try:
            return node.model_dump(mode="json", by_alias=True, exclude_none=True)
        except TypeError:
            return node.model_dump()
    if callable(getattr(node, "to_json_dict", None)):
        return node.to_json_dict()
    if dataclasses.is_dataclass(node) and not isinstance(node, type):
        return {field.name: getattr(node, field.name) for field in dataclasses.fields(node)}
    return None


def scrub_value_detailed(
    value: T,
    field_prefix: str = "",
    *,
    presets: Sequence[str] | None = None,
    custom_rules: Sequence[ScrubRule] | None = None,
) -> ScrubDetailedResult:
    extra_rules = _resolve_extra_rules(presets, custom_rules)
    redacted_count = 0
    rules_applied: list[str] = []
    scrubbed_fields: list[str] = []
    ancestors: set[int] = set()

    def merge_meta(count: int, rules: list[str], fields: list[str]) -> None:
        nonlocal redacted_count
        redacted_count += count
        for r in rules:
            _record_rule(rules_applied, r)
        for f in fields:
            if f not in scrubbed_fields:
                scrubbed_fields.append(f)

    def scrub_header_pairs(entries: Any, path: str, depth: int) -> list[list[Any]]:
        out_pairs: list[list[Any]] = []
        for k, v in entries:
            entry_path = f"{path}.{k}"
            if k.lower() in SENSITIVE_HEADER_NAMES:
                red_val, changed = _redact_sensitive_value(v, ancestors, depth + 1)
                if changed:
                    merge_meta(1, ["sensitive-header"], [entry_path])
                out_pairs.append([k, red_val])
            else:
                out_pairs.append([k, walk(v, entry_path, depth + 1)])
        return out_pairs

    def _scrub_cross_chunk_list(items: list[Any], list_path: str) -> None:
        if len(items) < 2:
            return
        groups: dict[str, list[tuple[str, Any]]] = {}

        def _collect(node: Any, leaf_path: str, setter: Any, depth: int) -> None:
            if depth >= _MAX_WALK_DEPTH:
                return
            if isinstance(node, str):
                groups.setdefault(leaf_path, []).append((node, setter))
                return
            if isinstance(node, list):
                for idx, elem in enumerate(node):
                    _collect(
                        elem,
                        f"{leaf_path}[{idx}]",
                        lambda nxt, arr=node, i=idx: arr.__setitem__(i, nxt),
                        depth + 1,
                    )
                return
            if isinstance(node, dict):
                for k, v in node.items():
                    nxt_leaf = f"{leaf_path}.{k}" if leaf_path else str(k)
                    _collect(
                        v,
                        nxt_leaf,
                        lambda nxt, d=node, key=k: d.__setitem__(key, nxt),
                        depth + 1,
                    )

        for idx, item in enumerate(items):
            if isinstance(item, str):
                groups.setdefault("<root>", []).append(
                    (item, lambda nxt, arr=items, i=idx: arr.__setitem__(i, nxt))
                )
            else:
                _collect(item, "", lambda _nxt: None, 0)

        markers = (REDACTED_SECRET, REDACTED_PII)
        for leaf_key, segs in groups.items():
            if len(segs) < 2:
                continue
            for _pass in range(3):
                joined = "".join(s for s, _ in segs)
                if not joined:
                    break
                res = _scrub_text_with_rules(joined, extra_rules)
                if res.redacted_count == 0 or res.text == joined:
                    break

                scrubbed = res.text
                spans: list[tuple[int, int, str]] = []
                p = 0
                q = 0
                while p < len(joined) and q < len(scrubbed):
                    if joined[p] == scrubbed[q]:
                        p += 1
                        q += 1
                        continue
                    marker = next((m for m in markers if scrubbed.startswith(m, q)), None)
                    if marker is None:
                        break
                    q += len(marker)
                    next_pos = len(scrubbed)
                    for m in markers:
                        idx_m = scrubbed.find(m, q)
                        if idx_m != -1 and idx_m < next_pos:
                            next_pos = idx_m
                    next_lit = scrubbed[q:next_pos]
                    if next_pos == len(scrubbed):
                        m_end = len(joined) - len(next_lit)
                    elif not next_lit:
                        m_end = len(joined)
                    else:
                        m_end = joined.find(next_lit, p)
                    if m_end < p:
                        break
                    spans.append((p, m_end, marker))
                    p = m_end
                if not spans:
                    break

                offset = 0
                for seg_idx, (seg_text, setter) in enumerate(segs):
                    s_start = offset
                    s_end = offset + len(seg_text)
                    offset = s_end
                    updated_parts: list[str] = []
                    cursor = s_start
                    touched = False
                    for sp_start, sp_end, marker in spans:
                        if sp_end <= s_start or sp_start >= s_end:
                            continue
                        touched = True
                        if sp_start > cursor:
                            updated_parts.append(seg_text[cursor - s_start : sp_start - s_start])
                        if s_start <= sp_start < s_end:
                            updated_parts.append(marker)
                        cursor = min(s_end, sp_end)
                    if touched:
                        if cursor < s_end:
                            updated_parts.append(seg_text[cursor - s_start :])
                        updated_text = "".join(updated_parts)
                        setter(updated_text)
                        segs[seg_idx] = (updated_text, setter)

                field_path = list_path if leaf_key == "<root>" else f"{list_path}[*].{leaf_key}"
                merge_meta(res.redacted_count, res.rules_applied, [field_path])

    hit_max_depth = False

    def _scrub_sse_string(raw: str, path: str, depth: int) -> str:
        nonlocal hit_max_depth
        if "data:" not in raw or depth >= _MAX_WALK_DEPTH:
            return raw
        sep = "\r\n" if "\r\n" in raw else "\n"
        lines = raw.splitlines()
        entries: list[tuple[int, str, dict[str, Any], bool]] = []
        changed = False
        for idx, line in enumerate(lines):
            stripped = line.lstrip()
            if not stripped.startswith("data:"):
                continue
            lead_len = len(line) - len(stripped)
            rest = stripped[5:]
            ws_len = len(rest) - len(rest.lstrip())
            prefix = line[:lead_len] + "data:" + rest[:ws_len]
            raw_json = rest[ws_len:].strip()
            if not raw_json.startswith("{"):
                continue
            try:
                parsed = json.loads(raw_json)
            except RecursionError:
                lines[idx] = f'{prefix}"[MAX_DEPTH]"'
                changed = True
                continue
            except Exception:
                continue
            if isinstance(parsed, dict):
                prev_count = redacted_count
                prev_hit = hit_max_depth
                hit_max_depth = False
                sse_path = f"{path}.sse[{len(entries)}]" if path else f"sse[{len(entries)}]"
                walked = walk(parsed, sse_path, depth + 1)
                did_hit = hit_max_depth
                hit_max_depth = prev_hit or did_hit
                if isinstance(walked, dict):
                    entries.append((idx, prefix, walked, redacted_count > prev_count or did_hit))
                elif did_hit or redacted_count > prev_count:
                    lines[idx] = f"{prefix}{json.dumps(walked, ensure_ascii=False)}"
                    changed = True
        if not entries:
            return sep.join(lines) + (sep if raw.endswith(("\n", "\r")) else "") if changed else raw
        payloads = [e[2] for e in entries]
        before = [json.dumps(p, ensure_ascii=False) for p in payloads]
        if len(payloads) >= 2:
            _scrub_cross_chunk_list(payloads, path or "<root>")
        for i, (line_idx, prefix, _, walk_changed) in enumerate(entries):
            after = json.dumps(payloads[i], ensure_ascii=False)
            if walk_changed or after != before[i]:
                lines[line_idx] = f"{prefix}{after}"
                changed = True
        return sep.join(lines) + (sep if raw.endswith(("\n", "\r")) else "") if changed else raw

    def walk(node: Any, path: str, depth: int) -> Any:
        nonlocal hit_max_depth
        if isinstance(node, str):
            res = _scrub_text_with_rules(node, extra_rules)
            if res.redacted_count > 0:
                merge_meta(res.redacted_count, res.rules_applied, [path or "<root>"])
            return _scrub_sse_string(res.text, path, depth)
        if isinstance(node, (bytes, bytearray)):
            try:
                decoded = bytes(node).decode("utf-8")
            except UnicodeDecodeError:
                return node
            res = _scrub_text_with_rules(decoded, extra_rules)
            if res.redacted_count == 0 or res.text == decoded:
                return node
            merge_meta(res.redacted_count, res.rules_applied, [path or "<root>"])
            scrubbed_bytes = res.text.encode("utf-8")
            return bytearray(scrubbed_bytes) if isinstance(node, bytearray) else scrubbed_bytes
        if node is None or isinstance(node, (bool, int, float)):
            return node
        if isinstance(node, BaseException):
            res = _scrub_text_with_rules(str(node), extra_rules)
            if res.redacted_count > 0:
                merge_meta(res.redacted_count, res.rules_applied, [path or "<root>"])
            return {"name": type(node).__name__, "message": res.text}
        if depth >= _MAX_WALK_DEPTH:
            hit_max_depth = True
            return "[MAX_DEPTH]"
        node_id = id(node)
        if node_id in ancestors:
            return "[CIRCULAR]"

        ancestors.add(node_id)
        try:
            if isinstance(node, (list, tuple)):
                mapped = [
                    walk(item, f"{path}[{idx}]" if path else f"[{idx}]", depth + 1)
                    for idx, item in enumerate(node)
                ]
                if len(mapped) >= 2 and (
                    path == "chunks"
                    or path.endswith(".chunks")
                    or path == "body"
                    or path.endswith(".body")
                    or path == "content"
                    or path.endswith(".content")
                    or path == "parts"
                    or path.endswith(".parts")
                    or path == "messages"
                    or path.endswith(".messages")
                ):
                    _scrub_cross_chunk_list(mapped, path)
                return mapped
            if isinstance(node, (set, frozenset)):
                return [
                    walk(item, f"{path}[{idx}]" if path else f"[{idx}]", depth + 1)
                    for idx, item in enumerate(node)
                ]
            if isinstance(node, Mapping):
                out: dict[Any, Any] = {}
                for raw_key, val in node.items():
                    if isinstance(raw_key, str):
                        k_res = _scrub_text_with_rules(raw_key, extra_rules)
                        out_key: Any = k_res.text
                        next_path = f"{path}.{out_key}" if path else str(out_key)
                        if k_res.redacted_count > 0:
                            merge_meta(k_res.redacted_count, k_res.rules_applied, [next_path])
                    else:
                        out_key = raw_key
                        next_path = f"{path}.{raw_key}" if path else str(raw_key)
                    lower_key = str(raw_key).lower()
                    if lower_key in SENSITIVE_HEADER_NAMES:
                        red_val, changed = _redact_sensitive_value(val, ancestors, depth + 1)
                        if changed:
                            merge_meta(1, ["sensitive-header"], [next_path])
                        out[out_key] = red_val
                        continue
                    if _normalize_sensitive_key(str(raw_key)) in _SENSITIVE_KEY_NAMES:
                        red_val, changed = _redact_sensitive_value(val, ancestors, depth + 1)
                        if changed:
                            merge_meta(1, ["sensitive-key"], [next_path])
                        out[out_key] = red_val
                        continue
                    if lower_key == "headers" and _is_header_pair_seq(val):
                        out[out_key] = scrub_header_pairs(val, next_path, depth)
                        continue
                    out[out_key] = walk(val, next_path, depth + 1)
                return out

            coerced = _coerce_object_to_mapping(node)
            if coerced is not None:
                return walk(coerced, path, depth + 1)
            return node
        finally:
            ancestors.discard(node_id)

    scrubbed = walk(value, field_prefix, 0)
    return ScrubDetailedResult(
        value=scrubbed,
        redacted_count=redacted_count,
        rules_applied=rules_applied,
        scrubbed_fields=scrubbed_fields,
    )


def scrub_value(
    value: T,
    *,
    presets: Sequence[str] | None = None,
    custom_rules: Sequence[ScrubRule] | None = None,
) -> T:
    return scrub_value_detailed(value, presets=presets, custom_rules=custom_rules).value


def scrub_cassette_detailed(
    cassette: dict[str, Any],
    *,
    presets: Sequence[str] | None = None,
    custom_rules: Sequence[ScrubRule] | None = None,
) -> tuple[dict[str, Any], int]:
    extra_rules = _resolve_extra_rules(presets, custom_rules)
    total_redacted = 0
    all_rules: list[str] = []

    name_res = _scrub_text_with_rules(str(cassette.get("name", "")), extra_rules)
    total_redacted += name_res.redacted_count
    for r in name_res.rules_applied:
        _record_rule(all_rules, r)

    meta_res = (
        scrub_value_detailed(cassette["metadata"], "metadata", presets=presets, custom_rules=custom_rules)
        if "metadata" in cassette and cassette["metadata"] is not None
        else None
    )
    if meta_res is not None:
        total_redacted += meta_res.redacted_count
        for r in meta_res.rules_applied:
            _record_rule(all_rules, r)

    from evalvcr.cassette import (
        compute_cassette_integrity_digest,
        fingerprint_from_scrubbed,
        normalize_semantic_header_allowlist,
    )

    raw_matching = cassette.get("matching")
    raw_allowlist = (
        raw_matching.get("semanticHeaderAllowlist")
        if isinstance(raw_matching, Mapping)
        else None
    )
    try:
        semantic_header_allowlist = normalize_semantic_header_allowlist(raw_allowlist)
    except ValueError:
        semantic_header_allowlist = []

    new_interactions: list[dict[str, Any]] = []
    for interaction in cassette.get("interactions", []):
        req_res = scrub_value_detailed(interaction.get("request"), "request", presets=presets, custom_rules=custom_rules)
        resp_res = scrub_value_detailed(interaction.get("response"), "response", presets=presets, custom_rules=custom_rules)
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
        fingerprint = fingerprint_from_scrubbed(
            str(interaction.get("kind") or ""),
            str(interaction.get("provider") or ""),
            req_res.value if isinstance(req_res.value, dict) else {},
            semantic_header_allowlist,
        )
        updated["fingerprint"] = fingerprint
        if merged_fields:
            updated["scrubbedFields"] = merged_fields
        new_interactions.append(updated)

    scrub_meta = cassette.get("scrubbing") or {}
    for r in scrub_meta.get("rulesApplied") or []:
        _record_rule(all_rules, r)

    out = copy.deepcopy(cassette)
    out["name"] = name_res.text
    if meta_res is not None:
        out["metadata"] = meta_res.value
    out["scrubbing"] = {
        "enabled": True,
        "redactedCount": int(scrub_meta.get("redactedCount", 0)) + total_redacted,
        "rulesApplied": all_rules,
    }
    out["interactions"] = new_interactions
    if "integrity" in cassette and cassette["integrity"] is not None:
        out["integrity"] = {
            "algorithm": "sha256",
            "digest": compute_cassette_integrity_digest(out),
        }
    return out, total_redacted


def scrub_cassette(
    cassette: dict[str, Any],
    *,
    presets: Sequence[str] | None = None,
    custom_rules: Sequence[ScrubRule] | None = None,
) -> dict[str, Any]:
    return scrub_cassette_detailed(cassette, presets=presets, custom_rules=custom_rules)[0]


def _sanitize_report_finding(finding: Any) -> Any:
    if not isinstance(finding, Mapping):
        return scrub_value(finding)
    return scrub_value(dict(finding))


def _sanitize_report_score(score_entry: Any) -> Any:
    if not isinstance(score_entry, Mapping):
        return scrub_value(score_entry)
    out = dict(score_entry)
    if isinstance(out.get("name"), str):
        out["name"] = scrub_text(out["name"])
    if isinstance(out.get("error"), str):
        out["error"] = scrub_text(out["error"])
    if "metadata" in out and out["metadata"] is not None:
        out["metadata"] = scrub_value(out["metadata"])
    if isinstance(out.get("findings"), list):
        out["findings"] = [_sanitize_report_finding(f) for f in out["findings"]]
    return out


def _sanitize_report_trace(span: Any) -> Any:
    if not isinstance(span, Mapping):
        return scrub_value(span)
    out = dict(span)
    if isinstance(out.get("name"), str):
        out["name"] = scrub_text(out["name"])
    if "attributes" in out and out["attributes"] is not None:
        out["attributes"] = scrub_value(out["attributes"])
    return out


def _sanitize_report_drift(drift: Any) -> Any:
    if not isinstance(drift, Mapping):
        return scrub_value(drift)
    out = dict(drift)
    for key, val in list(out.items()):
        if key == "seq":
            continue
        if isinstance(val, str):
            out[key] = scrub_text(val)
        elif val is not None and not isinstance(val, (bool, int, float)):
            out[key] = scrub_value(val)
    return out


def _sanitize_report_trial(trial: Any) -> Any:
    if not isinstance(trial, Mapping):
        return scrub_value(trial)
    out = dict(trial)
    if "output" in out and out["output"] is not None:
        out["output"] = scrub_value(out["output"])
    if isinstance(out.get("error"), str):
        out["error"] = scrub_text(out["error"])
    if "drift" in out and out["drift"] is not None:
        out["drift"] = _sanitize_report_drift(out["drift"])
    if isinstance(out.get("scores"), list):
        out["scores"] = [_sanitize_report_score(s) for s in out["scores"]]
    if isinstance(out.get("traces"), list):
        out["traces"] = [_sanitize_report_trace(t) for t in out["traces"]]
    if isinstance(out.get("failedGates"), list):
        out["failedGates"] = [
            scrub_text(item) if isinstance(item, str) else item
            for item in out["failedGates"]
        ]
    if isinstance(out.get("usage"), Mapping):
        out["usage"] = dict(out["usage"])
    return out


def _sanitize_report_case(case_entry: Any) -> Any:
    if not isinstance(case_entry, Mapping):
        return scrub_value(case_entry)
    out = dict(case_entry)
    if isinstance(out.get("name"), str):
        out["name"] = scrub_text(out["name"])
    if "input" in out and out["input"] is not None:
        out["input"] = scrub_value(out["input"])
    if "expected" in out and out["expected"] is not None:
        out["expected"] = scrub_value(out["expected"])
    if "output" in out and out["output"] is not None:
        out["output"] = scrub_value(out["output"])
    if isinstance(out.get("cassettePath"), str):
        out["cassettePath"] = scrub_text(out["cassettePath"])
    if isinstance(out.get("columnsError"), str):
        out["columnsError"] = scrub_text(out["columnsError"])
    if isinstance(out.get("columns"), list):
        sanitized_cols: list[Any] = []
        for col in out["columns"]:
            if isinstance(col, Mapping):
                col_out = dict(col)
                if isinstance(col_out.get("label"), str):
                    col_out["label"] = scrub_text(col_out["label"])
                if "value" in col_out and col_out["value"] is not None:
                    col_out["value"] = scrub_value(col_out["value"])
                sanitized_cols.append(col_out)
            else:
                sanitized_cols.append(scrub_value(col))
        out["columns"] = sanitized_cols
    if isinstance(out.get("trials"), list):
        out["trials"] = [_sanitize_report_trial(t) for t in out["trials"]]
    return out


def _sanitize_report_suite(suite: Any) -> Any:
    if not isinstance(suite, Mapping):
        return scrub_value(suite)
    out = dict(suite)
    if isinstance(out.get("name"), str):
        out["name"] = scrub_text(out["name"])
    if isinstance(out.get("file"), str):
        out["file"] = scrub_text(out["file"])
    if isinstance(out.get("cases"), list):
        out["cases"] = [_sanitize_report_case(c) for c in out["cases"]]
    return out


def sanitize_report_for_persistence(report: dict[str, Any]) -> dict[str, Any]:
    """Return a pure, idempotently scrubbed copy of a Report v1 before persistence or export."""
    out = dict(report)
    if isinstance(out.get("runtime"), Mapping):
        runtime = dict(out["runtime"])
        if isinstance(runtime.get("branch"), str):
            runtime["branch"] = scrub_text(runtime["branch"])
        if isinstance(runtime.get("gitSha"), str):
            runtime["gitSha"] = scrub_text(runtime["gitSha"])
        out["runtime"] = runtime
    if isinstance(out.get("summary"), Mapping):
        summary = dict(out["summary"])
        if isinstance(summary.get("findingsBySeverity"), Mapping):
            summary["findingsBySeverity"] = dict(summary["findingsBySeverity"])
        out["summary"] = summary
    if isinstance(out.get("notEvaluatedReason"), str):
        out["notEvaluatedReason"] = scrub_text(out["notEvaluatedReason"])
    if isinstance(out.get("suites"), list):
        out["suites"] = [_sanitize_report_suite(s) for s in out["suites"]]
    if isinstance(out.get("findings"), list):
        out["findings"] = [_sanitize_report_finding(f) for f in out["findings"]]
    return out
