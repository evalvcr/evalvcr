# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/src/evalvcr/doctor.py
# language: Python >= 3.10 | zero external deps | read-only cassette hygiene & volatility linter

from __future__ import annotations

import json
import math
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from evalvcr._version import __version__
from evalvcr.cassette import (
    _HEX64_RE,
    compute_cassette_integrity_digest,
    validate_cassette_v1,
)
from evalvcr.normalizers import (
    DEFAULT_VOLATILE_KEYS,
    _MAX_WALK_DEPTH,
    classify_unix_timestamp,
    has_inline_iso8601,
    has_inline_uuid,
    is_exact_iso8601,
    is_exact_uuid,
)
from evalvcr.report import (
    SARIF_SCHEMA_URL,
    _map_sarif_level,
    _primary_location_line_hash,
    _sarif_artifact_uri,
    _stable_rule_text,
)
from evalvcr.scrub import scrub_cassette_detailed, scrub_text
from evalvcr.verify import (
    _display_verify_path,
    _reject_json_constant,
    discover_verify_targets,
)

DEFAULT_MAX_CASSETTE_BYTES = 524288
DEFAULT_MAX_CASSETTE_INTERACTIONS = 100
_MAX_VOLATILE_FINDINGS_PER_CASSETTE = 100
_MS_PER_DAY = 86_400_000
_MAX_SAFE_INT = 2**53 - 1

_NORMALIZED_PLACEHOLDERS: frozenset[str] = frozenset(
    {
        "<uuid>",
        "<iso8601>",
        "<unix-s>",
        "<unix-ms>",
        "<int>",
        "<string>",
        "<volatile>",
        "[REDACTED:SECRET]",
        "[REDACTED:PII]",
    }
)
_VOLATILE_KEY_SET: frozenset[str] = frozenset(DEFAULT_VOLATILE_KEYS)

_ISO_FRAC_RE = re.compile(r"\.(\d{1,9})(?=(?:[Zz]|[+-]\d{2}:\d{2})\Z)")
_UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _validate_positive_safe_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1 or value > _MAX_SAFE_INT:
        raise ValueError(f"Invalid {name}: expected positive finite integer.")
    return value


def _parse_iso8601_ms(text: str) -> int:
    normalized = _ISO_FRAC_RE.sub(lambda m: "." + m.group(1)[:3].ljust(3, "0"), text)
    if normalized.endswith(("Z", "z")):
        normalized = normalized[:-1] + "+00:00"
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    delta = dt - _UNIX_EPOCH
    return (delta.days * 86_400 + delta.seconds) * 1000 + delta.microseconds // 1000


def _parse_now_ms(now: datetime | str | int | float | None) -> int:
    if now is None:
        return int(datetime.now(timezone.utc).timestamp() * 1000)
    if isinstance(now, datetime):
        dt = now if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)
        return int(dt.timestamp() * 1000)
    if isinstance(now, bool):
        raise ValueError("Invalid now option.")
    if isinstance(now, (int, float)):
        if not math.isfinite(float(now)):
            raise ValueError("Invalid now option: non-finite number.")
        return int(now)
    if isinstance(now, str):
        trimmed = now.strip()
        if not is_exact_iso8601(trimmed):
            raise ValueError("Invalid now option: expected valid ISO-8601 timestamp.")
        try:
            return _parse_iso8601_ms(trimmed)
        except ValueError as exc:
            raise ValueError(
                "Invalid now option: unable to parse ISO-8601 timestamp."
            ) from exc
    raise ValueError("Invalid now option.")


def _resolve_doctor_options(
    *,
    fail_on: str = "error",
    max_bytes: int | None = None,
    max_interactions: int | None = None,
    max_age_days: int | None = None,
    now: datetime | str | int | float | None = None,
    cwd: str | Path | None = None,
) -> dict[str, Any]:
    if fail_on not in ("error", "warning", "off"):
        raise ValueError(f'Invalid failOn "{fail_on}". Expected error|warning|off.')
    resolved_max_bytes = (
        _validate_positive_safe_int(max_bytes, "maxBytes")
        if max_bytes is not None
        else DEFAULT_MAX_CASSETTE_BYTES
    )
    resolved_max_interactions = (
        _validate_positive_safe_int(max_interactions, "maxInteractions")
        if max_interactions is not None
        else DEFAULT_MAX_CASSETTE_INTERACTIONS
    )
    resolved_max_age_days = (
        _validate_positive_safe_int(max_age_days, "maxAgeDays")
        if max_age_days is not None
        else None
    )
    now_ms = _parse_now_ms(now)
    base_cwd = Path(cwd) if cwd is not None else Path.cwd()
    return {
        "fail_on": fail_on,
        "max_bytes": resolved_max_bytes,
        "max_interactions": resolved_max_interactions,
        "max_age_days": resolved_max_age_days,
        "now_ms": now_ms,
        "cwd": base_cwd,
    }


def _make_finding(
    *,
    rule_id: str,
    severity: str,
    file: str,
    message: str,
    remediation: str,
    interaction_seq: int | None = None,
    path: str | None = None,
    suggested_normalizer: str | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "ruleId": rule_id,
        "severity": severity,
        "file": scrub_text(file),
    }
    if interaction_seq is not None:
        out["interactionSeq"] = interaction_seq
    if path is not None:
        out["path"] = scrub_text(path)
    out["message"] = scrub_text(message)
    out["remediation"] = scrub_text(remediation)
    if suggested_normalizer is not None:
        out["suggestedNormalizer"] = scrub_text(suggested_normalizer)
    return out


def _compute_doctor_ok(counts: dict[str, int], fail_on: str) -> bool:
    if fail_on == "off":
        return True
    if fail_on == "warning":
        return counts["error"] == 0 and counts["warning"] == 0
    return counts["error"] == 0


def _summarize_findings(
    checked: int,
    findings: list[dict[str, Any]],
    fail_on: str,
) -> dict[str, Any]:
    counts = {"error": 0, "warning": 0, "info": 0}
    for f in findings:
        sev = f.get("severity")
        if sev == "error":
            counts["error"] += 1
        elif sev == "warning":
            counts["warning"] += 1
        else:
            counts["info"] += 1
    return {
        "schemaVersion": "evalvcr.doctor.v1",
        "ok": _compute_doctor_ok(counts, fail_on),
        "checked": checked,
        "counts": counts,
        "findings": findings,
    }


def _is_safe_integer(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return abs(value) <= _MAX_SAFE_INT
    if isinstance(value, float):
        return math.isfinite(value) and value.is_integer() and abs(value) <= _MAX_SAFE_INT
    return False


def _inspect_volatile_leaf(
    value: Any,
    norm_path: str,
    property_key: str | None,
    file: str,
    seq: int,
    out: list[dict[str, Any]],
) -> None:
    if len(out) >= _MAX_VOLATILE_FINDINGS_PER_CASSETTE:
        return
    if isinstance(value, str) and (value == "" or value in _NORMALIZED_PLACEHOLDERS):
        return

    clean_norm_path = scrub_text(norm_path)
    full_path = f"request.{clean_norm_path}"
    json_path = json.dumps(clean_norm_path, ensure_ascii=False)

    if property_key is not None and property_key in _VOLATILE_KEY_SET:
        if isinstance(value, str) or _is_safe_integer(value):
            clean_key = scrub_text(property_key)
            suggested = "volatileFieldsPreset()"
            out.append(
                _make_finding(
                    rule_id="evalvcr/doctor-volatile-field",
                    severity="warning",
                    file=file,
                    interaction_seq=seq,
                    path=full_path,
                    message=f'Unnormalized volatile key "{clean_key}" detected at {full_path}.',
                    remediation=f"Normalize {full_path} with {suggested} to prevent brittle strict-replay misses.",
                    suggested_normalizer=suggested,
                )
            )
            return

    if isinstance(value, str):
        if is_exact_uuid(value):
            suggested = f"uuidNormalizer({{ paths: [{json_path}] }})"
            out.append(
                _make_finding(
                    rule_id="evalvcr/doctor-volatile-field",
                    severity="warning",
                    file=file,
                    interaction_seq=seq,
                    path=full_path,
                    message=f"Unnormalized UUID detected at {full_path}.",
                    remediation=f"Normalize {full_path} with {suggested} to prevent brittle strict-replay misses.",
                    suggested_normalizer=suggested,
                )
            )
            return
        if is_exact_iso8601(value):
            suggested = f"iso8601Normalizer({{ paths: [{json_path}] }})"
            out.append(
                _make_finding(
                    rule_id="evalvcr/doctor-volatile-field",
                    severity="warning",
                    file=file,
                    interaction_seq=seq,
                    path=full_path,
                    message=f"Unnormalized ISO-8601 timestamp detected at {full_path}.",
                    remediation=f"Normalize {full_path} with {suggested} to prevent brittle strict-replay misses.",
                    suggested_normalizer=suggested,
                )
            )
            return
        if has_inline_uuid(value):
            suggested = f"uuidNormalizer({{ paths: [{json_path}], inline: true }})"
            out.append(
                _make_finding(
                    rule_id="evalvcr/doctor-volatile-field",
                    severity="warning",
                    file=file,
                    interaction_seq=seq,
                    path=full_path,
                    message=f"Unnormalized inline UUID detected at {full_path}.",
                    remediation=f"Normalize {full_path} with {suggested} to prevent brittle strict-replay misses.",
                    suggested_normalizer=suggested,
                )
            )
        if len(out) < _MAX_VOLATILE_FINDINGS_PER_CASSETTE and has_inline_iso8601(value):
            suggested = f"iso8601Normalizer({{ paths: [{json_path}], inline: true }})"
            out.append(
                _make_finding(
                    rule_id="evalvcr/doctor-volatile-field",
                    severity="warning",
                    file=file,
                    interaction_seq=seq,
                    path=full_path,
                    message=f"Unnormalized inline ISO-8601 timestamp detected at {full_path}.",
                    remediation=f"Normalize {full_path} with {suggested} to prevent brittle strict-replay misses.",
                    suggested_normalizer=suggested,
                )
            )
        return

    unix_unit = classify_unix_timestamp(value)
    if unix_unit is not None:
        suggested = f'unixTimestampNormalizer({{ paths: [{json_path}], unit: "{unix_unit}" }})'
        out.append(
            _make_finding(
                rule_id="evalvcr/doctor-volatile-field",
                severity="warning",
                file=file,
                interaction_seq=seq,
                path=full_path,
                message=f"Unnormalized Unix timestamp ({unix_unit}) detected at {full_path}.",
                remediation=f"Normalize {full_path} with {suggested} to prevent brittle strict-replay misses.",
                suggested_normalizer=suggested,
            )
        )


def _walk_volatile_values(
    node: Any,
    norm_path: str,
    depth: int,
    ancestors: set[int],
    file: str,
    seq: int,
    out: list[dict[str, Any]],
    property_key: str | None = None,
) -> None:
    if len(out) >= _MAX_VOLATILE_FINDINGS_PER_CASSETTE:
        return
    if depth >= _MAX_WALK_DEPTH:
        return
    if node is None or not isinstance(node, (list, tuple, dict)):
        _inspect_volatile_leaf(node, norm_path, property_key, file, seq, out)
        return
    node_id = id(node)
    if node_id in ancestors:
        return
    ancestors.add(node_id)
    try:
        if isinstance(node, (list, tuple)):
            for idx, item in enumerate(node):
                if len(out) >= _MAX_VOLATILE_FINDINGS_PER_CASSETTE:
                    break
                _walk_volatile_values(
                    item,
                    f"{norm_path}[{idx}]",
                    depth + 1,
                    ancestors,
                    file,
                    seq,
                    out,
                )
            return
        if isinstance(node, dict):
            key_pairs = sorted(
                ((k, str(k)) for k in node.keys()),
                key=lambda pair: pair[1].encode("utf-16-be"),
            )
            for orig_key, key_str in key_pairs:
                if len(out) >= _MAX_VOLATILE_FINDINGS_PER_CASSETTE:
                    break
                next_path = f"{norm_path}.{key_str}" if norm_path else key_str
                _walk_volatile_values(
                    node[orig_key],
                    next_path,
                    depth + 1,
                    ancestors,
                    file,
                    seq,
                    out,
                    key_str,
                )
    finally:
        ancestors.discard(node_id)


def _inspect_cassette_object(
    raw_obj: dict[str, Any],
    cassette: dict[str, Any],
    file: str,
    byte_size: int | None,
    opts: dict[str, Any],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    scrubbing = cassette.get("scrubbing")
    if isinstance(scrubbing, dict) and scrubbing.get("enabled") is False:
        findings.append(
            _make_finding(
                rule_id="evalvcr/doctor-unscrubbed-secret",
                severity="error",
                file=file,
                path="scrubbing.enabled",
                message="Cassette scrubbing is disabled (scrubbing.enabled is false).",
                remediation="Run 'evalvcr scrub <path> --write' and keep scrubbing enabled.",
            )
        )

    scrubbed, delta_redacted = scrub_cassette_detailed(cassette)
    if delta_redacted > 0:
        findings.append(
            _make_finding(
                rule_id="evalvcr/doctor-unscrubbed-secret",
                severity="error",
                file=file,
                message=f"Unscrubbed secret or PII detected ({delta_redacted} new redaction(s)).",
                remediation="Run 'evalvcr scrub <path> --write' and keep scrubbing enabled.",
            )
        )

    orig_interactions = cassette.get("interactions", [])
    scrub_interactions = scrubbed.get("interactions", [])
    for idx, (ix, scrub_ix) in enumerate(zip(orig_interactions, scrub_interactions)):
        if scrub_ix.get("fingerprint") != ix.get("fingerprint"):
            findings.append(
                _make_finding(
                    rule_id="evalvcr/doctor-fingerprint-mismatch",
                    severity="error",
                    file=file,
                    interaction_seq=ix.get("seq"),
                    path=f"interactions[{idx}].fingerprint",
                    message="Stored fingerprint does not match canonical SHA-256 request envelope.",
                    remediation="Run 'evalvcr scrub <path> --write' to recompute fingerprints.",
                )
            )

    if "integrity" in raw_obj:
        raw_integrity = raw_obj["integrity"]
        valid_integrity = (
            isinstance(raw_integrity, dict)
            and raw_integrity.get("algorithm") == "sha256"
            and isinstance(raw_integrity.get("digest"), str)
            and _HEX64_RE.fullmatch(raw_integrity["digest"]) is not None
            and raw_integrity["digest"] == compute_cassette_integrity_digest(cassette)
        )
        if not valid_integrity:
            findings.append(
                _make_finding(
                    rule_id="evalvcr/doctor-fingerprint-mismatch",
                    severity="error",
                    file=file,
                    path="integrity.digest",
                    message="Cassette integrity digest does not match canonical cassette content.",
                    remediation="Run 'evalvcr scrub <path> --write' to recompute fingerprints.",
                )
            )

    for idx, ix in enumerate(orig_interactions):
        seq_val = ix.get("seq")
        if seq_val != idx:
            findings.append(
                _make_finding(
                    rule_id="evalvcr/doctor-seq-non-monotonic",
                    severity="warning",
                    file=file,
                    interaction_seq=seq_val,
                    path=f"interactions[{idx}].seq",
                    message=f"Interaction at index {idx} has non-monotonic seq {seq_val} (expected {idx}).",
                    remediation="Re-save or re-scrub cassette to normalize sequence indices.",
                )
            )

    first_seen: dict[str, tuple[int, int]] = {}
    for idx, ix in enumerate(orig_interactions):
        fp = ix.get("fingerprint", "")
        seq_val = ix.get("seq")
        if fp in first_seen:
            prev_idx, prev_seq = first_seen[fp]
            findings.append(
                _make_finding(
                    rule_id="evalvcr/doctor-duplicate-fingerprint",
                    severity="info",
                    file=file,
                    interaction_seq=seq_val,
                    path=f"interactions[{idx}].fingerprint",
                    message=f"Duplicate request fingerprint matches earlier interaction at index {prev_idx} (seq {prev_seq}).",
                    remediation="Review for accidental retry loops or verify strict ordering.",
                )
            )
        else:
            first_seen[fp] = (idx, seq_val)

    for idx, ix in enumerate(orig_interactions):
        resp_obj = ix.get("response")
        sdk_obj = resp_obj.get("sdk") if isinstance(resp_obj, dict) else None
        chunks = sdk_obj.get("chunks") if isinstance(sdk_obj, dict) else None
        if not isinstance(chunks, list):
            continue
        has_opaque_binary = any(
            isinstance(chunk, dict)
            and (chunk.get("encoding") == "base64" or chunk.get("opaqueBinary") is True)
            for chunk in chunks
        )
        if has_opaque_binary:
            findings.append(
                _make_finding(
                    rule_id="evalvcr/doctor-opaque-binary-payload",
                    severity="info",
                    file=file,
                    interaction_seq=ix.get("seq"),
                    path=f"interactions[{idx}].response.sdk.chunks",
                    message=(
                        "Interaction contains an opaque binary/base64 payload that "
                        "pattern-based secret/PII scrubbing cannot deeply inspect."
                    ),
                    remediation=(
                        "Verify the binary payload contains no sensitive data, or disable "
                        'binary capture with wrap_http_call(..., allow_binary_capture=False) (default when profile="strict").'
                    ),
                )
            )

    max_bytes = opts["max_bytes"]
    max_interactions = opts["max_interactions"]
    if byte_size is not None and byte_size > max_bytes:
        findings.append(
            _make_finding(
                rule_id="evalvcr/doctor-oversized-cassette",
                severity="warning",
                file=file,
                message=f"Cassette file size ({byte_size} bytes) exceeds limit ({max_bytes} bytes).",
                remediation="Trim fixtures or split eval cases into focused cassettes.",
            )
        )
    if len(orig_interactions) > max_interactions:
        findings.append(
            _make_finding(
                rule_id="evalvcr/doctor-oversized-cassette",
                severity="warning",
                file=file,
                path="interactions",
                message=f"Cassette interaction count ({len(orig_interactions)}) exceeds limit ({max_interactions}).",
                remediation="Trim fixtures or split eval cases into focused cassettes.",
            )
        )

    max_age_days = opts["max_age_days"]
    if max_age_days is not None:
        updated_at = cassette.get("updatedAt")
        updated_ms: int | None = None
        if isinstance(updated_at, str) and is_exact_iso8601(updated_at):
            try:
                updated_ms = _parse_iso8601_ms(updated_at)
            except ValueError:
                updated_ms = None
        if updated_ms is None:
            findings.append(
                _make_finding(
                    rule_id="evalvcr/doctor-stale-cassette",
                    severity="warning",
                    file=file,
                    path="updatedAt",
                    message="Cassette updatedAt timestamp is not a valid ISO-8601 timestamp for --max-age-days check.",
                    remediation="Refresh cassette with '--mode record' against the current API contract.",
                )
            )
        else:
            age_ms = opts["now_ms"] - updated_ms
            if age_ms > max_age_days * _MS_PER_DAY:
                age_days = age_ms // _MS_PER_DAY
                msg = (
                    f"Cassette updatedAt is {age_days} day(s) old (exceeds --max-age-days {max_age_days})."
                    if age_days > max_age_days
                    else f"Cassette updatedAt is over {max_age_days} day(s) old (exceeds --max-age-days {max_age_days})."
                )
                findings.append(
                    _make_finding(
                        rule_id="evalvcr/doctor-stale-cassette",
                        severity="warning",
                        file=file,
                        path="updatedAt",
                        message=msg,
                        remediation="Refresh cassette with '--mode record' against the current API contract.",
                    )
                )

    volatile_findings: list[dict[str, Any]] = []
    ancestors: set[int] = set()
    for ix in scrub_interactions:
        if len(volatile_findings) >= _MAX_VOLATILE_FINDINGS_PER_CASSETTE:
            break
        req = ix.get("request", {})
        seq_val = ix.get("seq", 0)
        _walk_volatile_values(
            req.get("target", ""),
            "target",
            0,
            ancestors,
            file,
            seq_val,
            volatile_findings,
        )
        if "body" in req and req["body"] is not None:
            _walk_volatile_values(
                req["body"],
                "body",
                0,
                ancestors,
                file,
                seq_val,
                volatile_findings,
            )
        mcp_obj = req.get("mcp")
        if isinstance(mcp_obj, dict) and "params" in mcp_obj and mcp_obj["params"] is not None:
            _walk_volatile_values(
                mcp_obj["params"],
                "mcp.params",
                0,
                ancestors,
                file,
                seq_val,
                volatile_findings,
            )
    findings.extend(volatile_findings)

    return findings


def doctor_cassette(
    cassette_input: Any,
    file: str = "cassette.evalvcr.json",
    *,
    fail_on: str = "error",
    max_bytes: int | None = None,
    max_interactions: int | None = None,
    max_age_days: int | None = None,
    now: datetime | str | int | float | None = None,
    cwd: str | Path | None = None,
) -> dict[str, Any]:
    opts = _resolve_doctor_options(
        fail_on=fail_on,
        max_bytes=max_bytes,
        max_interactions=max_interactions,
        max_age_days=max_age_days,
        now=now,
        cwd=cwd,
    )
    display_file = scrub_text(file.replace("\\", "/"))

    if not isinstance(cassette_input, dict):
        return _summarize_findings(
            1,
            [
                _make_finding(
                    rule_id="evalvcr/doctor-schema-invalid",
                    severity="error",
                    file=display_file,
                    message="Root JSON value must be an object.",
                    remediation="Fix or re-record malformed cassette.",
                )
            ],
            opts["fail_on"],
        )

    validated = validate_cassette_v1(cassette_input)
    if not validated.valid or validated.data is None:
        return _summarize_findings(
            1,
            [
                _make_finding(
                    rule_id="evalvcr/doctor-schema-invalid",
                    severity="error",
                    file=display_file,
                    message=f"Invalid Cassette v1: {'; '.join(validated.errors)}",
                    remediation="Fix or re-record malformed cassette.",
                )
            ],
            opts["fail_on"],
        )

    try:
        byte_size: int | None = len(
            json.dumps(cassette_input, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        )
    except ValueError:
        byte_size = None
    findings = _inspect_cassette_object(
        cassette_input,
        validated.data,
        display_file,
        byte_size,
        opts,
    )
    return _summarize_findings(1, findings, opts["fail_on"])


def _doctor_file_internal(
    file_path: str | Path,
    opts: dict[str, Any],
) -> list[dict[str, Any]]:
    path = Path(file_path)
    display_file = _display_verify_path(path, opts["cwd"])

    try:
        raw_bytes = path.read_bytes()
        raw_text = raw_bytes.decode("utf-8")
        if raw_text.startswith("\ufeff"):
            raw_text = raw_text[1:]
    except (OSError, UnicodeDecodeError) as exc:
        return [
            _make_finding(
                rule_id="evalvcr/doctor-schema-invalid",
                severity="error",
                file=display_file,
                message=f"Failed to read file: {exc}",
                remediation="Fix or re-record malformed cassette.",
            )
        ]

    try:
        parsed = json.loads(raw_text, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        return [
            _make_finding(
                rule_id="evalvcr/doctor-schema-invalid",
                severity="error",
                file=display_file,
                message=f"Invalid JSON: {exc}",
                remediation="Fix or re-record malformed cassette.",
            )
        ]

    if not isinstance(parsed, dict):
        return [
            _make_finding(
                rule_id="evalvcr/doctor-schema-invalid",
                severity="error",
                file=display_file,
                message="Root JSON value must be an object.",
                remediation="Fix or re-record malformed cassette.",
            )
        ]

    validated = validate_cassette_v1(parsed)
    if not validated.valid or validated.data is None:
        return [
            _make_finding(
                rule_id="evalvcr/doctor-schema-invalid",
                severity="error",
                file=display_file,
                message=f"Invalid Cassette v1: {'; '.join(validated.errors)}",
                remediation="Fix or re-record malformed cassette.",
            )
        ]

    return _inspect_cassette_object(
        parsed,
        validated.data,
        display_file,
        len(raw_bytes),
        opts,
    )


def doctor_file(
    file_path: str | Path,
    *,
    fail_on: str = "error",
    max_bytes: int | None = None,
    max_interactions: int | None = None,
    max_age_days: int | None = None,
    now: datetime | str | int | float | None = None,
    cwd: str | Path | None = None,
) -> dict[str, Any]:
    opts = _resolve_doctor_options(
        fail_on=fail_on,
        max_bytes=max_bytes,
        max_interactions=max_interactions,
        max_age_days=max_age_days,
        now=now,
        cwd=cwd,
    )
    findings = _doctor_file_internal(file_path, opts)
    return _summarize_findings(1, findings, opts["fail_on"])


def doctor_cassettes(
    paths: Sequence[str | Path],
    *,
    fail_on: str = "error",
    max_bytes: int | None = None,
    max_interactions: int | None = None,
    max_age_days: int | None = None,
    now: datetime | str | int | float | None = None,
    cwd: str | Path | None = None,
    pre_discovered_targets: Sequence[Path] | None = None,
) -> dict[str, Any]:
    opts = _resolve_doctor_options(
        fail_on=fail_on,
        max_bytes=max_bytes,
        max_interactions=max_interactions,
        max_age_days=max_age_days,
        now=now,
        cwd=cwd,
    )
    targets = (
        list(pre_discovered_targets)
        if pre_discovered_targets is not None
        else discover_verify_targets(paths)
    )
    findings: list[dict[str, Any]] = []
    for target in targets:
        findings.extend(_doctor_file_internal(target, opts))
    return _summarize_findings(len(targets), findings, opts["fail_on"])


def format_doctor_pretty(summary: dict[str, Any]) -> str:
    lines: list[str] = []
    for finding in summary.get("findings", []):
        sev = str(finding.get("severity", "info")).upper().ljust(7)
        seq = finding.get("interactionSeq")
        seq_suffix = f"#{seq}" if seq is not None else ""
        path_val = finding.get("path")
        path_suffix = f" ({path_val})" if path_val else ""
        lines.append(
            f"{sev} [{finding.get('ruleId', '')}] {finding.get('file', '')}{seq_suffix}{path_suffix}: {finding.get('message', '')}"
        )
        lines.append(f"  Remediation: {finding.get('remediation', '')}")
        suggested = finding.get("suggestedNormalizer")
        if suggested:
            lines.append(f"  Suggested: {suggested}")
    counts = summary.get("counts", {})
    status_label = "PASS" if summary.get("ok") else "FAIL"
    lines.append(
        f"evalvcr doctor: {summary.get('checked', 0)} cassette(s) checked, "
        f"{counts.get('error', 0)} error(s), {counts.get('warning', 0)} warning(s), "
        f"{counts.get('info', 0)} info(s) [{status_label}]"
    )
    return "\n".join(lines) + "\n"


_DOCTOR_RULE_METADATA: dict[str, tuple[list[str], str, str]] = {
    "evalvcr/doctor-schema-invalid": (
        ["correctness", "schema"],
        "5.0",
        "Fix or re-record malformed cassette.",
    ),
    "evalvcr/doctor-unscrubbed-secret": (
        ["security", "secrets"],
        "8.5",
        "Run 'evalvcr scrub <path> --write' and keep scrubbing enabled.",
    ),
    "evalvcr/doctor-fingerprint-mismatch": (
        ["security", "integrity"],
        "6.5",
        "Run 'evalvcr scrub <path> --write' to recompute fingerprints.",
    ),
    "evalvcr/doctor-volatile-field": (
        ["reliability", "determinism"],
        "4.0",
        "Add opt-in requestNormalizers (volatileFieldsPreset, uuidNormalizer, iso8601Normalizer, or unixTimestampNormalizer).",
    ),
    "evalvcr/doctor-oversized-cassette": (
        ["maintainability", "performance"],
        "3.0",
        "Trim fixtures or split eval cases into focused cassettes.",
    ),
    "evalvcr/doctor-duplicate-fingerprint": (
        ["maintainability", "reliability"],
        "2.0",
        "Review for accidental retry loops or verify strict ordering.",
    ),
    "evalvcr/doctor-seq-non-monotonic": (
        ["correctness", "reliability"],
        "4.0",
        "Re-save or re-scrub cassette to normalize sequence indices.",
    ),
    "evalvcr/doctor-stale-cassette": (
        ["maintainability", "freshness"],
        "3.0",
        "Refresh cassette with '--mode record' against the current API contract.",
    ),
    "evalvcr/doctor-opaque-binary-payload": (
        ["security", "privacy"],
        "2.0",
        'Verify the binary payload contains no sensitive data, or disable binary capture with wrap_http_call(..., allow_binary_capture=False) (default when profile="strict").',
    ),
}


def doctor_summary_to_sarif(
    summary: dict[str, Any],
    version: str | None = None,
) -> dict[str, Any]:
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in summary.get("findings", []):
        if not isinstance(finding, dict):
            continue
        clean_rule_id = scrub_text(str(finding.get("ruleId", "evalvcr/doctor-unknown")))
        severity = str(finding.get("severity", "warning"))
        level = _map_sarif_level(severity)
        tags, sec_sev, help_text = _DOCTOR_RULE_METADATA.get(
            clean_rule_id,
            (["maintainability"], "4.0", scrub_text(str(finding.get("remediation", "")))),
        )
        if clean_rule_id not in rules_by_id:
            rules_by_id[clean_rule_id] = {
                "id": clean_rule_id,
                "name": clean_rule_id,
                "shortDescription": {"text": _stable_rule_text(clean_rule_id)},
                "help": {"text": help_text},
                "defaultConfiguration": {"level": level},
                "properties": {
                    "tags": tags,
                    "security-severity": sec_sev,
                },
            }

        uri = _sarif_artifact_uri(scrub_text(str(finding.get("file", ""))))
        clean_msg = scrub_text(str(finding.get("message", "")))
        clean_rem = scrub_text(str(finding.get("remediation", "")))
        full_text = f"{clean_msg} Remediation: {clean_rem}"
        path_val = finding.get("path")
        clean_path = scrub_text(str(path_val)) if isinstance(path_val, str) else ""
        line_hash = _primary_location_line_hash(
            clean_rule_id,
            uri,
            "doctor",
            clean_path,
            clean_msg,
        )

        props: dict[str, Any] = {}
        if finding.get("interactionSeq") is not None:
            props["interactionSeq"] = finding["interactionSeq"]
        if isinstance(path_val, str):
            props["path"] = clean_path
        suggested = finding.get("suggestedNormalizer")
        if isinstance(suggested, str):
            props["suggestedNormalizer"] = scrub_text(suggested)

        result_entry: dict[str, Any] = {
            "ruleId": clean_rule_id,
            "level": level,
            "message": {"text": full_text},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": {"startLine": 1},
                    }
                }
            ],
            "partialFingerprints": {"primaryLocationLineHash": line_hash},
        }
        if props:
            result_entry["properties"] = props
        results.append(result_entry)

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
