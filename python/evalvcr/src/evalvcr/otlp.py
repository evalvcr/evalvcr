# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/src/evalvcr/otlp.py
# language: Python >= 3.10 | zero external deps | Offline OTLP/JSON trace exporter

from __future__ import annotations

import hashlib
import json
import math
from datetime import datetime, timezone
from typing import Any

from evalvcr._version import __version__
from evalvcr.scrub import scrub_text, scrub_value

_SPAN_KIND_INTERNAL = 1
_SPAN_KIND_CLIENT = 3
_STATUS_CODE_OK = 1
_STATUS_CODE_ERROR = 2
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _make_trace_id(root_id: str) -> str:
    hex_str = _sha256_hex(f"evalvcr:trace:{root_id}")[:32]
    return f"{hex_str[:31]}1" if set(hex_str) == {"0"} else hex_str


def _make_span_id(root_id: str, span_key: str) -> str:
    hex_str = _sha256_hex(f"evalvcr:span:{root_id}:{span_key}")[:16]
    return f"{hex_str[:15]}1" if set(hex_str) == {"0"} else hex_str


def _parse_iso_ms(iso_val: Any) -> int | None:
    if not isinstance(iso_val, str) or not iso_val.strip():
        return None
    raw = iso_val.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    delta = dt.astimezone(timezone.utc) - _EPOCH
    return delta.days * 86_400_000 + delta.seconds * 1_000 + delta.microseconds // 1_000


def _duration_ms_to_ns(duration_ms: Any) -> int:
    if (
        isinstance(duration_ms, bool)
        or not isinstance(duration_ms, (int, float))
        or not math.isfinite(duration_ms)
        or duration_ms <= 0
    ):
        return 0
    return int(duration_ms * 1_000_000)


def _time_range_nanos(iso_val: Any, duration_ms: Any) -> tuple[str, str]:
    base_ms = _parse_iso_ms(iso_val)
    if base_ms is None:
        return "0", "0"
    start = base_ms * 1_000_000
    end = start + _duration_ms_to_ns(duration_ms)
    return str(start), str(end)


def _sort_attrs(attrs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(attrs, key=lambda item: item["key"])


def _str_attr(key: str, val: str) -> dict[str, Any]:
    return {"key": key, "value": {"stringValue": scrub_text(val)}}


def _int_attr(key: str, val: int | float) -> dict[str, Any]:
    return {"key": key, "value": {"intValue": str(int(val))}}


def _dbl_attr(key: str, val: int | float) -> dict[str, Any]:
    safe = float(val) if math.isfinite(val) else 0.0
    # Emit whole-number floats as int so json.dumps matches JS JSON.stringify ("0" vs "0.0")
    if safe.is_integer():
        return {"key": key, "value": {"doubleValue": int(safe)}}
    return {"key": key, "value": {"doubleValue": safe}}


def _bool_attr(key: str, val: bool) -> dict[str, Any]:
    return {"key": key, "value": {"boolValue": val}}


def _str_array_attr(key: str, vals: list[str]) -> dict[str, Any]:
    return {
        "key": key,
        "value": {
            "arrayValue": {
                "values": [{"stringValue": scrub_text(v)} for v in vals]
            }
        },
    }


def _attr_from_unknown(key: str, val: Any) -> dict[str, Any] | None:
    if isinstance(val, str):
        return _str_attr(key, val)
    if isinstance(val, bool):
        return _bool_attr(key, val)
    if isinstance(val, (int, float)) and math.isfinite(val):
        if isinstance(val, int) or val.is_integer():
            return _int_attr(key, int(val))
        return _dbl_attr(key, val)
    if isinstance(val, list) and all(isinstance(v, str) for v in val):
        return _str_array_attr(key, val)
    return None


def _build_resource_attrs(service_name: str, language: str, version: str) -> list[dict[str, Any]]:
    return _sort_attrs([
        _str_attr("service.name", service_name),
        _str_attr("telemetry.sdk.language", language),
        _str_attr("telemetry.sdk.name", "evalvcr"),
        _str_attr("telemetry.sdk.version", version),
    ])


def _extract_request_model(interaction: dict[str, Any]) -> str | None:
    req = interaction.get("request") or {}
    sdk = req.get("sdk") or {}
    if isinstance(sdk.get("model"), str):
        return sdk["model"]
    body = req.get("body")
    if isinstance(body, dict) and isinstance(body.get("model"), str):
        return body["model"]
    return None


def _extract_tool_name(interaction: dict[str, Any]) -> str | None:
    req = interaction.get("request") or {}
    mcp = req.get("mcp") or {}
    params = mcp.get("params")
    if isinstance(params, dict) and isinstance(params.get("name"), str):
        return params["name"]
    return None


def _interaction_span_name(interaction: dict[str, Any]) -> str:
    kind = interaction.get("kind", "")
    req = interaction.get("request") or {}
    if kind in ("mcp.stdio", "mcp.http"):
        method = (req.get("mcp") or {}).get("method") or kind
        tool = _extract_tool_name(interaction)
        return scrub_text(f"mcp {method} {tool}" if tool else f"mcp {method}")
    if kind == "http.fetch":
        method = req.get("method") or "GET"
        return scrub_text(f"HTTP {method} {req.get('target', '')}")
    model = _extract_request_model(interaction)
    return scrub_text(f"{kind} {model}" if model else kind)


def _json_compact(val: Any) -> str:
    return json.dumps(val, separators=(",", ":"), ensure_ascii=False)


def _interaction_to_span(
    root_id: str,
    trace_id: str,
    parent_span_id: str,
    interaction: dict[str, Any],
    include_content: bool,
) -> dict[str, Any]:
    seq = interaction.get("seq", 0)
    kind = interaction.get("kind", "")
    req = interaction.get("request") or {}
    resp = interaction.get("response") or {}
    usage = interaction.get("usage") or {}

    span_id = _make_span_id(root_id, f"interaction:{seq}")
    start_ns, end_ns = _time_range_nanos(
        interaction.get("timestamp"), interaction.get("durationMs")
    )

    attrs: list[dict[str, Any]] = [
        _int_attr("evalvcr.interaction.seq", seq),
        _str_attr("evalvcr.interaction.fingerprint", str(interaction.get("fingerprint", ""))),
    ]

    if kind in ("llm.chat", "llm.responses", "agent.turn"):
        attrs.append(
            _str_attr("gen_ai.operation.name", "invoke_agent" if kind == "agent.turn" else "chat")
        )
        attrs.append(_str_attr("gen_ai.provider.name", str(interaction.get("provider", ""))))
        model = _extract_request_model(interaction)
        if model:
            attrs.append(_str_attr("gen_ai.request.model", model))
        finish_reason = (resp.get("sdk") or {}).get("finishReason")
        if finish_reason:
            attrs.append(_str_array_attr("gen_ai.response.finish_reasons", [str(finish_reason)]))
        if usage.get("inputTokens") is not None:
            attrs.append(_int_attr("gen_ai.usage.input_tokens", usage["inputTokens"]))
        if usage.get("outputTokens") is not None:
            attrs.append(_int_attr("gen_ai.usage.output_tokens", usage["outputTokens"]))
        if usage.get("costUsd") is not None:
            attrs.append(_dbl_attr("evalvcr.usage.cost_usd", usage["costUsd"]))
    elif kind in ("mcp.stdio", "mcp.http"):
        attrs.append(_str_attr("rpc.system", "jsonrpc"))
        mcp_req = req.get("mcp") or {}
        if mcp_req.get("method"):
            attrs.append(_str_attr("rpc.method", str(mcp_req["method"])))
        if mcp_req.get("transport"):
            attrs.append(_str_attr("mcp.transport", str(mcp_req["transport"])))
        if mcp_req.get("method") == "tools/call":
            attrs.append(_str_attr("gen_ai.operation.name", "execute_tool"))
            tool_name = _extract_tool_name(interaction)
            if tool_name:
                attrs.append(_str_attr("gen_ai.tool.name", tool_name))
    elif kind == "http.fetch":
        if req.get("method"):
            attrs.append(_str_attr("http.request.method", str(req["method"])))
        attrs.append(_str_attr("url.full", str(req.get("target", ""))))
        if resp.get("status") is not None:
            attrs.append(_int_attr("http.response.status_code", resp["status"]))

    if include_content:
        if req.get("body") is not None:
            attrs.append(_str_attr("evalvcr.request.body", _json_compact(scrub_value(req["body"]))))
        if resp.get("body") is not None:
            attrs.append(_str_attr("evalvcr.response.body", _json_compact(scrub_value(resp["body"]))))
        elif isinstance((resp.get("sdk") or {}).get("text"), str):
            attrs.append(_str_attr("evalvcr.response.text", resp["sdk"]["text"]))

    status_code = _STATUS_CODE_OK
    status_message: str | None = None
    if resp.get("error"):
        status_code = _STATUS_CODE_ERROR
        status_message = scrub_text(str((resp["error"] or {}).get("message", "")))
    elif (resp.get("mcp") or {}).get("error"):
        status_code = _STATUS_CODE_ERROR
        status_message = scrub_text(str((resp["mcp"]["error"] or {}).get("message", "")))
    elif resp.get("status") is not None and int(resp["status"]) >= 400:
        status_code = _STATUS_CODE_ERROR
        status_message = f"HTTP {resp['status']}"

    status: dict[str, Any] = {"code": status_code}
    if status_message is not None:
        status["message"] = status_message

    return {
        "traceId": trace_id,
        "spanId": span_id,
        "parentSpanId": parent_span_id,
        "name": _interaction_span_name(interaction),
        "kind": _SPAN_KIND_CLIENT,
        "startTimeUnixNano": start_ns,
        "endTimeUnixNano": end_ns,
        "attributes": _sort_attrs(attrs),
        "events": [],
        "status": status,
    }


def cassette_to_otlp(
    cassette: dict[str, Any],
    *,
    service_name: str = "evalvcr",
    version: str | None = None,
    include_content: bool = False,
) -> dict[str, Any]:
    runtime = cassette.get("runtime") or {}
    resolved_version = version or runtime.get("sdkVersion") or __version__
    language = runtime.get("language") or "python"

    root_id = cassette.get("id") or cassette.get("name") or "cassette"
    trace_id = _make_trace_id(root_id)
    root_span_id = _make_span_id(root_id, "cassette")

    interactions = cassette.get("interactions") or []
    total_duration_ms = sum(
        item.get("durationMs", 0)
        for item in interactions
        if isinstance(item.get("durationMs"), (int, float))
        and not isinstance(item.get("durationMs"), bool)
        and item.get("durationMs", 0) > 0
    )
    start_ns, end_ns = _time_range_nanos(cassette.get("createdAt"), total_duration_ms)

    root_span = {
        "traceId": trace_id,
        "spanId": root_span_id,
        "name": scrub_text(str(cassette.get("name") or "cassette")),
        "kind": _SPAN_KIND_INTERNAL,
        "startTimeUnixNano": start_ns,
        "endTimeUnixNano": end_ns,
        "attributes": _sort_attrs([
            _str_attr("evalvcr.cassette.id", str(cassette.get("id", ""))),
            _str_attr("evalvcr.cassette.name", str(cassette.get("name", ""))),
            _int_attr("evalvcr.cassette.interactions", len(interactions)),
        ]),
        "events": [],
        "status": {"code": _STATUS_CODE_OK},
    }

    spans = [root_span] + [
        _interaction_to_span(root_id, trace_id, root_span_id, item, include_content)
        for item in interactions
    ]

    return {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": _build_resource_attrs(service_name, language, resolved_version)
                },
                "scopeSpans": [
                    {
                        "scope": {
                            "name": "evalvcr",
                            "version": resolved_version,
                        },
                        "spans": spans,
                    }
                ],
            }
        ]
    }


def _finding_to_event(time_unix_nano: str, finding: dict[str, Any]) -> dict[str, Any]:
    attrs: list[dict[str, Any]] = [
        _str_attr("evalvcr.finding.rule_id", str(finding.get("ruleId", ""))),
        _str_attr("evalvcr.finding.severity", str(finding.get("severity", ""))),
        _str_attr("evalvcr.finding.message", str(finding.get("message", ""))),
        _str_attr("evalvcr.finding.remediation", str(finding.get("remediation", ""))),
    ]
    if finding.get("evidence"):
        attrs.append(_str_attr("evalvcr.finding.evidence", str(finding["evidence"])))
    return {
        "timeUnixNano": time_unix_nano,
        "name": "evalvcr.finding",
        "attributes": _sort_attrs(attrs),
    }


def _trace_span_kind(kind: str) -> int:
    if kind in ("llm", "mcp", "tool"):
        return _SPAN_KIND_CLIENT
    return _SPAN_KIND_INTERNAL


def _build_trial_events(trial: dict[str, Any], time_unix_nano: str) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for scorer in trial.get("scores") or []:
        events.append({
            "timeUnixNano": time_unix_nano,
            "name": "evalvcr.scorer",
            "attributes": _sort_attrs([
                _str_attr("evalvcr.scorer.name", str(scorer.get("name", ""))),
                _bool_attr("evalvcr.scorer.passed", bool(scorer.get("passed", True))),
                _dbl_attr("evalvcr.scorer.score", scorer.get("score", 0)),
            ]),
        })
        for finding in scorer.get("findings") or []:
            events.append(_finding_to_event(time_unix_nano, finding))
    return events


def report_to_otlp(
    report: dict[str, Any],
    *,
    service_name: str = "evalvcr",
    version: str | None = None,
    include_content: bool = False,
) -> dict[str, Any]:
    runtime = report.get("runtime") or {}
    resolved_version = version or runtime.get("version") or __version__
    language = runtime.get("language") or "python"

    root_id = report.get("runId") or "report"
    trace_id = _make_trace_id(root_id)
    run_span_id = _make_span_id(root_id, "run")
    run_start_ns, run_end_ns = _time_range_nanos(report.get("createdAt"), report.get("durationMs"))
    run_base_ms = _parse_iso_ms(report.get("createdAt"))

    summary = report.get("summary") or {}
    run_events = [_finding_to_event(run_start_ns, f) for f in (report.get("findings") or [])]

    spans: list[dict[str, Any]] = [
        {
            "traceId": trace_id,
            "spanId": run_span_id,
            "name": f"evalvcr.run {report.get('mode', '')}",
            "kind": _SPAN_KIND_INTERNAL,
            "startTimeUnixNano": run_start_ns,
            "endTimeUnixNano": run_end_ns,
            "attributes": _sort_attrs([
                _str_attr("evalvcr.mode", str(report.get("mode", ""))),
                _str_attr("evalvcr.run_id", str(report.get("runId", ""))),
                _str_attr("evalvcr.status", str(report.get("status", ""))),
                _dbl_attr("evalvcr.threshold", report.get("threshold", 0)),
                _int_attr("evalvcr.summary.cases_total", summary.get("casesTotal", 0)),
                _int_attr("evalvcr.summary.cases_passed", summary.get("casesPassed", 0)),
                _int_attr("evalvcr.summary.cases_failed", summary.get("casesFailed", 0)),
                _int_attr("evalvcr.summary.total_tokens", summary.get("totalTokens", 0)),
                _dbl_attr("evalvcr.usage.cost_usd", summary.get("totalCostUsd", 0)),
            ]),
            "events": run_events,
            "status": {
                "code": _STATUS_CODE_OK if report.get("status") == "passed" else _STATUS_CODE_ERROR
            },
        }
    ]

    for suite in report.get("suites") or []:
        suite_id = str(suite.get("id", ""))
        suite_span_id = _make_span_id(root_id, f"suite:{suite_id}")
        s_start, s_end = _time_range_nanos(report.get("createdAt"), suite.get("durationMs"))
        spans.append({
            "traceId": trace_id,
            "spanId": suite_span_id,
            "parentSpanId": run_span_id,
            "name": scrub_text(str(suite.get("name", ""))),
            "kind": _SPAN_KIND_INTERNAL,
            "startTimeUnixNano": s_start,
            "endTimeUnixNano": s_end,
            "attributes": _sort_attrs([
                _dbl_attr("evalvcr.average_score", suite.get("averageScore", 0)),
                _bool_attr("evalvcr.passed", bool(suite.get("passed", False))),
                _str_attr("evalvcr.suite.file", str(suite.get("file", ""))),
                _str_attr("evalvcr.suite.id", suite_id),
            ]),
            "events": [],
            "status": {"code": _STATUS_CODE_OK if suite.get("passed") else _STATUS_CODE_ERROR},
        })

        for case in suite.get("cases") or []:
            case_id = str(case.get("id", ""))
            case_span_id = _make_span_id(root_id, f"case:{suite_id}:{case_id}")
            c_start, c_end = _time_range_nanos(report.get("createdAt"), case.get("durationMs"))
            case_attrs = [
                _dbl_attr("evalvcr.average_score", case.get("averageScore", 0)),
                _str_attr("evalvcr.case.id", case_id),
                _bool_attr("evalvcr.passed", bool(case.get("passed", False))),
            ]
            if case.get("cassettePath"):
                case_attrs.append(_str_attr("evalvcr.cassette_path", str(case["cassettePath"])))
            if include_content and case.get("input") is not None:
                case_attrs.append(_str_attr("evalvcr.case.input", _json_compact(scrub_value(case["input"]))))

            spans.append({
                "traceId": trace_id,
                "spanId": case_span_id,
                "parentSpanId": suite_span_id,
                "name": scrub_text(str(case.get("name", ""))),
                "kind": _SPAN_KIND_INTERNAL,
                "startTimeUnixNano": c_start,
                "endTimeUnixNano": c_end,
                "attributes": _sort_attrs(case_attrs),
                "events": [],
                "status": {"code": _STATUS_CODE_OK if case.get("passed") else _STATUS_CODE_ERROR},
            })

            for trial in case.get("trials") or []:
                t_idx = trial.get("trialIndex", 0)
                trial_key = f"trial:{suite_id}:{case_id}:{t_idx}"
                trial_span_id = _make_span_id(root_id, trial_key)
                t_start, t_end = _time_range_nanos(report.get("createdAt"), trial.get("durationMs"))
                trial_attrs = [
                    _str_attr("evalvcr.mode", str(report.get("mode", ""))),
                    _bool_attr("evalvcr.passed", bool(trial.get("passed", False))),
                    _dbl_attr("evalvcr.score", trial.get("score", 0)),
                    _int_attr("evalvcr.trial.index", t_idx),
                ]
                t_usage = trial.get("usage")
                if isinstance(t_usage, dict):
                    trial_attrs.append(_int_attr("gen_ai.usage.input_tokens", t_usage.get("inputTokens", 0)))
                    trial_attrs.append(_int_attr("gen_ai.usage.output_tokens", t_usage.get("outputTokens", 0)))
                    trial_attrs.append(_dbl_attr("evalvcr.usage.cost_usd", t_usage.get("costUsd", 0)))
                drift = trial.get("drift")
                if isinstance(drift, dict):
                    if drift.get("cassette"):
                        trial_attrs.append(_str_attr("evalvcr.drift.cassette", str(drift["cassette"])))
                    if drift.get("seq") is not None:
                        trial_attrs.append(_int_attr("evalvcr.drift.seq", drift["seq"]))
                    if drift.get("firstDiffPath"):
                        trial_attrs.append(_str_attr("evalvcr.drift.first_diff_path", str(drift["firstDiffPath"])))
                if include_content and trial.get("output") is not None:
                    trial_attrs.append(_str_attr("evalvcr.trial.output", _json_compact(scrub_value(trial["output"]))))

                t_status: dict[str, Any]
                if trial.get("error"):
                    t_status = {
                        "code": _STATUS_CODE_ERROR,
                        "message": scrub_text(str(trial["error"])),
                    }
                else:
                    t_status = {
                        "code": _STATUS_CODE_OK if trial.get("passed") else _STATUS_CODE_ERROR
                    }

                spans.append({
                    "traceId": trace_id,
                    "spanId": trial_span_id,
                    "parentSpanId": case_span_id,
                    "name": scrub_text(f"{case.get('name', '')} [trial {t_idx}]"),
                    "kind": _SPAN_KIND_INTERNAL,
                    "startTimeUnixNano": t_start,
                    "endTimeUnixNano": t_end,
                    "attributes": _sort_attrs(trial_attrs),
                    "events": _build_trial_events(trial, t_start),
                    "status": t_status,
                })

                for t_span in trial.get("traces") or []:
                    child_span_id = _make_span_id(root_id, f"{trial_key}:trace:{t_span.get('spanId', '')}")
                    p_ref = t_span.get("parentSpanId")
                    parent_span_id = (
                        _make_span_id(root_id, f"{trial_key}:trace:{p_ref}")
                        if p_ref
                        else trial_span_id
                    )
                    if run_base_ms is not None:
                        c_start_ns_int = run_base_ms * 1_000_000 + _duration_ms_to_ns(t_span.get("startMs"))
                        c_end_ns_int = c_start_ns_int + _duration_ms_to_ns(t_span.get("durationMs"))
                        c_start_ns_str = str(c_start_ns_int)
                        c_end_ns_str = str(c_end_ns_int)
                    else:
                        c_start_ns_str = "0"
                        c_end_ns_str = "0"

                    child_attrs = [_str_attr("evalvcr.trace.kind", str(t_span.get("kind", "")))]
                    scrubbed_attrs = scrub_value(t_span.get("attributes") or {})
                    if isinstance(scrubbed_attrs, dict):
                        for k, v in scrubbed_attrs.items():
                            converted = _attr_from_unknown(str(k), v)
                            if converted is not None:
                                child_attrs.append(converted)

                    spans.append({
                        "traceId": trace_id,
                        "spanId": child_span_id,
                        "parentSpanId": parent_span_id,
                        "name": scrub_text(str(t_span.get("name", ""))),
                        "kind": _trace_span_kind(str(t_span.get("kind", ""))),
                        "startTimeUnixNano": c_start_ns_str,
                        "endTimeUnixNano": c_end_ns_str,
                        "attributes": _sort_attrs(child_attrs),
                        "events": [],
                        "status": {
                            "code": _STATUS_CODE_OK if t_span.get("status") == "ok" else _STATUS_CODE_ERROR
                        },
                    })

    return {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": _build_resource_attrs(service_name, language, resolved_version)
                },
                "scopeSpans": [
                    {
                        "scope": {
                            "name": "evalvcr",
                            "version": resolved_version,
                        },
                        "spans": spans,
                    }
                ],
            }
        ]
    }
