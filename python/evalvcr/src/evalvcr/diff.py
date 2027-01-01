# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/src/evalvcr/diff.py
# language: Python >= 3.10 | zero external deps | deterministic Cassette v1 and Report v1 diff & formatters

from __future__ import annotations

from decimal import Decimal, ROUND_HALF_UP
import json
import math
from typing import Any

from evalvcr.cassette import (
    build_fingerprint_envelope,
    canonical_json,
    diff_values,
    normalize_semantic_header_allowlist,
)
from evalvcr.scrub import scrub_text, scrub_value


def _strip_volatile_chunk_fields(chunks: list[Any]) -> list[Any]:
    out: list[Any] = []
    for item in chunks:
        if isinstance(item, dict) and "deltaMs" in item:
            out.append({k: v for k, v in item.items() if k != "deltaMs"})
        else:
            out.append(item)
    return out


def _build_comparable_response(response: dict[str, Any]) -> dict[str, Any]:
    scrubbed = scrub_value(response)
    if not isinstance(scrubbed, dict):
        return {}
    out = dict(scrubbed)
    if isinstance(out.get("chunks"), list):
        out["chunks"] = _strip_volatile_chunk_fields(out["chunks"])
    sdk_obj = out.get("sdk")
    if isinstance(sdk_obj, dict) and isinstance(sdk_obj.get("chunks"), list):
        out["sdk"] = {**sdk_obj, "chunks": _strip_volatile_chunk_fields(sdk_obj["chunks"])}
    mcp_obj = out.get("mcp")
    if isinstance(mcp_obj, dict):
        out["mcp"] = {k: v for k, v in mcp_obj.items() if k != "id"}
    return out


def _tool_schemas(interaction: dict[str, Any]) -> dict[str, str] | None:
    if interaction["kind"] not in ("mcp.http", "mcp.stdio"):
        return None
    request = interaction["request"].get("mcp")
    response = interaction["response"].get("mcp")
    if not isinstance(request, dict) or request.get("method") != "tools/list" or not isinstance(response, dict):
        return None
    result = scrub_value(response.get("result"))
    if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
        return None
    schemas = {}
    for tool in result["tools"]:
        if not isinstance(tool, dict) or not isinstance(tool.get("name"), str) or tool["name"] in schemas:
            return None
        schemas[tool["name"]] = canonical_json(tool.get("inputSchema"))
    return schemas


def _display_tool_name(name: str) -> str:
    text = json.dumps(name, ensure_ascii=False)[1:-1]
    return "".join(
        f"\\u{ord(char):04x}" if 0x7F <= ord(char) <= 0x9F or char in "\u2028\u2029" else char
        for char in text
    )


def _summarize_tools(before: dict[str, Any], after: dict[str, Any]) -> str | None:
    left, right = _tool_schemas(before), _tool_schemas(after)
    if left is None or right is None:
        return None
    groups = [
        ("added", right.keys() - left.keys()),
        ("removed", left.keys() - right.keys()),
        ("inputSchema changed", {name for name in left.keys() & right.keys() if left[name] != right[name]}),
    ]
    changes = []
    for label, names in groups:
        if names:
            ordered = sorted(names, key=lambda name: name.encode("utf-16-be"))
            changes.append(label + ": " + ", ".join(map(_display_tool_name, ordered)))
    return "Tools " + "; ".join(changes) if changes else None


def _extract_cassette_allowlist(cassette: dict[str, Any]) -> list[str]:
    raw_matching = cassette.get("matching")
    raw_allowlist = (
        raw_matching.get("semanticHeaderAllowlist")
        if isinstance(raw_matching, dict)
        else None
    )
    return normalize_semantic_header_allowlist(raw_allowlist)


def _compare_pair(
    seq: int,
    expected: dict[str, Any],
    actual: dict[str, Any],
    *,
    ignore_response: bool,
    expected_allowlist: list[str] | None = None,
    actual_allowlist: list[str] | None = None,
) -> dict[str, Any]:
    expected_env = build_fingerprint_envelope(
        expected["kind"],
        expected["provider"],
        expected["request"],
        expected_allowlist,
    )
    actual_env = build_fingerprint_envelope(
        actual["kind"],
        actual["provider"],
        actual["request"],
        actual_allowlist,
    )
    env_diffs = diff_values(expected_env, actual_env)
    response_diffs = (
        []
        if ignore_response
        else diff_values(
            _build_comparable_response(expected["response"]),
            _build_comparable_response(actual["response"]),
            "response",
        )
    )

    fp_mismatch = expected["fingerprint"] != actual["fingerprint"]
    combined_diffs = [*env_diffs, *response_diffs]

    if fp_mismatch and not env_diffs:
        combined_diffs.insert(
            0,
            {
                "path": "fingerprint",
                "expected": expected["fingerprint"],
                "actual": actual["fingerprint"],
            },
        )

    tool_summary = _summarize_tools(expected, actual) if response_diffs else None
    status = "drifted" if (fp_mismatch or combined_diffs) else "match"
    return {
        "seq": seq,
        "status": status,
        "expectedFingerprint": expected["fingerprint"],
        "actualFingerprint": actual["fingerprint"],
        "expectedKind": expected["kind"],
        "actualKind": actual["kind"],
        "expectedTarget": expected_env["target"],
        "actualTarget": actual_env["target"],
        "diffs": combined_diffs,
        **({"toolSummary": tool_summary} if tool_summary else {}),
    }


def diff_cassettes(
    baseline: dict[str, Any],
    actual: dict[str, Any],
    *,
    ignore_response: bool = False,
) -> dict[str, Any]:
    baseline_allowlist = _extract_cassette_allowlist(baseline)
    actual_allowlist = _extract_cassette_allowlist(actual)
    base_interactions: list[dict[str, Any]] = list(baseline.get("interactions", []))
    act_interactions: list[dict[str, Any]] = list(actual.get("interactions", []))
    max_len = max(len(base_interactions), len(act_interactions))

    entries: list[dict[str, Any]] = []
    matched_count = 0
    drifted_count = 0
    missing_count = 0
    extra_count = 0
    total_diffs = 0

    for idx in range(max_len):
        exp = base_interactions[idx] if idx < len(base_interactions) else None
        act = act_interactions[idx] if idx < len(act_interactions) else None

        if exp is not None and act is None:
            missing_count += 1
            expected_env = build_fingerprint_envelope(
                exp["kind"], exp["provider"], exp["request"], baseline_allowlist
            )
            entry: dict[str, Any] = {
                "seq": idx,
                "status": "missing",
                "expectedFingerprint": exp["fingerprint"],
                "expectedKind": exp["kind"],
                "expectedTarget": expected_env["target"],
                "diffs": [
                    {
                        "path": f"interactions[{idx}]",
                        "expected": expected_env,
                        "actual": None,
                    }
                ],
            }
            total_diffs += len(entry["diffs"])
            entries.append(entry)
            continue

        if exp is None and act is not None:
            extra_count += 1
            actual_env = build_fingerprint_envelope(
                act["kind"], act["provider"], act["request"], actual_allowlist
            )
            entry = {
                "seq": idx,
                "status": "extra",
                "actualFingerprint": act["fingerprint"],
                "actualKind": act["kind"],
                "actualTarget": actual_env["target"],
                "diffs": [
                    {
                        "path": f"interactions[{idx}]",
                        "expected": None,
                        "actual": actual_env,
                    }
                ],
            }
            total_diffs += len(entry["diffs"])
            entries.append(entry)
            continue

        if exp is not None and act is not None:
            entry = _compare_pair(
                idx,
                exp,
                act,
                ignore_response=ignore_response,
                expected_allowlist=baseline_allowlist,
                actual_allowlist=actual_allowlist,
            )
            if entry["status"] == "match":
                matched_count += 1
            else:
                drifted_count += 1
            total_diffs += len(entry["diffs"])
            entries.append(entry)

    base_runtime = baseline.get("runtime", {})
    act_runtime = actual.get("runtime", {})

    return {
        "schemaVersion": "evalvcr.diff.v1",
        "hasDrift": drifted_count > 0 or missing_count > 0 or extra_count > 0,
        "ignoreResponse": bool(ignore_response),
        "baseline": {
            "name": scrub_text(str(baseline["name"])),
            "language": base_runtime.get("language", ""),
            "sdkVersion": base_runtime.get("sdkVersion", ""),
            "interactions": len(base_interactions),
        },
        "actual": {
            "name": scrub_text(str(actual["name"])),
            "language": act_runtime.get("language", ""),
            "sdkVersion": act_runtime.get("sdkVersion", ""),
            "interactions": len(act_interactions),
        },
        "summary": {
            "baselineInteractions": len(base_interactions),
            "actualInteractions": len(act_interactions),
            "matchedCount": matched_count,
            "driftedCount": drifted_count,
            "missingCount": missing_count,
            "extraCount": extra_count,
            "totalDiffs": total_diffs,
        },
        "entries": entries,
    }


def _summarize_value(value: Any, max_len: int = 140) -> str:
    raw = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if len(raw) <= max_len:
        return raw
    return f"{raw[: max_len - 3]}..."


def _escape_markdown_cell(text: str) -> str:
    escaped = (
        text.replace("\r\n", " ")
        .replace("\n", " ")
        .replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("`", "'")
    )
    return f"`{escaped}`"


def _changed_entries(report: dict[str, Any]) -> list[dict[str, Any]]:
    return [entry for entry in report["entries"] if entry["status"] != "match"]


def format_cassette_diff_pretty(report: dict[str, Any], *, compact: bool = False) -> str:
    verdict = "DRIFT DETECTED" if report["hasDrift"] else "CLEAN"
    summary = report["summary"]
    base_meta = report["baseline"]
    act_meta = report["actual"]
    lines = [
        f"evalvcr diff: {verdict}",
        f"Baseline: {base_meta['name']} ({base_meta['language']} {base_meta['sdkVersion']}, {base_meta['interactions']} interactions)",
        f"Actual:   {act_meta['name']} ({act_meta['language']} {act_meta['sdkVersion']}, {act_meta['interactions']} interactions)",
        f"Summary:  matched={summary['matchedCount']} | drifted={summary['driftedCount']} | missing={summary['missingCount']} | extra={summary['extraCount']} | diffs={summary['totalDiffs']}",
    ]

    if report.get("ignoreResponse"):
        lines.append("Scope:    request envelopes & fingerprints only (--ignore-response)")

    entries = _changed_entries(report) if compact else report["entries"]
    if compact and not entries:
        lines.append("  No drifted, missing, or extra interactions.")

    for entry in entries:
        if entry["status"] == "match":
            lines.append(
                f"  [MATCH]   #{entry['seq']} [{entry.get('expectedKind')}] {entry.get('expectedTarget')}"
            )
            continue
        kind = entry.get("actualKind") or entry.get("expectedKind") or "unknown"
        target = entry.get("actualTarget", entry.get("expectedTarget", ""))
        header = f"  #{entry['seq']} [{entry['status'].upper()}] {kind} -> {target}"
        if compact:
            diffs = entry["diffs"]
            paths = ", ".join(diff["path"] for diff in diffs[:5])
            if paths:
                more = f", +{len(diffs) - 5} more" if len(diffs) > 5 else ""
                header += f" ({paths}{more})"
        lines.append(header)
        if entry.get("toolSummary"):
            lines.append("    " + entry["toolSummary"])
        if compact:
            continue
        exp_fp = entry.get("expectedFingerprint")
        act_fp = entry.get("actualFingerprint")
        if exp_fp and act_fp and exp_fp != act_fp:
            lines.append(f"    fp: {exp_fp[:12]} -> {act_fp[:12]}")
        for diff in entry["diffs"]:
            lines.append(f"    path: {diff['path']}")
            lines.append(f"      - expected: {_summarize_value(diff['expected'])}")
            lines.append(f"      + actual:   {_summarize_value(diff['actual'])}")

    return "\n".join(lines) + "\n"


def format_cassette_diff_markdown(report: dict[str, Any], *, compact: bool = False) -> str:
    badge = "DRIFT DETECTED" if report["hasDrift"] else "CLEAN"
    summary = report["summary"]
    base_meta = report["baseline"]
    act_meta = report["actual"]
    lines = [
        f"## evalvcr Cassette Diff: {badge}",
        "",
        f"- **Baseline:** `{base_meta['name']}` ({base_meta['language']} {base_meta['sdkVersion']}, {base_meta['interactions']} interactions)",
        f"- **Actual:** `{act_meta['name']}` ({act_meta['language']} {act_meta['sdkVersion']}, {act_meta['interactions']} interactions)",
        f"- **Summary:** {summary['matchedCount']} matched · {summary['driftedCount']} drifted · {summary['missingCount']} missing · {summary['extraCount']} extra ({summary['totalDiffs']} field diff(s))",
    ]

    if report.get("ignoreResponse"):
        lines.append("- **Mode:** Request envelopes & fingerprints only (`--ignore-response`)")

    changed_entries = _changed_entries(report)
    if not changed_entries:
        lines.extend(["", "All recorded interactions match with zero drift."])
        return "\n".join(lines) + "\n"

    lines.append("")
    if compact:
        lines.append("| Seq | Status | Kind | Target | Diffs |")
        lines.append("| ---: | :--- | :--- | :--- | :--- |")
    else:
        lines.append("| Seq | Status | Kind | Target | Field | Expected | Actual |")
        lines.append("| ---: | :--- | :--- | :--- | :--- | :--- | :--- |")

    for entry in changed_entries:
        kind = entry.get("actualKind") or entry.get("expectedKind") or "unknown"
        target = entry.get("actualTarget", entry.get("expectedTarget", ""))
        row = (
            f"| {entry['seq']} | {entry['status'].upper()} | "
            f"{_escape_markdown_cell(kind)} | {_escape_markdown_cell(target)} |"
        )
        if compact:
            detail = entry.get("toolSummary")
            if detail is None:
                diffs = entry["diffs"]
                paths = ", ".join(diff["path"] for diff in diffs[:4])
                detail = f"{len(diffs)} diff(s): {paths}"
            lines.append(f"{row} {_escape_markdown_cell(detail)} |")
            continue
        if entry.get("toolSummary"):
            lines.append(f"{row} {_escape_markdown_cell(entry['toolSummary'])} | | |")
        for diff in entry["diffs"]:
            lines.append(
                f"{row} {_escape_markdown_cell(diff['path'])} | "
                f"{_escape_markdown_cell(_summarize_value(diff['expected'], 96))} | "
                f"{_escape_markdown_cell(_summarize_value(diff['actual'], 96))} |"
            )

    return "\n".join(lines) + "\n"


def _json_key_order(key: str) -> int:
    # JSON.stringify visits array indices first, then other keys in insertion order.
    if len(key) <= 10 and key.isascii() and key.isdecimal() and str(int(key)) == key:
        return min(int(key), 2**32 - 1)
    return 2**32 - 1


def _compact_json(value: Any, indent: str = "") -> str:
    """Match JSON.stringify's indentation, property order and number spelling."""
    child_indent = indent + "  "
    if isinstance(value, dict) and value:
        opening, closing = "{", "}"
        items = (
            f"{canonical_json(str(key))}: {_compact_json(value[key], child_indent)}"
            for key in sorted(value, key=lambda k: _json_key_order(str(k)))
        )
    elif isinstance(value, (list, tuple)) and value:
        opening, closing = "[", "]"
        items = (_compact_json(item, child_indent) for item in value)
    elif isinstance(value, int) and abs(value) >= 2**53:
        # JSON.parse rounds integers outside the safe range to binary64.
        try:
            return canonical_json(float(value))
        except OverflowError:
            raise ValueError("Compact JSON requires finite numbers") from None
    elif isinstance(value, float) and math.isfinite(value):
        return canonical_json(value)
    else:
        return json.dumps(value, ensure_ascii=False, allow_nan=False)
    body = (",\n" + child_indent).join(items)
    return f"{opening}\n{child_indent}{body}\n{indent}{closing}"


def format_cassette_diff(
    report: dict[str, Any], fmt: str = "pretty", *, compact: bool = False
) -> str:
    if fmt == "json":
        if compact:
            return _compact_json({**report, "entries": _changed_entries(report)}) + "\n"
        return json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    if fmt == "markdown":
        return format_cassette_diff_markdown(report, compact=compact)
    return format_cassette_diff_pretty(report, compact=compact)


def _ordinal_key(value: str) -> bytes:
    """Match JavaScript UTF-16 code unit ordering."""
    return value.encode("utf-16-be", errors="surrogatepass")


def _round_delta(value: float) -> int | float:
    if abs(value) >= (2**53 - 1) / 1_000_000:
        return value
    scaled = value * 1_000_000
    lower = math.floor(scaled)
    rounded = (lower + (scaled - lower >= 0.5)) / 1_000_000
    if not rounded:
        return 0
    if rounded.is_integer():
        return int(rounded)
    return rounded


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
    seen: dict[str, int] = {}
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
            occurrence = seen.get(base_key, 0)
            seen[base_key] = occurrence + 1
            unique_key = f"{base_key}\0{occurrence}"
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
    max_latency_increase_pct: float | None = None,
    max_token_increase_pct: float | None = None,
    max_cost_increase_usd: float | None = None,
    fail_on_new_finding: str | None = None,
) -> dict[str, Any]:
    """Compare baseline and current Report v1 payloads and return a deterministic diff."""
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

    has_regression = (
        _status_severity_rank(current["status"]) > _status_severity_rank(baseline["status"])
        or average_score_delta < 0
        or pass_rate_delta < 0
        or len(regressions) > 0
        or findings_by_severity_delta["error"] > 0
        or any(f["severity"] in ("error", "warning") for f in new_findings)
    )

    out: dict[str, Any] = {
        "schemaVersion": "evalvcr.report-diff.v1",
        "hasRegression": has_regression,
    }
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
    if any(limit is not None for limit in (
        max_score_drop, max_latency_increase_pct, max_token_increase_pct,
        max_cost_increase_usd, fail_on_new_finding,
    )):
        out.update(evaluate_report_regression_budgets(
            baseline, current, diff=out,
            max_score_drop=max_score_drop,
            max_latency_increase_pct=max_latency_increase_pct,
            max_token_increase_pct=max_token_increase_pct,
            max_cost_increase_usd=max_cost_increase_usd,
            fail_on_new_finding=fail_on_new_finding,
        ))
        out["hasRegression"] = not out["budgetPassed"]
    return out


def evaluate_report_regression_budgets(
    baseline: dict[str, Any],
    current: dict[str, Any],
    *,
    max_score_drop: float | None = None,
    max_latency_increase_pct: float | None = None,
    max_token_increase_pct: float | None = None,
    max_cost_increase_usd: float | None = None,
    fail_on_new_finding: str | None = None,
    diff: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate the report gates, optionally reusing a precomputed diff."""
    for key, value in (
        ("max_score_drop", max_score_drop),
        ("max_latency_increase_pct", max_latency_increase_pct),
        ("max_token_increase_pct", max_token_increase_pct),
        ("max_cost_increase_usd", max_cost_increase_usd),
    ):
        if value is not None and (
            isinstance(value, bool) or not isinstance(value, (int, float))
            or not math.isfinite(value) or value < 0
            or (key == "max_score_drop" and value > 1)
        ):
            bounds = "in 0..1" if key == "max_score_drop" else ">= 0"
            raise ValueError(f"Invalid {key}: expected finite number {bounds}")
    if fail_on_new_finding is not None and (
        not isinstance(fail_on_new_finding, str)
        or fail_on_new_finding.lower() not in ("error", "warning", "info", "off")
    ):
        raise ValueError("Invalid fail_on_new_finding: expected error|warning|info|off")
    gate = (fail_on_new_finding or "warning").lower()
    if diff is None:
        diff = diff_reports(baseline, current)
    base = baseline["summary"]
    curr = current["summary"]
    deltas = diff["deltas"]
    breaches: list[str] = []
    checks: list[dict[str, Any]] = []

    def check(**item: Any) -> None:
        checks.append(item)
        if not item["passed"]:
            breaches.append(item["message"])

    if max_score_drop is not None:
        drop = _round_delta(float(base["averageScore"]) - float(curr["averageScore"]))
        check(
            metric="scoreDrop", passed=drop <= max_score_drop,
            baseline=base["averageScore"], current=curr["averageScore"],
            delta=deltas["averageScore"], limit=max_score_drop,
            message=f"Average score dropped by {_format_fixed(drop)} "
                    f"(max allowed: {_format_fixed(max_score_drop)})",
        )
        if current["status"] == "error" and baseline["status"] != "error":
            breaches.append(f"Run status degraded from {baseline['status']} to error")
        failed = sum(c["baselinePassed"] and not c["currentPassed"] for c in diff["regressions"])
        if failed:
            breaches.append(f"{failed} newly failing case(s) detected")
    else:
        if _status_severity_rank(current["status"]) > _status_severity_rank(baseline["status"]):
            breaches.append(f"Run status degraded from {baseline['status']} to {current['status']}")
        if deltas["averageScore"] < 0:
            breaches.append(f"Average score regressed by {_format_fixed(abs(deltas['averageScore']))}")
        if deltas["passRate"] < 0:
            breaches.append(f"Pass rate regressed by {_format_fixed(abs(deltas['passRate']) * 100, 1)}%")
        if diff["regressions"]:
            breaches.append(f"{len(diff['regressions'])} regressed case(s) detected")
    added_failures = sum(not c["passed"] for c in diff["addedCases"])
    if added_failures:
        breaches.append(f"{added_failures} added failing case(s) detected")

    for metric, label, key, limit in (
        ("latencyIncreasePct", "Latency", "totalDurationMs", max_latency_increase_pct),
        ("tokenIncreasePct", "Tokens", "totalTokens", max_token_increase_pct),
    ):
        if limit is None:
            continue
        before, after = float(base[key]), float(curr[key])
        pct = (after - before) / before * 100 if before else (0 if not after else None)
        change = _round_delta(pct) if pct is not None and math.isfinite(pct) else None
        if change is None:
            reason = "zero baseline" if before == 0 else "percentage overflow"
            message = f"{label} increase is unbounded ({reason})"
        else:
            message = f"{label} change: {canonical_json(change)}% (max increase: {canonical_json(limit)}%)"
        check(
            metric=metric, passed=change is not None and change <= limit,
            baseline=base[key], current=curr[key], delta=deltas[key],
            pctChange=change, limit=limit, message=message,
        )
    if max_cost_increase_usd is not None:
        check(
            metric="costIncreaseUsd", passed=deltas["totalCostUsd"] <= max_cost_increase_usd,
            baseline=base["totalCostUsd"], current=curr["totalCostUsd"],
            delta=deltas["totalCostUsd"], limit=max_cost_increase_usd,
            message=f"Total cost increased by ${_format_fixed(deltas['totalCostUsd'])} "
                    f"(max allowed: ${_format_fixed(max_cost_increase_usd)})",
        )

    matching = sum(
        gate == "info" or (gate == "warning" and f["severity"] != "info")
        or (gate == "error" and f["severity"] == "error")
        for f in diff["newFindings"]
    )
    errors = deltas["findingsBySeverity"]["error"]
    passed = gate == "off" or (not matching and errors <= 0)
    if fail_on_new_finding is not None or not passed:
        check(
            metric="newFindings", passed=passed, baseline=0, current=matching,
            delta=matching, limit=gate,
            message=f"Error finding count increased by {errors}" if not matching and not passed
                    else f"{matching} new finding(s) at severity >= {gate}",
        )
    budget: dict[str, Any] = {"passed": not breaches, "breaches": breaches}
    if max_score_drop is not None:
        budget["maxScoreDrop"] = max_score_drop
    if max_latency_increase_pct is not None:
        budget["maxLatencyIncreasePct"] = max_latency_increase_pct
    if max_token_increase_pct is not None:
        budget["maxTokenIncreasePct"] = max_token_increase_pct
    if max_cost_increase_usd is not None:
        budget["maxCostIncreaseUsd"] = max_cost_increase_usd
    if fail_on_new_finding is not None:
        budget["failOnNewFinding"] = gate
    return {"budget": budget, "budgetPassed": not breaches, "budgetChecks": checks}


def _format_fixed(value: int | float, digits: int = 4) -> str:
    num = float(value)
    if not math.isfinite(num):
        return str(num)
    if abs(num) >= 1e21:
        return canonical_json(num)
    quant = Decimal(10) ** -digits
    dec = Decimal(0) if not num else Decimal.from_float(num)
    return str(dec.quantize(quant, rounding=ROUND_HALF_UP))


def _format_signed_delta(value: int | float, digits: int = 4) -> str:
    num = float(value)
    if num.is_integer():
        fixed = str(int(num))
    else:
        fixed = _format_fixed(num, digits)
    return f"+{fixed}" if num > 0 else fixed


def format_report_diff_pretty(
    report: dict[str, Any], *, compact: bool = False
) -> str:
    verdict = "REGRESSION DETECTED" if report["hasRegression"] else "CLEAN"
    baseline = report["baseline"]
    current = report["current"]
    deltas = report["deltas"]
    counts = report["counts"]
    lines = [
        f"evalvcr diff: {verdict}",
        (
            f"Baseline: {scrub_text(str(baseline['runId']))} ({baseline['status']}, "
            f"{baseline['casesPassed']}/{baseline['casesTotal']} passed, "
            f"avgScore={_format_fixed(baseline['averageScore'], 4)}, "
            f"passRate={_format_fixed(float(baseline['passRate']) * 100, 1)}%, "
            f"findings={baseline['findingsCount']})"
        ),
        (
            f"Current:  {scrub_text(str(current['runId']))} ({current['status']}, "
            f"{current['casesPassed']}/{current['casesTotal']} passed, "
            f"avgScore={_format_fixed(current['averageScore'], 4)} [{_format_signed_delta(deltas['averageScore'])}], "
            f"passRate={_format_fixed(float(current['passRate']) * 100, 1)}% [{_format_signed_delta(float(deltas['passRate']) * 100, 1)}%], "
            f"findings={current['findingsCount']})"
        ),
        (
            f"Summary:  regressed={counts['regressedCases']} | improved={counts['improvedCases']} | "
            f"unchanged={counts['unchangedCases']} | added={counts['addedCases']} | "
            f"removed={counts['removedCases']} | newFindings={counts['newFindings']} | "
            f"resolvedFindings={counts['resolvedFindings']}"
        ),
    ]

    budget = report.get("budget")
    if isinstance(budget, dict) and budget.get("breaches"):
        lines.append("Budget Breaches:")
        for breach in budget["breaches"]:
            lines.append(f"  [BUDGET] {scrub_text(str(breach))}")

    newly_failing_added = [c for c in report["addedCases"] if not c["passed"]]

    if compact:
        if (
            not report["regressions"]
            and not newly_failing_added
            and not report["newFindings"]
        ):
            lines.append("  No regressions or newly failing cases.")
            return "\n".join(lines) + "\n"
        for item in report["regressions"]:
            status_note = (
                f" ({'PASS' if item['baselinePassed'] else 'FAIL'} -> "
                f"{'PASS' if item['currentPassed'] else 'FAIL'})"
                if item["statusChanged"]
                else ""
            )
            lines.append(
                f"  [REGRESSED] {scrub_text(str(item['suite']))} / {scrub_text(str(item['caseName']))}: "
                f"{_format_fixed(item['baselineScore'], 4)} -> {_format_fixed(item['currentScore'], 4)} "
                f"({_format_signed_delta(item['scoreDelta'])}){status_note}"
            )
        for item in newly_failing_added:
            lines.append(
                f"  [NEW FAIL]  {scrub_text(str(item['suite']))} / {scrub_text(str(item['caseName']))}: "
                f"score={_format_fixed(item['score'], 4)}"
            )
        for finding in report["newFindings"]:
            lines.append(
                f"  [FINDING]   [{str(finding['severity']).upper()}] "
                f"{scrub_text(str(finding['ruleId']))}: {scrub_text(str(finding['message']))}"
            )
        return "\n".join(lines) + "\n"

    for item in report["regressions"]:
        lines.append(
            f"  [REGRESSED] {scrub_text(str(item['suite']))} / {scrub_text(str(item['caseName']))}: "
            f"{_format_fixed(item['baselineScore'], 4)} -> {_format_fixed(item['currentScore'], 4)} "
            f"({_format_signed_delta(item['scoreDelta'])}) "
            f"[{'PASS' if item['baselinePassed'] else 'FAIL'} -> {'PASS' if item['currentPassed'] else 'FAIL'}]"
        )
    for item in report["improvements"]:
        lines.append(
            f"  [IMPROVED]  {scrub_text(str(item['suite']))} / {scrub_text(str(item['caseName']))}: "
            f"{_format_fixed(item['baselineScore'], 4)} -> {_format_fixed(item['currentScore'], 4)} "
            f"({_format_signed_delta(item['scoreDelta'])}) "
            f"[{'PASS' if item['baselinePassed'] else 'FAIL'} -> {'PASS' if item['currentPassed'] else 'FAIL'}]"
        )
    for item in report["addedCases"]:
        lines.append(
            f"  [ADDED]     {scrub_text(str(item['suite']))} / {scrub_text(str(item['caseName']))}: "
            f"score={_format_fixed(item['score'], 4)} [{'PASS' if item['passed'] else 'FAIL'}]"
        )
    for item in report["removedCases"]:
        lines.append(
            f"  [REMOVED]   {scrub_text(str(item['suite']))} / {scrub_text(str(item['caseName']))}: "
            f"score={_format_fixed(item['score'], 4)} [{'PASS' if item['passed'] else 'FAIL'}]"
        )
    for finding in report["newFindings"]:
        lines.append(
            f"  [NEW FINDING] [{str(finding['severity']).upper()}] "
            f"{scrub_text(str(finding['ruleId']))}: {scrub_text(str(finding['message']))}"
        )
    for finding in report["resolvedFindings"]:
        lines.append(
            f"  [RESOLVED]  [{str(finding['severity']).upper()}] "
            f"{scrub_text(str(finding['ruleId']))}: {scrub_text(str(finding['message']))}"
        )
    if (
        not report["regressions"]
        and not report["improvements"]
        and not report["addedCases"]
        and not report["removedCases"]
        and not report["newFindings"]
        and not report["resolvedFindings"]
    ):
        lines.append("  All cases and findings match with zero changes.")

    return "\n".join(lines) + "\n"


def format_report_diff_markdown(
    report: dict[str, Any], *, compact: bool = False
) -> str:
    badge = "REGRESSION DETECTED" if report["hasRegression"] else "CLEAN"
    baseline = report["baseline"]
    current = report["current"]
    counts = report["counts"]
    lines = [
        f"## evalvcr Report Diff: {badge}",
        "",
        (
            f"- **Baseline:** `{scrub_text(str(baseline['runId']))}` "
            f"({baseline['casesPassed']}/{baseline['casesTotal']} passed, "
            f"avgScore={_format_fixed(baseline['averageScore'], 4)})"
        ),
        (
            f"- **Current:** `{scrub_text(str(current['runId']))}` "
            f"({current['casesPassed']}/{current['casesTotal']} passed, "
            f"avgScore={_format_fixed(current['averageScore'], 4)})"
        ),
        (
            f"- **Summary:** {counts['regressedCases']} regressed · {counts['improvedCases']} improved · "
            f"{counts['unchangedCases']} unchanged · {counts['addedCases']} added · "
            f"{counts['removedCases']} removed · {counts['newFindings']} new finding(s)"
        ),
    ]

    budget = report.get("budget")
    if isinstance(budget, dict) and budget.get("breaches"):
        lines.extend(["", "### Budget Breaches", ""])
        for breach in budget["breaches"]:
            lines.append(f"- {scrub_text(str(breach))}")

    newly_failing_added = [c for c in report["addedCases"] if not c["passed"]]
    rows: list[str] = []

    for item in report["regressions"]:
        rows.append(
            f"| REGRESSED | {_escape_markdown_cell(scrub_text(str(item['suite'])))} | "
            f"{_escape_markdown_cell(scrub_text(str(item['caseName'])))} | "
            f"{_format_fixed(item['baselineScore'], 4)} -> {_format_fixed(item['currentScore'], 4)} "
            f"({_format_signed_delta(item['scoreDelta'])}) |"
        )
    if compact:
        for item in newly_failing_added:
            rows.append(
                f"| NEW FAIL | {_escape_markdown_cell(scrub_text(str(item['suite'])))} | "
                f"{_escape_markdown_cell(scrub_text(str(item['caseName'])))} | "
                f"{_format_fixed(item['score'], 4)} |"
            )
    else:
        for item in report["improvements"]:
            rows.append(
                f"| IMPROVED | {_escape_markdown_cell(scrub_text(str(item['suite'])))} | "
                f"{_escape_markdown_cell(scrub_text(str(item['caseName'])))} | "
                f"{_format_fixed(item['baselineScore'], 4)} -> {_format_fixed(item['currentScore'], 4)} "
                f"({_format_signed_delta(item['scoreDelta'])}) |"
            )
        for item in report["addedCases"]:
            rows.append(
                f"| ADDED | {_escape_markdown_cell(scrub_text(str(item['suite'])))} | "
                f"{_escape_markdown_cell(scrub_text(str(item['caseName'])))} | "
                f"{_format_fixed(item['score'], 4)} ({'PASS' if item['passed'] else 'FAIL'}) |"
            )
        for item in report["removedCases"]:
            rows.append(
                f"| REMOVED | {_escape_markdown_cell(scrub_text(str(item['suite'])))} | "
                f"{_escape_markdown_cell(scrub_text(str(item['caseName'])))} | "
                f"{_format_fixed(item['score'], 4)} ({'PASS' if item['passed'] else 'FAIL'}) |"
            )

    if not rows and not report["newFindings"]:
        lines.extend(
            [
                "",
                "No regressions or newly failing cases."
                if compact
                else "All cases and findings match with zero changes.",
            ]
        )
        return "\n".join(lines) + "\n"

    if rows:
        lines.extend(
            [
                "",
                "| Status | Suite | Case | Score |",
                "| :--- | :--- | :--- | :--- |",
                *rows,
            ]
        )
    if report["newFindings"]:
        lines.extend(["", "### New Findings", ""])
        for finding in report["newFindings"]:
            lines.append(
                f"- **[{str(finding['severity']).upper()}]** "
                f"`{scrub_text(str(finding['ruleId']))}`: {scrub_text(str(finding['message']))}"
            )

    return "\n".join(lines) + "\n"


def format_report_diff(
    report: dict[str, Any], fmt: str = "pretty", *, compact: bool = False
) -> str:
    if fmt == "json":
        if compact:
            payload: dict[str, Any] = {
                "schemaVersion": report["schemaVersion"],
                "hasRegression": report["hasRegression"],
            }
            payload.update(
                {
                    "baseline": report["baseline"],
                    "current": report["current"],
                    "deltas": report["deltas"],
                    "counts": report["counts"],
                    "regressions": report["regressions"],
                    "newlyFailingCases": [
                        c for c in report.get("addedCases", []) if not c.get("passed")
                    ],
                    "newFindings": report["newFindings"],
                }
            )
            for key in ("budget", "budgetPassed", "budgetChecks"):
                if key in report:
                    payload[key] = report[key]
            return _compact_json(payload) + "\n"
        return _compact_json(report) + "\n"
    if fmt == "markdown":
        return format_report_diff_markdown(report, compact=compact)
    return format_report_diff_pretty(report, compact=compact)
