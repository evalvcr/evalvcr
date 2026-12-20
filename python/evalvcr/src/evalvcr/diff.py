# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/src/evalvcr/diff.py
# language: Python >= 3.10 | zero external deps | deterministic Cassette v1 diff & formatters

from __future__ import annotations

from decimal import Decimal, ROUND_HALF_UP
import json
import math
from typing import Any

from evalvcr.cassette import build_fingerprint_envelope, canonical_json, diff_values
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


def _compare_pair(
    seq: int,
    expected: dict[str, Any],
    actual: dict[str, Any],
    *,
    ignore_response: bool,
) -> dict[str, Any]:
    expected_env = build_fingerprint_envelope(
        expected["kind"], expected["provider"], expected["request"]
    )
    actual_env = build_fingerprint_envelope(
        actual["kind"], actual["provider"], actual["request"]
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
                exp["kind"], exp["provider"], exp["request"]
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
                act["kind"], act["provider"], act["request"]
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
            entry = _compare_pair(idx, exp, act, ignore_response=ignore_response)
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


def _format_fixed(value: int | float, digits: int = 4) -> str:
    num = float(value)
    if not math.isfinite(num):
        return str(num)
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
            if report.get("budget") is not None:
                payload["budget"] = report["budget"]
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
            return json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
        return json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    if fmt == "markdown":
        return format_report_diff_markdown(report, compact=compact)
    return format_report_diff_pretty(report, compact=compact)
