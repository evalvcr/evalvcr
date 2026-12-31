# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
"""Python adapter for run-conformance.mjs. Read the original vectors to preserve -0.0."""

import json
import sys
from pathlib import Path
from typing import Any

import evalvcr as sdk

DATA = Path(__file__).resolve().parents[1] / "packages/core/test/fixtures/conformance/data"
FILES = sorted(DATA.glob("*.json"))
ARTIFACTS = {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in FILES}


def normalize(v: dict[str, Any]) -> dict[str, Any]:
    options = v.get("options", {})
    factories = {
        "uuid": sdk.uuid_normalizer,
        "iso8601": sdk.iso8601_normalizer,
        "unixTimestamp": sdk.unix_timestamp_normalizer,
        "volatileFieldsPreset": sdk.volatile_fields_preset,
        "pattern": lambda: sdk.pattern_normalizer(**options),
        "field": lambda: sdk.field_normalizer(
            options["paths"], lambda value, ctx: options["placeholder"]
        ),
    }
    return sdk.apply_request_normalizers(
        v["input"], [factories[v["id"]]()], {"kind": "agent.turn", "provider": "demo"}
    )


def score(v: dict[str, Any]) -> dict[str, Any]:
    args = v["args"]
    factories = {
        "allowedToolsOnly": lambda tools, opts=None: sdk.allowed_tools_only(
            tools,
            case_insensitive=(opts or {}).get("caseInsensitive", False),
            require_at_least_one=(opts or {}).get("requireAtLeastOne", False),
            severity=(opts or {}).get("severity", "error"),
            required=(opts or {}).get("required"),
        ),
        "forbiddenTools": lambda tools, opts=None: sdk.forbidden_tools(
            tools,
            case_insensitive=(opts or {}).get("caseInsensitive", False),
            severity=(opts or {}).get("severity", "error"),
            required=(opts or {}).get("required"),
        ),
        "toolCallOrder": sdk.tool_call_order,
        "toolCallCountBudget": sdk.tool_call_count_budget,
        "latencyBudget": sdk.latency_budget,
        "tokenCostBudget": lambda opts: sdk.token_cost_budget(
            max_tokens=opts.get("maxTokens"), max_cost_usd=opts.get("maxCostUsd")
        ),
    }
    result = factories[v["scorer"]](*args).score(v["input"])
    return {key: result[key] for key in v["expected"]}


def evaluate(category: str, v: dict[str, Any]) -> Any:
    if category == "canonical":
        if "kind" in v:
            return sdk.compute_fingerprint(v["kind"], v["provider"], v["input"])
        return sdk.canonical_json(v["input"])
    if category == "scrub":
        scrub = sdk.scrub_headers if v.get("headers") else sdk.scrub_value
        once = scrub(v["input"])
        if scrub(once) != once:
            raise ValueError("Scrubbing was not idempotent")
        return once
    if category == "normalizers":
        return normalize(v)
    if category == "scorers":
        return score(v)
    if category == "reports":
        report = ARTIFACTS[v["report"] + ".report"]
        if v["format"] == "junit":
            return sdk.to_junit(report)
        return json.dumps(sdk.to_sarif(report), indent=2, ensure_ascii=False)
    if category == "artifacts":
        if v["id"] == "verify":
            return sdk.verify_artifacts(FILES, cwd=DATA)
        if v["id"] == "report-diff":
            return sdk.diff_reports(ARTIFACTS["baseline.report"], ARTIFACTS["current.report"])
        diff = sdk.diff_cassettes(ARTIFACTS["baseline.evalvcr"], ARTIFACTS["current.evalvcr"])
        if v["id"] == "diff":
            return diff
        return sdk.format_cassette_diff(diff, v["format"], compact=True)
    raise ValueError("Unknown vector category")


def run(category: str, vector: dict[str, Any]) -> str | None:
    try:
        value = evaluate(category, vector)
        return value if isinstance(value, str) else sdk.canonical_json(value)
    except Exception:
        # Never send raw exception text (which can include fixture values) to the CLI.
        return None


if __name__ == "__main__":
    groups = json.load(sys.stdin)
    json.dump({k: [run(k, v) for v in group["vectors"]] for k, group in groups.items()}, sys.stdout)
