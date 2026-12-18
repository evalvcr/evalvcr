# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
"""Replay a CrewAI-style researcher-to-reviewer handoff with local tools."""

from pathlib import Path
from typing import Any

import pytest

from evalvcr import CassetteDriftError, CassetteVCR
from evalvcr.scorers import ScorerInput, tool_call_count_budget, tool_call_order

CASSETTE = "multi-agent-handoff"
REPORT = "reef-survey"
REVIEW_PROMPT = "Approve the report only if it cites two distinct sources."


def lookup_sources(report: str) -> dict[str, Any]:
    sources = {"reef-survey": ["field-notes", "dive-log"]}
    return {"report": report, "sources": sources[report]}


def sign_off(report: str, approved: bool) -> str:
    return f"{report} approved" if approved else f"{report} needs revision"


def _synthetic_turn(role: str, body: dict[str, Any]) -> dict[str, Any]:
    """Choose a tool for each role during recording."""
    if role == "researcher":
        call = {"name": "lookup_sources", "args": {"report": body["report"]}}
    else:
        assert role == "reviewer"
        notes = body["notes"]
        approved = len(set(notes["sources"])) >= 2
        call = {
            "name": "sign_off",
            "args": {"report": notes["report"], "approved": approved},
        }
    return {"response": {"body": {"tool_calls": [call]}}}


def _run_handoff(
    vcr: CassetteVCR, *, review_prompt: str = REVIEW_PROMPT
) -> tuple[dict[str, Any], str, list[dict[str, Any]]]:
    tools = {"lookup_sources": lookup_sources, "sign_off": sign_off}
    calls: list[dict[str, Any]] = []

    def turn(role: str, **body: Any) -> Any:
        interaction = vcr.interact(
            kind="agent.turn",
            provider="offline",
            request={"target": role, "body": body},
            execute=lambda: _synthetic_turn(role, body),
        )
        # Run the requested tool locally in both record and strict modes.
        (call,) = interaction["response"]["body"]["tool_calls"]
        result = tools[call["name"]](**call["args"])
        calls.append(call)
        return result

    notes = turn("researcher", report=REPORT)
    decision = turn("reviewer", prompt=review_prompt, notes=notes)
    return notes, decision, calls


@pytest.mark.evalvcr(
    cassette=CASSETTE,
    cassette_dir=str(Path(__file__).resolve().parent / "cassettes"),
    mode="strict",
)
def test_handoff(evalvcr_cassette: CassetteVCR) -> None:
    notes, decision, calls = _run_handoff(evalvcr_cassette)
    assert notes == {"report": "reef-survey", "sources": ["field-notes", "dive-log"]}
    assert decision == "reef-survey approved"

    ctx = ScorerInput(input=REPORT, output=calls)
    order = tool_call_order(["lookup_sources", "sign_off"], strict=True)
    budget = tool_call_count_budget(
        max_calls=2, per_tool_max={"lookup_sources": 1, "sign_off": 1}
    )
    assert order.score(ctx)["passed"]
    assert budget.score(ctx)["passed"]


def test_record_and_drift(tmp_path: Path) -> None:
    with CassetteVCR(CASSETTE, cassette_dir=tmp_path, mode="record") as vcr:
        recorded = _run_handoff(vcr)
    with CassetteVCR(CASSETTE, cassette_dir=tmp_path, mode="strict") as vcr:
        assert _run_handoff(vcr) == recorded

    with pytest.raises(CassetteDriftError) as drift:
        with CassetteVCR(CASSETTE, cassette_dir=tmp_path, mode="strict") as vcr:
            _run_handoff(vcr, review_prompt="Require three distinct sources.")
    assert drift.value.seq == 1
    assert drift.value.diffs[0]["path"] == "body.prompt"
