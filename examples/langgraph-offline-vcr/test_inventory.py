# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
"""Replay two model turns while LangGraph runs the inventory tool locally."""

from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest

from evalvcr import CassetteDriftError, CassetteVCR, uuid_normalizer

CASSETTES = Path(__file__).resolve().parent / "cassettes"
QUESTION = "How many pencils are in stock?"


def _synthetic_reply(last: Any) -> dict[str, Any]:
    """Only called in record mode."""
    if last.type == "human":
        call = {"name": "stock", "args": {"item": "pencils"}, "id": "call_stock"}
        body = {"content": "", "tool_calls": [call]}
    else:
        assert last.type == "tool"
        body = {"content": f"There are {last.content} pencils in stock."}
    return {"response": {"body": body}}


def _run_graph(
    directory: Path, *, mode: str = "strict", question: str = QUESTION
) -> list[Any]:
    pytest.importorskip("langgraph.graph")
    from langchain_core.messages import AIMessage, convert_to_openai_messages
    from langgraph.graph import END, START, MessagesState, StateGraph
    from langgraph.prebuilt import ToolNode
    from langsmith import tracing_context

    run_id = uuid4()

    def stock(item: str) -> str:
        """Look up the number of units in stock for an item."""
        return str({"pencils": 12, "erasers": 5}[item])

    def model(state: MessagesState) -> dict[str, Any]:
        messages = state["messages"]
        turn = vcr.interact(
            kind="llm.chat",
            provider="offline",
            request={
                "target": "inventory-assistant",
                "body": {
                    "run_id": str(run_id),
                    "messages": convert_to_openai_messages(messages),
                },
            },
            execute=lambda: _synthetic_reply(messages[-1]),
        )
        return {"messages": [AIMessage(**turn["response"]["body"])]}

    graph = StateGraph(MessagesState)
    graph.add_node("llm", model)
    graph.add_node("tools", ToolNode([stock]))
    graph.add_node("answer", model)
    graph.add_edge(START, "llm")
    graph.add_edge("llm", "tools")
    graph.add_edge("tools", "answer")
    graph.add_edge("answer", END)

    with tracing_context(enabled=False), CassetteVCR(
        "inventory",
        cassette_dir=directory,
        mode=mode,
        request_normalizers=[uuid_normalizer(paths=["body.run_id"])],
    ) as vcr:
        result = graph.compile().invoke(
            {"messages": [("user", question)]}, config={"run_id": run_id}
        )
    return result["messages"]


def test_inventory_graph() -> None:
    _, plan, tool, answer = _run_graph(CASSETTES)
    assert plan.tool_calls[0]["args"] == {"item": "pencils"}
    assert (tool.name, tool.content) == ("stock", "12")
    assert answer.content == "There are 12 pencils in stock."


def test_record_and_replay(tmp_path: Path) -> None:
    _run_graph(tmp_path, mode="record")
    # A new run ID is fine, but changing the question must still fail.
    assert _run_graph(tmp_path)[-1].content == "There are 12 pencils in stock."
    with pytest.raises(CassetteDriftError):
        _run_graph(tmp_path, question="How many erasers are in stock?")
