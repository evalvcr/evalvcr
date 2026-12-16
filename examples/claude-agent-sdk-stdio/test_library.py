# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
"""Replay a synthetic Claude tool choice against a recorded MCP stdio call."""

import asyncio
import sys
from pathlib import Path
from typing import Any

import pytest

from evalvcr import CassetteDriftError, CassetteVCR, wrap_mcp_stdio

HERE = Path(__file__).resolve().parent


async def _call_server(request: dict[str, Any]) -> dict[str, Any]:
    """Only record mode needs the local server and its initialization handshake."""
    from mcp import ClientSession, StdioServerParameters, stdio_client

    assert request["method"] == "tools/call"
    params = request["params"]
    server = StdioServerParameters(
        command=sys.executable, args=[str(HERE / "library_server.py")]
    )
    async with stdio_client(server) as streams, ClientSession(
        *streams, read_timeout_seconds=15
    ) as client:
        await client.initialize()
        result = await client.call_tool(params["name"], params["arguments"])
        return {"result": result.model_dump(by_alias=True, exclude_none=True)}


def _lookup(
    directory: Path,
    *,
    mode: str = "strict",
    title: str = "Dune",
    call_id: str = "use_1",
) -> str:
    sdk = pytest.importorskip("claude_agent_sdk")
    # Stand in for the model's tool choice. The tool itself runs when recording.
    call = sdk.ToolUseBlock(
        id=call_id, name="mcp__library__find_shelf", input={"title": title}
    )

    def execute(request: dict[str, Any]) -> dict[str, Any]:
        assert mode == "record", "Strict replay must not launch a server"
        return asyncio.run(_call_server(request))

    with CassetteVCR("library", cassette_dir=directory, mode=mode) as vcr:
        rpc = wrap_mcp_stdio(vcr, execute, target="stdio://library")
        reply = rpc(
            "tools/call",
            {"name": call.name.removeprefix("mcp__library__"), "arguments": call.input},
            request_id=call.id,
        )

    assert reply["id"] == call.id
    assert reply["result"]["isError"] is False
    (block,) = reply["result"]["content"]
    assert block["type"] == "text"
    return block["text"]


def test_replay_library() -> None:
    assert _lookup(HERE / "cassettes") == "B4"


def test_record_and_replay(tmp_path: Path) -> None:
    assert _lookup(tmp_path, mode="record") == "B4"
    assert _lookup(tmp_path, call_id="use_2") == "B4"
    with pytest.raises(CassetteDriftError):
        _lookup(tmp_path, title="Emma")
