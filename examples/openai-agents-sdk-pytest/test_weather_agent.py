# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
"""Record two synthetic Chat Completions and replay the SDK's tool loop."""

import asyncio
import json
import os
from pathlib import Path
from typing import Any

import pytest

from evalvcr import CassetteVCR


def _completion(body: dict[str, Any]) -> dict[str, Any]:
    """Only called when recording. The tool supplies the second turn's answer."""
    last = body["messages"][-1]
    if last["role"] == "user":
        call = {
            "id": "call_weather",
            "type": "function",
            "function": {"name": "get_weather", "arguments": '{"city":"Hanoi"}'},
        }
        message = {"role": "assistant", "tool_calls": [call]}
        reason = "tool_calls"
    else:
        assert last["role"] == "tool" and last["tool_call_id"] == "call_weather"
        message = {"role": "assistant", "content": f"Hanoi is {last['content']}."}
        reason = "stop"

    completion = {
        "id": f"chatcmpl-{reason}",
        "object": "chat.completion",
        "created": 1700000000,
        "model": body["model"],
        "choices": [{"index": 0, "message": message, "finish_reason": reason}],
    }
    return {"response": {"status": 200, "body": completion}}


@pytest.mark.evalvcr(
    cassette="weather-agent",
    cassette_dir=str(Path(__file__).resolve().parent / "cassettes"),
    mode=os.getenv("EVALVCR_MODE", "strict"),
)
def test_weather_agent(evalvcr_cassette: CassetteVCR) -> None:
    agents = pytest.importorskip("agents")
    import httpx2
    from openai import AsyncOpenAI

    cities: list[str] = []

    @agents.function_tool
    def get_weather(city: str) -> str:
        """Look up the weather in a city."""
        cities.append(city)
        return "28 C and sunny"

    def handle(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content)
        turn = evalvcr_cassette.interact(
            kind="llm.chat",
            provider="openai",
            request={
                "method": request.method,
                "target": str(request.url),
                "headers": {"Authorization": request.headers["Authorization"]},
                "body": body,
            },
            execute=lambda: _completion(body),
        )
        response = turn["response"]
        return httpx2.Response(response["status"], json=response["body"])

    async def run() -> str:
        async with AsyncOpenAI(
            api_key="offline",
            base_url="https://example.invalid/v1",
            http_client=httpx2.AsyncClient(transport=httpx2.MockTransport(handle)),
            max_retries=0,
        ) as client:
            agent = agents.Agent(
                name="Weather",
                model=agents.OpenAIChatCompletionsModel("gpt-4o-mini", client),
                tools=[get_weather],
            )
            result = await agents.Runner.run(
                agent,
                "What is the weather in Hanoi?",
                max_turns=2,
                run_config=agents.RunConfig(tracing_disabled=True),
            )
            assert len(result.raw_responses) == 2
            return result.final_output

    answer = asyncio.run(run())
    assert cities == ["Hanoi"]
    assert answer == "Hanoi is 28 C and sunny."
