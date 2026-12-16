# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
"""Expose a Claude Agent SDK tool over MCP stdio for local recording."""

import asyncio

from claude_agent_sdk import create_sdk_mcp_server, tool
from mcp.server.stdio import stdio_server


@tool("find_shelf", "Find a book's shelf by title.", {"title": str})
async def find_shelf(args: dict[str, str]) -> dict[str, list[dict[str, str]]]:
    shelf = {"Dune": "B4", "Emma": "A2"}[args["title"]]
    return {"content": [{"type": "text", "text": shelf}]}


async def main() -> None:
    server = create_sdk_mcp_server("library", tools=[find_shelf])["instance"]
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
