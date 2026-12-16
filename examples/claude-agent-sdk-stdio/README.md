# Replay a Claude Agent SDK tool call over MCP stdio

A synthetic `ToolUseBlock` asks `mcp__library__find_shelf` where to find
*Dune*. The example strips the server prefix and passes the tool name and
arguments to `wrap_mcp_stdio`. It needs no Claude login, API key or network
connection after setup.

## Run with pytest

Install the example dependencies in a fresh Python 3.11+ virtual environment.
The versions are pinned to keep the MCP response format stable.

```bash
python -m pip install pytest claude-agent-sdk==0.2.197 mcp==2.3.0
```

From the repository root in Bash, run both tests and check the cassette.

```bash
export PYTHONPATH=python/evalvcr/src
example=examples/claude-agent-sdk-stdio
python -m pytest "$example" -v
python -m evalvcr scrub "$example/cassettes" --check
```

- **Strict replay** reads the [checked-in cassette](cassettes/library.evalvcr.json)
  without starting a server. The `tools/call` request must match the recorded
  name and arguments, and the result must contain one text block with shelf `B4`.
- **Record and replay** starts [a local server](library_server.py) built with
  the SDK's `@tool` and `create_sdk_mcp_server`. The MCP client initializes
  the session over stdin/stdout. Only the tool call goes into the temporary
  cassette. Replay with a new request ID returns that ID, while changing
  the title to *Emma* raises `CassetteDriftError`.
