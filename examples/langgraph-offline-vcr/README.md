# Replay a LangGraph tool call offline

A LangGraph `StateGraph` runs three nodes. The first model turn asks for
`stock("pencils")`, a `ToolNode` looks up the count locally, and the final
turn answers “There are 12 pencils in stock.” Both model responses are
synthetic. The graph runs with tracing disabled and needs no API key.

## Run with pytest

From the repository root, install the example dependencies once in a fresh
Python 3.11+ virtual environment. The pinned versions keep the serialized
messages stable.

```bash
python -m pip install pytest langgraph==1.3.3 langchain-core==1.9.5
```

The following commands run offline in Bash.

```bash
export PYTHONPATH=python/evalvcr/src
example=examples/langgraph-offline-vcr
python -m pytest "$example" -v
python -m evalvcr scrub "$example/cassettes" --check
```

## What the two tests check

- **Strict replay** reads [the checked-in cassette](cassettes/inventory.evalvcr.json).
  Both model requests must match in order, including the tool output in the
  second request. Each graph invocation gets a fresh UUID. The normalizer
  replaces only `body.run_id` with `<uuid>` before fingerprinting.
- **Record and replay** calls `_synthetic_reply` in record mode to write a
  fresh cassette in pytest’s temporary directory. The test replays it in
  strict mode with a different run ID and checks that changing the question
  to ask about erasers raises `CassetteDriftError`.
