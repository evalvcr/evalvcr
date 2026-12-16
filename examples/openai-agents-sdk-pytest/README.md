# OpenAI Agents SDK with pytest

The SDK calls a local `get_weather("Hanoi")` tool and sends its result back
in the second Chat Completions request. The test checks both turns, the tool
argument and the final answer. An in-memory transport handles every request,
and SDK tracing is disabled. No API key or network access is needed to run it.

## Replay the checked-in cassette

From the repository root, install the example dependencies once in a fresh
Python 3.11+ virtual environment. The SDK versions are pinned because changes
to the serialized tool schema can affect request fingerprints.

```bash
python -m pip install pytest openai-agents==0.27.0 openai==3.70.0 httpx2==2.18.1
```

Run offline from the repository root in Bash. The pytest plugin checks that
strict replay consumes every recorded interaction.

```bash
export PYTHONPATH=python/evalvcr/src
export EVALVCR_MODE=strict
example=examples/openai-agents-sdk-pytest
python -m pytest -p evalvcr.pytest_plugin "$example" -v
python -m evalvcr scrub "$example/cassettes" --check
```

## Record once and replay locally

Use the same shell. The plugin's command-line options override the marker.
Record mode calls `_completion` to generate two synthetic responses and redacts
the placeholder authorization headers. A temporary directory keeps the
checked-in cassette intact.

```bash
recording=$(mktemp -d)
python -m pytest -p evalvcr.pytest_plugin "$example" --evalvcr-mode=record --evalvcr-cassette-dir="$recording"
python -m evalvcr scrub "$recording" --check
python -m pytest -p evalvcr.pytest_plugin "$example" --evalvcr-mode=strict --evalvcr-cassette-dir="$recording"
```
