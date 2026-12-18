# Replay a multi-agent handoff offline

In this CrewAI-style example, a researcher calls `lookup_sources` and hands
the report ID and sources to a reviewer. The reviewer checks for two distinct
sources and calls `sign_off`. Both tools run locally on every replay. The
[checked-in cassette](cassettes/multi-agent-handoff.evalvcr.json) supplies
the two agent responses, so no SDK, API key or network connection is needed.

From the repository root, use a fresh Python 3.10+ virtual environment and
install the only dependency once with `python -m pip install pytest`.

## macOS / Linux

```bash
export PYTHONPATH=python/evalvcr/src
example=examples/multi-agent-offline-vcr
python -m pytest -p evalvcr.pytest_plugin "$example" -v
python -m evalvcr scrub "$example/cassettes" --check
python -m evalvcr verify "$example/cassettes"

# Record offline and strictly replay the new cassette in a temporary directory.
recording=$(mktemp -d)
test_case="$example/test_multi_agent.py::test_handoff"
python -m pytest -p evalvcr.pytest_plugin "$test_case" --evalvcr-mode=record --evalvcr-cassette-dir="$recording"
python -m evalvcr scrub "$recording" --check
python -m pytest -p evalvcr.pytest_plugin "$test_case" --evalvcr-mode=strict --evalvcr-cassette-dir="$recording"
```

## Windows PowerShell

```powershell
$env:PYTHONPATH = "python/evalvcr/src"
$example = "examples/multi-agent-offline-vcr"
python -m pytest -p evalvcr.pytest_plugin "$example" -v
python -m evalvcr scrub "$example/cassettes" --check
python -m evalvcr verify "$example/cassettes"

# Record offline and strictly replay the new cassette in a temporary directory.
$recording = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
$testCase = "$example/test_multi_agent.py::test_handoff"
python -m pytest -p evalvcr.pytest_plugin "$testCase" --evalvcr-mode=record --evalvcr-cassette-dir="$recording"
python -m evalvcr scrub "$recording" --check
python -m pytest -p evalvcr.pytest_plugin "$testCase" --evalvcr-mode=strict --evalvcr-cassette-dir="$recording"
```

## What the tests check

- `test_handoff` defaults to strict replay. It checks the notes and decision,
  then uses `tool_call_order` and `tool_call_count_budget` to require one
  lookup followed by one sign-off.
- `test_record_and_drift` records and replays in pytest's `tmp_path`. Changing
  only the reviewer's prompt raises `CassetteDriftError` on the second turn.

To record live responses (`--mode record`, spelled `--evalvcr-mode=record`
in pytest), replace `_synthetic_turn` in the `execute` callback with a CrewAI
or AutoGen transport. Return the chosen tool name and arguments in
`response.body.tool_calls`. Keep SDK setup inside the callback so strict
replay stays offline, and scrub the recording before sharing it.
