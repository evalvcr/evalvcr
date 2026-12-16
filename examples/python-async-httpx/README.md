# Python async `httpx` SSE streaming example

Record one streaming `POST /chat/completions` Server-Sent Events (`text/event-stream`)
turn through `wrap_async_http_client`, then replay it strictly offline in CI with
zero API keys, zero network traffic, and zero required third-party packages.

## Offline strict replay

From the repository root (no `httpx` or `pytest` required):

**macOS / Linux (bash / zsh):**

```bash
PYTHONPATH=python/evalvcr/src python -B examples/python-async-httpx/stream_chat.py
PYTHONPATH=python/evalvcr/src python -B -m unittest examples/python-async-httpx/test_stream_chat.py -v
PYTHONPATH=python/evalvcr/src python -B -m evalvcr scrub examples/python-async-httpx/cassettes --check
```

**Windows (PowerShell):**

```powershell
$env:PYTHONPATH = "python/evalvcr/src"
python -B examples/python-async-httpx/stream_chat.py
python -B -m unittest examples/python-async-httpx/test_stream_chat.py -v
python -B -m evalvcr scrub examples/python-async-httpx/cassettes --check
```

If `pytest` is installed, the same test file also exercises the `@pytest.mark.evalvcr(...)` fixture:

```bash
PYTHONPATH=python/evalvcr/src pytest -p evalvcr.pytest_plugin examples/python-async-httpx/test_stream_chat.py -v
```

If `httpx` is installed, pass `--use-httpx` to wrap a real `httpx.AsyncClient`
backed by an offline `httpx.MockTransport` that fails if any live request is attempted:

```bash
PYTHONPATH=python/evalvcr/src python -B examples/python-async-httpx/stream_chat.py --use-httpx
```

The checked-in cassette (`cassettes/async-httpx--sse-chat-turn.evalvcr.json`) was
generated using a synthetic OpenAI-compatible SSE response, not a live account.
Strict replay does not contact `api.openai.com`.

## Recording against your own endpoint

Live recording requires `httpx` (`pip install httpx`). Write live recordings to a
separate local directory so you do not overwrite the checked-in cassette:

```bash
OPENAI_API_KEY=YOUR-KEY \
PYTHONPATH=python/evalvcr/src python -B examples/python-async-httpx/stream_chat.py \
  --mode record \
  --cassette-dir .evalvcr/python-async-httpx
```

| Variable | Default | Notes |
| --- | --- | --- |
| `OPENAI_BASE_URL` | `https://api.openai.com/v1` | Base URL for an OpenAI-compatible `/chat/completions` SSE endpoint. A trailing `/` is ignored. |
| `OPENAI_MODEL` | `gpt-4o-mini` | Sent in the request body. |
| `OPENAI_API_KEY` | empty | Sent as `Authorization: Bearer ...`. Only needed for `--mode record` (or `--mode auto` when no cassette exists yet). |
| `OPENAI_TEMPERATURE` | `0` | Sent in the request body. |

To replay your own recording strictly, run with
`--mode strict --cassette-dir .evalvcr/python-async-httpx` using the same settings.
Changing `OPENAI_BASE_URL`, `OPENAI_MODEL`, `OPENAI_TEMPERATURE`, or `--prompt`
after recording makes strict replay exit `1` with `CassetteDriftError`, because the
request fingerprint includes the URL and JSON body.

`evalvcr` scrubs `Authorization` to `[REDACTED:SECRET]` before writing the cassette
and excludes headers from the request fingerprint, so credentials never land on disk
and rotated or empty keys still replay.
