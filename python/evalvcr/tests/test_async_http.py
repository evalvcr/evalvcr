# python/evalvcr/tests/test_async_http.py
# language: Python >= 3.10 | unittest suite for async httpx-compatible streaming capture & strict VCR replay

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from evalvcr import (  # noqa: E402
    CassetteDriftError,
    CassetteMissError,
    CassetteVCR,
    validate_cassette_v1,
    wrap_async_http_client,
    wrap_http_call,
)
from evalvcr.scrub import scrub_cassette  # noqa: E402


class _FakeAsyncResponse:
    def __init__(
        self,
        *,
        status_code: int = 200,
        headers: dict[str, str] | None = None,
        chunks: list[bytes] | None = None,
        body: bytes = b"",
        fail_after: int | None = None,
    ) -> None:
        self.status_code = status_code
        self.headers = dict(headers or {})
        self._chunks = list(chunks) if chunks is not None else ([body] if body else [])
        self._fail_after = fail_after
        self.closed = False
        self.entered = False
        self.exited = False

    async def aiter_bytes(self) -> Any:
        for idx, chunk in enumerate(self._chunks):
            if self._fail_after is not None and idx >= self._fail_after:
                raise ConnectionError("simulated upstream disconnect")
            await asyncio.sleep(0)
            yield chunk

    async def aread(self) -> bytes:
        await asyncio.sleep(0)
        return b"".join(self._chunks)

    async def aclose(self) -> None:
        self.closed = True


class _FakeAsyncStreamContext:
    def __init__(self, response: _FakeAsyncResponse) -> None:
        self._response = response

    async def __aenter__(self) -> _FakeAsyncResponse:
        self._response.entered = True
        return self._response

    async def __aexit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> bool:
        self._response.exited = True
        await self._response.aclose()
        return False


class _FakeAsyncClient:
    def __init__(
        self,
        *,
        base_url: str = "",
        headers: dict[str, str] | None = None,
        stream_handler: Any = None,
        request_handler: Any = None,
        send_handler: Any = None,
    ) -> None:
        self.base_url = base_url
        self.headers = dict(headers or {})
        self._stream_handler = stream_handler
        self._request_handler = request_handler
        self._send_handler = send_handler
        self.calls: list[dict[str, Any]] = []
        self.closed = False
        self.entered = False

    def stream(self, method: str, url: str, **kwargs: Any) -> _FakeAsyncStreamContext:
        self.calls.append({"op": "stream", "method": method, "url": url, "kwargs": kwargs})
        resp = self._stream_handler(method, url, **kwargs)
        return _FakeAsyncStreamContext(resp)

    async def request(self, method: str, url: str, **kwargs: Any) -> _FakeAsyncResponse:
        self.calls.append({"op": "request", "method": method, "url": url, "kwargs": kwargs})
        return self._request_handler(method, url, **kwargs)

    async def send(self, request: Any, *, stream: bool = False, **kwargs: Any) -> _FakeAsyncResponse:
        self.calls.append({"op": "send", "method": request.method, "url": str(request.url), "stream": stream})
        return self._send_handler(request, stream=stream, **kwargs)

    async def aclose(self) -> None:
        self.closed = True

    async def __aenter__(self) -> _FakeAsyncClient:
        self.entered = True
        return self

    async def __aexit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        await self.aclose()


class _DeadAsyncClient:
    def __init__(self, base_url: str = "", headers: dict[str, str] | None = None) -> None:
        self.base_url = base_url
        self.headers = dict(headers or {})
        self.live_attempts = 0

    def stream(self, *_args: Any, **_kwargs: Any) -> Any:
        self.live_attempts += 1
        raise AssertionError("live stream() must not be called during replay/strict")

    async def request(self, *_args: Any, **_kwargs: Any) -> Any:
        self.live_attempts += 1
        raise AssertionError("live request() must not be called during replay/strict")

    async def send(self, *_args: Any, **_kwargs: Any) -> Any:
        self.live_attempts += 1
        raise AssertionError("live send() must not be called during replay/strict")


class TestAsyncHttpStreaming(unittest.TestCase):
    def test_stream_record_scrub_and_strict_replay_all_iterators(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                secret_token = "sk-proj-1234567890abcdef1234567890abcdef"
                live_resp = _FakeAsyncResponse(
                    status_code=200,
                    headers={
                        "Content-Type": "text/event-stream; charset=utf-8",
                        "Transfer-Encoding": "chunked",
                        "X-Request-Id": "req-42",
                        "Set-Cookie": "session=super-secret-cookie",
                    },
                    chunks=[
                        b'data: {"delta":"Hello "}\n\n',
                        b'data: {"delta":"contact alice@example.com"}\n\n',
                        b"data: [DONE]\n\n",
                    ],
                )
                raw_client = _FakeAsyncClient(
                    base_url="https://api.openai.com/v1",
                    headers={"Authorization": f"Bearer {secret_token}"},
                    stream_handler=lambda *_a, **_kw: live_resp,
                )

                async with CassetteVCR("async-sse", cassette_dir=tmp, mode="record") as vcr:
                    async with wrap_async_http_client(vcr, raw_client) as client:
                        async with client.stream(
                            "POST",
                            "/chat/completions",
                            params={"api_key": secret_token, "version": "1"},
                            json={
                                "model": "gpt-4o-mini",
                                "stream": True,
                                "messages": [{"role": "user", "content": "Email alice@example.com"}],
                            },
                        ) as resp:
                            self.assertEqual(resp.status_code, 200)
                            self.assertTrue(resp.is_success)
                            self.assertFalse(resp.is_closed)
                            self.assertEqual(resp.headers["content-type"], "text/event-stream; charset=utf-8")
                            self.assertNotIn("transfer-encoding", resp.headers)
                            recorded_chunks = [c async for c in resp.aiter_bytes()]
                        self.assertTrue(resp.is_closed)
                        self.assertTrue(resp.is_stream_consumed)

                self.assertTrue(live_resp.entered)
                self.assertTrue(live_resp.exited)
                self.assertTrue(live_resp.closed)
                self.assertTrue(raw_client.closed)
                self.assertEqual(len(raw_client.calls), 1)
                self.assertEqual(len(recorded_chunks), 3)

                cassette_path = Path(tmp) / "async-sse.evalvcr.json"
                raw_json = cassette_path.read_text(encoding="utf-8")
                self.assertNotIn(secret_token, raw_json)
                self.assertNotIn("alice@example.com", raw_json)
                self.assertNotIn("super-secret-cookie", raw_json)
                self.assertIn("[REDACTED:SECRET]", raw_json)
                self.assertIn("[REDACTED:PII]", raw_json)

                parsed = json.loads(raw_json)
                self.assertTrue(validate_cassette_v1(parsed).valid)
                scrub_check = scrub_cassette(parsed)
                self.assertEqual(
                    scrub_check["scrubbing"]["redactedCount"],
                    parsed["scrubbing"]["redactedCount"],
                )
                self.assertEqual(scrub_check["interactions"], parsed["interactions"])
                ix = parsed["interactions"][0]
                self.assertEqual(ix["kind"], "http.fetch")
                self.assertEqual(ix["provider"], "api.openai.com")
                self.assertEqual(len(ix["response"]["sdk"]["chunks"]), 3)

                # Replay via aiter_bytes(), aiter_lines(), aiter_text(), and aread() strictly offline
                dead = _DeadAsyncClient(
                    base_url="https://api.openai.com/v1",
                    headers={"Authorization": "Bearer sk-different-token-never-sent"},
                )

                # 1) aiter_bytes
                async with CassetteVCR("async-sse", cassette_dir=tmp, mode="strict") as vcr:
                    client = wrap_async_http_client(vcr, dead)
                    async with client.stream(
                        "POST",
                        "/chat/completions",
                        params={"api_key": "sk-proj-other999999999999999999999999", "version": "1"},
                        json={
                            "model": "gpt-4o-mini",
                            "stream": True,
                            "messages": [{"role": "user", "content": "Email bob@other.org"}],
                        },
                    ) as resp:
                        replayed_bytes = [c async for c in resp.aiter_bytes()]
                        self.assertEqual(replayed_bytes, recorded_chunks)

                # 2) aiter_lines
                async with CassetteVCR("async-sse", cassette_dir=tmp, mode="strict") as vcr:
                    client = wrap_async_http_client(vcr, dead)
                    async with client.stream(
                        "POST",
                        "/chat/completions",
                        params={"api_key": secret_token, "version": "1"},
                        json={
                            "model": "gpt-4o-mini",
                            "stream": True,
                            "messages": [{"role": "user", "content": "Email alice@example.com"}],
                        },
                    ) as resp:
                        lines = [line async for line in resp.aiter_lines()]
                        self.assertEqual(
                            lines,
                            [
                                'data: {"delta":"Hello "}',
                                "",
                                'data: {"delta":"contact [REDACTED:PII]"}',
                                "",
                                "data: [DONE]",
                                "",
                            ],
                        )

                # 3) aiter_text + aread
                async with CassetteVCR("async-sse", cassette_dir=tmp, mode="strict") as vcr:
                    client = wrap_async_http_client(vcr, dead)
                    async with client.stream(
                        "POST",
                        "/chat/completions",
                        params={"api_key": secret_token, "version": "1"},
                        json={
                            "model": "gpt-4o-mini",
                            "stream": True,
                            "messages": [{"role": "user", "content": "Email alice@example.com"}],
                        },
                    ) as resp:
                        text_parts = [t async for t in resp.aiter_text()]
                        self.assertEqual(len(text_parts), 3)
                        full_bytes = await resp.aread()
                        self.assertEqual(full_bytes.decode("utf-8"), "".join(text_parts))

                self.assertEqual(dead.live_attempts, 0)

        asyncio.run(_run())

    def test_split_boundary_secret_is_never_leaked_to_cassette(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                part1 = "sk-proj-SPLITSECRET1234"
                part2 = "567890abcdef1234567890"
                live_resp = _FakeAsyncResponse(
                    status_code=200,
                    headers={"content-type": "text/plain"},
                    chunks=[f"token={part1}".encode("utf-8"), f"{part2}\n".encode("utf-8")],
                )
                raw = _FakeAsyncClient(stream_handler=lambda *_a, **_kw: live_resp)
                async with CassetteVCR("split-secret", cassette_dir=tmp, mode="record") as vcr:
                    client = wrap_async_http_client(vcr, raw)
                    async with client.stream("GET", "https://api.example.com/events") as resp:
                        body = (await resp.aread()).decode("utf-8")
                        self.assertEqual(body, "token=[REDACTED:SECRET]\n")

                raw_text = (Path(tmp) / "split-secret.evalvcr.json").read_text(encoding="utf-8")
                self.assertNotIn("SPLITSECRET", raw_text)
                self.assertNotIn(part2, raw_text)
                self.assertIn("[REDACTED:SECRET]", raw_text)

                dead = _DeadAsyncClient()
                async with CassetteVCR("split-secret", cassette_dir=tmp, mode="strict") as vcr:
                    client = wrap_async_http_client(vcr, dead)
                    async with client.stream("GET", "https://api.example.com/events") as resp:
                        replayed = (await resp.aread()).decode("utf-8")
                        self.assertEqual(replayed, "token=[REDACTED:SECRET]\n")

        asyncio.run(_run())

    def test_request_shortcuts_and_send_stream_and_non_stream(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                def handle_request(_method: str, _url: str, **_kw: Any) -> _FakeAsyncResponse:
                    return _FakeAsyncResponse(
                        status_code=200,
                        headers={"Content-Type": "application/json", "Content-Length": "19"},
                        body=b'{"answer":"direct"}',
                    )

                def handle_send(_req: Any, *, stream: bool = False, **_kw: Any) -> _FakeAsyncResponse:
                    if stream:
                        return _FakeAsyncResponse(
                            status_code=200,
                            headers={"Content-Type": "text/event-stream"},
                            chunks=[b"data: one\n\n", b"data: two\n\n"],
                        )
                    return _FakeAsyncResponse(
                        status_code=201,
                        headers={"Content-Type": "application/json"},
                        body=b'{"created":true}',
                    )

                raw = _FakeAsyncClient(request_handler=handle_request, send_handler=handle_send)

                async with CassetteVCR("async-send", cassette_dir=tmp, mode="auto") as vcr:
                    client = wrap_async_http_client(vcr, raw)
                    r1 = await client.post("https://api.example.com/v1/ask", json={"q": "hi"})
                    self.assertEqual(r1.status_code, 200)
                    self.assertEqual(r1.json(), {"answer": "direct"})
                    self.assertNotIn("content-length", r1.headers)

                    req2 = client.build_request("POST", "https://api.example.com/v1/items", json={"name": "a"})
                    r2 = await client.send(req2, stream=False)
                    self.assertEqual(r2.status_code, 201)
                    self.assertEqual(r2.json(), {"created": True})

                    req3 = client.build_request("POST", "https://api.example.com/v1/stream", json={"stream": True})
                    r3 = await client.send(req3, stream=True)
                    self.assertFalse(r3.is_closed)
                    lines = [line async for line in r3.aiter_lines()]
                    self.assertEqual(lines, ["data: one", "", "data: two", ""])
                    await r3.aclose()
                    self.assertTrue(r3.is_closed)

                dead = _DeadAsyncClient()
                async with CassetteVCR("async-send", cassette_dir=tmp, mode="strict") as vcr:
                    client = wrap_async_http_client(vcr, dead)
                    r1_rep = await client.post("https://api.example.com/v1/ask", json={"q": "hi"})
                    self.assertEqual(r1_rep.json(), {"answer": "direct"})

                    req2_rep = client.build_request("POST", "https://api.example.com/v1/items", json={"name": "a"})
                    r2_rep = await client.send(req2_rep, stream=False)
                    self.assertEqual(r2_rep.json(), {"created": True})

                    req3_rep = client.build_request("POST", "https://api.example.com/v1/stream", json={"stream": True})
                    r3_rep = await client.send(req3_rep, stream=True)
                    self.assertEqual([line async for line in r3_rep.aiter_lines()], ["data: one", "", "data: two", ""])
                    await r3_rep.aclose()

                self.assertEqual(dead.live_attempts, 0)

        asyncio.run(_run())

    def test_drift_miss_and_unconsumed_trailing_detection(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                dead = _DeadAsyncClient()
                with self.assertRaises(CassetteMissError):
                    async with CassetteVCR("missing-async", cassette_dir=tmp, mode="strict") as vcr:
                        client = wrap_async_http_client(vcr, dead)
                        async with client.stream("POST", "https://api.example.com/chat", json={"msg": "hi"}):
                            pass

                raw = _FakeAsyncClient(
                    stream_handler=lambda *_a, **_kw: _FakeAsyncResponse(chunks=[b"ok"])
                )
                async with CassetteVCR("drift-async", cassette_dir=tmp, mode="record") as vcr:
                    client = wrap_async_http_client(vcr, raw)
                    async with client.stream("POST", "https://api.example.com/chat", json={"msg": "v1"}) as r:
                        await r.aread()
                    async with client.stream("POST", "https://api.example.com/chat", json={"msg": "v2"}) as r:
                        await r.aread()

                with self.assertRaises(CassetteDriftError) as drift_ctx:
                    async with CassetteVCR("drift-async", cassette_dir=tmp, mode="strict") as vcr:
                        client = wrap_async_http_client(vcr, dead)
                        async with client.stream("POST", "https://api.example.com/chat", json={"msg": "CHANGED"}):
                            pass
                self.assertIn("CHANGED", json.dumps(drift_ctx.exception.diffs))
                self.assertEqual(dead.live_attempts, 0)

                # Unconsumed trailing interaction triggers CassetteDriftError on VCR exit
                with self.assertRaises(CassetteDriftError):
                    async with CassetteVCR("drift-async", cassette_dir=tmp, mode="strict") as vcr:
                        client = wrap_async_http_client(vcr, dead)
                        async with client.stream("POST", "https://api.example.com/chat", json={"msg": "v1"}) as r:
                            await r.aread()

        asyncio.run(_run())

    def test_clean_close_semantics_and_midstream_upstream_error(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                failing_resp = _FakeAsyncResponse(chunks=[b"chunk1", b"chunk2"], fail_after=1)
                raw_fail = _FakeAsyncClient(stream_handler=lambda *_a, **_kw: failing_resp)

                with self.assertRaises(ConnectionError):
                    async with CassetteVCR("fail-stream", cassette_dir=tmp, mode="record") as vcr:
                        client = wrap_async_http_client(vcr, raw_fail)
                        async with client.stream("GET", "https://api.example.com/broken"):
                            pass

                # Live stream must be cleanly closed and no partial cassette saved
                self.assertTrue(failing_resp.exited)
                self.assertTrue(failing_resp.closed)
                self.assertFalse((Path(tmp) / "fail-stream.evalvcr.json").exists())

                # Record cleanly, then verify close semantics during user exception & post-close reads
                ok_resp = _FakeAsyncResponse(chunks=[b'{"ok":true}'])
                raw_ok = _FakeAsyncClient(stream_handler=lambda *_a, **_kw: ok_resp)
                async with CassetteVCR("close-check", cassette_dir=tmp, mode="record") as vcr:
                    client = wrap_async_http_client(vcr, raw_ok)
                    async with client.stream("GET", "https://api.example.com/ok") as resp:
                        # Unread stream accessing .content raises RuntimeError
                        with self.assertRaises(RuntimeError):
                            _ = resp.content
                        data = await resp.aread()
                        self.assertEqual(data, b'{"ok":true}')
                    # Already read -> .content/.json still readable after close
                    self.assertTrue(resp.is_closed)
                    self.assertEqual(resp.json(), {"ok": True})
                    # Iterating after close raises RuntimeError
                    with self.assertRaises(RuntimeError):
                        async for _ in resp.aiter_bytes():
                            pass

                # Exception inside user's `async with` still closes AsyncVCRHttpResponse cleanly
                dead = _DeadAsyncClient()
                captured_resp: Any = None
                with self.assertRaises(ValueError):
                    async with CassetteVCR("close-check", cassette_dir=tmp, mode="strict") as vcr:
                        client = wrap_async_http_client(vcr, dead)
                        async with client.stream("GET", "https://api.example.com/ok") as resp:
                            captured_resp = resp
                            self.assertFalse(resp.is_closed)
                            raise ValueError("boom in consumer")
                self.assertTrue(captured_resp.is_closed)

        asyncio.run(_run())

    def test_multibyte_utf8_crlf_chunk_size_and_binary_roundtrip(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                # Split a 4-byte UTF-8 emoji + Vietnamese text and a \r\n sequence across chunk boundaries
                utf8_full = "Xin chào 🚀\r\nDòng hai\r\ncuối"
                raw_bytes = utf8_full.encode("utf-8")
                split_emoji = raw_bytes.index(b"\xf0") + 2  # mid-emoji byte boundary
                split_crlf = raw_bytes.index(b"\r\n") + 1  # right between \r and \n
                c1 = raw_bytes[:split_emoji]
                c2 = raw_bytes[split_emoji:split_crlf]
                c3 = raw_bytes[split_crlf:]

                raw = _FakeAsyncClient(
                    stream_handler=lambda *_a, **_kw: _FakeAsyncResponse(
                        headers={"content-type": "text/plain; charset=utf-8"},
                        chunks=[c1, c2, c3],
                    )
                )
                async with CassetteVCR("utf8-split", cassette_dir=tmp, mode="record") as vcr:
                    client = wrap_async_http_client(vcr, raw)
                    async with client.stream("GET", "https://api.example.com/utf8") as resp:
                        lines = [line async for line in resp.aiter_lines()]
                        self.assertEqual(lines, ["Xin chào 🚀", "Dòng hai", "cuối"])

                dead = _DeadAsyncClient()
                async with CassetteVCR("utf8-split", cassette_dir=tmp, mode="strict") as vcr:
                    client = wrap_async_http_client(vcr, dead)
                    async with client.stream("GET", "https://api.example.com/utf8") as resp:
                        self.assertEqual([line async for line in resp.aiter_lines()], ["Xin chào 🚀", "Dòng hai", "cuối"])

                async with CassetteVCR("utf8-split", cassette_dir=tmp, mode="strict") as vcr:
                    client = wrap_async_http_client(vcr, dead)
                    async with client.stream("GET", "https://api.example.com/utf8") as resp:
                        sliced = [c async for c in resp.aiter_bytes(chunk_size=5)]
                        self.assertTrue(all(len(c) <= 5 for c in sliced))
                        self.assertEqual(b"".join(sliced), raw_bytes)

                async with CassetteVCR("utf8-split", cassette_dir=tmp, mode="strict") as vcr:
                    client = wrap_async_http_client(vcr, dead)
                    async with client.stream("GET", "https://api.example.com/utf8") as resp:
                        text_sliced = [t async for t in resp.aiter_text(chunk_size=4)]
                        self.assertTrue(all(len(t) <= 4 for t in text_sliced))
                        self.assertEqual("".join(text_sliced), utf8_full)

        asyncio.run(_run())

    def test_fingerprint_and_cassette_parity_with_wrap_http_call(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                # Record using sync wrap_http_call, replay strictly using async wrap_async_http_client.stream()
                with CassetteVCR("sync-to-async-http", cassette_dir=tmp, mode="record") as vcr:
                    http_call = wrap_http_call(
                        vcr,
                        transport=lambda _m, _u, **_kw: {
                            "status": 200,
                            "headers": {"content-type": "text/event-stream"},
                            "body": "data: alpha\n\ndata: beta\n\n",
                        },
                    )
                    res = http_call(
                        "https://api.example.com/v1/stream",
                        method="POST",
                        body={"prompt": "hello"},
                    )
                    self.assertEqual(res["status"], 200)

                dead = _DeadAsyncClient()
                async with CassetteVCR("sync-to-async-http", cassette_dir=tmp, mode="strict") as vcr:
                    client = wrap_async_http_client(vcr, dead)
                    async with client.stream(
                        "POST",
                        "https://api.example.com/v1/stream",
                        json={"prompt": "hello"},
                    ) as resp:
                        lines = [line async for line in resp.aiter_lines()]
                        self.assertEqual(lines, ["data: alpha", "", "data: beta", ""])

                self.assertEqual(dead.live_attempts, 0)

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
