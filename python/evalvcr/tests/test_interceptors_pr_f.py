# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/tests/test_interceptors_pr_f.py
# language: Python >= 3.10 | unittest suite for PR-F (EV-09, EV-12, EV-14, EV-27, RUN-D02..D06)

from __future__ import annotations

from array import array
import asyncio
import base64
from collections.abc import AsyncIterator
import functools
import http.server
import io
import json
import sys
import tempfile
import threading
import unittest
from unittest.mock import AsyncMock, patch
import urllib.error
import warnings
from email.message import Message
from pathlib import Path
from types import SimpleNamespace
from typing import Any

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from evalvcr import (  # noqa: E402
    DEFAULT_MAX_CAPTURE_BYTES,
    DEFAULT_MAX_HTTP_RESPONSE_BYTES,
    DEFAULT_MAX_STREAM_CHUNKS,
    CassetteVCR,
    GeminiReplayResponse,
    doctor_cassette,
    doctor_summary_to_sarif,
    verify_artifact_file,
    wrap_client,
    wrap_google_genai,
    wrap_http_call,
)
from evalvcr.interceptors import _AsyncRecordingStream, _RecordingStream  # noqa: E402


class _SyncCtxStream:
    def __init__(self, gen_factory: Any) -> None:
        self._gen_factory = gen_factory
        self._gen: Any = None
        self.exited = False

    def __enter__(self) -> Any:
        self._gen = self._gen_factory()
        return self._gen

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> bool:
        self.exited = True
        if self._gen is not None and callable(getattr(self._gen, "close", None)):
            self._gen.close()
        return False


class _AsyncCtxStream:
    def __init__(self, agen_factory: Any) -> None:
        self._agen_factory = agen_factory
        self._agen: Any = None
        self.exited = False

    async def __aenter__(self) -> Any:
        self._agen = self._agen_factory()
        return self._agen

    async def __aexit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> bool:
        self.exited = True
        if self._agen is not None and callable(getattr(self._agen, "aclose", None)):
            await self._agen.aclose()
        return False


class _LocalTestServer:
    def __init__(self, handler_cls: type[http.server.BaseHTTPRequestHandler]) -> None:
        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> _LocalTestServer:
        self._thread.start()
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


class TestInterceptorsPrF(unittest.TestCase):
    def test_constants_exported_and_bounds_validation(self) -> None:
        self.assertEqual(DEFAULT_MAX_STREAM_CHUNKS, 10_000)
        self.assertEqual(DEFAULT_MAX_CAPTURE_BYTES, 10 * 1024 * 1024)
        self.assertEqual(DEFAULT_MAX_HTTP_RESPONSE_BYTES, 10 * 1024 * 1024)

        with tempfile.TemporaryDirectory() as tmp:
            vcr = CassetteVCR("bounds-val", cassette_dir=tmp, mode="record")
            dummy_gemini = SimpleNamespace(models=SimpleNamespace(generate_content=lambda **_k: {}))
            for bad in (0, -5, True, False, 1.5, "10", None):
                with self.subTest(bad=bad):
                    with self.assertRaises(ValueError):
                        wrap_client(vcr, lambda **_k: {}, max_stream_chunks=bad)  # type: ignore[arg-type]
                    with self.assertRaises(ValueError):
                        wrap_client(vcr, lambda **_k: {}, max_capture_bytes=bad)  # type: ignore[arg-type]
                    with self.assertRaises(ValueError):
                        wrap_google_genai(vcr, dummy_gemini, max_stream_chunks=bad)  # type: ignore[arg-type]
                    with self.assertRaises(ValueError):
                        wrap_google_genai(vcr, dummy_gemini, max_capture_bytes=bad)  # type: ignore[arg-type]
                    with self.assertRaises(ValueError):
                        wrap_http_call(vcr, max_response_bytes=bad)  # type: ignore[arg-type]

    # RUN-D03 / EV-09: Real-time sync stream-through ordering across OpenAI, Anthropic, and Gemini
    def test_run_d03_sync_stream_through_real_time_ordering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            oa_gate = {"allow_second": False, "second_emitted": False}
            ant_gate = {"allow_second": False, "second_emitted": False}
            gem_gate = {"allow_second": False, "second_emitted": False}

            def oa_chat_stream(**_kw: Any) -> Any:
                yield {"choices": [{"delta": {"content": "first-"}}]}
                if not oa_gate["allow_second"]:
                    raise AssertionError("OpenAI stream buffered eagerly before chunk 1 was consumed")
                oa_gate["second_emitted"] = True
                yield {"choices": [{"delta": {"content": "second"}, "finish_reason": "stop"}]}

            def ant_stream_factory() -> Any:
                yield {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "ant-1-"}}
                if not ant_gate["allow_second"]:
                    raise AssertionError("Anthropic stream buffered eagerly before chunk 1 was consumed")
                ant_gate["second_emitted"] = True
                yield {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "ant-2"}}
                yield {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 4}}

            def gem_stream(**_kw: Any) -> Any:
                yield {"candidates": [{"content": {"parts": [{"text": "gem-1-"}]}}]}
                if not gem_gate["allow_second"]:
                    raise AssertionError("Gemini stream buffered eagerly before chunk 1 was consumed")
                gem_gate["second_emitted"] = True
                yield {"candidates": [{"content": {"parts": [{"text": "gem-2"}]}, "finishReason": "STOP"}]}

            raw_client = SimpleNamespace(
                chat=SimpleNamespace(completions=SimpleNamespace(create=oa_chat_stream)),
                messages=SimpleNamespace(stream=lambda **_kw: _SyncCtxStream(ant_stream_factory)),
                models=SimpleNamespace(generate_content_stream=gem_stream),
            )

            cpath = Path(tmp) / "run-d03-sync.evalvcr.json"
            with CassetteVCR("run-d03-sync", cassette_path=cpath, mode="record") as vcr:
                client = wrap_client(vcr, raw_client)

                # OpenAI: chunk 1 arrives before chunk 2 is produced
                s_oa = client.chat.completions.create(model="gpt-4o-mini", stream=True, messages=[{"role": "user", "content": "hi"}])
                c1 = next(s_oa)
                self.assertEqual(c1.choices[0].delta.content, "first-")
                self.assertFalse(oa_gate["second_emitted"])
                oa_gate["allow_second"] = True
                rest_oa = list(s_oa)
                self.assertTrue(oa_gate["second_emitted"])
                self.assertEqual(len(rest_oa), 1)
                self.assertEqual(s_oa.get_final_text(), "first-second")

                # Anthropic messages.stream: chunk 1 arrives before chunk 2 is produced
                with client.messages.stream(model="claude-sonnet-4-5", messages=[{"role": "user", "content": "hi"}]) as s_ant:
                    a1 = next(s_ant)
                    self.assertEqual(a1["delta"]["text"], "ant-1-")
                    self.assertFalse(ant_gate["second_emitted"])
                    ant_gate["allow_second"] = True
                    self.assertEqual(s_ant.get_final_text(), "ant-1-ant-2")
                    self.assertTrue(ant_gate["second_emitted"])
                    self.assertEqual(s_ant.get_final_message()["finish_reason"], "end_turn")

                # Gemini generate_content_stream: chunk 1 arrives before chunk 2 is produced
                s_gem = client.models.generate_content_stream(model="gemini-2.5-flash", contents="hi")
                g1 = next(s_gem)
                self.assertEqual(g1.text, "gem-1-")
                self.assertFalse(gem_gate["second_emitted"])
                gem_gate["allow_second"] = True
                rest_gem = list(s_gem)
                self.assertTrue(gem_gate["second_emitted"])
                self.assertEqual([g1.text, *(c.text for c in rest_gem)], ["gem-1-", "gem-2"])

            # Strict offline replay matches recorded streams bit-for-bit.
            dead = SimpleNamespace(
                chat=SimpleNamespace(completions=SimpleNamespace(create=lambda **_k: self.fail("no live"))),
                messages=SimpleNamespace(stream=lambda **_k: self.fail("no live")),
                models=SimpleNamespace(generate_content_stream=lambda **_k: self.fail("no live")),
            )
            with CassetteVCR("run-d03-sync", cassette_path=cpath, mode="strict", profile="strict") as vcr:
                rep = wrap_client(vcr, dead)
                s_oa_r = rep.chat.completions.create(model="gpt-4o-mini", stream=True, messages=[{"role": "user", "content": "hi"}])
                self.assertEqual("".join(s_oa_r.text_stream), "first-second")
                with rep.messages.stream(model="claude-sonnet-4-5", messages=[{"role": "user", "content": "hi"}]) as s_ant_r:
                    self.assertEqual(s_ant_r.get_final_text(), "ant-1-ant-2")
                g_chunks = list(rep.models.generate_content_stream(model="gemini-2.5-flash", contents="hi"))
                self.assertEqual([c.text for c in g_chunks], ["gem-1-", "gem-2"])

    def test_sync_early_abort_mid_stream_error_and_final_text_drain(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            closed_flags = {"close_stream": False, "break_ctx": False, "mid_err": False}

            def gen_close(**_kw: Any) -> Any:
                try:
                    yield {"choices": [{"delta": {"content": "a"}}]}
                    yield {"choices": [{"delta": {"content": "b"}}]}
                finally:
                    closed_flags["close_stream"] = True

            def gen_ctx() -> Any:
                try:
                    yield {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "x"}}
                    yield {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "y"}}
                finally:
                    closed_flags["break_ctx"] = True

            def gen_err(**_kw: Any) -> Any:
                try:
                    yield {"choices": [{"delta": {"content": "ok"}}]}
                    raise RuntimeError("upstream socket reset")
                finally:
                    closed_flags["mid_err"] = True

            def gen_drain(**_kw: Any) -> Any:
                yield {"choices": [{"delta": {"content": "drained-"}}]}
                yield {"choices": [{"delta": {"content": "ok"}, "finish_reason": "stop"}]}

            cpath = Path(tmp) / "abort-and-drain.evalvcr.json"
            with CassetteVCR("abort-and-drain", cassette_path=cpath, mode="record") as vcr:
                # 1. Early close() aborts recording and runs generator finally.
                oa1 = wrap_client(vcr, SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=gen_close))))
                s1 = oa1.chat.completions.create(model="gpt-4o-mini", stream=True, messages=[{"role": "user", "content": "1"}])
                self.assertEqual(next(s1).choices[0].delta.content, "a")
                s1.close()
                self.assertTrue(closed_flags["close_stream"])

                # 2. Early break inside `with` exits upstream context manager and commits 0.
                ctx_obj = _SyncCtxStream(gen_ctx)
                ant = wrap_client(vcr, SimpleNamespace(messages=SimpleNamespace(stream=lambda **_kw: ctx_obj)))
                with ant.messages.stream(model="claude-sonnet-4-5", messages=[{"role": "user", "content": "2"}]) as s2:
                    for _chunk in s2:
                        break
                self.assertTrue(ctx_obj.exited)
                self.assertTrue(closed_flags["break_ctx"])

                # 3. Mid-stream exception propagates and commits 0.
                oa_err = wrap_client(vcr, SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=gen_err))))
                with self.assertRaisesRegex(RuntimeError, "upstream socket reset"):
                    list(oa_err.chat.completions.create(model="gpt-4o-mini", stream=True, messages=[{"role": "user", "content": "3"}]))
                self.assertTrue(closed_flags["mid_err"])

                # 4. Subsequent recording via get_final_text() without prior iteration drains & commits at seq=0.
                oa_ok = wrap_client(vcr, SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=gen_drain))))
                s_ok = oa_ok.chat.completions.create(model="gpt-4o-mini", stream=True, messages=[{"role": "user", "content": "4"}])
                self.assertEqual(s_ok.get_final_text(), "drained-ok")

            saved = json.loads(cpath.read_text(encoding="utf-8"))
            self.assertEqual(len(saved["interactions"]), 1)
            self.assertEqual(saved["interactions"][0]["seq"], 0)
            self.assertEqual(saved["interactions"][0]["response"]["sdk"]["text"], "drained-ok")

    def test_sync_and_async_stream_bounds_enforcement(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Sync max_stream_chunks breach (OpenAI + Gemini)
            flags = {"oa_closed": False, "gem_closed": False, "bytes_closed": False}

            def many_chunks(**_kw: Any) -> Any:
                try:
                    for idx in range(5):
                        yield {"choices": [{"delta": {"content": f"c{idx}"}}]}
                finally:
                    flags["oa_closed"] = True

            def many_gem(**_kw: Any) -> Any:
                try:
                    for idx in range(5):
                        yield {"candidates": [{"content": {"parts": [{"text": f"g{idx}"}]}}]}
                finally:
                    flags["gem_closed"] = True

            def huge_chunks(**_kw: Any) -> Any:
                try:
                    yield {"choices": [{"delta": {"content": "x" * 120}}]}
                finally:
                    flags["bytes_closed"] = True

            cpath = Path(tmp) / "sync-bounds.evalvcr.json"
            with CassetteVCR("sync-bounds", cassette_path=cpath, mode="record") as vcr:
                oa_chunk_cap = wrap_client(
                    vcr,
                    SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=many_chunks))),
                    max_stream_chunks=2,
                )
                with self.assertRaisesRegex(ValueError, "max_stream_chunks"):
                    list(oa_chunk_cap.chat.completions.create(model="gpt-4o-mini", stream=True, messages=[]))
                self.assertTrue(flags["oa_closed"])

                gem_chunk_cap = wrap_google_genai(
                    vcr,
                    SimpleNamespace(models=SimpleNamespace(generate_content_stream=many_gem)),
                    max_stream_chunks=2,
                )
                with self.assertRaisesRegex(ValueError, "max_stream_chunks"):
                    list(gem_chunk_cap.models.generate_content_stream(model="gemini-2.5-flash", contents="hi"))
                self.assertTrue(flags["gem_closed"])

                oa_byte_cap = wrap_client(
                    vcr,
                    SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=huge_chunks))),
                    max_capture_bytes=64,
                )
                with self.assertRaisesRegex(ValueError, "max_capture_bytes"):
                    list(oa_byte_cap.chat.completions.create(model="gpt-4o-mini", stream=True, messages=[]))
                self.assertTrue(flags["bytes_closed"])

            saved = json.loads(cpath.read_text(encoding="utf-8"))
            self.assertEqual(saved["interactions"], [])

            # Async max_stream_chunks & max_capture_bytes breach
            async def _run_async_bounds() -> None:
                aflags = {"chunks_closed": False, "bytes_closed": False}

                async def async_many(**_kw: Any) -> Any:
                    async def _gen() -> Any:
                        try:
                            for idx in range(5):
                                yield {"choices": [{"delta": {"content": f"a{idx}"}}]}
                        finally:
                            aflags["chunks_closed"] = True

                    return _gen()

                async def async_huge(**_kw: Any) -> Any:
                    async def _gen() -> Any:
                        try:
                            yield {"choices": [{"delta": {"content": "y" * 120}}]}
                        finally:
                            aflags["bytes_closed"] = True

                    return _gen()

                apath = Path(tmp) / "async-bounds.evalvcr.json"
                async with CassetteVCR("async-bounds", cassette_path=apath, mode="record") as avcr:
                    oa_c = wrap_client(
                        avcr,
                        SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=async_many))),
                        max_stream_chunks=2,
                    )
                    stream_c = await oa_c.chat.completions.create(model="gpt-4o-mini", stream=True, messages=[])
                    with self.assertRaisesRegex(ValueError, "max_stream_chunks"):
                        async for _ in stream_c:
                            pass
                    self.assertTrue(aflags["chunks_closed"])

                    oa_b = wrap_client(
                        avcr,
                        SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=async_huge))),
                        max_capture_bytes=64,
                    )
                    stream_b = await oa_b.chat.completions.create(model="gpt-4o-mini", stream=True, messages=[])
                    with self.assertRaisesRegex(ValueError, "max_capture_bytes"):
                        async for _ in stream_b:
                            pass
                    self.assertTrue(aflags["bytes_closed"])

                asaved = json.loads(apath.read_text(encoding="utf-8"))
                self.assertEqual(asaved["interactions"], [])

            asyncio.run(_run_async_bounds())

    # AsyncOpenAI, AsyncAnthropic, async callable, lambda-returning-coroutine safety, strict offline replay
    def test_async_clients_and_awaitable_safety_guard(self) -> None:
        async def _scenario() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                cpath = Path(tmp) / "async-all.evalvcr.json"
                oa_gate = asyncio.Event()
                ant_gate = asyncio.Event()
                ant_abort_closed = {"closed": False}

                async def oa_chat_create(**kw: Any) -> Any:
                    if kw.get("stream"):
                        async def _gen() -> Any:
                            yield {"choices": [{"delta": {"content": "aoa-1-"}}]}
                            await oa_gate.wait()
                            yield {
                                "choices": [{"delta": {"content": "aoa-2"}, "finish_reason": "stop"}],
                                "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5},
                            }

                        return _gen()
                    return {
                        "choices": [{"message": {"content": "oa-non-stream"}, "finish_reason": "stop"}],
                        "usage": {"prompt_tokens": 2, "completion_tokens": 1, "total_tokens": 3},
                    }

                async def oa_resp_create(**kw: Any) -> Any:
                    if kw.get("stream"):
                        async def _gen() -> Any:
                            yield {"type": "response.output_text.delta", "delta": "resp-stream"}
                            yield {"type": "response.completed", "status": "completed"}

                        return _gen()
                    return {"output_text": "resp-non-stream", "status": "completed"}

                async def ant_msg_create(**kw: Any) -> Any:
                    if kw.get("stream"):
                        async def _gen() -> Any:
                            yield {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "ant-create-stream"}}
                            yield {"type": "message_delta", "delta": {"stop_reason": "end_turn"}}

                        return _gen()
                    return {"content": [{"type": "text", "text": "ant-non-stream"}], "stop_reason": "end_turn"}

                def ant_msg_stream(**kw: Any) -> Any:
                    if kw.get("messages", [{}])[0].get("content") == "abort-me":
                        async def _abort_gen() -> Any:
                            try:
                                yield {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "partial"}}
                                yield {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "never"}}
                            finally:
                                ant_abort_closed["closed"] = True

                        return _AsyncCtxStream(_abort_gen)

                    async def _gen() -> Any:
                        yield {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "ant-ctx-1-"}}
                        await ant_gate.wait()
                        yield {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "ant-ctx-2"}}
                        yield {"type": "message_delta", "delta": {"stop_reason": "end_turn"}}

                    return _AsyncCtxStream(_gen)

                async def async_callable_fn(**_kw: Any) -> dict[str, Any]:
                    return {"text": "async-callable-ok"}

                async def inner_coro(**kw: Any) -> Any:
                    if kw.get("stream"):
                        async def _gen() -> Any:
                            yield {"choices": [{"delta": {"content": "lambda-stream-ok"}, "finish_reason": "stop"}]}

                        return _gen()
                    return {"text": "lambda-coro-ok"}

                raw_async_client = SimpleNamespace(
                    chat=SimpleNamespace(completions=SimpleNamespace(create=oa_chat_create)),
                    responses=SimpleNamespace(create=oa_resp_create),
                    messages=SimpleNamespace(create=ant_msg_create, stream=ant_msg_stream),
                )

                with warnings.catch_warnings(record=True) as caught_warnings:
                    warnings.simplefilter("always", RuntimeWarning)
                    async with CassetteVCR("async-all", cassette_path=cpath, mode="record", profile="strict") as vcr:
                        client = wrap_client(vcr, raw_async_client)

                        # 1. AsyncOpenAI non-stream + stream with real-time gate
                        r1 = await client.chat.completions.create(model="gpt-4o-mini", messages=[{"role": "user", "content": "ns"}])
                        self.assertEqual(r1.choices[0].message.content, "oa-non-stream")

                        s_oa = await client.chat.completions.create(model="gpt-4o-mini", stream=True, messages=[{"role": "user", "content": "st"}])
                        first_oa = await s_oa.__anext__()
                        self.assertEqual(first_oa.choices[0].delta.content, "aoa-1-")
                        oa_gate.set()
                        rest_oa = [chunk async for chunk in s_oa]
                        self.assertEqual(len(rest_oa), 1)
                        self.assertEqual(await s_oa.get_final_text(), "aoa-1-aoa-2")

                        # 2. AsyncOpenAI responses non-stream + stream
                        r_resp = await client.responses.create(model="gpt-4o-mini", input="ns")
                        self.assertEqual(r_resp.output_text, "resp-non-stream")
                        s_resp = await client.responses.create(model="gpt-4o-mini", stream=True, input="st")
                        self.assertEqual([t async for t in s_resp.text_stream], ["resp-stream"])

                        # 3. AsyncAnthropic messages.create + async with messages.stream + early break abort
                        r_ant = await client.messages.create(model="claude-sonnet-4-5", messages=[{"role": "user", "content": "ns"}])
                        self.assertEqual(r_ant.content[0].text, "ant-non-stream")
                        s_ant_c = await client.messages.create(model="claude-sonnet-4-5", stream=True, messages=[{"role": "user", "content": "st"}])
                        self.assertEqual(await s_ant_c.get_final_text(), "ant-create-stream")

                        async with client.messages.stream(model="claude-sonnet-4-5", messages=[{"role": "user", "content": "abort-me"}]) as s_abort:
                            async for _ in s_abort:
                                break
                        self.assertTrue(ant_abort_closed["closed"])

                        async with client.messages.stream(model="claude-sonnet-4-5", messages=[{"role": "user", "content": "ctx"}]) as s_ctx:
                            ev1 = await s_ctx.__anext__()
                            self.assertEqual(ev1["delta"]["text"], "ant-ctx-1-")
                            ant_gate.set()
                            self.assertEqual(await s_ctx.get_final_text(), "ant-ctx-1-ant-ctx-2")
                            self.assertEqual((await s_ctx.get_final_message())["finish_reason"], "end_turn")

                        # 4. Async callable + functools.partial + decorated async + AsyncMock (mode-independent is_async=None)
                        w_callable = wrap_client(vcr, async_callable_fn, provider="custom-async")
                        r_call = await w_callable(prompt="hi")
                        self.assertEqual(r_call.text, "async-callable-ok")

                        partial_async = functools.partial(async_callable_fn, tag="p")
                        w_partial = wrap_client(vcr, partial_async, provider="partial-async")
                        self.assertEqual((await w_partial(prompt="p")).text, "async-callable-ok")

                        @functools.wraps(async_callable_fn)
                        def decorated_async(**kw: Any) -> Any:
                            return async_callable_fn(**kw)

                        w_decorated = wrap_client(vcr, decorated_async, provider="decorated-async")
                        self.assertEqual((await w_decorated(prompt="d")).text, "async-callable-ok")

                        mock_async = AsyncMock(return_value={"text": "mock-async-ok"})
                        w_mock = wrap_client(vcr, mock_async, provider="mock-async")
                        self.assertEqual((await w_mock(prompt="m")).text, "mock-async-ok")

                        # 5. Lambda returning coroutine with explicit is_async=True (same contract in record & replay)
                        w_lambda = wrap_client(
                            vcr,
                            lambda **kw: inner_coro(**kw),
                            provider="lambda-coro",
                            is_async=True,
                        )
                        r_lam = await w_lambda(prompt="safe")
                        self.assertEqual(r_lam.text, "lambda-coro-ok")
                        s_lam = await w_lambda(prompt="safe-stream", stream=True)
                        self.assertEqual(await s_lam.get_final_text(), "lambda-stream-ok")

                        # 6. Bare lambda returning coroutine with is_async=None fails fast with TypeError, 0 warnings, 0 corruption
                        w_bad_lambda = wrap_client(vcr, lambda **kw: inner_coro(**kw), provider="bad-lambda")
                        with self.assertRaisesRegex(TypeError, "is_async=True"):
                            w_bad_lambda(prompt="boom")
                        self.assertEqual(vcr._pending_raw_snapshots, {})

                    unawaited = [w for w in caught_warnings if "never awaited" in str(w.message)]
                    self.assertEqual(unawaited, [])

                saved = json.loads(cpath.read_text(encoding="utf-8"))
                self.assertEqual(len(saved["interactions"]), 13)

                # Strict offline replay with throwing dead async upstreams (identical is_async settings)
                async def _dead_async(**_kw: Any) -> Any:
                    raise AssertionError("live async call must not run in strict replay")

                def _dead_sync(**_kw: Any) -> Any:
                    raise AssertionError("live sync call must not run in strict replay")

                @functools.wraps(_dead_async)
                def _dead_decorated(**kw: Any) -> Any:
                    return _dead_async(**kw)

                dead_client = SimpleNamespace(
                    chat=SimpleNamespace(completions=SimpleNamespace(create=_dead_async)),
                    responses=SimpleNamespace(create=_dead_async),
                    messages=SimpleNamespace(create=_dead_async, stream=_dead_sync),
                )
                async with CassetteVCR("async-all", cassette_path=cpath, mode="strict", profile="strict") as rvcr:
                    rc = wrap_client(rvcr, dead_client)
                    self.assertEqual(
                        (await rc.chat.completions.create(model="gpt-4o-mini", messages=[{"role": "user", "content": "ns"}])).choices[0].message.content,
                        "oa-non-stream",
                    )
                    rs_oa = await rc.chat.completions.create(model="gpt-4o-mini", stream=True, messages=[{"role": "user", "content": "st"}])
                    self.assertEqual("".join([t async for t in rs_oa.text_stream]), "aoa-1-aoa-2")
                    self.assertEqual(
                        (await rc.responses.create(model="gpt-4o-mini", input="ns")).output_text,
                        "resp-non-stream",
                    )
                    rs_resp = await rc.responses.create(model="gpt-4o-mini", stream=True, input="st")
                    self.assertEqual(await rs_resp.get_final_text(), "resp-stream")
                    self.assertEqual(
                        (await rc.messages.create(model="claude-sonnet-4-5", messages=[{"role": "user", "content": "ns"}])).content[0].text,
                        "ant-non-stream",
                    )
                    rs_ant_c = await rc.messages.create(model="claude-sonnet-4-5", stream=True, messages=[{"role": "user", "content": "st"}])
                    self.assertEqual(await rs_ant_c.get_final_text(), "ant-create-stream")
                    async with rc.messages.stream(model="claude-sonnet-4-5", messages=[{"role": "user", "content": "ctx"}]) as rs_ctx:
                        self.assertEqual(await rs_ctx.get_final_text(), "ant-ctx-1-ant-ctx-2")
                    r_call_w = wrap_client(rvcr, _dead_async, provider="custom-async")
                    self.assertEqual((await r_call_w(prompt="hi")).text, "async-callable-ok")
                    r_partial_w = wrap_client(
                        rvcr, functools.partial(_dead_async, tag="p"), provider="partial-async"
                    )
                    self.assertEqual((await r_partial_w(prompt="p")).text, "async-callable-ok")
                    r_dec_w = wrap_client(rvcr, _dead_decorated, provider="decorated-async")
                    self.assertEqual((await r_dec_w(prompt="d")).text, "async-callable-ok")
                    r_mock_w = wrap_client(
                        rvcr,
                        AsyncMock(side_effect=AssertionError("no live mock")),
                        provider="mock-async",
                    )
                    self.assertEqual((await r_mock_w(prompt="m")).text, "mock-async-ok")
                    r_lam_w = wrap_client(rvcr, _dead_sync, provider="lambda-coro", is_async=True)
                    self.assertEqual((await r_lam_w(prompt="safe")).text, "lambda-coro-ok")
                    rs_lam = await r_lam_w(prompt="safe-stream", stream=True)
                    self.assertEqual(await rs_lam.get_final_text(), "lambda-stream-ok")

        asyncio.run(_scenario())

    # RUN-D06 / EV-27 & EV-14: wrap_http_call response bounds, binary capture policy, and doctor finding
    def test_wrap_http_call_bounds_binary_policy_and_doctor(self) -> None:
        png_bytes = b"\x89PNG\r\n\x1a\n\x00\x01\xff\xfe"

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, _fmt: str, *_args: Any) -> None:
                return

            def do_HEAD(self) -> None:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", "100")
                self.end_headers()

            def do_GET(self) -> None:
                if self.path == "/not-modified":
                    self.send_response(304)
                    self.send_header("Content-Length", "100")
                    self.end_headers()
                    return
                if self.path == "/compact-json":
                    body = b'{"a":1}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/big-cl":
                    body = b"A" * 512
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/big-stream":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.end_headers()
                    for _ in range(16):
                        try:
                            self.wfile.write(b"B" * 64)
                            self.wfile.flush()
                        except OSError:
                            break
                    return
                if self.path == "/binary":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(png_bytes)))
                    self.end_headers()
                    self.wfile.write(png_bytes)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

        with _LocalTestServer(_Handler) as srv, tempfile.TemporaryDirectory() as tmp:
            # 1. Oversized Content-Length and unbounded streaming body rejected via max_response_bytes
            with CassetteVCR("http-bounds", cassette_dir=tmp, mode="record") as vcr:
                http_capped = wrap_http_call(vcr, max_response_bytes=128)
                with self.assertRaisesRegex(ValueError, "Content-Length"):
                    http_capped(f"{srv.url}/big-cl")
                with self.assertRaisesRegex(ValueError, "max_response_bytes"):
                    http_capped(f"{srv.url}/big-stream")
                # Custom transport oversized response also rejected.
                http_custom = wrap_http_call(
                    vcr,
                    transport=lambda *_a, **_kw: {"status": 200, "headers": {}, "body": "Z" * 200},
                    max_response_bytes=128,
                )
                with self.assertRaisesRegex(ValueError, "max_response_bytes"):
                    http_custom("https://api.example.test/custom-big")

            # 2. Strict profile rejects binary by default; standard allows & marks opaqueBinary
            strict_path = Path(tmp) / "http-strict-bin.evalvcr.json"
            with CassetteVCR("http-strict-bin", cassette_path=strict_path, mode="record", profile="strict") as svcr:
                http_strict = wrap_http_call(svcr)
                with self.assertRaisesRegex(ValueError, "Binary HTTP response capture is disabled"):
                    http_strict(f"{srv.url}/binary")

            std_path = Path(tmp) / "http-std-bin.evalvcr.json"
            with CassetteVCR("http-std-bin", cassette_path=std_path, mode="record", profile="standard") as vcr_std:
                http_std = wrap_http_call(vcr_std)
                rec_resp = http_std(f"{srv.url}/binary")
                self.assertEqual(rec_resp["body"], png_bytes)

            # Explicit allow_binary_capture=True works in strict profile too.
            strict_opt_path = Path(tmp) / "http-strict-opt.evalvcr.json"
            with CassetteVCR("http-strict-opt", cassette_path=strict_opt_path, mode="record", profile="strict") as vcr_opt:
                http_opt = wrap_http_call(vcr_opt, allow_binary_capture=True)
                self.assertEqual(http_opt(f"{srv.url}/binary")["body"], png_bytes)

            saved = json.loads(std_path.read_text(encoding="utf-8"))
            chunk0 = saved["interactions"][0]["response"]["sdk"]["chunks"][0]
            self.assertEqual(chunk0["encoding"], "base64")
            self.assertTrue(chunk0["opaqueBinary"])
            self.assertEqual(chunk0["byteLength"], len(png_bytes))
            self.assertEqual(chunk0["contentType"], "application/octet-stream")

            # Verify passes cleanly on saved binary cassette.
            vres = verify_artifact_file(std_path, tmp)
            self.assertTrue(vres["ok"], vres["issues"])

            # Strict offline replay reproduces exact binary bytes.
            with CassetteVCR("http-std-bin", cassette_path=std_path, mode="strict", profile="strict") as rep_vcr:
                http_rep = wrap_http_call(rep_vcr, transport=lambda *_a, **_kw: self.fail("no live"))
                replayed = http_rep(f"{srv.url}/binary")
                self.assertEqual(replayed["body"], png_bytes)

            # Doctor emits evalvcr/doctor-opaque-binary-payload (info) with Python remediation and SARIF includes it.
            doc = doctor_cassette(saved, file="http-std-bin.evalvcr.json")
            self.assertTrue(doc["ok"])
            bin_findings = [
                f for f in doc["findings"] if f["ruleId"] == "evalvcr/doctor-opaque-binary-payload"
            ]
            self.assertEqual(len(bin_findings), 1)
            self.assertEqual(bin_findings[0]["severity"], "info")
            self.assertEqual(bin_findings[0]["path"], "interactions[0].response.sdk.chunks")
            self.assertIn("wrap_http_call(..., allow_binary_capture=False)", bin_findings[0]["remediation"])
            self.assertNotIn("allowBinaryCapture", bin_findings[0]["remediation"])
            sarif = doctor_summary_to_sarif(doc)
            rules_by_id = {r["id"]: r for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
            self.assertIn("evalvcr/doctor-opaque-binary-payload", rules_by_id)
            self.assertIn(
                "wrap_http_call(..., allow_binary_capture=False)",
                rules_by_id["evalvcr/doctor-opaque-binary-payload"]["help"]["text"],
            )

            # Fix #9: memoryview byte length uses nbytes (not element count len())
            with CassetteVCR("http-memview", cassette_dir=tmp, mode="record") as vcr_mv:
                mv_payload = memoryview(array("I", [1, 2, 3, 4]))  # 4 items, 16 bytes
                http_mv = wrap_http_call(
                    vcr_mv,
                    transport=lambda *_a, **_kw: {
                        "status": 200,
                        "headers": {"content-type": "application/octet-stream"},
                        "body": mv_payload,
                    },
                    max_response_bytes=4,
                )
                with self.assertRaisesRegex(ValueError, "max_response_bytes"):
                    http_mv("https://api.example.test/mv")

            # Fix #10: HEAD and 304 bodyless responses with Content-Length: 100 pass max_response_bytes=10
            with CassetteVCR("http-bodyless", cassette_dir=tmp, mode="record") as vcr_bl:
                http_bl = wrap_http_call(vcr_bl, max_response_bytes=10)
                head_res = http_bl(f"{srv.url}/head-check", method="HEAD")
                self.assertEqual(head_res["status"], 200)
                not_mod_res = http_bl(f"{srv.url}/not-modified", method="GET")
                self.assertEqual(not_mod_res["status"], 304)

            # Fix #11: Compact 7-byte JSON {"a":1} passes max_response_bytes=7 and fails max_response_bytes=6
            compact_path = Path(tmp) / "http-compact.evalvcr.json"
            with CassetteVCR("http-compact", cassette_path=compact_path, mode="record") as vcr_c7:
                http_c7 = wrap_http_call(vcr_c7, max_response_bytes=7)
                c7_res = http_c7(f"{srv.url}/compact-json")
                self.assertEqual(c7_res["body"], {"a": 1})
                http_c6 = wrap_http_call(vcr_c7, max_response_bytes=6)
                with self.assertRaisesRegex(ValueError, "Content-Length"):
                    http_c6(f"{srv.url}/compact-json")
            compact_saved = compact_path.read_text(encoding="utf-8")
            self.assertNotIn("_evalvcr_raw_byte_length", compact_saved)

            # UTF-8 text with binary Content-Type scrubs PII before base64 encoding.
            pii_email = "secretuser" + "@example.com"
            pii_path = Path(tmp) / "http-bin-pii.evalvcr.json"
            with CassetteVCR("http-bin-pii", cassette_path=pii_path, mode="record") as vcr_pii:
                http_pii = wrap_http_call(
                    vcr_pii,
                    transport=lambda *_a, **_kw: {
                        "status": 200,
                        "headers": {"content-type": "application/octet-stream"},
                        "body": f"owner={pii_email}",
                    },
                )
                http_pii("https://api.example.test/export")
            pii_saved = json.loads(pii_path.read_text(encoding="utf-8"))
            self.assertNotIn(pii_email, json.dumps(pii_saved))
            b64_data = pii_saved["interactions"][0]["response"]["sdk"]["chunks"][0]["data"]
            self.assertNotIn(pii_email, base64.b64decode(b64_data).decode("utf-8"))

    # Fixes #12, #13, #14, #15: Docstring contract, raising cleanup discard, async close(), await stream.close()
    def test_stream_cleanup_exhaustion_errors_and_async_close_contract(self) -> None:
        self.assertIn("finally", _RecordingStream.__doc__ or "")
        self.assertIn("finally", _AsyncRecordingStream.__doc__ or "")

        with tempfile.TemporaryDirectory() as tmp:
            # #12 sync: early break with try/finally stream.close() closes upstream & commits 0
            sync_closed = {"closed": False}

            def sync_gen(**_kw: Any) -> Any:
                try:
                    yield {"choices": [{"delta": {"content": "one"}}]}
                    yield {"choices": [{"delta": {"content": "two"}}]}
                finally:
                    sync_closed["closed"] = True

            s_path = Path(tmp) / "finally-close.evalvcr.json"
            with CassetteVCR("finally-close", cassette_path=s_path, mode="record") as vcr:
                oa = wrap_client(vcr, SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=sync_gen))))
                stream = oa.chat.completions.create(model="gpt-4o-mini", stream=True, messages=[])
                try:
                    for _item in stream:
                        break
                finally:
                    stream.close()
                self.assertTrue(sync_closed["closed"])
                self.assertEqual(vcr._pending_raw_snapshots, {})
            self.assertEqual(json.loads(s_path.read_text(encoding="utf-8"))["interactions"], [])

            # #13 sync: raising close() on exhaustion discards pending recording cleanly
            class _RaisingCloseSyncIter:
                def __init__(self) -> None:
                    self._done = False

                def __iter__(self) -> _RaisingCloseSyncIter:
                    return self

                def __next__(self) -> dict[str, Any]:
                    if self._done:
                        raise StopIteration
                    self._done = True
                    return {"choices": [{"delta": {"content": "ok"}}]}

                def close(self) -> None:
                    raise RuntimeError("sync close boom")

            rc_path = Path(tmp) / "raising-close-sync.evalvcr.json"
            with CassetteVCR("raising-close-sync", cassette_path=rc_path, mode="record") as vcr_rc:
                oa_rc = wrap_client(
                    vcr_rc,
                    SimpleNamespace(
                        chat=SimpleNamespace(completions=SimpleNamespace(create=lambda **_k: _RaisingCloseSyncIter()))
                    ),
                )
                rs = oa_rc.chat.completions.create(model="gpt-4o-mini", stream=True, messages=[])
                with self.assertRaisesRegex(RuntimeError, "sync close boom"):
                    list(rs)
                self.assertTrue(rs._settled)
                self.assertEqual(vcr_rc._pending_raw_snapshots, {})
            self.assertEqual(json.loads(rc_path.read_text(encoding="utf-8"))["interactions"], [])

        async def _async_cleanup_checks() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                # #13 async: raising aclose() on exhaustion discards pending recording cleanly
                class _RaisingCloseAsyncIter:
                    def __init__(self) -> None:
                        self._done = False

                    def __aiter__(self) -> _RaisingCloseAsyncIter:
                        return self

                    async def __anext__(self) -> dict[str, Any]:
                        if self._done:
                            raise StopAsyncIteration
                        self._done = True
                        return {"choices": [{"delta": {"content": "ok"}}]}

                    async def aclose(self) -> None:
                        raise RuntimeError("async close boom")

                arc_path = Path(tmp) / "raising-close-async.evalvcr.json"
                async with CassetteVCR("raising-close-async", cassette_path=arc_path, mode="record") as avcr_rc:
                    async def _open_raising(**_kw: Any) -> Any:
                        return _RaisingCloseAsyncIter()

                    oa_arc = wrap_client(
                        avcr_rc,
                        SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=_open_raising))),
                    )
                    ars = await oa_arc.chat.completions.create(model="gpt-4o-mini", stream=True, messages=[])
                    with self.assertRaisesRegex(RuntimeError, "async close boom"):
                        async for _ in ars:
                            pass
                    self.assertTrue(ars._settled)
                    self.assertEqual(avcr_rc._pending_raw_snapshots, {})
                self.assertEqual(json.loads(arc_path.read_text(encoding="utf-8"))["interactions"], [])

                # #14 & #15: async iterable exposing ONLY `async def close()` + `await stream.close()` in record & replay
                close_only_flag = {"closed": False}

                class _AsyncCloseOnlyIter:
                    def __init__(self) -> None:
                        self._items = iter(
                            [
                                {"choices": [{"delta": {"content": "first"}}]},
                                {"choices": [{"delta": {"content": "second"}, "finish_reason": "stop"}]},
                            ]
                        )

                    def __aiter__(self) -> _AsyncCloseOnlyIter:
                        return self

                    async def __anext__(self) -> dict[str, Any]:
                        try:
                            return next(self._items)
                        except StopIteration as stop_exc:
                            raise StopAsyncIteration from stop_exc

                    async def close(self) -> None:
                        close_only_flag["closed"] = True

                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter("always", RuntimeWarning)
                    co_path = Path(tmp) / "async-close-only.evalvcr.json"
                    async with CassetteVCR("async-close-only", cassette_path=co_path, mode="record") as avcr_co:
                        async def _open_co(**_kw: Any) -> Any:
                            return _AsyncCloseOnlyIter()

                        oa_co = wrap_client(
                            avcr_co,
                            SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=_open_co))),
                        )
                        # Early break with `finally: await stream.close()` (#12, #14, #15 record)
                        st_abort = await oa_co.chat.completions.create(model="gpt-4o-mini", stream=True, messages=[{"role": "user", "content": "abort"}])
                        try:
                            async for _ in st_abort:
                                break
                        finally:
                            await st_abort.close()
                        self.assertTrue(close_only_flag["closed"])
                        self.assertEqual(avcr_co._pending_raw_snapshots, {})

                        # Full stream commits cleanly and awaits async close() on exhaustion
                        close_only_flag["closed"] = False
                        st_full = await oa_co.chat.completions.create(model="gpt-4o-mini", stream=True, messages=[{"role": "user", "content": "full"}])
                        self.assertEqual(await st_full.get_final_text(), "firstsecond")
                        self.assertTrue(close_only_flag["closed"])

                    # #15 replay: `await replay_stream.close()` works cleanly without TypeError
                    async def _dead_async(**_kw: Any) -> Any:
                        raise AssertionError("no live")

                    async with CassetteVCR("async-close-only", cassette_path=co_path, mode="strict") as rvcr_co:
                        oa_rep = wrap_client(
                            rvcr_co,
                            SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=_dead_async))),
                        )
                        st_rep = await oa_rep.chat.completions.create(model="gpt-4o-mini", stream=True, messages=[{"role": "user", "content": "full"}])
                        first = await st_rep.__anext__()
                        self.assertEqual(first.choices[0].delta.content, "first")
                        await st_rep.close()
                        with self.assertRaises(StopAsyncIteration):
                            await st_rep.__anext__()

                unawaited = [w for w in caught if "never awaited" in str(w.message)]
                self.assertEqual(unawaited, [])

        asyncio.run(_async_cleanup_checks())

    # RUN-D02 / EV-12: Fail-closed _WrappedNamespace in replay/strict/auto-replay
    def test_fail_closed_wrapped_namespace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cpath = Path(tmp) / "fc.evalvcr.json"
            raw = SimpleNamespace(
                secret_helper=lambda: "bypass",
                chat=SimpleNamespace(
                    extra_method=lambda: "bypass",
                    completions=SimpleNamespace(
                        create=lambda **_kw: {"choices": [{"message": {"content": "ok"}}]},
                        beta=lambda: "bypass",
                    ),
                ),
                models=SimpleNamespace(
                    generate_content=lambda **_kw: {"text": "gem-ok"},
                    unwrapped=lambda: "bypass",
                ),
            )
            with CassetteVCR("fc", cassette_path=cpath, mode="record") as vcr_rec:
                wrapped = wrap_client(vcr_rec, raw)
                wrapped.chat.completions.create(model="gpt-4o-mini", messages=[])
                with self.assertRaises(AttributeError):
                    _ = wrapped.secret_helper
                with self.assertRaises(AttributeError):
                    _ = wrapped.chat.extra_method
                with self.assertRaises(AttributeError):
                    _ = wrapped.chat.completions.beta

            for mode in ("replay", "strict", "auto"):
                with CassetteVCR("fc", cassette_path=cpath, mode=mode) as vcr_rep:
                    wrapped = wrap_client(vcr_rep, raw)
                    self.assertEqual(
                        wrapped.chat.completions.create(model="gpt-4o-mini", messages=[]).choices[0].message.content,
                        "ok",
                    )
                    with self.assertRaises(AttributeError):
                        _ = wrapped.secret_helper
                    with self.assertRaises(AttributeError):
                        _ = wrapped.chat.extra_method
                    with self.assertRaises(AttributeError):
                        _ = wrapped.chat.completions.beta
                    gem = wrap_google_genai(vcr_rep, raw)
                    with self.assertRaises(AttributeError):
                        _ = gem.secret_helper
                    with self.assertRaises(AttributeError):
                        _ = gem.models.unwrapped

    # Round-2 CodeRabbit fixes #6, #7, #8, #9
    def test_round2_http_error_close_direct_async_iterator_and_gemini_async_and_ctx_replay(self) -> None:
        # #6: oversized urllib.error.HTTPError always closes its underlying connection
        closed = {"flag": False}

        class _TrackedHTTPError(urllib.error.HTTPError):
            def close(self) -> None:
                closed["flag"] = True
                super().close()

        hdrs = Message()
        hdrs["Content-Length"] = "500"
        hdrs["Content-Type"] = "text/plain"
        fake_err = _TrackedHTTPError(
            "https://api.example.test/err",
            502,
            "Bad Gateway",
            hdrs,
            io.BytesIO(b"X" * 500),
        )
        with tempfile.TemporaryDirectory() as tmp:
            with CassetteVCR("r2-httperr", cassette_dir=tmp, mode="record") as vcr:
                http_call = wrap_http_call(vcr, max_response_bytes=32)
                with patch("urllib.request.urlopen", side_effect=fake_err):
                    with self.assertRaisesRegex(ValueError, "Content-Length"):
                        http_call("https://api.example.test/err")
                self.assertTrue(closed["flag"])

        # #9: sync Gemini generate_content_stream replay supports `with` and `close()` and yields GeminiReplayResponse
        with tempfile.TemporaryDirectory() as tmp:
            gpath = Path(tmp) / "r2-gem-sync.evalvcr.json"
            sync_gem = SimpleNamespace(
                models=SimpleNamespace(
                    generate_content_stream=lambda **_kw: iter(
                        [
                            {"candidates": [{"content": {"parts": [{"text": "g-a-"}]}}]},
                            {"candidates": [{"content": {"parts": [{"text": "g-b"}]}, "finishReason": "STOP"}]},
                        ]
                    )
                )
            )
            with CassetteVCR("r2-gem-sync", cassette_path=gpath, mode="record") as vcr:
                g = wrap_google_genai(vcr, sync_gem)
                with g.models.generate_content_stream(model="gemini-2.5-flash", contents="hi") as s_rec:
                    self.assertEqual([c.text for c in s_rec], ["g-a-", "g-b"])

            dead_gem = SimpleNamespace(
                models=SimpleNamespace(generate_content_stream=lambda **_kw: self.fail("no live"))
            )
            with CassetteVCR("r2-gem-sync", cassette_path=gpath, mode="strict") as rvcr:
                gr = wrap_google_genai(rvcr, dead_gem)
                with gr.models.generate_content_stream(model="gemini-2.5-flash", contents="hi") as s_rep:
                    first = next(s_rep)
                    self.assertIsInstance(first, GeminiReplayResponse)
                    self.assertEqual(first.text, "g-a-")
                    rest = list(s_rep)
                    self.assertEqual([c.text for c in rest], ["g-b"])
                    s_rep.close()
                    self.assertEqual(list(s_rep), [])

        # #7 & #8: direct `-> AsyncIterator[...]` factory + async google-genai (is_async=None & is_async=True)
        async def _async_r2() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                # #7: sync factory annotated `-> AsyncIterator[...]` works directly with `async for` in record & replay
                apath = Path(tmp) / "r2-direct-aiter.evalvcr.json"

                def direct_stream_factory(**_kw: Any) -> AsyncIterator[dict[str, Any]]:
                    async def _gen() -> AsyncIterator[dict[str, Any]]:
                        yield {"choices": [{"delta": {"content": "dir-1-"}}]}
                        yield {"choices": [{"delta": {"content": "dir-2"}, "finish_reason": "stop"}]}

                    return _gen()

                def dead_direct_factory(**_kw: Any) -> AsyncIterator[dict[str, Any]]:
                    raise AssertionError("live direct async iterator factory must not run in replay")

                async with CassetteVCR("r2-direct-aiter", cassette_path=apath, mode="record") as vcr:
                    wf = wrap_client(vcr, direct_stream_factory, provider="direct-aiter")
                    chunks = [c async for c in wf(prompt="hi")]
                    self.assertEqual(
                        [c.choices[0].delta.content for c in chunks],
                        ["dir-1-", "dir-2"],
                    )
                async with CassetteVCR("r2-direct-aiter", cassette_path=apath, mode="strict") as rvcr:
                    wfr = wrap_client(rvcr, dead_direct_factory, provider="direct-aiter")
                    rchunks = [c async for c in wfr(prompt="hi")]
                    self.assertEqual(
                        [c.choices[0].delta.content for c in rchunks],
                        ["dir-1-", "dir-2"],
                    )

                # #8: async google-genai via wrap_client (is_async=None and is_async=True)
                gem_apath = Path(tmp) / "r2-gem-async.evalvcr.json"

                async def async_gem_gen(**_kw: Any) -> dict[str, Any]:
                    return {"candidates": [{"content": {"parts": [{"text": "agem-ns"}]}, "finishReason": "STOP"}]}

                async def async_gem_stream(**_kw: Any) -> Any:
                    async def _gen() -> Any:
                        yield {"candidates": [{"content": {"parts": [{"text": "agem-1-"}]}}]}
                        yield {"candidates": [{"content": {"parts": [{"text": "agem-2"}]}, "finishReason": "STOP"}]}

                    return _gen()

                async_gem_client = SimpleNamespace(
                    models=SimpleNamespace(
                        generate_content=async_gem_gen,
                        generate_content_stream=async_gem_stream,
                    )
                )
                lambda_gem_client = SimpleNamespace(
                    models=SimpleNamespace(
                        generate_content=lambda **kw: async_gem_gen(**kw),
                        generate_content_stream=lambda **kw: async_gem_stream(**kw),
                    )
                )

                async with CassetteVCR("r2-gem-async", cassette_path=gem_apath, mode="record", profile="strict") as gvcr:
                    gc_auto = wrap_client(gvcr, async_gem_client)
                    res_ns = await gc_auto.models.generate_content(model="gemini-2.5-flash", contents="auto-ns")
                    self.assertIsInstance(res_ns, GeminiReplayResponse)
                    self.assertEqual(res_ns.text, "agem-ns")

                    st_auto = await gc_auto.models.generate_content_stream(model="gemini-2.5-flash", contents="auto-st")
                    auto_chunks = [c async for c in st_auto]
                    self.assertTrue(all(isinstance(c, GeminiReplayResponse) for c in auto_chunks))
                    self.assertEqual([c.text for c in auto_chunks], ["agem-1-", "agem-2"])

                    gc_explicit = wrap_client(gvcr, lambda_gem_client, is_async=True)
                    res_exp = await gc_explicit.models.generate_content(model="gemini-2.5-flash", contents="exp-ns")
                    self.assertEqual(res_exp.text, "agem-ns")
                    st_exp = await gc_explicit.models.generate_content_stream(model="gemini-2.5-flash", contents="exp-st")
                    self.assertEqual([c.text async for c in st_exp], ["agem-1-", "agem-2"])

                async def _dead_gem_async(**_kw: Any) -> Any:
                    raise AssertionError("live async gemini must not run in replay")

                def _dead_gem_sync(**_kw: Any) -> Any:
                    raise AssertionError("live sync gemini must not run in replay")

                dead_auto_gem = SimpleNamespace(
                    models=SimpleNamespace(
                        generate_content=_dead_gem_async,
                        generate_content_stream=_dead_gem_async,
                    )
                )
                dead_exp_gem = SimpleNamespace(
                    models=SimpleNamespace(
                        generate_content=_dead_gem_sync,
                        generate_content_stream=_dead_gem_sync,
                    )
                )
                async with CassetteVCR("r2-gem-async", cassette_path=gem_apath, mode="strict", profile="strict") as grvcr:
                    gr_auto = wrap_client(grvcr, dead_auto_gem)
                    self.assertEqual(
                        (await gr_auto.models.generate_content(model="gemini-2.5-flash", contents="auto-ns")).text,
                        "agem-ns",
                    )
                    rst_auto = await gr_auto.models.generate_content_stream(model="gemini-2.5-flash", contents="auto-st")
                    async with rst_auto as rs:
                        r_auto_chunks = [c async for c in rs]
                    self.assertTrue(all(isinstance(c, GeminiReplayResponse) for c in r_auto_chunks))
                    self.assertEqual([c.text for c in r_auto_chunks], ["agem-1-", "agem-2"])

                    gr_exp = wrap_client(grvcr, dead_exp_gem, is_async=True)
                    self.assertEqual(
                        (await gr_exp.models.generate_content(model="gemini-2.5-flash", contents="exp-ns")).text,
                        "agem-ns",
                    )
                    rst_exp = await gr_exp.models.generate_content_stream(model="gemini-2.5-flash", contents="exp-st")
                    self.assertEqual([c.text async for c in rst_exp], ["agem-1-", "agem-2"])

        asyncio.run(_async_r2())


if __name__ == "__main__":
    unittest.main()
