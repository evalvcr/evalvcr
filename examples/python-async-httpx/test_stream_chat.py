# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# examples/python-async-httpx/test_stream_chat.py
# language: Python >= 3.10 | zero required external deps | unittest + optional pytest/httpx replay tests

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

EXAMPLE_DIR = Path(__file__).resolve().parent
if str(EXAMPLE_DIR) not in sys.path:
    sys.path.insert(0, str(EXAMPLE_DIR))

from evalvcr import (  # noqa: E402
    CassetteDriftError,
    CassetteVCR,
    validate_cassette_v1,
)
from evalvcr.scrub import scrub_cassette_detailed  # noqa: E402

import stream_chat  # noqa: E402

try:
    import pytest  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - allows pure-stdlib unittest execution
    pytest = None  # type: ignore[assignment]

EXPECTED_TEXT = "Hanoi is 28C and partly cloudy with a light breeze."


class _SyntheticSSEResponse:
    def __init__(self, chunks: list[bytes]) -> None:
        self.status_code = 200
        self.headers = {
            "Content-Type": "text/event-stream; charset=utf-8",
            "Transfer-Encoding": "chunked",
        }
        self._chunks = chunks
        self.closed = False

    async def aiter_bytes(self) -> Any:
        for chunk in self._chunks:
            await asyncio.sleep(0)
            yield chunk

    async def aclose(self) -> None:
        self.closed = True


class _SyntheticStreamContext:
    def __init__(self, response: _SyntheticSSEResponse) -> None:
        self._response = response

    async def __aenter__(self) -> _SyntheticSSEResponse:
        return self._response

    async def __aexit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> bool:
        await self._response.aclose()
        return False


class _SyntheticAsyncClient:
    def __init__(
        self,
        *,
        base_url: str,
        headers: dict[str, str],
        chunks: list[bytes],
    ) -> None:
        self.base_url = base_url
        self.headers = dict(headers)
        self._chunks = chunks
        self.calls = 0

    def stream(self, _method: str, _url: str, **_kwargs: Any) -> _SyntheticStreamContext:
        self.calls += 1
        return _SyntheticStreamContext(_SyntheticSSEResponse(self._chunks))

    async def aclose(self) -> None:
        return None

    async def __aenter__(self) -> _SyntheticAsyncClient:
        return self

    async def __aexit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        await self.aclose()


class TestAsyncHttpxStreamingExample(unittest.TestCase):
    def test_strict_replay_with_duck_typed_transport(self) -> None:
        async def _run() -> None:
            raw_client = stream_chat.OfflineReplayClient(
                base_url=stream_chat.DEFAULT_BASE_URL,
                headers=stream_chat.build_headers(),
            )
            async with CassetteVCR(
                stream_chat.DEFAULT_CASSETTE_NAME,
                cassette_dir=str(stream_chat.DEFAULT_CASSETTE_DIR),
                mode="strict",
            ) as vcr:
                result = await stream_chat.stream_chat_completion(
                    vcr,
                    raw_client,
                    prompt=stream_chat.DEFAULT_PROMPT,
                    model=stream_chat.DEFAULT_MODEL,
                    temperature=stream_chat.DEFAULT_TEMPERATURE,
                )

            self.assertEqual(raw_client.live_attempts, 0)
            self.assertTrue(raw_client.is_closed)
            self.assertEqual(result["statusCode"], 200)
            self.assertEqual(result["contentType"], "text/event-stream; charset=utf-8")
            self.assertEqual(result["text"], EXPECTED_TEXT)
            self.assertEqual(
                result["deltas"],
                ["Hanoi is ", "28C and partly cloudy ", "with a light breeze."],
            )
            self.assertEqual(result["chunkCount"], 4)
            self.assertEqual(result["finishReason"], "stop")
            self.assertTrue(result["done"])

            scored = stream_chat.score_stream_result(result)
            self.assertTrue(scored["passed"])
            for metric in scored["scores"].values():
                self.assertTrue(metric["passed"])
                self.assertEqual(metric["score"], 1.0)

        asyncio.run(_run())

    def test_rotated_api_key_still_replays_strictly(self) -> None:
        async def _run() -> None:
            raw_client = stream_chat.OfflineReplayClient(
                base_url=stream_chat.DEFAULT_BASE_URL,
                headers=stream_chat.build_headers("sk-rotated-key-never-sent"),
            )
            async with CassetteVCR(
                stream_chat.DEFAULT_CASSETTE_NAME,
                cassette_dir=str(stream_chat.DEFAULT_CASSETTE_DIR),
                mode="strict",
            ) as vcr:
                result = await stream_chat.stream_chat_completion(
                    vcr,
                    raw_client,
                    prompt=stream_chat.DEFAULT_PROMPT,
                    model=stream_chat.DEFAULT_MODEL,
                    temperature=stream_chat.DEFAULT_TEMPERATURE,
                )

            self.assertEqual(raw_client.live_attempts, 0)
            self.assertEqual(result["text"], EXPECTED_TEXT)

        asyncio.run(_run())

    def test_prompt_and_temperature_drift_fail_strict_replay(self) -> None:
        async def _run() -> None:
            raw_client = stream_chat.OfflineReplayClient(
                base_url=stream_chat.DEFAULT_BASE_URL,
                headers=stream_chat.build_headers(),
            )
            with self.assertRaises(CassetteDriftError):
                async with CassetteVCR(
                    stream_chat.DEFAULT_CASSETTE_NAME,
                    cassette_dir=str(stream_chat.DEFAULT_CASSETTE_DIR),
                    mode="strict",
                ) as vcr:
                    await stream_chat.stream_chat_completion(
                        vcr,
                        raw_client,
                        prompt="Give a concise one-sentence Tokyo weather summary.",
                        model=stream_chat.DEFAULT_MODEL,
                        temperature=stream_chat.DEFAULT_TEMPERATURE,
                    )

            with self.assertRaises(CassetteDriftError):
                async with CassetteVCR(
                    stream_chat.DEFAULT_CASSETTE_NAME,
                    cassette_dir=str(stream_chat.DEFAULT_CASSETTE_DIR),
                    mode="strict",
                ) as vcr:
                    await stream_chat.stream_chat_completion(
                        vcr,
                        raw_client,
                        prompt=stream_chat.DEFAULT_PROMPT,
                        model=stream_chat.DEFAULT_MODEL,
                        temperature=0.7,
                    )

            self.assertEqual(raw_client.live_attempts, 0)

        asyncio.run(_run())

    def test_record_scrub_and_strict_replay_roundtrip_without_third_party_deps(self) -> None:
        async def _run() -> None:
            secret_token = "sk-proj-1234567890abcdef1234567890abcdef"
            chunks = [
                (
                    'data: {"choices":[{"index":0,"delta":{"role":"assistant",'
                    '"content":"Contact support at alice@example.com "},"finish_reason":null}]}\n\n'
                ).encode("utf-8"),
                (
                    'data: {"choices":[{"index":0,"delta":{"content":"for Hanoi updates."},'
                    '"finish_reason":"stop"}]}\n\n'
                ).encode("utf-8"),
                b"data: [DONE]\n\n",
            ]
            live_client = _SyntheticAsyncClient(
                base_url=stream_chat.DEFAULT_BASE_URL,
                headers=stream_chat.build_headers(secret_token),
                chunks=chunks,
            )

            with tempfile.TemporaryDirectory() as tmp:
                async with CassetteVCR("roundtrip-sse", cassette_dir=tmp, mode="record") as vcr:
                    recorded = await stream_chat.stream_chat_completion(
                        vcr,
                        live_client,
                        prompt="Send Hanoi updates to alice@example.com",
                        model=stream_chat.DEFAULT_MODEL,
                        temperature=0,
                    )

                self.assertEqual(live_client.calls, 1)
                self.assertTrue(recorded["done"])

                cassette_path = Path(tmp) / "roundtrip-sse.evalvcr.json"
                raw_disk = cassette_path.read_text(encoding="utf-8")
                self.assertNotIn(secret_token, raw_disk)
                self.assertNotIn("alice@example.com", raw_disk)
                self.assertIn("[REDACTED:SECRET]", raw_disk)
                self.assertIn("[REDACTED:PII]", raw_disk)

                parsed = json.loads(raw_disk)
                self.assertTrue(validate_cassette_v1(parsed).valid)
                _scrubbed, delta = scrub_cassette_detailed(parsed)
                self.assertEqual(delta, 0)

                offline_client = stream_chat.OfflineReplayClient(
                    base_url=stream_chat.DEFAULT_BASE_URL,
                    headers=stream_chat.build_headers(),
                )
                async with CassetteVCR("roundtrip-sse", cassette_dir=tmp, mode="strict") as vcr:
                    replayed = await stream_chat.stream_chat_completion(
                        vcr,
                        offline_client,
                        prompt="Send Hanoi updates to bob@other.org",
                        model=stream_chat.DEFAULT_MODEL,
                        temperature=0,
                    )

                self.assertEqual(offline_client.live_attempts, 0)
                self.assertEqual(
                    replayed["text"],
                    "Contact support at [REDACTED:PII] for Hanoi updates.",
                )
                self.assertEqual(replayed["finishReason"], "stop")
                self.assertTrue(replayed["done"])

        asyncio.run(_run())

    def test_strict_replay_with_optional_httpx_async_client(self) -> None:
        try:
            import httpx  # type: ignore[import-not-found]
        except ImportError:
            self.skipTest("httpx is not installed in this Python interpreter")

        async def _run() -> None:
            live_attempts = 0

            def _forbid_network(_request: Any) -> Any:
                nonlocal live_attempts
                live_attempts += 1
                raise AssertionError("httpx MockTransport must never run during strict replay")

            raw_client = stream_chat.build_async_client(
                base_url=stream_chat.DEFAULT_BASE_URL,
                api_key="",
                live=False,
                use_httpx=True,
                transport=httpx.MockTransport(_forbid_network),
            )
            self.assertIsInstance(raw_client, httpx.AsyncClient)

            async with CassetteVCR(
                stream_chat.DEFAULT_CASSETTE_NAME,
                cassette_dir=str(stream_chat.DEFAULT_CASSETTE_DIR),
                mode="strict",
            ) as vcr:
                result = await stream_chat.stream_chat_completion(
                    vcr,
                    raw_client,
                    prompt=stream_chat.DEFAULT_PROMPT,
                    model=stream_chat.DEFAULT_MODEL,
                    temperature=stream_chat.DEFAULT_TEMPERATURE,
                )

            self.assertEqual(live_attempts, 0)
            self.assertTrue(raw_client.is_closed)
            self.assertEqual(result["text"], EXPECTED_TEXT)
            self.assertTrue(stream_chat.score_stream_result(result)["passed"])

        asyncio.run(_run())


if pytest is not None:

    @pytest.mark.evalvcr(
        cassette=stream_chat.DEFAULT_CASSETTE_NAME,
        cassette_dir=str(stream_chat.DEFAULT_CASSETTE_DIR),
        mode="strict",
    )
    def test_pytest_fixture_strict_replay(evalvcr_cassette: CassetteVCR) -> None:
        """Replay the checked-in SSE cassette through the evalvcr pytest11 fixture."""
        raw_client = stream_chat.OfflineReplayClient(
            base_url=stream_chat.DEFAULT_BASE_URL,
            headers=stream_chat.build_headers(),
        )
        result = asyncio.run(
            stream_chat.stream_chat_completion(
                evalvcr_cassette,
                raw_client,
                prompt=stream_chat.DEFAULT_PROMPT,
                model=stream_chat.DEFAULT_MODEL,
                temperature=stream_chat.DEFAULT_TEMPERATURE,
            )
        )
        assert raw_client.live_attempts == 0
        assert result["text"] == EXPECTED_TEXT
        assert stream_chat.score_stream_result(result)["passed"] is True


if __name__ == "__main__":
    unittest.main()
