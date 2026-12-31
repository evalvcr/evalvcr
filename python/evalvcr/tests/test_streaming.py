# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/tests/test_streaming.py
# language: Python >= 3.10 | unittest suite for OpenAI & Anthropic streaming VCR replay

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from evalvcr.cassette import CassetteDriftError, CassetteVCR  # noqa: E402
from evalvcr.interceptors import wrap_client  # noqa: E402


class _ModelDumpChunk:
    def __init__(self, payload: dict[str, Any]) -> None:
        self._payload = payload

    def model_dump(self, **_kwargs: Any) -> dict[str, Any]:
        return dict(self._payload)


class _ContextStream:
    def __init__(self, events: list[dict[str, Any]]) -> None:
        self._events = events

    def __enter__(self) -> list[dict[str, Any]]:
        return self._events

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> bool:
        return False


class TestStreamingReplay(unittest.TestCase):
    def test_openai_streaming_record_scrub_and_strict_replay(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            live_calls = 0

            def chat_create(**_kw: Any) -> Any:
                nonlocal live_calls
                live_calls += 1
                yield _ModelDumpChunk(
                    {"id": "c1", "choices": [{"delta": {"content": "Hello "}}]}
                )
                yield _ModelDumpChunk(
                    {
                        "id": "c1",
                        "choices": [{"delta": {"content": "alice@example.com"}, "finish_reason": "stop"}],
                        "usage": {"prompt_tokens": 11, "completion_tokens": 4, "total_tokens": 15},
                    }
                )

            def resp_create(**_kw: Any) -> Any:
                nonlocal live_calls
                live_calls += 1
                yield {"type": "response.output_text.delta", "delta": "done"}
                yield {"type": "response.completed", "status": "completed"}

            raw = SimpleNamespace(
                chat=SimpleNamespace(completions=SimpleNamespace(create=chat_create)),
                responses=SimpleNamespace(create=resp_create),
            )

            with CassetteVCR("py-openai-stream", cassette_dir=tmp, mode="record") as vcr:
                oa = wrap_client(vcr, raw, adapter="openai")
                chat_chunks = list(
                    oa.chat.completions.create(
                        model="gpt-4o-mini",
                        stream=True,
                        messages=[{"role": "user", "content": "Hi alice@example.com"}],
                    )
                )
                resp_chunks = list(
                    oa.responses.create(model="gpt-4o-mini", stream=True, input="status")
                )
                self.assertEqual(len(chat_chunks), 2)
                self.assertEqual(len(resp_chunks), 2)

            self.assertEqual(live_calls, 2)

            raw_text = (Path(tmp) / "py-openai-stream.evalvcr.json").read_text(encoding="utf-8")
            self.assertNotIn("alice@example.com", raw_text)
            self.assertIn("[REDACTED:PII]", raw_text)
            cassette = json.loads(raw_text)
            ix0 = cassette["interactions"][0]
            self.assertEqual(ix0["request"]["sdk"]["operation"], "chat.completions.create.stream")
            self.assertEqual(ix0["response"]["sdk"]["text"], "Hello [REDACTED:PII]")
            self.assertEqual(ix0["response"]["sdk"]["finishReason"], "stop")
            self.assertEqual(ix0["usage"], {"inputTokens": 11, "outputTokens": 4, "totalTokens": 15})
            ix1 = cassette["interactions"][1]
            self.assertEqual(ix1["request"]["sdk"]["operation"], "responses.create.stream")
            self.assertEqual(ix1["response"]["sdk"]["text"], "done")
            self.assertEqual(ix1["response"]["sdk"]["finishReason"], "completed")

            dead = SimpleNamespace(
                chat=SimpleNamespace(completions=SimpleNamespace(create=lambda **_k: self.fail("no live"))),
                responses=SimpleNamespace(create=lambda **_k: self.fail("no live")),
            )
            with CassetteVCR("py-openai-stream", cassette_dir=tmp, mode="strict") as vcr:
                oa_rep = wrap_client(vcr, dead, adapter="openai")
                with oa_rep.chat.completions.create(
                    model="gpt-4o-mini",
                    stream=True,
                    messages=[{"role": "user", "content": "Hi bob@other.org"}],
                ) as replayed:
                    replayed_list = list(replayed)
                self.assertEqual(len(replayed_list), 2)
                self.assertIn("[REDACTED:PII]", json.dumps(replayed_list))
                resp_stream = oa_rep.responses.create(model="gpt-4o-mini", stream=True, input="status")
                first_resp = next(resp_stream)
                resp_rep = [first_resp, *list(resp_stream)]
                self.assertEqual(len(resp_rep), 2)

            with self.assertRaises(CassetteDriftError) as drift_ctx:
                with CassetteVCR("py-openai-stream", cassette_dir=tmp, mode="strict") as vcr:
                    oa_rep = wrap_client(vcr, dead, adapter="openai")
                    list(
                        oa_rep.chat.completions.create(
                            model="gpt-4o-mini",
                            stream=True,
                            messages=[{"role": "user", "content": "DRIFT"}],
                        )
                    )
            self.assertGreater(len(drift_ctx.exception.diffs), 0)
            self.assertIn("DRIFT", json.dumps(drift_ctx.exception.diffs))

    def test_anthropic_create_stream_and_context_manager_stream(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            events_create = [
                {"type": "message_start", "message": {"id": "m1", "usage": {"input_tokens": 12}}},
                {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "alpha-"}},
                {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "beta"}},
                {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 5}},
            ]
            events_ctx = [
                {"type": "message_start", "message": {"id": "m2", "usage": {"input_tokens": 8}}},
                {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "ctx-ok"}},
                {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 3}},
            ]

            raw = SimpleNamespace(
                messages=SimpleNamespace(
                    create=lambda **_kw: iter(events_create),
                    stream=lambda **_kw: _ContextStream(events_ctx),
                )
            )

            with CassetteVCR("py-anthropic-stream", cassette_dir=tmp, mode="record") as vcr:
                ant = wrap_client(vcr, raw, adapter="anthropic")
                c1 = list(
                    ant.messages.create(
                        model="claude-sonnet-4-5",
                        stream=True,
                        messages=[{"role": "user", "content": "one"}],
                    )
                )
                with ant.messages.stream(
                    model="claude-sonnet-4-5",
                    messages=[{"role": "user", "content": "two"}],
                ) as s2:
                    c2 = list(s2)
                self.assertEqual(len(c1), 4)
                self.assertEqual(len(c2), 3)

            cassette = json.loads(
                (Path(tmp) / "py-anthropic-stream.evalvcr.json").read_text(encoding="utf-8")
            )
            self.assertEqual(cassette["interactions"][0]["response"]["sdk"]["text"], "alpha-beta")
            self.assertEqual(
                cassette["interactions"][0]["usage"],
                {"inputTokens": 12, "outputTokens": 5, "totalTokens": 17},
            )
            self.assertEqual(cassette["interactions"][1]["request"]["sdk"]["operation"], "messages.stream")
            self.assertEqual(cassette["interactions"][1]["response"]["sdk"]["text"], "ctx-ok")
            self.assertEqual(
                cassette["interactions"][1]["usage"],
                {"inputTokens": 8, "outputTokens": 3, "totalTokens": 11},
            )

            dead = SimpleNamespace(
                messages=SimpleNamespace(
                    create=lambda **_k: self.fail("no live"),
                    stream=lambda **_k: self.fail("no live"),
                )
            )
            with CassetteVCR("py-anthropic-stream", cassette_dir=tmp, mode="strict") as vcr:
                ant_rep = wrap_client(vcr, dead, adapter="anthropic")
                c1_rep = list(
                    ant_rep.messages.create(
                        model="claude-sonnet-4-5",
                        stream=True,
                        messages=[{"role": "user", "content": "one"}],
                    )
                )
                with ant_rep.messages.stream(
                    model="claude-sonnet-4-5",
                    messages=[{"role": "user", "content": "two"}],
                ) as s2_rep:
                    c2_rep = list(s2_rep)
                self.assertEqual(c1_rep, events_create)
                self.assertEqual(c2_rep, events_ctx)

    def test_strict_stream_replay_detects_prompt_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            live_calls = 0

            def chat_create(**_kw: Any) -> Any:
                nonlocal live_calls
                live_calls += 1
                yield {"choices": [{"delta": {"content": "ok"}, "finish_reason": "stop"}]}

            raw = SimpleNamespace(
                chat=SimpleNamespace(completions=SimpleNamespace(create=chat_create))
            )
            with CassetteVCR("py-stream-drift", cassette_dir=tmp, mode="record") as vcr:
                oa = wrap_client(vcr, raw, adapter="openai")
                chunks = list(
                    oa.chat.completions.create(
                        model="gpt-4o-mini",
                        stream=True,
                        messages=[{"role": "user", "content": "original"}],
                    )
                )
                self.assertEqual(len(chunks), 1)
            self.assertEqual(live_calls, 1)

            def forbidden(**_kw: Any) -> Any:
                nonlocal live_calls
                live_calls += 1
                raise AssertionError("live call forbidden")

            dead = SimpleNamespace(
                chat=SimpleNamespace(completions=SimpleNamespace(create=forbidden))
            )
            with self.assertRaises(CassetteDriftError) as drift_ctx:
                with CassetteVCR("py-stream-drift", cassette_dir=tmp, mode="strict") as vcr:
                    oa_rep = wrap_client(vcr, dead, adapter="openai")
                    list(
                        oa_rep.chat.completions.create(
                            model="gpt-4o-mini",
                            stream=True,
                            messages=[{"role": "user", "content": "changed"}],
                        )
                    )
            self.assertEqual(live_calls, 1)
            self.assertGreater(len(drift_ctx.exception.diffs), 0)
            self.assertTrue(
                any(item.get("path") and item.get("actual") != item.get("expected") for item in drift_ctx.exception.diffs)
            )
            self.assertIn("changed", json.dumps(drift_ctx.exception.diffs))


if __name__ == "__main__":
    unittest.main()
