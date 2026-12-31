# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/tests/test_gemini.py
# language: Python >= 3.10 | unittest suite for `wrap_google_genai` & `wrap_client` Gemini support

from __future__ import annotations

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
    CassetteVCR,
    GeminiReplayResponse,
    wrap_client,
    wrap_google_genai,
)


class _FakePydanticGeminiResponse:
    def __init__(self, text: str, calls: list[dict[str, Any]] | None = None) -> None:
        self._text = text
        self._calls = calls or []

    @property
    def text(self) -> str:
        return self._text

    def model_dump(self, **_kwargs: Any) -> dict[str, Any]:
        parts: list[dict[str, Any]] = [{"text": self._text}]
        for call in self._calls:
            parts.append({"functionCall": call})
        return {
            "modelVersion": "gemini-2.5-flash",
            "candidates": [{"content": {"role": "model", "parts": parts}, "finishReason": "STOP"}],
            "usageMetadata": {
                "promptTokenCount": 14,
                "candidatesTokenCount": 9,
                "totalTokenCount": 23,
            },
        }


class _FakeGeminiModels:
    def __init__(self) -> None:
        self.calls = 0
        self.stream_calls = 0

    def generate_content(self, *, model: str, contents: str, **_kwargs: Any) -> Any:
        self.calls += 1
        return _FakePydanticGeminiResponse(
            f"Reply from {model}: {contents}",
            [{"id": "fc_py_1", "name": "lookup_policy", "args": {"topic": "refunds"}}],
        )

    def generate_content_stream(self, *, model: str, contents: str, **_kwargs: Any) -> Any:
        self.stream_calls += 1
        yield _FakePydanticGeminiResponse("Part 1 ")
        yield _FakePydanticGeminiResponse("Part 2")

    def passthrough_name(self) -> str:
        return "models-passthrough-ok"


class _FakeGeminiClient:
    def __init__(self) -> None:
        self.models = _FakeGeminiModels()
        self.tag = "client-passthrough-ok"


class _DeadGeminiModels:
    def generate_content(self, **_kwargs: Any) -> Any:
        raise RuntimeError("live call forbidden")

    def generate_content_stream(self, **_kwargs: Any) -> Any:
        raise RuntimeError("live stream forbidden")


class _DeadGeminiClient:
    def __init__(self) -> None:
        self.models = _DeadGeminiModels()


class TestGoogleGenAIInterceptor(unittest.TestCase):
    def test_record_and_strict_replay_generate_content_and_stream(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            live_client = _FakeGeminiClient()

            vcr_rec = CassetteVCR("py-gemini", cassette_dir=tmp_path, mode="record")
            wrapped = wrap_google_genai(vcr_rec, live_client)
            self.assertEqual(wrapped.tag, "client-passthrough-ok")
            self.assertEqual(wrapped.models.passthrough_name(), "models-passthrough-ok")

            res = wrapped.models.generate_content(
                model="models/gemini-2.5-flash",
                contents="Refund rules for user@example.com",
            )
            self.assertIsInstance(res, GeminiReplayResponse)
            self.assertIsInstance(res, dict)
            self.assertIn("Reply from", res.text or "")
            self.assertEqual(len(res.function_calls), 1)
            self.assertEqual(res.function_calls[0]["name"], "lookup_policy")

            stream_chunks = list(
                wrapped.models.generate_content_stream(
                    model="gemini-2.5-flash",
                    contents="Stream test",
                )
            )
            self.assertEqual([c.text for c in stream_chunks], ["Part 1 ", "Part 2"])
            vcr_rec.save()

            self.assertEqual(live_client.models.calls, 1)
            self.assertEqual(live_client.models.stream_calls, 1)

            cassette_file = tmp_path / "py-gemini.evalvcr.json"
            raw_text = cassette_file.read_text(encoding="utf-8")
            self.assertNotIn("user@example.com", raw_text)
            cassette = json.loads(raw_text)
            self.assertEqual(cassette["interactions"][0]["provider"], "google")
            self.assertEqual(
                cassette["interactions"][0]["request"]["target"],
                "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent",
            )
            self.assertEqual(
                cassette["interactions"][0]["usage"],
                {"inputTokens": 14, "outputTokens": 9, "totalTokens": 23},
            )

            # Strict replay offline with wrap_client auto-detection
            vcr_strict = CassetteVCR("py-gemini", cassette_dir=tmp_path, mode="strict")
            dead_wrapped = wrap_client(vcr_strict, _DeadGeminiClient())
            replayed = dead_wrapped.models.generate_content(
                model="models/gemini-2.5-flash",
                contents="Refund rules for another@domain.org",
            )
            self.assertIn("[REDACTED:PII]", replayed.text or "")
            self.assertEqual(replayed.function_calls[0]["name"], "lookup_policy")

            replayed_stream = list(
                dead_wrapped.models.generate_content_stream(
                    model="gemini-2.5-flash",
                    contents="Stream test",
                )
            )
            self.assertEqual([c["text"] for c in replayed_stream], ["Part 1 ", "Part 2"])
            vcr_strict.verify_complete()

            # Drift detected on changed prompt
            vcr_drift = CassetteVCR("py-gemini", cassette_dir=tmp_path, mode="strict")
            drift_wrapped = wrap_google_genai(vcr_drift, _DeadGeminiClient())
            with self.assertRaises(CassetteDriftError):
                drift_wrapped.models.generate_content(
                    model="gemini-2.5-flash",
                    contents="Totally different prompt",
                )

    def test_wrap_google_genai_rejects_client_without_models(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vcr = CassetteVCR("invalid", cassette_dir=tmp, mode="replay")
            with self.assertRaises(TypeError):
                wrap_google_genai(vcr, object())


if __name__ == "__main__":
    unittest.main()
