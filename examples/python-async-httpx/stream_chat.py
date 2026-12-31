# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# examples/python-async-httpx/stream_chat.py
# language: Python >= 3.10 | zero required external deps | async httpx SSE streaming VCR example

from __future__ import annotations

import argparse
import asyncio
import json
import math
import os
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

from evalvcr import (
    CassetteDriftError,
    CassetteMissError,
    CassetteVCR,
    contains,
    pii_leak_guard,
    sanitize_cassette_name,
    scrub_text,
    secret_leak_guard,
    wrap_async_http_client,
)

DEFAULT_BASE_URL = "https://api.openai.com/v1"
DEFAULT_MODEL = "gpt-4o-mini"
DEFAULT_TEMPERATURE: int | float = 0
DEFAULT_PROMPT = "Give a concise one-sentence Hanoi weather summary."
DEFAULT_EXPECTED_SUBSTRING = "Hanoi"
DEFAULT_CASSETTE_NAME = "async-httpx--sse-chat-turn"
DEFAULT_CASSETTE_DIR = Path(__file__).resolve().parent / "cassettes"


class OfflineReplayClient:
    """Zero-dependency duck-typed AsyncClient guard for offline strict/replay runs."""

    def __init__(
        self,
        *,
        base_url: str = DEFAULT_BASE_URL,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        self.base_url = base_url
        self.headers = dict(headers or {})
        self.is_closed = False
        self.live_attempts = 0

    def stream(self, *_args: Any, **_kwargs: Any) -> Any:
        self.live_attempts += 1
        raise AssertionError("Offline strict replay must never invoke live HTTP transport")

    async def request(self, *_args: Any, **_kwargs: Any) -> Any:
        self.live_attempts += 1
        raise AssertionError("Offline strict replay must never invoke live HTTP transport")

    async def send(self, *_args: Any, **_kwargs: Any) -> Any:
        self.live_attempts += 1
        raise AssertionError("Offline strict replay must never invoke live HTTP transport")

    async def aclose(self) -> None:
        self.is_closed = True

    async def __aenter__(self) -> OfflineReplayClient:
        return self

    async def __aexit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        await self.aclose()


def resolve_config(env: Mapping[str, str] | None = None) -> dict[str, Any]:
    source = env if env is not None else os.environ
    base_url = (source.get("OPENAI_BASE_URL") or DEFAULT_BASE_URL).strip().rstrip("/")
    if not base_url:
        raise ValueError("OPENAI_BASE_URL must not be empty")
    model = (source.get("OPENAI_MODEL") or DEFAULT_MODEL).strip()
    if not model:
        raise ValueError("OPENAI_MODEL must not be empty")
    raw_temp = (source.get("OPENAI_TEMPERATURE") or str(DEFAULT_TEMPERATURE)).strip()
    try:
        parsed_temp = float(raw_temp)
    except ValueError as exc:
        raise ValueError(f"Invalid OPENAI_TEMPERATURE: {raw_temp!r}") from exc
    if not math.isfinite(parsed_temp):
        raise ValueError(f"Invalid OPENAI_TEMPERATURE: {raw_temp!r}")
    temperature: int | float = int(parsed_temp) if parsed_temp.is_integer() else parsed_temp
    api_key = source.get("OPENAI_API_KEY") or ""
    return {
        "base_url": base_url,
        "model": model,
        "temperature": temperature,
        "api_key": api_key,
    }


def build_headers(api_key: str = "") -> dict[str, str]:
    headers = {"Accept": "text/event-stream"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    return headers


def build_async_client(
    *,
    base_url: str,
    api_key: str = "",
    live: bool = False,
    use_httpx: bool = False,
    transport: Any = None,
) -> Any:
    headers = build_headers(api_key)
    if not live and not use_httpx:
        return OfflineReplayClient(base_url=base_url, headers=headers)

    try:
        import httpx  # type: ignore[import-not-found]
    except ImportError as exc:
        reason = "Live recording" if live else "--use-httpx"
        raise RuntimeError(
            f"{reason} requires httpx (`pip install httpx`). "
            "Offline strict replay works with zero third-party packages."
        ) from exc

    resolved_transport = transport
    if not live and resolved_transport is None:

        def _forbid_network(_request: Any) -> Any:
            raise AssertionError("Offline strict replay must never invoke live HTTP transport")

        resolved_transport = httpx.MockTransport(_forbid_network)

    return httpx.AsyncClient(
        base_url=base_url,
        headers=headers,
        transport=resolved_transport,
    )


async def stream_chat_completion(
    vcr: CassetteVCR,
    raw_client: Any,
    *,
    prompt: str = DEFAULT_PROMPT,
    model: str | None = None,
    temperature: int | float | None = None,
) -> dict[str, Any]:
    if model is None or temperature is None:
        cfg = resolve_config()
        resolved_model = model if model is not None else cfg["model"]
        resolved_temp = temperature if temperature is not None else cfg["temperature"]
    else:
        resolved_model = model
        resolved_temp = temperature

    payload = {
        "model": resolved_model,
        "temperature": resolved_temp,
        "stream": True,
        "messages": [{"role": "user", "content": prompt}],
    }

    deltas: list[str] = []
    chunk_count = 0
    finish_reason: str | None = None
    done = False

    async with wrap_async_http_client(vcr, raw_client) as client:
        async with client.stream("POST", "/chat/completions", json=payload) as resp:
            resp.raise_for_status()
            status_code = resp.status_code
            content_type = resp.headers.get("content-type", "")

            async for line in resp.aiter_lines():
                if not line or line.startswith(":"):
                    continue
                if not line.startswith("data:"):
                    continue
                data = line[6:] if line.startswith("data: ") else line[5:]
                if data == "[DONE]":
                    done = True
                    break
                event = json.loads(data)
                chunk_count += 1
                choices = event.get("choices") or []
                if choices and isinstance(choices[0], dict):
                    delta = choices[0].get("delta") or {}
                    piece = delta.get("content")
                    if isinstance(piece, str) and piece:
                        deltas.append(piece)
                    reason = choices[0].get("finish_reason")
                    if isinstance(reason, str) and reason:
                        finish_reason = reason

    return {
        "text": "".join(deltas),
        "deltas": deltas,
        "chunkCount": chunk_count,
        "finishReason": finish_reason,
        "done": done,
        "statusCode": status_code,
        "contentType": content_type,
    }


def score_stream_result(
    result: Mapping[str, Any],
    *,
    expected_substring: str | None = DEFAULT_EXPECTED_SUBSTRING,
) -> dict[str, Any]:
    text = str(result.get("text", ""))
    scores: dict[str, Any] = {
        "secretLeakGuard": secret_leak_guard()({"output": text}),
        "piiLeakGuard": pii_leak_guard()({"output": text}),
    }
    if expected_substring:
        scores["contains"] = contains()({"output": text, "expected": expected_substring})

    scorers_ok = all(item.get("passed") is True for item in scores.values())
    stream_ok = (
        bool(text.strip())
        and result.get("done") is True
        and int(result.get("chunkCount", 0)) >= 1
    )
    return {
        "passed": scorers_ok and stream_ok,
        "scores": scores,
    }


async def run_example(
    *,
    mode: str = "strict",
    cassette: str = DEFAULT_CASSETTE_NAME,
    cassette_dir: str | Path = DEFAULT_CASSETTE_DIR,
    prompt: str = DEFAULT_PROMPT,
    use_httpx: bool = False,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    cfg = resolve_config(env)
    cassette_path = Path(cassette_dir) / f"{sanitize_cassette_name(cassette)}.evalvcr.json"
    needs_live = mode == "record" or (mode == "auto" and not cassette_path.exists())
    raw_client = build_async_client(
        base_url=cfg["base_url"],
        api_key=cfg["api_key"],
        live=needs_live,
        use_httpx=use_httpx,
    )

    async with CassetteVCR(cassette, cassette_dir=str(cassette_dir), mode=mode) as vcr:
        result = await stream_chat_completion(
            vcr,
            raw_client,
            prompt=prompt,
            model=cfg["model"],
            temperature=cfg["temperature"],
        )

    expected = DEFAULT_EXPECTED_SUBSTRING if prompt == DEFAULT_PROMPT else None
    evaluation = score_stream_result(result, expected_substring=expected)
    return {
        "mode": mode,
        "cassette": cassette,
        "model": cfg["model"],
        "result": result,
        "evaluation": evaluation,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Runnable async httpx SSE streaming VCR example (zero required third-party deps offline).",
    )
    parser.add_argument(
        "--mode",
        choices=("strict", "replay", "auto", "record"),
        default="strict",
        help="VCR mode (default: strict).",
    )
    parser.add_argument(
        "--cassette-dir",
        default=str(DEFAULT_CASSETTE_DIR),
        help="Directory containing .evalvcr.json cassettes.",
    )
    parser.add_argument(
        "--cassette",
        default=DEFAULT_CASSETTE_NAME,
        help="Cassette name without .evalvcr.json suffix.",
    )
    parser.add_argument(
        "--prompt",
        default=DEFAULT_PROMPT,
        help="User prompt sent in the chat completions request body.",
    )
    parser.add_argument(
        "--use-httpx",
        action="store_true",
        help="Wrap a real httpx.AsyncClient (requires optional httpx package).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    args = _build_parser().parse_args(list(argv) if argv is not None else None)
    try:
        summary = asyncio.run(
            run_example(
                mode=args.mode,
                cassette=args.cassette,
                cassette_dir=args.cassette_dir,
                prompt=args.prompt,
                use_httpx=bool(args.use_httpx),
            )
        )
    except (CassetteDriftError, CassetteMissError) as exc:
        sys.stderr.write(f"evalvcr: {scrub_text(str(exc))}\n")
        return 1
    except (ValueError, RuntimeError) as exc:
        sys.stderr.write(f"evalvcr: {scrub_text(str(exc))}\n")
        return 2

    passed = bool(summary["evaluation"]["passed"])
    if args.json:
        sys.stdout.write(json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
    else:
        res = summary["result"]
        status = "PASS" if passed else "FAIL"
        sys.stdout.write(
            f"[{status}] {summary['cassette']} (mode={summary['mode']}, "
            f"chunks={res['chunkCount']}, finish={res['finishReason']})\n"
        )
        sys.stdout.write(f"Streamed text: {res['text']}\n")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
