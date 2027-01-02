# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/src/evalvcr/interceptors.py
# language: Python >= 3.10 | zero external deps | MCP JSON-RPC, HTTP, and LLM client wrappers

from __future__ import annotations

import base64
import copy
import functools
import inspect
import json
import re
import typing
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import AsyncGenerator, AsyncIterable, AsyncIterator, Awaitable, Coroutine
from typing import Any, Callable

from evalvcr.cassette import CassetteVCR
from evalvcr.faults import create_fault_error, get_applied_fault_meta
from evalvcr.scrub import scrub_text

DEFAULT_MAX_STREAM_CHUNKS = 10_000
DEFAULT_MAX_CAPTURE_BYTES = 10 * 1024 * 1024
DEFAULT_MAX_HTTP_RESPONSE_BYTES = 10 * 1024 * 1024

_TRANSPORT_ONLY_KWARGS: frozenset[str] = frozenset({"extra_headers", "timeout"})

_BINARY_MIME_TYPES: frozenset[str] = frozenset(
    {
        "application/octet-stream",
        "application/pdf",
        "application/zip",
        "application/gzip",
        "application/x-gzip",
        "application/wasm",
        "application/protobuf",
        "application/x-protobuf",
        "application/grpc",
        "application/msgpack",
        "application/cbor",
    }
)


def _is_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _validate_positive_int(value: Any, name: str) -> int:
    if not _is_int(value) or value < 1:
        raise ValueError(f"{name} must be a positive integer, got {value!r}")
    return int(value)


_RAW_RESPONSE_BYTES_KEY = "_evalvcr_raw_byte_length"

_AWAITABLE_RETURN_ANNOTATION_RE = re.compile(
    r"^(?:(?:typing|collections\.abc|typing_extensions)\.)?"
    r"(?:Coroutine|Awaitable)(?:\[|$)"
)
_ASYNC_ITERABLE_RETURN_ANNOTATION_RE = re.compile(
    r"^(?:(?:typing|collections\.abc|typing_extensions)\.)?"
    r"(?:AsyncIterator|AsyncIterable|AsyncGenerator)(?:\[|$)"
)
_AWAITABLE_RETURN_ORIGINS = (Coroutine, Awaitable)
_ASYNC_ITERABLE_RETURN_ORIGINS = (AsyncIterator, AsyncIterable, AsyncGenerator)


def _estimate_chunk_bytes(chunk: Any) -> int:
    if isinstance(chunk, memoryview):
        return chunk.nbytes
    if isinstance(chunk, (bytes, bytearray)):
        return len(chunk)
    if isinstance(chunk, str):
        return len(chunk.encode("utf-8", errors="replace"))
    try:
        return len(json.dumps(chunk, ensure_ascii=False, default=str).encode("utf-8"))
    except Exception:
        return len(repr(chunk).encode("utf-8", errors="replace"))


def _is_binary_content_type(content_type: str | None) -> bool:
    if not content_type:
        return False
    mime = content_type.split(";", 1)[0].strip().lower()
    if mime == "image/svg+xml":
        return False
    if mime.startswith(("image/", "audio/", "video/", "font/")):
        return True
    return mime in _BINARY_MIME_TYPES


def _get_header_ci(headers: Any, name: str) -> str | None:
    if not isinstance(headers, dict):
        return None
    lower = name.lower()
    for key, val in headers.items():
        if isinstance(key, str) and key.lower() == lower:
            return str(val) if val is not None else None
    return None


def _is_bodyless_http_response(method: str, status: int | None) -> bool:
    if method.upper() == "HEAD":
        return True
    return status is not None and (status < 200 or status in (204, 205, 304))


def _check_content_length_bound(
    headers: Any,
    max_response_bytes: int,
    *,
    method: str = "",
    status: int | None = None,
) -> None:
    if _is_bodyless_http_response(method, status):
        return
    raw_cl: Any = None
    if headers is not None:
        if isinstance(headers, dict):
            raw_cl = _get_header_ci(headers, "content-length")
        elif callable(getattr(headers, "get", None)):
            raw_cl = headers.get("Content-Length")
    if raw_cl is None:
        return
    try:
        declared = int(str(raw_cl).strip())
    except ValueError:
        return
    if declared > max_response_bytes:
        raise ValueError(
            f"HTTP response Content-Length ({declared} bytes) exceeds max_response_bytes ({max_response_bytes})"
        )


def _read_bounded_stream(
    stream: Any,
    headers: Any,
    max_response_bytes: int,
    *,
    method: str = "",
    status: int | None = None,
) -> bytes:
    _check_content_length_bound(
        headers,
        max_response_bytes,
        method=method,
        status=status,
    )
    parts: list[bytes] = []
    total = 0
    chunk_size = min(65_536, max_response_bytes + 1)
    while True:
        remaining = (max_response_bytes - total) + 1
        chunk = stream.read(min(chunk_size, remaining))
        if not chunk:
            break
        total += len(chunk)
        if total > max_response_bytes:
            raise ValueError(
                f"HTTP response body exceeded max_response_bytes ({max_response_bytes})"
            )
        parts.append(chunk)
    return b"".join(parts)


def _decode_transport_bytes(raw_bytes: bytes, content_type: str | None) -> Any:
    if not raw_bytes:
        return ""
    try:
        as_text = raw_bytes.decode("utf-8")
        is_valid_utf8 = True
    except UnicodeDecodeError:
        as_text = ""
        is_valid_utf8 = False
    if not is_valid_utf8 or _is_binary_content_type(content_type):
        return raw_bytes
    try:
        return json.loads(as_text)
    except json.JSONDecodeError:
        return as_text


def _default_http_transport(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: Any = None,
    timeout: float = 30.0,
    max_response_bytes: int = DEFAULT_MAX_HTTP_RESPONSE_BYTES,
) -> dict[str, Any]:
    data_bytes: bytes | None = None
    req_headers = dict(headers or {})
    if body is not None:
        if isinstance(body, (bytes, bytearray)):
            data_bytes = bytes(body)
        elif isinstance(body, str):
            data_bytes = body.encode("utf-8")
        else:
            data_bytes = json.dumps(body, ensure_ascii=False).encode("utf-8")
            req_headers.setdefault("content-type", "application/json")

    req = urllib.request.Request(
        url=url,
        data=data_bytes,
        headers=req_headers,
        method=method.upper(),
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            raw_bytes = _read_bounded_stream(
                resp,
                resp.headers,
                max_response_bytes,
                method=method,
                status=resp.status,
            )
            return {
                "status": resp.status,
                "headers": resp_headers,
                "body": _decode_transport_bytes(raw_bytes, resp_headers.get("content-type")),
                _RAW_RESPONSE_BYTES_KEY: len(raw_bytes),
            }
    except urllib.error.HTTPError as err:
        try:
            resp_headers = {k.lower(): v for k, v in err.headers.items()} if err.headers else {}
            raw_bytes = (
                _read_bounded_stream(
                    err.fp,
                    err.headers,
                    max_response_bytes,
                    method=method,
                    status=err.code,
                )
                if err.fp
                else b""
            )
            return {
                "status": err.code,
                "headers": resp_headers,
                "body": _decode_transport_bytes(raw_bytes, resp_headers.get("content-type")),
                _RAW_RESPONSE_BYTES_KEY: len(raw_bytes),
            }
        finally:
            err.close()


def _build_http_response_record(
    res: dict[str, Any],
    *,
    method: str = "",
    max_response_bytes: int,
    allow_binary_capture: bool,
) -> dict[str, Any]:
    status = res.get("status", 200)
    status_int = status if _is_int(status) else None
    resp_headers = dict(res.get("headers") or {})
    raw_body = res.get("body")
    _check_content_length_bound(
        resp_headers,
        max_response_bytes,
        method=method,
        status=status_int,
    )

    raw_byte_len = res.get(_RAW_RESPONSE_BYTES_KEY)
    if _is_int(raw_byte_len):
        if raw_byte_len > max_response_bytes:
            raise ValueError(
                f"HTTP response body ({raw_byte_len} bytes) exceeds max_response_bytes ({max_response_bytes})"
            )
    elif raw_body is not None:
        body_size = _estimate_chunk_bytes(raw_body)
        if body_size > max_response_bytes:
            raise ValueError(
                f"HTTP response body ({body_size} bytes) exceeds max_response_bytes ({max_response_bytes})"
            )

    content_type = _get_header_ci(resp_headers, "content-type")
    binary_bytes: bytes | None = None
    as_text = ""
    is_valid_utf8 = True
    if isinstance(raw_body, (bytes, bytearray, memoryview)):
        raw_bytes = bytes(raw_body)
        if raw_bytes:
            try:
                as_text = raw_bytes.decode("utf-8")
            except UnicodeDecodeError:
                is_valid_utf8 = False
            if not is_valid_utf8 or _is_binary_content_type(content_type):
                binary_bytes = raw_bytes
            else:
                try:
                    raw_body = json.loads(as_text)
                except json.JSONDecodeError:
                    raw_body = as_text
        else:
            raw_body = ""
    elif isinstance(raw_body, str) and raw_body and _is_binary_content_type(content_type):
        as_text = raw_body
        binary_bytes = raw_body.encode("utf-8")

    if binary_bytes is not None:
        if not allow_binary_capture:
            raise ValueError(
                f'Binary HTTP response capture is disabled (content-type={content_type or "unknown"}, '
                f"{len(binary_bytes)} bytes); pass allow_binary_capture=True to capture opaque binary payloads"
            )
        if is_valid_utf8:
            scrubbed = scrub_text(as_text)
            safe_bytes = scrubbed.encode("utf-8") if scrubbed != as_text else binary_bytes
        else:
            safe_bytes = binary_bytes
        chunk_meta: dict[str, Any] = {
            "encoding": "base64",
            "data": base64.b64encode(safe_bytes).decode("ascii"),
            "opaqueBinary": True,
            "byteLength": len(safe_bytes),
        }
        if content_type:
            chunk_meta["contentType"] = content_type
        return {
            "response": {
                "status": status,
                "headers": resp_headers,
                "body": as_text if is_valid_utf8 else "",
                "sdk": {"chunks": [chunk_meta]},
            }
        }

    return {
        "response": {
            "status": status,
            "headers": resp_headers,
            "body": raw_body,
        }
    }


def wrap_http_call(
    vcr: CassetteVCR,
    transport: Callable[..., dict[str, Any]] | None = None,
    *,
    provider: str | None = None,
    max_response_bytes: int = DEFAULT_MAX_HTTP_RESPONSE_BYTES,
    allow_binary_capture: bool | None = None,
) -> Callable[..., dict[str, Any]]:
    resolved_max_bytes = _validate_positive_int(max_response_bytes, "max_response_bytes")
    get_profile_fn = getattr(vcr, "get_profile", None)
    eff_allow_binary = (
        (get_profile_fn() != "strict" if callable(get_profile_fn) else True)
        if allow_binary_capture is None
        else bool(allow_binary_capture)
    )

    def _call(
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: Any = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        req_payload: dict[str, Any] = {"method": method.upper(), "target": url}
        if headers is not None:
            req_payload["headers"] = dict(headers)
        if body is not None:
            req_payload["body"] = body
        eff_provider = provider or (urllib.parse.urlparse(url).hostname or "http")

        def _execute() -> dict[str, Any]:
            if transport is None:
                res = _default_http_transport(
                    method.upper(),
                    url,
                    headers=headers,
                    body=body,
                    max_response_bytes=resolved_max_bytes,
                    **kwargs,
                )
            else:
                res = transport(method.upper(), url, headers=headers, body=body, **kwargs)
            return _build_http_response_record(
                res,
                method=method.upper(),
                max_response_bytes=resolved_max_bytes,
                allow_binary_capture=eff_allow_binary,
            )

        interaction = vcr.interact("http.fetch", eff_provider, req_payload, _execute)
        fault_meta = get_applied_fault_meta(interaction)
        if fault_meta is not None and fault_meta.action["type"] == "truncated_stream":
            raise create_fault_error(fault_meta)
        out_resp = _safe_deepcopy(dict(interaction["response"]))
        sdk_block = out_resp.get("sdk")
        if (
            isinstance(sdk_block, dict)
            and isinstance(sdk_block.get("chunks"), list)
            and sdk_block["chunks"]
        ):
            first_chunk = sdk_block["chunks"][0]
            if (
                isinstance(first_chunk, dict)
                and first_chunk.get("encoding") == "base64"
                and isinstance(first_chunk.get("data"), str)
                and out_resp.get("body") == ""
            ):
                out_resp["body"] = base64.b64decode(first_chunk["data"])
        return out_resp

    return _call


def _wrap_mcp(
    vcr: CassetteVCR,
    handler: Callable[[dict[str, Any]], dict[str, Any]],
    *,
    kind: str,
    transport_name: str,
    provider: str,
    target: str,
) -> Callable[..., dict[str, Any]]:
    next_id = 0

    def _call(
        method: str,
        params: Any = None,
        *,
        request_id: str | int | None = None,
    ) -> dict[str, Any]:
        nonlocal next_id
        if request_id is None:
            next_id += 1
            rpc_id: str | int = next_id
        else:
            rpc_id = request_id

        rpc_payload: dict[str, Any] = {"jsonrpc": "2.0", "id": rpc_id, "method": method}
        if params is not None:
            rpc_payload["params"] = params

        req_record: dict[str, Any] = {
            "method": "POST",
            "target": target,
            "mcp": {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "method": method,
                **({"params": params} if params is not None else {}),
                "transport": transport_name,
            },
        }

        def _execute() -> dict[str, Any]:
            raw_resp = handler(rpc_payload)
            mcp_resp: dict[str, Any] = {"jsonrpc": "2.0", "id": raw_resp.get("id", rpc_id)}
            if "error" in raw_resp and raw_resp["error"] is not None:
                mcp_resp["error"] = raw_resp["error"]
            else:
                mcp_resp["result"] = raw_resp.get("result")
            return {"response": {"mcp": mcp_resp}}

        interaction = vcr.interact(kind, provider, req_record, _execute)
        fault_meta = get_applied_fault_meta(interaction)
        if fault_meta is not None and fault_meta.action["type"] != "mcp_error":
            raise create_fault_error(fault_meta)
        mcp_out = _safe_deepcopy(dict(interaction["response"].get("mcp") or {}))
        mcp_out["id"] = rpc_id
        return mcp_out

    return _call


def wrap_mcp_stdio(
    vcr: CassetteVCR,
    handler: Callable[[dict[str, Any]], dict[str, Any]],
    *,
    provider: str = "mcp-stdio",
    target: str = "stdio://mcp",
) -> Callable[..., dict[str, Any]]:
    return _wrap_mcp(
        vcr,
        handler,
        kind="mcp.stdio",
        transport_name="stdio",
        provider=provider,
        target=target,
    )


def wrap_mcp_http(
    vcr: CassetteVCR,
    handler: Callable[[dict[str, Any]], dict[str, Any]],
    *,
    provider: str = "mcp-http",
    target: str = "http://localhost/mcp",
) -> Callable[..., dict[str, Any]]:
    return _wrap_mcp(
        vcr,
        handler,
        kind="mcp.http",
        transport_name="streamable-http",
        provider=provider,
        target=target,
    )


def _safe_deepcopy(value: Any) -> Any:
    try:
        return copy.deepcopy(value)
    except Exception:
        try:
            return json.loads(json.dumps(value))
        except Exception:
            return value


def _extract_usage(resp: Any) -> dict[str, Any] | None:
    if not isinstance(resp, dict):
        return None
    usage = resp.get("usage")
    if not isinstance(usage, dict):
        return None
    raw_in = next(
        (usage[k] for k in ("inputTokens", "input_tokens", "prompt_tokens") if _is_int(usage.get(k))),
        None,
    )
    raw_out = next(
        (usage[k] for k in ("outputTokens", "output_tokens", "completion_tokens") if _is_int(usage.get(k))),
        None,
    )
    raw_total = next(
        (usage[k] for k in ("totalTokens", "total_tokens") if _is_int(usage.get(k))),
        None,
    )
    if raw_total is None and raw_in is not None and raw_out is not None:
        raw_total = raw_in + raw_out
    raw_cost = next(
        (usage[k] for k in ("costUsd", "cost_usd") if _is_number(usage.get(k))),
        None,
    )
    if raw_in is None and raw_out is None and raw_total is None and raw_cost is None:
        return None
    out: dict[str, Any] = {}
    if raw_in is not None:
        out["inputTokens"] = raw_in
    if raw_out is not None:
        out["outputTokens"] = raw_out
    if raw_total is not None:
        out["totalTokens"] = raw_total
    if raw_cost is not None:
        out["costUsd"] = float(raw_cost)
    return out


class _ReplayObject(dict):
    """Dict that also supports nested attribute access for replayed SDK bodies."""

    def __getattr__(self, name: str) -> Any:
        try:
            value = self[name]
        except KeyError as exc:
            raise AttributeError(name) from exc
        return _as_replay_object(value)

    def __getitem__(self, key: Any) -> Any:
        return _as_replay_object(dict.__getitem__(self, key))


def _as_replay_object(value: Any) -> Any:
    if isinstance(value, _ReplayObject):
        return value
    if isinstance(value, dict):
        return _ReplayObject(value)
    if isinstance(value, list):
        return [_as_replay_object(item) for item in value]
    return value


class _WrappedNamespace:
    def __init__(
        self,
        attrs: dict[str, Any],
        target: Any = None,
        *,
        passthrough: bool = False,
    ) -> None:
        self._evalvcr_target = target
        self._evalvcr_passthrough = passthrough
        for k, v in attrs.items():
            setattr(self, k, v)

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)
        target = object.__getattribute__(self, "_evalvcr_target")
        passthrough = object.__getattribute__(self, "_evalvcr_passthrough")
        if target is None or target is self or not passthrough:
            raise AttributeError(f"{type(self).__name__!r} object has no attribute {name!r}")
        return getattr(target, name)


def _extract_chunk_text(item: Any) -> str | None:
    if not isinstance(item, dict):
        return None
    if item.get("type") == "content_block_delta":
        delta = item.get("delta")
        if isinstance(delta, dict) and isinstance(delta.get("text"), str):
            return delta["text"]
        return None
    text, _fb, _fin, _usage = _extract_openai_chunk(item, {})
    return text


def _build_final_message(chunks: list[Any], final_text: str) -> dict[str, Any]:
    text = final_text
    tool_calls: list[dict[str, Any]] = []
    finish_reason: str | None = None
    if chunks:
        extracted, calls, finish, _usage = _extract_stream_meta(chunks)
        if not text and isinstance(extracted, str):
            text = extracted
        tool_calls = calls
        finish_reason = finish
    message: dict[str, Any] = {"role": "assistant", "content": text}
    if tool_calls:
        message["tool_calls"] = tool_calls
    if finish_reason is not None:
        message["finish_reason"] = finish_reason
    return message


def _wrap_default_stream_chunk(chunk: Any) -> Any:
    return _as_replay_object(_safe_deepcopy(chunk))


def _finalize_llm_stream_chunks(chunks: list[Any]) -> dict[str, Any]:
    stream_text, stream_tools, finish_reason, stream_usage = _extract_stream_meta(chunks)
    sdk_resp: dict[str, Any] = {"chunks": chunks}
    if stream_text is not None:
        sdk_resp["text"] = stream_text
    if stream_tools:
        sdk_resp["toolCalls"] = stream_tools
    if finish_reason is not None:
        sdk_resp["finishReason"] = finish_reason
    return {
        "response": {"body": chunks, "sdk": sdk_resp},
        **({"usage": stream_usage} if stream_usage is not None else {}),
    }


def _build_non_stream_payload(raw: Any) -> dict[str, Any]:
    serialized = _serialize_stream_chunk(raw)
    usage = _extract_usage(serialized)
    sdk_resp = _extract_non_stream_sdk(serialized)
    return {
        "response": {
            "body": serialized,
            **({"sdk": sdk_resp} if sdk_resp else {}),
        },
        **({"usage": usage} if usage is not None else {}),
    }


def _unwrap_non_stream_interaction(interaction: dict[str, Any]) -> Any:
    _assert_no_non_stream_sdk_fault(interaction)
    body = interaction["response"].get("body")
    copied = _safe_deepcopy(body)
    if isinstance(copied, dict):
        replay = _as_replay_object(copied)
        if "output_text" not in replay and isinstance(replay.get("output"), list):
            texts: list[str] = []
            for item in replay["output"]:
                if not isinstance(item, dict):
                    continue
                if isinstance(item.get("text"), str):
                    texts.append(item["text"])
                content = item.get("content")
                if isinstance(content, list):
                    texts.extend(
                        part["text"]
                        for part in content
                        if isinstance(part, dict) and isinstance(part.get("text"), str)
                    )
            if texts:
                replay["output_text"] = "".join(texts)
        return replay
    return copied


def _match_return_annotation(
    target: Any,
    pattern: re.Pattern[str],
    origins: tuple[Any, ...],
) -> bool:
    annotations = getattr(target, "__annotations__", None)
    if not isinstance(annotations, dict) or "return" not in annotations:
        return False
    ret = annotations["return"]
    if isinstance(ret, str):
        return bool(pattern.match(ret.strip()))
    origin = typing.get_origin(ret) or ret
    return origin in origins


def _has_awaitable_return_annotation(target: Any) -> bool:
    return _match_return_annotation(
        target,
        _AWAITABLE_RETURN_ANNOTATION_RE,
        _AWAITABLE_RETURN_ORIGINS,
    )


def _has_async_iterable_return_annotation(target: Any) -> bool:
    return _match_return_annotation(
        target,
        _ASYNC_ITERABLE_RETURN_ANNOTATION_RE,
        _ASYNC_ITERABLE_RETURN_ORIGINS,
    )


def _has_async_return_annotation(target: Any) -> bool:
    return _has_awaitable_return_annotation(target) or _has_async_iterable_return_annotation(target)


def _unwrap_callable_target(fn: Any, seen: set[int]) -> Any:
    current = fn
    while isinstance(current, functools.partial):
        obj_id = id(current)
        if obj_id in seen:
            break
        seen.add(obj_id)
        current = current.func
    try:
        current = inspect.unwrap(current)
    except ValueError:
        pass
    while isinstance(current, functools.partial):
        obj_id = id(current)
        if obj_id in seen:
            break
        seen.add(obj_id)
        current = current.func
    return current


def _is_async_callable(fn: Any, _seen: set[int] | None = None, _depth: int = 0) -> bool:
    if fn is None or _depth > 8:
        return False
    seen = set() if _seen is None else _seen
    if id(fn) in seen:
        return False
    seen.add(id(fn))

    if (
        inspect.iscoroutinefunction(fn)
        or inspect.isasyncgenfunction(fn)
        or getattr(fn, "_is_coroutine", None) is not None
        or _has_async_return_annotation(fn)
    ):
        return True

    unwrapped = _unwrap_callable_target(fn, seen)
    if unwrapped is not fn:
        if (
            inspect.iscoroutinefunction(unwrapped)
            or inspect.isasyncgenfunction(unwrapped)
            or getattr(unwrapped, "_is_coroutine", None) is not None
            or _has_async_return_annotation(unwrapped)
        ):
            return True

    if (
        not inspect.isroutine(unwrapped)
        and not isinstance(unwrapped, type)
        and callable(unwrapped)
    ):
        call_attr = getattr(unwrapped, "__call__", None)
        if call_attr is not None and call_attr is not unwrapped:
            return _is_async_callable(call_attr, seen, _depth + 1)
    return False


def _is_direct_async_stream_factory(fn: Any, _seen: set[int] | None = None, _depth: int = 0) -> bool:
    """Return True for async generators and sync factories annotated to return AsyncIterator/Iterable/Generator."""
    if fn is None or _depth > 8:
        return False
    seen = set() if _seen is None else _seen
    if id(fn) in seen:
        return False
    seen.add(id(fn))

    if inspect.isasyncgenfunction(fn):
        return True
    if (
        not inspect.iscoroutinefunction(fn)
        and getattr(fn, "_is_coroutine", None) is None
        and _has_async_iterable_return_annotation(fn)
    ):
        return True

    unwrapped = _unwrap_callable_target(fn, seen)
    if unwrapped is not fn:
        if inspect.isasyncgenfunction(unwrapped):
            return True
        if (
            not inspect.iscoroutinefunction(unwrapped)
            and getattr(unwrapped, "_is_coroutine", None) is None
            and _has_async_iterable_return_annotation(unwrapped)
        ):
            return True

    if (
        not inspect.isroutine(unwrapped)
        and not isinstance(unwrapped, type)
        and callable(unwrapped)
    ):
        call_attr = getattr(unwrapped, "__call__", None)
        if call_attr is not None and call_attr is not unwrapped:
            return _is_direct_async_stream_factory(call_attr, seen, _depth + 1)
    return False


class _BaseReplayStream:
    """Shared replay buffer state for sync and async SDK streams."""

    def __init__(
        self,
        chunks: list[Any],
        final_text: str = "",
        truncation_error: Exception | None = None,
        wrap_chunk: Callable[[Any], Any] | None = None,
    ) -> None:
        self._chunks = [_safe_deepcopy(c) for c in chunks]
        self._iter = iter(self._chunks)
        self._final_text = final_text
        self._truncation_error = truncation_error
        self._truncation_raised = False
        self._closed = False
        self._wrap_chunk = wrap_chunk or _as_replay_object

    def _next_item(self) -> Any:
        try:
            return self._wrap_chunk(next(self._iter))
        except StopIteration:
            if self._truncation_error is not None and not self._truncation_raised:
                self._truncation_raised = True
                raise self._truncation_error from None
            raise

    def _resolve_final_text(self) -> str:
        if self._truncation_error is not None:
            raise self._truncation_error
        if self._final_text:
            return self._final_text
        extracted, _calls, _finish, _usage = _extract_stream_meta(self._chunks)
        return extracted or ""

    def _resolve_final_message(self) -> dict[str, Any]:
        if self._truncation_error is not None:
            raise self._truncation_error
        return _build_final_message(self._chunks, self._final_text)

    def _close_sync(self) -> None:
        self._closed = True
        self._chunks = []
        self._iter = iter(())


class _ReplayStream(_BaseReplayStream):
    """Iterator and context manager wrapper matching OpenAI/Anthropic Python streams."""

    def __iter__(self) -> _ReplayStream:
        return self

    def __next__(self) -> Any:
        if self._closed:
            raise StopIteration
        return self._next_item()

    def __enter__(self) -> _ReplayStream:
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> bool:
        return False

    @property
    def text_stream(self) -> Any:
        for item in self:
            text = _extract_chunk_text(item)
            if text is not None:
                yield text

    def get_final_text(self) -> str:
        return self._resolve_final_text()

    def get_final_message(self) -> dict[str, Any]:
        return self._resolve_final_message()

    def close(self) -> None:
        self._close_sync()


class _AsyncReplayStream(_BaseReplayStream):
    """Async iterator and context manager wrapper matching AsyncOpenAI/AsyncAnthropic streams."""

    def __aiter__(self) -> _AsyncReplayStream:
        return self

    async def __anext__(self) -> Any:
        if self._closed:
            raise StopAsyncIteration
        try:
            return self._next_item()
        except StopIteration:
            raise StopAsyncIteration from None

    async def __aenter__(self) -> _AsyncReplayStream:
        return self

    async def __aexit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> bool:
        return False

    @property
    def text_stream(self) -> Any:
        async def _gen() -> Any:
            async for item in self:
                text = _extract_chunk_text(item)
                if text is not None:
                    yield text

        return _gen()

    async def get_final_text(self) -> str:
        return self._resolve_final_text()

    async def get_final_message(self) -> dict[str, Any]:
        return self._resolve_final_message()

    async def aclose(self) -> None:
        self._close_sync()

    async def close(self) -> None:
        await self.aclose()


class _BaseRecordingStream:
    """Shared bounded pass-through recording state for sync and async streams."""

    def __init__(
        self,
        *,
        vcr: CassetteVCR,
        slot: int,
        kind: str,
        provider: str,
        req_record: dict[str, Any],
        scrubbed_req: Any,
        fingerprint: str,
        start_ts: float,
        raw_stream: Any,
        max_stream_chunks: int,
        max_capture_bytes: int,
        serialize_chunk: Callable[[Any], Any] | None = None,
        wrap_chunk: Callable[[Any], Any] | None = None,
        finalize_fn: Callable[[list[Any]], dict[str, Any]] | None = None,
    ) -> None:
        self._vcr = vcr
        self._slot = slot
        self._kind = kind
        self._provider = provider
        self._req_record = req_record
        self._scrubbed_req = scrubbed_req
        self._fingerprint = fingerprint
        self._start_ts = start_ts
        self._raw_stream = raw_stream
        self._max_stream_chunks = max_stream_chunks
        self._max_capture_bytes = max_capture_bytes
        self._serialize_chunk = serialize_chunk or _serialize_stream_chunk
        self._wrap_chunk = wrap_chunk or _wrap_default_stream_chunk
        self._finalize_fn = finalize_fn or _finalize_llm_stream_chunks
        self._chunks: list[Any] = []
        self._captured_bytes = 0
        self._final_text = ""
        self._exhausted = False
        self._closed = False
        self._settled = False

    def _record_raw_chunk(self, raw_chunk: Any) -> Any:
        serialized = self._serialize_chunk(raw_chunk)
        if len(self._chunks) + 1 > self._max_stream_chunks:
            raise ValueError(
                f"Stream exceeded max_stream_chunks ({self._max_stream_chunks})"
            )
        chunk_bytes = _estimate_chunk_bytes(serialized)
        if self._captured_bytes + chunk_bytes > self._max_capture_bytes:
            raise ValueError(
                f"Stream capture exceeded max_capture_bytes ({self._max_capture_bytes} bytes)"
            )
        self._chunks.append(_safe_deepcopy(serialized))
        self._captured_bytes += chunk_bytes
        return self._wrap_chunk(serialized)

    def _commit(self) -> None:
        if self._settled:
            return
        self._settled = True
        try:
            payload = self._finalize_fn(self._chunks)
            interaction = self._vcr._commit_recording(
                self._slot,
                self._kind,
                self._provider,
                self._req_record,
                self._scrubbed_req,
                self._fingerprint,
                payload,
                self._start_ts,
            )
        except BaseException:
            self._vcr._discard_pending_recording(self._slot)
            raise
        sdk_block = interaction.get("response", {}).get("sdk")
        if isinstance(sdk_block, dict) and isinstance(sdk_block.get("text"), str):
            self._final_text = sdk_block["text"]

    def _discard(self) -> None:
        self._closed = True
        if not self._settled:
            self._settled = True
            self._vcr._discard_pending_recording(self._slot)

    def _compute_final_text(self) -> str:
        if self._final_text:
            return self._final_text
        extracted, _calls, _finish, _usage = _extract_stream_meta(self._chunks)
        return extracted or ""

    def _compute_final_message(self) -> dict[str, Any]:
        return _build_final_message(self._chunks, self._final_text)


class _RecordingStream(_BaseRecordingStream):
    """Lazy pass-through sync stream recorder with bounded capture and clean abort.

    Note: A bare ``break`` out of a ``for`` loop does not notify Python iterators.
    To trigger immediate upstream cleanup and abort an incomplete recording on early
    exit, use a ``with`` block or call ``close()`` inside ``finally``.
    """

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._entered = False
        self._active_stream: Any = None
        self._iter: Any = None

    def _ensure_iter(self) -> None:
        if self._iter is not None:
            return
        if hasattr(self._raw_stream, "__enter__") and hasattr(self._raw_stream, "__exit__"):
            self._active_stream = self._raw_stream.__enter__()
            self._entered = True
        else:
            self._active_stream = self._raw_stream
        self._iter = iter(self._active_stream)

    def _close_upstream(self, exc_type: Any = None, exc: Any = None, tb: Any = None) -> None:
        if self._entered:
            self._entered = False
            self._raw_stream.__exit__(exc_type, exc, tb)
            return
        for obj in (self._iter, self._active_stream, self._raw_stream):
            close_fn = getattr(obj, "close", None)
            if callable(close_fn):
                close_fn()
                break

    def _abort(self, exc_type: Any = None, exc: Any = None, tb: Any = None) -> None:
        try:
            self._close_upstream(exc_type, exc, tb)
        finally:
            self._discard()

    def __iter__(self) -> _RecordingStream:
        return self

    def __next__(self) -> Any:
        if self._closed or self._exhausted:
            raise StopIteration
        try:
            self._ensure_iter()
            raw_chunk = next(self._iter)
        except StopIteration:
            self._exhausted = True
            try:
                self._close_upstream()
            except BaseException:
                self._discard()
                raise
            self._commit()
            raise
        except BaseException as exc:
            self._abort(type(exc), exc, exc.__traceback__)
            raise
        try:
            return self._record_raw_chunk(raw_chunk)
        except BaseException as exc:
            self._abort(type(exc), exc, exc.__traceback__)
            raise

    def __enter__(self) -> _RecordingStream:
        try:
            self._ensure_iter()
        except BaseException as exc:
            self._abort(type(exc), exc, exc.__traceback__)
            raise
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        if exc_type is not None or not self._exhausted:
            self._abort(exc_type, exc, tb)
        else:
            self._close_upstream(exc_type, exc, tb)
        return False

    @property
    def text_stream(self) -> Any:
        for item in self:
            text = _extract_chunk_text(item)
            if text is not None:
                yield text

    def _drain(self) -> None:
        if not self._closed and not self._exhausted:
            for _ in self:
                pass

    def get_final_text(self) -> str:
        self._drain()
        return self._compute_final_text()

    def get_final_message(self) -> dict[str, Any]:
        self._drain()
        return self._compute_final_message()

    def close(self) -> None:
        if not self._exhausted:
            self._abort()
        else:
            self._closed = True
            self._close_upstream()
        self._chunks = []


class _AsyncRecordingStream(_BaseRecordingStream):
    """Lazy pass-through async stream recorder with bounded capture and clean abort.

    Note: A bare ``break`` out of an ``async for`` loop does not notify Python async
    iterators. To trigger immediate upstream cleanup and abort an incomplete recording
    on early exit, use an ``async with`` block or call ``await aclose()`` / ``await close()``
    inside ``finally``.
    """

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._entered_async = False
        self._entered_sync = False
        self._active_stream: Any = None
        self._aiter: Any = None
        self._sync_iter: Any = None

    async def _ensure_iter(self) -> None:
        if self._aiter is not None or self._sync_iter is not None:
            return
        if hasattr(self._raw_stream, "__aenter__") and hasattr(self._raw_stream, "__aexit__"):
            self._active_stream = await self._raw_stream.__aenter__()
            self._entered_async = True
        elif hasattr(self._raw_stream, "__enter__") and hasattr(self._raw_stream, "__exit__"):
            self._active_stream = self._raw_stream.__enter__()
            self._entered_sync = True
        else:
            self._active_stream = self._raw_stream
        if hasattr(self._active_stream, "__aiter__"):
            self._aiter = self._active_stream.__aiter__()
        else:
            self._sync_iter = iter(self._active_stream)

    async def _close_upstream(self, exc_type: Any = None, exc: Any = None, tb: Any = None) -> None:
        if self._entered_async:
            self._entered_async = False
            await self._raw_stream.__aexit__(exc_type, exc, tb)
            return
        if self._entered_sync:
            self._entered_sync = False
            self._raw_stream.__exit__(exc_type, exc, tb)
            return
        for obj in (self._aiter, self._sync_iter, self._active_stream, self._raw_stream):
            if obj is None:
                continue
            aclose_fn = getattr(obj, "aclose", None)
            if callable(aclose_fn):
                res = aclose_fn()
                if inspect.isawaitable(res):
                    await res
                return
            close_fn = getattr(obj, "close", None)
            if callable(close_fn):
                res = close_fn()
                if inspect.isawaitable(res):
                    await res
                return

    async def _abort(self, exc_type: Any = None, exc: Any = None, tb: Any = None) -> None:
        try:
            await self._close_upstream(exc_type, exc, tb)
        finally:
            self._discard()

    def __aiter__(self) -> _AsyncRecordingStream:
        return self

    async def __anext__(self) -> Any:
        if self._closed or self._exhausted:
            raise StopAsyncIteration
        try:
            await self._ensure_iter()
            if self._aiter is not None:
                raw_chunk = await self._aiter.__anext__()
            else:
                try:
                    raw_chunk = next(self._sync_iter)
                except StopIteration as stop_exc:
                    raise StopAsyncIteration from stop_exc
        except StopAsyncIteration:
            self._exhausted = True
            try:
                await self._close_upstream()
            except BaseException:
                self._discard()
                raise
            self._commit()
            raise
        except BaseException as exc:
            await self._abort(type(exc), exc, exc.__traceback__)
            raise
        try:
            return self._record_raw_chunk(raw_chunk)
        except BaseException as exc:
            await self._abort(type(exc), exc, exc.__traceback__)
            raise

    async def __aenter__(self) -> _AsyncRecordingStream:
        try:
            await self._ensure_iter()
        except BaseException as exc:
            await self._abort(type(exc), exc, exc.__traceback__)
            raise
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        if exc_type is not None or not self._exhausted:
            await self._abort(exc_type, exc, tb)
        else:
            await self._close_upstream(exc_type, exc, tb)
        return False

    @property
    def text_stream(self) -> Any:
        async def _gen() -> Any:
            async for item in self:
                text = _extract_chunk_text(item)
                if text is not None:
                    yield text

        return _gen()

    async def _drain(self) -> None:
        if not self._closed and not self._exhausted:
            async for _ in self:
                pass

    async def get_final_text(self) -> str:
        await self._drain()
        return self._compute_final_text()

    async def get_final_message(self) -> dict[str, Any]:
        await self._drain()
        return self._compute_final_message()

    async def aclose(self) -> None:
        if not self._exhausted:
            await self._abort()
        else:
            self._closed = True
            await self._close_upstream()
        self._chunks = []

    async def close(self) -> None:
        await self.aclose()


class _AsyncStreamManager:
    """Async stream manager supporting `async with`, `await`, and `async for`."""

    def __init__(self, open_coro_factory: Callable[[], Awaitable[Any]]) -> None:
        self._open_coro_factory = open_coro_factory
        self._stream: Any = None

    async def _open(self) -> Any:
        if self._stream is None:
            self._stream = await self._open_coro_factory()
        return self._stream

    def __await__(self) -> Any:
        return self._open().__await__()

    async def __aenter__(self) -> Any:
        stream = await self._open()
        if hasattr(stream, "__aenter__"):
            return await stream.__aenter__()
        return stream

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> Any:
        if self._stream is not None and hasattr(self._stream, "__aexit__"):
            return await self._stream.__aexit__(exc_type, exc, tb)
        return False

    def __aiter__(self) -> _AsyncStreamManager:
        return self

    async def __anext__(self) -> Any:
        stream = await self._open()
        return await stream.__anext__()

    async def aclose(self) -> None:
        if self._stream is not None and callable(getattr(self._stream, "aclose", None)):
            await self._stream.aclose()

    async def close(self) -> None:
        await self.aclose()


def _parse_tool_args_json(raw_args: Any) -> Any:
    if not isinstance(raw_args, str):
        return raw_args if raw_args is not None else {}
    trimmed = raw_args.strip()
    if not trimmed:
        return {}
    try:
        return json.loads(trimmed)
    except json.JSONDecodeError:
        return raw_args


def _serialize_stream_chunk(chunk: Any) -> Any:
    if isinstance(chunk, dict):
        return chunk
    if callable(getattr(chunk, "model_dump", None)):
        try:
            return chunk.model_dump(mode="json", exclude_none=True)
        except TypeError:
            return chunk.model_dump()
    if callable(getattr(chunk, "to_json_dict", None)):
        return chunk.to_json_dict()
    return chunk


def _assert_no_non_stream_sdk_fault(interaction: Any) -> None:
    fault_meta = get_applied_fault_meta(interaction)
    if fault_meta is not None:
        raise create_fault_error(fault_meta)


def _get_stream_fault_error(interaction: Any) -> Exception | None:
    fault_meta = get_applied_fault_meta(interaction)
    if fault_meta is None:
        return None
    if fault_meta.action["type"] == "truncated_stream":
        return create_fault_error(fault_meta)
    raise create_fault_error(fault_meta)


def _get_recorded_stream_chunks(interaction: dict[str, Any]) -> list[Any]:
    resp = interaction.get("response")
    if not isinstance(resp, dict):
        return []
    sdk = resp.get("sdk")
    if isinstance(sdk, dict) and isinstance(sdk.get("chunks"), list):
        return list(sdk["chunks"])
    body = resp.get("body")
    if isinstance(body, list):
        return list(body)
    return []


def _merge_openai_delta_tools(delta: Any, acc: dict[int, dict[str, Any]]) -> None:
    if not isinstance(delta, dict) or not isinstance(delta.get("tool_calls"), list):
        return
    for i, tc in enumerate(delta["tool_calls"]):
        if not isinstance(tc, dict):
            continue
        idx = tc["index"] if _is_int(tc.get("index")) else i
        entry = acc.setdefault(idx, {"id": None, "ids": set(), "name": "", "args": []})
        if isinstance(tc.get("id"), str) and tc["id"]:
            entry["id"] = tc["id"]
            entry["ids"].add(tc["id"])
        fn = tc.get("function")
        if isinstance(fn, dict):
            if isinstance(fn.get("name"), str) and fn["name"]:
                entry["name"] = fn["name"]
            if isinstance(fn.get("arguments"), str):
                entry["args"].append(fn["arguments"])


def _merge_responses_stream_tool_call(item: dict[str, Any], tool_acc: dict[int, dict[str, Any]]) -> None:
    raw_item = item.get("item", item)
    call_item = raw_item if isinstance(raw_item, dict) else item
    if call_item.get("type") != "function_call" and not isinstance(call_item.get("arguments"), str):
        return
    aliases = [
        value
        for value in (
            call_item.get("call_id"),
            call_item.get("item_id"),
            call_item.get("id"),
            item.get("call_id"),
            item.get("item_id"),
            item.get("id"),
        )
        if isinstance(value, str) and value
    ]
    call_key = next(
        (value for value in (call_item.get("call_id"), item.get("call_id"), *aliases) if isinstance(value, str) and value),
        None,
    )
    idx = next(
        (
            k
            for k, existing in tool_acc.items()
            if any(alias == existing.get("id") or alias in existing.get("ids", ()) for alias in aliases)
        ),
        None,
    ) if aliases else None
    if idx is None:
        idx = len(tool_acc)
    entry = tool_acc.setdefault(idx, {"id": call_key, "ids": set(), "name": "", "args": []})
    entry.setdefault("ids", set()).update(aliases)
    if isinstance(call_item.get("call_id"), str) and call_item["call_id"]:
        entry["id"] = call_item["call_id"]
    elif isinstance(item.get("call_id"), str) and item["call_id"]:
        entry["id"] = item["call_id"]
    elif not entry.get("id") and call_key:
        entry["id"] = call_key
    if isinstance(call_item.get("name"), str):
        entry["name"] = call_item["name"]
    if isinstance(call_item.get("arguments"), str):
        entry["args"] = [call_item["arguments"]]


def _extract_openai_chunk(
    item: dict[str, Any],
    tool_acc: dict[int, dict[str, Any]],
) -> tuple[str | None, str | None, str | None, dict[str, Any] | None]:
    text: str | None = None
    fallback_text: str | None = None
    finish_reason: str | None = None
    usage = _extract_usage(item)

    choices = item.get("choices")
    if isinstance(choices, list) and choices and isinstance(choices[0], dict):
        first = choices[0]
        delta = first.get("delta")
        if isinstance(delta, dict) and isinstance(delta.get("content"), str):
            text = delta["content"]
        _merge_openai_delta_tools(delta, tool_acc)
        if isinstance(first.get("finish_reason"), str):
            finish_reason = first["finish_reason"]

    ev_type = item.get("type") if isinstance(item.get("type"), str) else None
    if text is None:
        if isinstance(item.get("delta"), str) and ev_type in (None, "response.output_text.delta"):
            text = item["delta"]
        elif isinstance(item.get("output_text"), str):
            fallback_text = item["output_text"]
    if ev_type in {"response.output_item.done", "response.function_call_arguments.done"}:
        _merge_responses_stream_tool_call(item, tool_acc)

    if isinstance(item.get("status"), str):
        finish_reason = item["status"]

    nested = item.get("response")
    if isinstance(nested, dict):
        if isinstance(nested.get("status"), str):
            finish_reason = nested["status"]
        nested_usage = _extract_usage(nested)
        if nested_usage is not None:
            usage = nested_usage

    return text, fallback_text, finish_reason, usage


def _update_anthropic_tool_acc(item: dict[str, Any], acc: dict[int, dict[str, Any]]) -> None:
    idx = item["index"] if _is_int(item.get("index")) else 0
    if item.get("type") == "content_block_start":
        block = item.get("content_block")
        if isinstance(block, dict) and block.get("type") == "tool_use":
            acc[idx] = {
                "id": block.get("id") if isinstance(block.get("id"), str) else None,
                "name": block["name"] if isinstance(block.get("name"), str) else "unknown",
                "initial": block.get("input"),
                "args": [],
            }
        return
    if item.get("type") == "content_block_delta":
        delta = item.get("delta")
        if (
            isinstance(delta, dict)
            and delta.get("type") == "input_json_delta"
            and isinstance(delta.get("partial_json"), str)
            and idx in acc
        ):
            acc[idx]["args"].append(delta["partial_json"])


def _extract_anthropic_event(
    item: dict[str, Any],
) -> tuple[str | None, str | None, int | None, int | None]:
    ev_type = item.get("type")
    if ev_type == "content_block_delta":
        delta = item.get("delta")
        text = delta.get("text") if isinstance(delta, dict) else None
        return (text if isinstance(text, str) else None), None, None, None
    if ev_type == "message_start":
        msg = item.get("message")
        usage = msg.get("usage") if isinstance(msg, dict) else None
        in_tok = usage.get("input_tokens") if isinstance(usage, dict) else None
        return None, None, (in_tok if _is_int(in_tok) else None), None
    if ev_type == "message_delta":
        delta = item.get("delta")
        stop = delta.get("stop_reason") if isinstance(delta, dict) else None
        usage = item.get("usage")
        out_tok = usage.get("output_tokens") if isinstance(usage, dict) else None
        return (
            None,
            (stop if isinstance(stop, str) else None),
            None,
            (out_tok if _is_int(out_tok) else None),
        )
    return None, None, None, None


def _build_token_usage(in_tok: int | None, out_tok: int | None) -> dict[str, Any] | None:
    if in_tok is None and out_tok is None:
        return None
    usage: dict[str, Any] = {}
    if in_tok is not None:
        usage["inputTokens"] = in_tok
    if out_tok is not None:
        usage["outputTokens"] = out_tok
    if in_tok is not None and out_tok is not None:
        usage["totalTokens"] = in_tok + out_tok
    return usage


def _finalize_stream_tools(acc: dict[int, dict[str, Any]]) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []
    for idx in sorted(acc):
        entry = acc[idx]
        joined = "".join(entry["args"])
        parsed_args = _parse_tool_args_json(joined) if joined else (entry.get("initial") or {})
        call: dict[str, Any] = {
            "name": entry["name"] or "unknown",
            "args": parsed_args,
        }
        emitted = entry.get("id") if isinstance(entry.get("id"), str) and entry.get("id") else None
        if emitted:
            call["id"] = emitted
        calls.append(call)
    return calls


def _extract_stream_meta(
    chunks: list[Any],
) -> tuple[str | None, list[dict[str, Any]], str | None, dict[str, Any] | None]:
    texts: list[str] = []
    fallback_text: str | None = None
    finish_reason: str | None = None
    usage: dict[str, Any] | None = None
    ant_in: int | None = None
    ant_out: int | None = None
    tool_acc: dict[int, dict[str, Any]] = {}

    for item in chunks:
        if not isinstance(item, dict):
            continue
        if item.get("type") in {"content_block_start", "content_block_delta", "message_start", "message_delta"}:
            _update_anthropic_tool_acc(item, tool_acc)
            t, fin, in_t, out_t = _extract_anthropic_event(item)
            if t is not None:
                texts.append(t)
            if fin is not None:
                finish_reason = fin
            if in_t is not None:
                ant_in = in_t
            if out_t is not None:
                ant_out = out_t
        else:
            t, fb, fin, chunk_usage = _extract_openai_chunk(item, tool_acc)
            if t is not None:
                texts.append(t)
            if fb is not None:
                fallback_text = fb
            if fin is not None:
                finish_reason = fin
            if chunk_usage is not None:
                usage = chunk_usage

    if usage is None:
        usage = _build_token_usage(ant_in, ant_out)
    resolved_text = "".join(texts) if texts else fallback_text
    return resolved_text, _finalize_stream_tools(tool_acc), finish_reason, usage


def _extract_non_stream_sdk(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {}
    sdk_resp: dict[str, Any] = {}
    if isinstance(raw.get("text"), str):
        sdk_resp["text"] = raw["text"]
    if isinstance(raw.get("toolCalls"), list):
        sdk_resp["toolCalls"] = raw["toolCalls"]
    if isinstance(raw.get("finishReason"), str):
        sdk_resp["finishReason"] = raw["finishReason"]
    if isinstance(raw.get("stop_reason"), str) and "finishReason" not in sdk_resp:
        sdk_resp["finishReason"] = raw["stop_reason"]
    if isinstance(raw.get("status"), str) and "finishReason" not in sdk_resp:
        sdk_resp["finishReason"] = raw["status"]
    if isinstance(raw.get("output"), list):
        texts: list[str] = []
        calls: list[dict[str, Any]] = []
        for item in raw["output"]:
            if not isinstance(item, dict):
                continue
            if item.get("type") in {"function_call", "tool_call"}:
                calls.append({
                    **({"id": item["call_id"]} if isinstance(item.get("call_id"), str) else {"id": item["id"]} if isinstance(item.get("id"), str) else {}),
                    "name": str(item.get("name") or item.get("tool_name") or "unknown"),
                    "args": _parse_tool_args_json(item.get("arguments", item.get("input"))),
                })
            if isinstance(item.get("text"), str):
                texts.append(item["text"])
            content = item.get("content")
            if isinstance(content, list):
                texts.extend(
                    part["text"]
                    for part in content
                    if isinstance(part, dict) and isinstance(part.get("text"), str)
                )
        if texts:
            sdk_resp["text"] = "".join(texts)
        elif isinstance(raw.get("output_text"), str) and "text" not in sdk_resp:
            sdk_resp["text"] = raw["output_text"]
        if calls and "toolCalls" not in sdk_resp:
            sdk_resp["toolCalls"] = calls
    elif isinstance(raw.get("output_text"), str) and "text" not in sdk_resp:
        sdk_resp["text"] = raw["output_text"]

    choices = raw.get("choices")
    if isinstance(choices, list) and choices and isinstance(choices[0], dict):
        msg = choices[0].get("message")
        if isinstance(msg, dict) and isinstance(msg.get("content"), str) and "text" not in sdk_resp:
            sdk_resp["text"] = msg["content"]
        if isinstance(choices[0].get("finish_reason"), str) and "finishReason" not in sdk_resp:
            sdk_resp["finishReason"] = choices[0]["finish_reason"]
        if isinstance(msg, dict) and isinstance(msg.get("tool_calls"), list) and "toolCalls" not in sdk_resp:
            calls = []
            for tc in msg["tool_calls"]:
                if not isinstance(tc, dict):
                    continue
                fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
                calls.append({
                    **({"id": tc["id"]} if isinstance(tc.get("id"), str) else {}),
                    "name": str(fn.get("name") or tc.get("name") or "unknown"),
                    "args": _parse_tool_args_json(fn.get("arguments")),
                })
            if calls:
                sdk_resp["toolCalls"] = calls

    content = raw.get("content")
    if isinstance(content, list):
        if "text" not in sdk_resp:
            parts = [b["text"] for b in content if isinstance(b, dict) and b.get("type") == "text" and isinstance(b.get("text"), str)]
            if parts:
                sdk_resp["text"] = "".join(parts)
        if "toolCalls" not in sdk_resp:
            calls = []
            for block in content:
                if not isinstance(block, dict) or block.get("type") not in ("tool_use", "tool-call"):
                    continue
                calls.append({
                    **({"id": block["id"]} if isinstance(block.get("id"), str) else {}),
                    "name": str(block.get("name") or block.get("toolName") or "unknown"),
                    "args": block.get("input") if block.get("input") is not None else block.get("args") or {},
                })
            if calls:
                sdk_resp["toolCalls"] = calls
    return sdk_resp


def _can_stream_record(vcr: Any) -> bool:
    rec_fn = getattr(vcr, "is_recording_effective_mode", None)
    return (
        callable(rec_fn)
        and bool(rec_fn())
        and callable(getattr(vcr, "_begin_recording", None))
        and callable(getattr(vcr, "_commit_recording", None))
        and callable(getattr(vcr, "_discard_pending_recording", None))
    )


def _build_replay_stream(
    interaction: dict[str, Any],
    *,
    is_async: bool = False,
    wrap_chunk: Callable[[Any], Any] | None = None,
) -> Any:
    trunc_err = _get_stream_fault_error(interaction)
    recorded = _get_recorded_stream_chunks(interaction)
    sdk_block = interaction["response"].get("sdk")
    final_text = sdk_block.get("text", "") if isinstance(sdk_block, dict) else ""
    stream_cls = _AsyncReplayStream if is_async else _ReplayStream
    return stream_cls(
        recorded,
        final_text=final_text if isinstance(final_text, str) else "",
        truncation_error=trunc_err,
        wrap_chunk=wrap_chunk,
    )


def wrap_client(
    vcr: CassetteVCR,
    client: Any,
    *,
    adapter: str = "custom",
    provider: str | None = None,
    max_stream_chunks: int = DEFAULT_MAX_STREAM_CHUNKS,
    max_capture_bytes: int = DEFAULT_MAX_CAPTURE_BYTES,
    is_async: bool | None = None,
) -> Any:
    """Wrap an OpenAI, Anthropic, Google GenAI, or generic callable LLM client with CassetteVCR."""
    resolved_max_chunks = _validate_positive_int(max_stream_chunks, "max_stream_chunks")
    resolved_max_bytes = _validate_positive_int(max_capture_bytes, "max_capture_bytes")

    def _prepare_call(
        *,
        operation: str,
        target: str,
        kwargs: dict[str, Any],
        default_adapter: str,
        default_model: str | None,
        force_stream: bool,
        direct_async_stream: bool = False,
    ) -> tuple[str, bool, dict[str, Any], dict[str, Any]]:
        eff_adapter = default_adapter if adapter == "custom" else adapter
        eff_provider = provider or eff_adapter
        raw_model = kwargs.get("model")
        model = raw_model if isinstance(raw_model, str) else default_model
        is_stream = force_stream or direct_async_stream or bool(kwargs.get("stream") is True)
        clean_kwargs = {k: v for k, v in kwargs.items() if k not in _TRANSPORT_ONLY_KWARGS}
        forward_kwargs = dict(kwargs)
        if force_stream and forward_kwargs.get("stream") is False:
            forward_kwargs.pop("stream", None)
        body_payload = {**clean_kwargs, "stream": True} if force_stream else clean_kwargs
        op_name = f"{operation}.stream" if (is_stream and not operation.endswith(".stream")) else operation
        req_record: dict[str, Any] = {
            "method": "POST",
            "target": target,
            "body": body_payload,
            "sdk": {
                "adapter": eff_adapter,
                "model": model,
                "operation": op_name,
            },
        }
        return eff_provider, is_stream, forward_kwargs, req_record

    def _make_recording_stream(
        stream_cls: type[_BaseRecordingStream],
        pending: tuple[int, Any, str, float],
        kind: str,
        eff_provider: str,
        req_record: dict[str, Any],
        raw_stream: Any,
    ) -> Any:
        slot, scrubbed_req, fingerprint, start_ts = pending
        return stream_cls(
            vcr=vcr,
            slot=slot,
            kind=kind,
            provider=eff_provider,
            req_record=req_record,
            scrubbed_req=scrubbed_req,
            fingerprint=fingerprint,
            start_ts=start_ts,
            raw_stream=raw_stream,
            max_stream_chunks=resolved_max_chunks,
            max_capture_bytes=resolved_max_bytes,
        )

    def _commit_non_stream(
        pending: tuple[int, Any, str, float],
        kind: str,
        eff_provider: str,
        req_record: dict[str, Any],
        raw: Any,
    ) -> Any:
        slot, scrubbed_req, fingerprint, start_ts = pending
        try:
            payload = _build_non_stream_payload(raw)
            interaction = vcr._commit_recording(
                slot,
                kind,
                eff_provider,
                req_record,
                scrubbed_req,
                fingerprint,
                payload,
                start_ts,
            )
        except BaseException:
            vcr._discard_pending_recording(slot)
            raise
        return _unwrap_non_stream_interaction(interaction)

    async def _invoke_async_coro(
        fn: Callable[..., Any],
        *,
        kind: str,
        operation: str,
        target: str,
        kwargs: dict[str, Any],
        default_adapter: str,
        default_model: str | None,
        force_stream: bool = False,
        direct_async_stream: bool = False,
    ) -> Any:
        eff_provider, is_stream, forward_kwargs, req_record = _prepare_call(
            operation=operation,
            target=target,
            kwargs=kwargs,
            default_adapter=default_adapter,
            default_model=default_model,
            force_stream=force_stream,
            direct_async_stream=direct_async_stream,
        )
        if is_stream:
            if _can_stream_record(vcr):
                pending = vcr._begin_recording(kind, eff_provider, req_record)
                try:
                    raw = fn(**forward_kwargs)
                    if inspect.isawaitable(raw):
                        raw = await raw
                except BaseException:
                    vcr._discard_pending_recording(pending[0])
                    raise
                return _make_recording_stream(
                    _AsyncRecordingStream, pending, kind, eff_provider, req_record, raw
                )

            async def _unreachable_stream() -> dict[str, Any]:
                raise RuntimeError("Live stream execution must not run during replay")

            interaction = await vcr.ainteract(
                kind, eff_provider, req_record, _unreachable_stream
            )
            return _build_replay_stream(interaction, is_async=True)

        async def _execute_non_stream() -> dict[str, Any]:
            raw = fn(**forward_kwargs)
            if inspect.isawaitable(raw):
                raw = await raw
            return _build_non_stream_payload(raw)

        interaction = await vcr.ainteract(
            kind, eff_provider, req_record, _execute_non_stream
        )
        return _unwrap_non_stream_interaction(interaction)

    def _invoke(
        fn: Callable[..., Any],
        *,
        kind: str,
        operation: str,
        target: str,
        kwargs: dict[str, Any],
        default_adapter: str,
        default_model: str | None,
        force_stream: bool = False,
        async_mode: bool = False,
    ) -> Any:
        if async_mode:
            direct_stream = _is_direct_async_stream_factory(fn)
            open_coro = lambda: _invoke_async_coro(
                fn,
                kind=kind,
                operation=operation,
                target=target,
                kwargs=kwargs,
                default_adapter=default_adapter,
                default_model=default_model,
                force_stream=force_stream,
                direct_async_stream=direct_stream,
            )
            if force_stream or direct_stream:
                return _AsyncStreamManager(open_coro)
            return open_coro()

        eff_provider, is_stream, forward_kwargs, req_record = _prepare_call(
            operation=operation,
            target=target,
            kwargs=kwargs,
            default_adapter=default_adapter,
            default_model=default_model,
            force_stream=force_stream,
        )
        if _can_stream_record(vcr):
            pending = vcr._begin_recording(kind, eff_provider, req_record)
            try:
                raw = fn(**forward_kwargs)
            except BaseException:
                vcr._discard_pending_recording(pending[0])
                raise

            if inspect.isawaitable(raw):
                close_coro = getattr(raw, "close", None)
                if callable(close_coro):
                    close_coro()
                vcr._discard_pending_recording(pending[0])
                raise TypeError(
                    "evalvcr wrap_client: synchronous callable returned an awaitable; "
                    "use 'async def' or pass is_async=True so record and replay share the same async contract"
                )

            if is_stream:
                is_async_only = (
                    (hasattr(raw, "__aiter__") or hasattr(raw, "__aenter__"))
                    and not hasattr(raw, "__iter__")
                    and not hasattr(raw, "__enter__")
                )
                stream_cls: type[_BaseRecordingStream] = (
                    _AsyncRecordingStream if is_async_only else _RecordingStream
                )
                return _make_recording_stream(
                    stream_cls, pending, kind, eff_provider, req_record, raw
                )

            return _commit_non_stream(pending, kind, eff_provider, req_record, raw)

        def _unreachable_sync() -> dict[str, Any]:
            raise RuntimeError("Live execution must not run during replay")

        interaction = vcr.interact(kind, eff_provider, req_record, _unreachable_sync)
        if is_stream:
            return _build_replay_stream(interaction, is_async=False)
        return _unwrap_non_stream_interaction(interaction)

    def _resolve_async(fn: Any, sibling_async: bool = False) -> bool:
        if is_async is not None:
            return bool(is_async)
        return _is_async_callable(fn) or sibling_async

    models_ns = getattr(client, "models", None)
    has_gemini_models = models_ns is not None and (
        hasattr(models_ns, "generate_content") or hasattr(models_ns, "generate_content_stream")
    )
    has_sdk_ns = (
        hasattr(client, "messages")
        or hasattr(client, "chat")
        or hasattr(client, "responses")
        or has_gemini_models
    )
    is_direct_async_fn = (
        inspect.iscoroutinefunction(client)
        or inspect.isasyncgenfunction(client)
        or getattr(client, "_is_coroutine", None) is not None
    )
    if callable(client) and (is_direct_async_fn or not has_sdk_ns):
        callable_async = _resolve_async(client)

        def _wrapped_callable(**kwargs: Any) -> Any:
            return _invoke(
                client,
                kind="llm.chat",
                operation="generate",
                target=f"sdk://{provider or adapter}/generate",
                kwargs=kwargs,
                default_adapter=adapter,
                default_model=None,
                async_mode=callable_async,
            )

        return _wrapped_callable

    attrs: dict[str, Any] = {}
    if hasattr(client, "messages") and (
        hasattr(client.messages, "create") or hasattr(client.messages, "stream")
    ):
        msg_attrs: dict[str, Any] = {}
        msg_create = getattr(client.messages, "create", None)
        create_async = _resolve_async(msg_create) if msg_create is not None else False
        if msg_create is not None:
            msg_attrs["create"] = lambda **kwargs: _invoke(
                msg_create,
                kind="llm.chat",
                operation="messages.create",
                target="https://api.anthropic.com/v1/messages",
                kwargs=kwargs,
                default_adapter="anthropic",
                default_model="claude",
                async_mode=create_async,
            )
        if hasattr(client.messages, "stream"):
            msg_stream = client.messages.stream
            stream_async = _resolve_async(msg_stream, sibling_async=create_async)
            msg_attrs["stream"] = lambda **kwargs: _invoke(
                msg_stream,
                kind="llm.chat",
                operation="messages.stream",
                target="https://api.anthropic.com/v1/messages",
                kwargs=kwargs,
                default_adapter="anthropic",
                default_model="claude",
                force_stream=True,
                async_mode=stream_async,
            )
        attrs["messages"] = _WrappedNamespace(msg_attrs, target=client.messages)

    if hasattr(client, "chat") and hasattr(client.chat, "completions") and hasattr(
        client.chat.completions, "create"
    ):
        comp_create = client.chat.completions.create
        comp_async = _resolve_async(comp_create)
        attrs["chat"] = _WrappedNamespace(
            {
                "completions": _WrappedNamespace(
                    {
                        "create": lambda **kwargs: _invoke(
                            comp_create,
                            kind="llm.chat",
                            operation="chat.completions.create",
                            target="https://api.openai.com/v1/chat/completions",
                            kwargs=kwargs,
                            default_adapter="openai",
                            default_model="gpt",
                            async_mode=comp_async,
                        )
                    },
                    target=client.chat.completions,
                )
            },
            target=client.chat,
        )

    if hasattr(client, "responses") and hasattr(client.responses, "create"):
        resp_create = client.responses.create
        resp_async = _resolve_async(resp_create)
        attrs["responses"] = _WrappedNamespace(
            {
                "create": lambda **kwargs: _invoke(
                    resp_create,
                    kind="llm.responses",
                    operation="responses.create",
                    target="https://api.openai.com/v1/responses",
                    kwargs=kwargs,
                    default_adapter="openai",
                    default_model="gpt",
                    async_mode=resp_async,
                )
            },
            target=client.responses,
        )

    if hasattr(client, "models") and (
        hasattr(client.models, "generate_content")
        or hasattr(client.models, "generate_content_stream")
    ):
        gemini_wrapped = wrap_google_genai(
            vcr,
            client,
            is_async=is_async,
            max_stream_chunks=resolved_max_chunks,
            max_capture_bytes=resolved_max_bytes,
        )
        attrs["models"] = gemini_wrapped.models

    return _WrappedNamespace(attrs)


class GeminiReplayResponse(dict[str, Any]):
    """JSON-serializable dict supporting attribute access matching `google-genai` responses."""

    def __getattr__(self, name: str) -> Any:
        aliases = {
            "function_calls": ("functionCalls", "function_calls"),
            "usage_metadata": ("usageMetadata", "usage_metadata"),
            "candidates": ("candidates",),
        }
        if name in aliases:
            for key in aliases[name]:
                if key in self:
                    return _as_replay_object(self[key])
            return [] if name != "usage_metadata" else None
        snake = "".join("_" + ch.lower() if ch.isupper() else ch for ch in name).lstrip("_")
        camel = "".join(part.capitalize() if idx else part for idx, part in enumerate(name.split("_")))
        for key in (name, snake, camel):
            if key in self:
                return _as_replay_object(self[key])
        raise AttributeError(name)

    @property
    def text(self) -> str | None:
        val = self.get("text")
        return val if isinstance(val, str) else None

    @property
    def candidates(self) -> list[Any]:
        val = self.get("candidates")
        return _as_replay_object(val) if isinstance(val, list) else []

    @property
    def function_calls(self) -> list[Any]:
        val = self.get("functionCalls", self.get("function_calls"))
        return _as_replay_object(val) if isinstance(val, list) else []

    @property
    def usage_metadata(self) -> Any:
        val = self.get("usageMetadata", self.get("usage_metadata"))
        return _as_replay_object(val) if isinstance(val, dict) else None


def _normalize_gemini_model(raw_model: Any) -> str:
    if not isinstance(raw_model, str) or not raw_model.strip():
        return "gemini"
    trimmed = raw_model.strip()
    stripped = trimmed[7:].strip() if trimmed.startswith("models/") else trimmed
    return stripped or "gemini"


def _extract_gemini_usage(resp: dict[str, Any]) -> dict[str, Any] | None:
    usage = resp.get("usageMetadata") or resp.get("usage_metadata")
    if not isinstance(usage, dict):
        return None
    in_tok = usage.get("promptTokenCount", usage.get("prompt_token_count"))
    out_tok = usage.get("candidatesTokenCount", usage.get("candidates_token_count"))
    total_tok = usage.get("totalTokenCount", usage.get("total_token_count"))
    if total_tok is None and _is_int(in_tok) and _is_int(out_tok):
        total_tok = in_tok + out_tok
    if in_tok is None and out_tok is None and total_tok is None:
        return None
    out: dict[str, Any] = {}
    if _is_int(in_tok):
        out["inputTokens"] = in_tok
    if _is_int(out_tok):
        out["outputTokens"] = out_tok
    if _is_int(total_tok):
        out["totalTokens"] = total_tok
    return out or None


def _extract_gemini_parts(resp: dict[str, Any]) -> tuple[list[str], list[dict[str, Any]], str | None]:
    candidates = resp.get("candidates")
    if not isinstance(candidates, list) or not candidates or not isinstance(candidates[0], dict):
        return [], [], None
    first = candidates[0]
    finish_reason = first.get("finishReason", first.get("finish_reason"))
    content = first.get("content")
    parts = content.get("parts") if isinstance(content, dict) else None
    if not isinstance(parts, list):
        return [], [], finish_reason if isinstance(finish_reason, str) else None

    texts: list[str] = []
    tool_calls: list[dict[str, Any]] = []
    for part in parts:
        if not isinstance(part, dict):
            continue
        if isinstance(part.get("text"), str) and part.get("thought") is not True:
            texts.append(part["text"])
        fc = part.get("functionCall", part.get("function_call"))
        if isinstance(fc, dict):
            fc_name = fc.get("name")
            call: dict[str, Any] = {
                "name": fc_name if isinstance(fc_name, str) else "unknown",
                "args": fc.get("args") if fc.get("args") is not None else {},
            }
            if isinstance(fc.get("id"), str):
                call["id"] = fc["id"]
            tool_calls.append(call)
    return texts, tool_calls, finish_reason if isinstance(finish_reason, str) else None


def _extract_gemini_sdk_info(resp: dict[str, Any]) -> dict[str, Any]:
    texts, cand_calls, finish_reason = _extract_gemini_parts(resp)
    direct_text = resp.get("text") if isinstance(resp.get("text"), str) else None
    text = direct_text if direct_text is not None else ("".join(texts) if texts else None)

    prop_calls_raw = resp.get("functionCalls", resp.get("function_calls"))
    prop_calls: list[dict[str, Any]] = []
    if isinstance(prop_calls_raw, list):
        for item in prop_calls_raw:
            if isinstance(item, dict):
                item_name = item.get("name")
                call: dict[str, Any] = {
                    "name": item_name if isinstance(item_name, str) else "unknown",
                    "args": item.get("args") if item.get("args") is not None else {},
                }
                if isinstance(item.get("id"), str):
                    call["id"] = item["id"]
                prop_calls.append(call)

    tool_calls = prop_calls if prop_calls else cand_calls
    info: dict[str, Any] = {}
    if text is not None:
        info["text"] = text
    if tool_calls:
        info["toolCalls"] = tool_calls
    if finish_reason is not None:
        info["finishReason"] = finish_reason
    return info


def _serialize_gemini_response(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        data = dict(raw)
    elif callable(getattr(raw, "model_dump", None)):
        try:
            data = raw.model_dump(mode="json", by_alias=True, exclude_none=True)
        except TypeError:
            data = raw.model_dump()
    elif callable(getattr(raw, "to_json_dict", None)):
        data = dict(raw.to_json_dict())
    else:
        data = {}
        for attr, key in (
            ("text", "text"),
            ("candidates", "candidates"),
            ("function_calls", "functionCalls"),
            ("functionCalls", "functionCalls"),
            ("usage_metadata", "usageMetadata"),
            ("usageMetadata", "usageMetadata"),
            ("model_version", "modelVersion"),
            ("modelVersion", "modelVersion"),
        ):
            try:
                val = getattr(raw, attr, None)
            except Exception:
                val = None
            if val is not None and key not in data:
                data[key] = val

    if not isinstance(raw, dict):
        try:
            raw_text = getattr(raw, "text", None)
        except Exception:
            raw_text = None
        if isinstance(raw_text, str) and "text" not in data:
            data["text"] = raw_text

    sdk_info = _extract_gemini_sdk_info(data)
    if "text" in sdk_info and "text" not in data:
        data["text"] = sdk_info["text"]
    if "toolCalls" in sdk_info and "functionCalls" not in data:
        data["functionCalls"] = sdk_info["toolCalls"]
    return data


def _build_gemini_fallback(model: str, sdk_resp: dict[str, Any] | None) -> GeminiReplayResponse:
    sdk = sdk_resp or {}
    parts: list[dict[str, Any]] = []
    sdk_text = sdk.get("text")
    if isinstance(sdk_text, str):
        parts.append({"text": sdk_text})
    for tc in sdk.get("toolCalls") or []:
        if isinstance(tc, dict):
            tc_name = tc.get("name")
            parts.append(
                {
                    "functionCall": {
                        **({"id": tc["id"]} if isinstance(tc.get("id"), str) else {}),
                        "name": tc_name if isinstance(tc_name, str) else "unknown",
                        "args": tc.get("args") if tc.get("args") is not None else {},
                    }
                }
            )
    fin = sdk.get("finishReason")
    payload: dict[str, Any] = {
        "modelVersion": model,
        "text": sdk_text if isinstance(sdk_text, str) else "",
        "candidates": [
            {
                "content": {"role": "model", "parts": parts},
                "finishReason": fin if isinstance(fin, str) else "STOP",
            }
        ],
    }
    if sdk.get("toolCalls"):
        payload["functionCalls"] = sdk["toolCalls"]
    return GeminiReplayResponse(payload)


def _wrap_gemini_chunk(item: Any) -> Any:
    return GeminiReplayResponse(_safe_deepcopy(item)) if isinstance(item, dict) else item


def _finalize_gemini_stream_chunks(chunks: list[Any]) -> dict[str, Any]:
    texts: list[str] = []
    tool_calls: list[dict[str, Any]] = []
    finish_reason: str | None = None
    usage: dict[str, Any] | None = None
    for chunk in chunks:
        if not isinstance(chunk, dict):
            continue
        info = _extract_gemini_sdk_info(chunk)
        if isinstance(info.get("text"), str):
            texts.append(info["text"])
        if isinstance(info.get("toolCalls"), list):
            tool_calls.extend(info["toolCalls"])
        if isinstance(info.get("finishReason"), str):
            finish_reason = info["finishReason"]
        chunk_usage = _extract_gemini_usage(chunk)
        if chunk_usage is not None:
            usage = chunk_usage

    sdk_resp: dict[str, Any] = {"chunks": chunks}
    if texts:
        sdk_resp["text"] = "".join(texts)
    if tool_calls:
        sdk_resp["toolCalls"] = tool_calls
    if finish_reason is not None:
        sdk_resp["finishReason"] = finish_reason
    return {
        "response": {"body": chunks, "sdk": sdk_resp},
        **({"usage": usage} if usage is not None else {}),
    }


def _build_gemini_non_stream_payload(raw: Any) -> dict[str, Any]:
    serialized = _serialize_gemini_response(raw)
    sdk_info = _extract_gemini_sdk_info(serialized)
    usage = _extract_gemini_usage(serialized)
    return {
        "response": {
            "body": serialized,
            **({"sdk": sdk_info} if sdk_info else {}),
        },
        **({"usage": usage} if usage is not None else {}),
    }


def _unwrap_gemini_non_stream(
    interaction: dict[str, Any],
    model: str,
) -> GeminiReplayResponse:
    _assert_no_non_stream_sdk_fault(interaction)
    body = interaction["response"].get("body")
    if isinstance(body, dict):
        return GeminiReplayResponse(_safe_deepcopy(body))
    return _build_gemini_fallback(model, interaction["response"].get("sdk"))


def wrap_google_genai(
    vcr: CassetteVCR,
    client: Any,
    *,
    passthrough: bool | None = None,
    is_async: bool | None = None,
    max_stream_chunks: int = DEFAULT_MAX_STREAM_CHUNKS,
    max_capture_bytes: int = DEFAULT_MAX_CAPTURE_BYTES,
) -> Any:
    """Wrap a `google-genai` Client (`client.models.generate_content` & `generate_content_stream`)."""
    resolved_max_chunks = _validate_positive_int(max_stream_chunks, "max_stream_chunks")
    resolved_max_bytes = _validate_positive_int(max_capture_bytes, "max_capture_bytes")
    models_obj = getattr(client, "models", None)
    if models_obj is None:
        raise TypeError("Expected a google-genai client with a .models attribute")

    def _resolve_gemini_async(fn: Any) -> bool:
        if is_async is not None:
            return bool(is_async)
        return _is_async_callable(fn)

    def _make_gemini_record_stream(
        stream_cls: type[_BaseRecordingStream],
        pending: tuple[int, Any, str, float],
        req_record: dict[str, Any],
        raw_stream: Any,
    ) -> Any:
        slot, scrubbed_req, fingerprint, start_ts = pending
        return stream_cls(
            vcr=vcr,
            slot=slot,
            kind="llm.chat",
            provider="google",
            req_record=req_record,
            scrubbed_req=scrubbed_req,
            fingerprint=fingerprint,
            start_ts=start_ts,
            raw_stream=raw_stream,
            max_stream_chunks=resolved_max_chunks,
            max_capture_bytes=resolved_max_bytes,
            serialize_chunk=_serialize_gemini_response,
            wrap_chunk=_wrap_gemini_chunk,
            finalize_fn=_finalize_gemini_stream_chunks,
        )

    model_attrs: dict[str, Any] = {}

    if hasattr(models_obj, "generate_content"):
        orig_generate = models_obj.generate_content
        gen_async = _resolve_gemini_async(orig_generate)

        def _gemini_generate_req(kwargs: dict[str, Any]) -> tuple[str, dict[str, Any]]:
            model = _normalize_gemini_model(kwargs.get("model"))
            return model, {
                "method": "POST",
                "target": f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
                "body": kwargs,
                "sdk": {
                    "adapter": "google-genai",
                    "model": model,
                    "operation": "models.generateContent",
                },
            }

        if gen_async:
            async def _generate_content_async(**kwargs: Any) -> GeminiReplayResponse:
                model, req_record = _gemini_generate_req(kwargs)

                async def _execute_async() -> dict[str, Any]:
                    raw = orig_generate(**kwargs)
                    if inspect.isawaitable(raw):
                        raw = await raw
                    return _build_gemini_non_stream_payload(raw)

                interaction = await vcr.ainteract("llm.chat", "google", req_record, _execute_async)
                return _unwrap_gemini_non_stream(interaction, model)

            model_attrs["generate_content"] = _generate_content_async
        else:
            def _generate_content(**kwargs: Any) -> GeminiReplayResponse:
                model, req_record = _gemini_generate_req(kwargs)

                def _execute() -> dict[str, Any]:
                    raw = orig_generate(**kwargs)
                    if inspect.isawaitable(raw):
                        close_coro = getattr(raw, "close", None)
                        if callable(close_coro):
                            close_coro()
                        raise TypeError(
                            "evalvcr wrap_google_genai: synchronous callable returned an awaitable; "
                            "use 'async def' or pass is_async=True so record and replay share the same async contract"
                        )
                    return _build_gemini_non_stream_payload(raw)

                interaction = vcr.interact("llm.chat", "google", req_record, _execute)
                return _unwrap_gemini_non_stream(interaction, model)

            model_attrs["generate_content"] = _generate_content

    if hasattr(models_obj, "generate_content_stream"):
        orig_stream = models_obj.generate_content_stream
        stream_async = _resolve_gemini_async(orig_stream)
        direct_async_stream = _is_direct_async_stream_factory(orig_stream)

        def _gemini_stream_req(kwargs: dict[str, Any]) -> dict[str, Any]:
            model = _normalize_gemini_model(kwargs.get("model"))
            return {
                "method": "POST",
                "target": f"https://generativelanguage.googleapis.com/v1beta/models/{model}:streamGenerateContent",
                "body": kwargs,
                "sdk": {
                    "adapter": "google-genai",
                    "model": model,
                    "operation": "models.generateContentStream",
                },
            }

        if stream_async:
            async def _open_gemini_stream_async(kwargs: dict[str, Any]) -> Any:
                req_record = _gemini_stream_req(kwargs)
                if _can_stream_record(vcr):
                    pending = vcr._begin_recording("llm.chat", "google", req_record)
                    try:
                        raw_stream = orig_stream(**kwargs)
                        if inspect.isawaitable(raw_stream):
                            raw_stream = await raw_stream
                    except BaseException:
                        vcr._discard_pending_recording(pending[0])
                        raise
                    return _make_gemini_record_stream(
                        _AsyncRecordingStream, pending, req_record, raw_stream
                    )

                async def _unreachable_async() -> dict[str, Any]:
                    raise RuntimeError("Live Gemini stream must not run during replay")

                interaction = await vcr.ainteract(
                    "llm.chat", "google", req_record, _unreachable_async
                )
                return _build_replay_stream(
                    interaction, is_async=True, wrap_chunk=_wrap_gemini_chunk
                )

            def _generate_content_stream_async(**kwargs: Any) -> Any:
                if direct_async_stream:
                    return _AsyncStreamManager(lambda: _open_gemini_stream_async(kwargs))
                return _open_gemini_stream_async(kwargs)

            model_attrs["generate_content_stream"] = _generate_content_stream_async
        else:
            def _generate_content_stream(**kwargs: Any) -> Any:
                req_record = _gemini_stream_req(kwargs)
                if _can_stream_record(vcr):
                    pending = vcr._begin_recording("llm.chat", "google", req_record)
                    try:
                        raw_stream = orig_stream(**kwargs)
                    except BaseException:
                        vcr._discard_pending_recording(pending[0])
                        raise
                    if inspect.isawaitable(raw_stream):
                        close_coro = getattr(raw_stream, "close", None)
                        if callable(close_coro):
                            close_coro()
                        vcr._discard_pending_recording(pending[0])
                        raise TypeError(
                            "evalvcr wrap_google_genai: synchronous callable returned an awaitable; "
                            "use 'async def' or pass is_async=True so record and replay share the same async contract"
                        )
                    return _make_gemini_record_stream(
                        _RecordingStream, pending, req_record, raw_stream
                    )

                def _unreachable() -> dict[str, Any]:
                    raise RuntimeError("Live Gemini stream must not run during replay")

                interaction = vcr.interact("llm.chat", "google", req_record, _unreachable)
                return _build_replay_stream(
                    interaction, is_async=False, wrap_chunk=_wrap_gemini_chunk
                )

            model_attrs["generate_content_stream"] = _generate_content_stream

    allow_passthrough = (
        vcr.is_recording_effective_mode() if passthrough is None else bool(passthrough)
    )
    return _WrappedNamespace(
        {"models": _WrappedNamespace(model_attrs, target=models_obj, passthrough=allow_passthrough)},
        target=client,
        passthrough=allow_passthrough,
    )


from evalvcr.async_http import (  # noqa: E402, F401
    AsyncVCRHttpClient,
    AsyncVCRHttpResponse,
    AsyncVCRStreamContext,
    wrap_async_http_client,
)
