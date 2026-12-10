# python/evalvcr/src/evalvcr/async_http.py
# language: Python >= 3.10 | zero external deps | async httpx-compatible streaming VCR interceptor

from __future__ import annotations

import base64
import codecs
import copy
import http
import inspect
import json
import re
import urllib.parse
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from typing import Any

from evalvcr.cassette import CassetteVCR
from evalvcr.scrub import scrub_text

_json_dumps = json.dumps

_HOP_BY_HOP_HEADERS: frozenset[str] = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "content-encoding",
        "content-length",
    }
)

_CHARSET_RE = re.compile(r"charset\s*=\s*['\"]?([^;'\"]+)", re.IGNORECASE)


class _CaseInsensitiveHeaders(dict[str, str]):
    """JSON-serializable dict with case-insensitive header lookup matching httpx.Headers."""

    def __init__(self, initial: Mapping[str, str] | list[tuple[str, str]] | None = None) -> None:
        super().__init__()
        self._lookup: dict[str, str] = {}
        if initial is None:
            return
        pairs = initial.items() if isinstance(initial, Mapping) else initial
        for key, value in pairs:
            self[str(key)] = str(value)

    def __setitem__(self, key: str, value: str) -> None:
        lower = key.lower()
        existing = self._lookup.get(lower)
        if existing is not None and existing != key:
            super().__delitem__(existing)
        self._lookup[lower] = key
        super().__setitem__(key, value)

    def __getitem__(self, key: str) -> str:
        actual = self._lookup.get(key.lower())
        if actual is None:
            raise KeyError(key)
        return super().__getitem__(actual)

    def __delitem__(self, key: str) -> None:
        lower = key.lower()
        actual = self._lookup.pop(lower, None)
        if actual is None:
            raise KeyError(key)
        super().__delitem__(actual)

    def __contains__(self, key: object) -> bool:
        return isinstance(key, str) and key.lower() in self._lookup

    def copy(self) -> _CaseInsensitiveHeaders:
        return _CaseInsensitiveHeaders(self)

    def get(self, key: str, default: Any = None) -> Any:
        actual = self._lookup.get(key.lower())
        if actual is None:
            return default
        return super().__getitem__(actual)

    def get_list(self, key: str, split_commas: bool = False) -> list[str]:
        val = self.get(key)
        if val is None:
            return []
        if split_commas:
            return [part.strip() for part in val.split(",") if part.strip()]
        return [val]


class _AsyncVCRRequest:
    """Lightweight duck-typed HTTP request compatible with httpx.Request."""

    def __init__(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        content: bytes = b"",
    ) -> None:
        self.method = method.upper()
        self.url = url
        self.headers = _CaseInsensitiveHeaders(headers)
        self.content = content

    def read(self) -> bytes:
        return self.content

    async def aread(self) -> bytes:
        return self.content


def _extract_headers_dict(
    headers: Any,
    *,
    strip_hop_by_hop: bool = False,
) -> dict[str, str]:
    if headers is None:
        return {}
    out: dict[str, str] = {}
    if isinstance(headers, Mapping):
        pairs = list(headers.items())
    elif callable(getattr(headers, "items", None)):
        pairs = list(headers.items())
    elif isinstance(headers, (list, tuple)):
        pairs = list(headers)
    else:
        return {}

    for item in pairs:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            continue
        raw_k, raw_v = item
        key = raw_k.decode("latin-1") if isinstance(raw_k, (bytes, bytearray)) else str(raw_k)
        val = raw_v.decode("latin-1") if isinstance(raw_v, (bytes, bytearray)) else str(raw_v)
        lower = key.lower()
        if strip_hop_by_hop and lower in _HOP_BY_HOP_HEADERS:
            continue
        out[lower] = val
    return out


def _merge_headers(client_headers: Any, req_headers: Any) -> dict[str, str] | None:
    merged = _extract_headers_dict(client_headers, strip_hop_by_hop=False)
    merged.update(_extract_headers_dict(req_headers, strip_hop_by_hop=False))
    return merged or None


def _resolve_url(base_url: Any, url: Any, params: Any = None) -> str:
    raw_url = str(url)
    parsed = urllib.parse.urlsplit(raw_url)
    if not parsed.scheme and base_url is not None:
        base_str = str(base_url).strip()
        if base_str:
            base_parts = urllib.parse.urlsplit(base_str)
            if base_parts.scheme and base_parts.netloc:
                if base_parts.path and base_parts.path != "/":
                    base_path = base_parts.path.rstrip("/")
                    rel_path = parsed.path.lstrip("/")
                    merged_path = f"{base_path}/{rel_path}" if rel_path else base_path
                    raw_url = urllib.parse.urlunsplit(
                        (base_parts.scheme, base_parts.netloc, merged_path, parsed.query, parsed.fragment)
                    )
                else:
                    raw_url = urllib.parse.urljoin(base_str.rstrip("/") + "/", raw_url)

    if params is None:
        return raw_url

    parts = urllib.parse.urlsplit(raw_url)
    existing = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    if isinstance(params, str):
        extra = urllib.parse.parse_qsl(params.lstrip("?"), keep_blank_values=True)
    elif isinstance(params, Mapping):
        extra = []
        for k, v in params.items():
            if v is None:
                continue
            if isinstance(v, (list, tuple)):
                extra.extend((str(k), str(item)) for item in v)
            else:
                extra.append((str(k), str(v)))
    elif isinstance(params, (list, tuple)):
        extra = [(str(k), str(v)) for k, v in params]
    else:
        extra = []

    query = urllib.parse.urlencode([*existing, *extra], doseq=True)
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def _parse_body_maybe_json(raw: str) -> Any:
    if not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return raw


def _serialize_request_body(
    *,
    json_body: Any = None,
    content: Any = None,
    data: Any = None,
) -> Any:
    if json_body is not None:
        return copy.deepcopy(json_body)
    payload = content if content is not None else data
    if payload is None:
        return None
    if isinstance(payload, (bytes, bytearray, memoryview)):
        return _parse_body_maybe_json(bytes(payload).decode("utf-8", errors="replace"))
    if isinstance(payload, str):
        return _parse_body_maybe_json(payload)
    if isinstance(payload, Mapping):
        return {str(k): v for k, v in payload.items()}
    return str(payload)


def _encoding_from_headers(headers: Mapping[str, str]) -> str:
    content_type = None
    for k, v in headers.items():
        if k.lower() == "content-type":
            content_type = v
            break
    if content_type:
        match = _CHARSET_RE.search(content_type)
        if match:
            candidate = match.group(1).strip()
            try:
                codecs.lookup(candidate)
                return candidate
            except LookupError:
                pass
    return "utf-8"


def _reason_phrase(status_code: int) -> str:
    try:
        return http.HTTPStatus(status_code).phrase
    except ValueError:
        return ""


async def _aclose_if_possible(obj: Any) -> None:
    aclose = getattr(obj, "aclose", None)
    if callable(aclose):
        res = aclose()
        if inspect.isawaitable(res):
            await res
        return
    close = getattr(obj, "close", None)
    if callable(close):
        close()


async def _collect_live_stream_chunks(live_resp: Any) -> list[bytes]:
    chunks: list[bytes] = []
    aiter_bytes = getattr(live_resp, "aiter_bytes", None)
    if callable(aiter_bytes):
        async for chunk in aiter_bytes():
            if isinstance(chunk, (bytes, bytearray, memoryview)):
                if chunk:
                    chunks.append(bytes(chunk))
            elif isinstance(chunk, str) and chunk:
                chunks.append(chunk.encode("utf-8"))
        return chunks

    aiter_raw = getattr(live_resp, "aiter_raw", None)
    if callable(aiter_raw):
        async for chunk in aiter_raw():
            if chunk:
                chunks.append(bytes(chunk) if isinstance(chunk, (bytes, bytearray, memoryview)) else str(chunk).encode("utf-8"))
        return chunks

    aiter_text = getattr(live_resp, "aiter_text", None)
    if callable(aiter_text):
        async for text_chunk in aiter_text():
            if text_chunk:
                chunks.append(str(text_chunk).encode("utf-8"))
        return chunks

    aiter_lines = getattr(live_resp, "aiter_lines", None)
    if callable(aiter_lines):
        async for line in aiter_lines():
            chunks.append(f"{line}\n".encode("utf-8"))
        return chunks

    aread = getattr(live_resp, "aread", None)
    if callable(aread):
        raw = await aread()
        if raw:
            chunks.append(bytes(raw) if isinstance(raw, (bytes, bytearray, memoryview)) else str(raw).encode("utf-8"))
        return chunks

    raw_content = getattr(live_resp, "content", None)
    if isinstance(raw_content, (bytes, bytearray, memoryview)) and raw_content:
        chunks.append(bytes(raw_content))
    return chunks


async def _read_live_non_stream_bytes(live_resp: Any) -> bytes:
    aread = getattr(live_resp, "aread", None)
    if callable(aread):
        raw = await aread()
        if isinstance(raw, (bytes, bytearray, memoryview)):
            return bytes(raw)
        if isinstance(raw, str):
            return raw.encode("utf-8")
    raw_content = getattr(live_resp, "content", None)
    if isinstance(raw_content, (bytes, bytearray, memoryview)):
        return bytes(raw_content)
    raw_text = getattr(live_resp, "text", None)
    if isinstance(raw_text, str):
        return raw_text.encode("utf-8")
    return b""


def _build_stream_response_record(
    *,
    status_code: int,
    headers: dict[str, str],
    raw_chunks: list[bytes],
    scrub_enabled: bool,
) -> dict[str, Any]:
    joined_bytes = b"".join(raw_chunks)
    all_utf8 = True
    text_chunks: list[str] = []
    for chunk in raw_chunks:
        try:
            text_chunks.append(chunk.decode("utf-8"))
        except UnicodeDecodeError:
            all_utf8 = False
            break

    if all_utf8:
        joined_text = "".join(text_chunks)
        # Prevent secrets/PII split across two chunk boundaries from leaking raw fragments.
        if scrub_enabled and len(text_chunks) > 1:
            scrubbed_joined = scrub_text(joined_text)
            scrubbed_parts = "".join(scrub_text(part) for part in text_chunks)
            chunks_payload: list[Any] = [joined_text] if scrubbed_joined != scrubbed_parts else text_chunks
        else:
            chunks_payload = text_chunks
        parsed_body = _parse_body_maybe_json(joined_text)
        body_value: Any = parsed_body if parsed_body is not None else ""
    else:
        decoded_joined = joined_bytes.decode("utf-8", errors="replace")
        if scrub_enabled and scrub_text(decoded_joined) != decoded_joined:
            # Never persist raw base64 bytes if scrubbed secrets were found in decoded stream content.
            chunks_payload = [decoded_joined]
            parsed_body = _parse_body_maybe_json(decoded_joined)
            body_value = parsed_body if parsed_body is not None else ""
        else:
            chunks_payload = [
                {"encoding": "base64", "data": base64.b64encode(c).decode("ascii")}
                for c in raw_chunks
            ]
            body_value = decoded_joined

    return {
        "response": {
            "status": status_code,
            "headers": headers,
            "body": body_value,
            "sdk": {"chunks": chunks_payload},
        }
    }


def _extract_replay_chunks(response: dict[str, Any], encoding: str) -> list[bytes]:
    sdk = response.get("sdk")
    if isinstance(sdk, dict) and isinstance(sdk.get("chunks"), list):
        out: list[bytes] = []
        for item in sdk["chunks"]:
            if isinstance(item, dict) and item.get("encoding") == "base64" and isinstance(item.get("data"), str):
                out.append(base64.b64decode(item["data"]))
            elif isinstance(item, str):
                if item:
                    out.append(item.encode(encoding, errors="replace"))
            else:
                out.append(json.dumps(item, ensure_ascii=False).encode(encoding))
        return out

    body = response.get("body")
    if body is None or body == "":
        return []
    if isinstance(body, str):
        return [body.encode(encoding, errors="replace")]
    return [json.dumps(body, ensure_ascii=False).encode(encoding)]


def _iter_line_splits(buffer: str) -> tuple[list[str], str]:
    """Split complete lines on \\r\\n, \\n, or \\r matching httpx LineDecoder semantics."""
    lines: list[str] = []
    start = 0
    length = len(buffer)
    idx = 0
    while idx < length:
        ch = buffer[idx]
        if ch == "\n":
            lines.append(buffer[start:idx])
            idx += 1
            start = idx
        elif ch == "\r":
            if idx + 1 < length:
                lines.append(buffer[start:idx])
                idx += 2 if buffer[idx + 1] == "\n" else 1
                start = idx
            else:
                # Hold trailing \r until the next chunk arrives in case \n follows.
                break
        else:
            idx += 1
    return lines, buffer[start:]


class AsyncVCRHttpResponse:
    """Async httpx-compatible HTTP response supporting streaming replay and clean close semantics."""

    def __init__(
        self,
        *,
        status_code: int,
        headers: Mapping[str, str] | None = None,
        chunks: list[bytes] | None = None,
        url: str = "",
        request: _AsyncVCRRequest | None = None,
        pre_read: bool = False,
    ) -> None:
        self.status_code = int(status_code)
        self.headers = _CaseInsensitiveHeaders(headers)
        self.url = url
        self.request = request
        self.encoding = _encoding_from_headers(self.headers)
        self._chunks: list[bytes] = list(chunks or [])
        self._content_cache: bytes | None = b"".join(self._chunks) if pre_read else None
        self.is_stream_consumed = pre_read
        self.is_closed = pre_read

    @property
    def reason_phrase(self) -> str:
        return _reason_phrase(self.status_code)

    @property
    def is_success(self) -> bool:
        return 200 <= self.status_code < 300

    @property
    def is_error(self) -> bool:
        return self.status_code >= 400

    @property
    def content(self) -> bytes:
        if self._content_cache is None:
            raise RuntimeError(
                "Attempted to access streaming response content without calling await response.aread()"
            )
        return self._content_cache

    @property
    def text(self) -> str:
        return self.content.decode(self.encoding, errors="replace")

    def json(self, **kwargs: Any) -> Any:
        return json.loads(self.text, **kwargs)

    def raise_for_status(self) -> AsyncVCRHttpResponse:
        if self.status_code >= 400:
            raise RuntimeError(
                f"HTTP error {self.status_code} {self.reason_phrase} for url {self.url!r}".strip()
            )
        return self

    def _ensure_readable(self) -> None:
        if self.is_closed:
            raise RuntimeError("Cannot read from a closed response stream")

    async def aiter_bytes(self, chunk_size: int | None = None) -> AsyncIterator[bytes]:
        self._ensure_readable()
        if chunk_size is not None and chunk_size <= 0:
            raise ValueError("chunk_size must be a positive integer or None")
        if self._content_cache is not None:
            source = [self._content_cache] if self._content_cache else []
        else:
            source = self._chunks

        collected: list[bytes] = []
        for raw in source:
            if not raw:
                continue
            collected.append(raw)
            if chunk_size is None:
                yield raw
            else:
                for offset in range(0, len(raw), chunk_size):
                    yield raw[offset : offset + chunk_size]
        if self._content_cache is None:
            self._content_cache = b"".join(collected)
        self.is_stream_consumed = True

    async def aiter_raw(self, chunk_size: int | None = None) -> AsyncIterator[bytes]:
        async for chunk in self.aiter_bytes(chunk_size=chunk_size):
            yield chunk

    async def aiter_text(self, chunk_size: int | None = None) -> AsyncIterator[str]:
        if chunk_size is not None and chunk_size <= 0:
            raise ValueError("chunk_size must be a positive integer or None")
        decoder = codecs.getincrementaldecoder(self.encoding)("replace")
        buf = ""
        async for raw in self.aiter_bytes():
            decoded = decoder.decode(raw, final=False)
            if not decoded:
                continue
            if chunk_size is None:
                yield decoded
            else:
                buf += decoded
                while len(buf) >= chunk_size:
                    yield buf[:chunk_size]
                    buf = buf[chunk_size:]
        tail = decoder.decode(b"", final=True)
        if chunk_size is None:
            if tail:
                yield tail
        else:
            buf += tail
            while buf:
                yield buf[:chunk_size]
                buf = buf[chunk_size:]

    async def aiter_lines(self) -> AsyncIterator[str]:
        pending = ""
        async for piece in self.aiter_text():
            lines, pending = _iter_line_splits(pending + piece)
            for line in lines:
                yield line
        if pending:
            if pending.endswith("\r"):
                yield pending[:-1]
            else:
                yield pending

    async def aread(self) -> bytes:
        if self._content_cache is not None:
            return self._content_cache
        self._ensure_readable()
        parts: list[bytes] = []
        async for chunk in self.aiter_bytes():
            parts.append(chunk)
        self._content_cache = b"".join(parts)
        self.is_stream_consumed = True
        return self._content_cache

    async def aclose(self) -> None:
        self.is_closed = True

    async def __aenter__(self) -> AsyncVCRHttpResponse:
        return self

    async def __aexit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        await self.aclose()


class AsyncVCRStreamContext:
    """Async context manager returned by AsyncVCRHttpClient.stream(...)."""

    def __init__(self, enter_factory: Callable[[], Awaitable[AsyncVCRHttpResponse]]) -> None:
        self._enter_factory = enter_factory
        self._response: AsyncVCRHttpResponse | None = None

    async def __aenter__(self) -> AsyncVCRHttpResponse:
        self._response = await self._enter_factory()
        return self._response

    async def __aexit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        if self._response is not None:
            await self._response.aclose()


class AsyncVCRHttpClient:
    """Duck-typed httpx.AsyncClient wrapper with streaming capture and strict VCR replay."""

    def __init__(
        self,
        vcr: CassetteVCR,
        client: Any,
        *,
        provider: str | None = None,
    ) -> None:
        self._vcr = vcr
        self._client = client
        self._provider = provider
        self._closed = False

    @property
    def base_url(self) -> Any:
        return getattr(self._client, "base_url", "")

    @property
    def headers(self) -> _CaseInsensitiveHeaders:
        return _CaseInsensitiveHeaders(_extract_headers_dict(getattr(self._client, "headers", None)))

    @property
    def timeout(self) -> Any:
        return getattr(self._client, "timeout", None)

    @property
    def is_closed(self) -> bool:
        if self._closed:
            return True
        return bool(getattr(self._client, "is_closed", False))

    def build_request(
        self,
        method: str,
        url: Any,
        *,
        params: Any = None,
        headers: Any = None,
        json: Any = None,
        content: Any = None,
        data: Any = None,
        **kwargs: Any,
    ) -> Any:
        builder = getattr(self._client, "build_request", None)
        if callable(builder):
            req_kwargs: dict[str, Any] = dict(kwargs)
            if params is not None:
                req_kwargs["params"] = params
            if headers is not None:
                req_kwargs["headers"] = headers
            if json is not None:
                req_kwargs["json"] = json
            if content is not None:
                req_kwargs["content"] = content
            if data is not None:
                req_kwargs["data"] = data
            return builder(method, url, **req_kwargs)

        resolved_url = _resolve_url(self.base_url, url, params=params)
        merged_headers = _merge_headers(getattr(self._client, "headers", None), headers)
        body_bytes = b""
        if json is not None:
            body_bytes = _json_dumps(json, ensure_ascii=False).encode("utf-8")
            merged_headers = dict(merged_headers or {})
            merged_headers.setdefault("content-type", "application/json")
        elif content is not None:
            body_bytes = (
                bytes(content)
                if isinstance(content, (bytes, bytearray, memoryview))
                else str(content).encode("utf-8")
            )
        elif data is not None:
            if isinstance(data, Mapping):
                body_bytes = urllib.parse.urlencode(data, doseq=True).encode("utf-8")
            elif isinstance(data, (bytes, bytearray, memoryview)):
                body_bytes = bytes(data)
            else:
                body_bytes = str(data).encode("utf-8")
        return _AsyncVCRRequest(method, resolved_url, headers=merged_headers, content=body_bytes)

    def _build_request_record(
        self,
        *,
        method: str,
        url: Any,
        params: Any = None,
        headers: Any = None,
        json_body: Any = None,
        content: Any = None,
        data: Any = None,
    ) -> tuple[str, dict[str, Any], _AsyncVCRRequest]:
        resolved_url = _resolve_url(self.base_url, url, params=params)
        merged_headers = _merge_headers(getattr(self._client, "headers", None), headers)
        serialized_body = _serialize_request_body(json_body=json_body, content=content, data=data)
        req_payload: dict[str, Any] = {
            "method": method.upper(),
            "target": resolved_url,
        }
        if merged_headers:
            req_payload["headers"] = merged_headers
        if serialized_body is not None:
            req_payload["body"] = serialized_body
        eff_provider = self._provider or (urllib.parse.urlsplit(resolved_url).hostname or "http")
        meta_req = _AsyncVCRRequest(method, resolved_url, headers=merged_headers)
        return eff_provider, req_payload, meta_req

    def _interaction_to_response(
        self,
        interaction: dict[str, Any],
        *,
        request_meta: _AsyncVCRRequest,
        pre_read: bool,
    ) -> AsyncVCRHttpResponse:
        resp_data = interaction.get("response") if isinstance(interaction.get("response"), dict) else {}
        status_code = int(resp_data.get("status", 200))
        headers = _extract_headers_dict(resp_data.get("headers"), strip_hop_by_hop=True)
        encoding = _encoding_from_headers(headers)
        chunks = _extract_replay_chunks(resp_data, encoding)
        target_url = str(interaction.get("request", {}).get("target", request_meta.url))
        return AsyncVCRHttpResponse(
            status_code=status_code,
            headers=headers,
            chunks=chunks,
            url=target_url,
            request=request_meta,
            pre_read=pre_read,
        )

    async def request(
        self,
        method: str,
        url: Any,
        *,
        params: Any = None,
        headers: Any = None,
        json: Any = None,
        content: Any = None,
        data: Any = None,
        **kwargs: Any,
    ) -> AsyncVCRHttpResponse:
        eff_provider, req_payload, meta_req = self._build_request_record(
            method=method,
            url=url,
            params=params,
            headers=headers,
            json_body=json,
            content=content,
            data=data,
        )

        async def _execute() -> dict[str, Any]:
            if self._client is None:
                raise RuntimeError("No underlying async HTTP client configured")
            call_kwargs: dict[str, Any] = dict(kwargs)
            if params is not None:
                call_kwargs["params"] = params
            if headers is not None:
                call_kwargs["headers"] = headers
            if json is not None:
                call_kwargs["json"] = json
            if content is not None:
                call_kwargs["content"] = content
            if data is not None:
                call_kwargs["data"] = data
            req_fn = getattr(self._client, "request", None)
            if callable(req_fn):
                live_resp = await req_fn(method, url, **call_kwargs)
            elif callable(getattr(self._client, "send", None)):
                built_req = self.build_request(method, url, **call_kwargs)
                live_resp = await self._client.send(built_req, stream=False)
            else:
                raise RuntimeError("Underlying async HTTP client does not implement request() or send()")
            try:
                raw_bytes = await _read_live_non_stream_bytes(live_resp)
                status = int(getattr(live_resp, "status_code", getattr(live_resp, "status", 200)))
                resp_headers = _extract_headers_dict(
                    getattr(live_resp, "headers", None), strip_hop_by_hop=True
                )
            finally:
                await _aclose_if_possible(live_resp)
            text_body = raw_bytes.decode(_encoding_from_headers(resp_headers), errors="replace")
            parsed_body = _parse_body_maybe_json(text_body)
            return {
                "response": {
                    "status": status,
                    "headers": resp_headers,
                    "body": parsed_body if parsed_body is not None else "",
                }
            }

        interaction = await self._vcr.ainteract("http.fetch", eff_provider, req_payload, _execute)
        return self._interaction_to_response(interaction, request_meta=meta_req, pre_read=True)

    def stream(
        self,
        method: str,
        url: Any,
        *,
        params: Any = None,
        headers: Any = None,
        json: Any = None,
        content: Any = None,
        data: Any = None,
        **kwargs: Any,
    ) -> AsyncVCRStreamContext:
        eff_provider, req_payload, meta_req = self._build_request_record(
            method=method,
            url=url,
            params=params,
            headers=headers,
            json_body=json,
            content=content,
            data=data,
        )

        async def _enter() -> AsyncVCRHttpResponse:
            async def _execute() -> dict[str, Any]:
                if self._client is None:
                    raise RuntimeError("No underlying async HTTP client configured")
                stream_fn = getattr(self._client, "stream", None)
                call_kwargs: dict[str, Any] = dict(kwargs)
                if params is not None:
                    call_kwargs["params"] = params
                if headers is not None:
                    call_kwargs["headers"] = headers
                if json is not None:
                    call_kwargs["json"] = json
                if content is not None:
                    call_kwargs["content"] = content
                if data is not None:
                    call_kwargs["data"] = data

                if callable(stream_fn):
                    live_ctx = stream_fn(method, url, **call_kwargs)
                    async with live_ctx as live_resp:
                        status = int(
                            getattr(live_resp, "status_code", getattr(live_resp, "status", 200))
                        )
                        resp_headers = _extract_headers_dict(
                            getattr(live_resp, "headers", None), strip_hop_by_hop=True
                        )
                        raw_chunks = await _collect_live_stream_chunks(live_resp)
                elif callable(getattr(self._client, "send", None)):
                    built_req = self.build_request(method, url, **call_kwargs)
                    live_resp = await self._client.send(built_req, stream=True)
                    try:
                        status = int(
                            getattr(live_resp, "status_code", getattr(live_resp, "status", 200))
                        )
                        resp_headers = _extract_headers_dict(
                            getattr(live_resp, "headers", None), strip_hop_by_hop=True
                        )
                        raw_chunks = await _collect_live_stream_chunks(live_resp)
                    finally:
                        await _aclose_if_possible(live_resp)
                else:
                    raise RuntimeError(
                        "Underlying async HTTP client does not implement stream() or send()"
                    )

                return _build_stream_response_record(
                    status_code=status,
                    headers=resp_headers,
                    raw_chunks=raw_chunks,
                    scrub_enabled=self._vcr.scrub_enabled,
                )

            interaction = await self._vcr.ainteract("http.fetch", eff_provider, req_payload, _execute)
            return self._interaction_to_response(interaction, request_meta=meta_req, pre_read=False)

        return AsyncVCRStreamContext(_enter)

    async def send(
        self,
        request: Any,
        *,
        stream: bool = False,
        **kwargs: Any,
    ) -> AsyncVCRHttpResponse:
        method = str(getattr(request, "method", "GET")).upper()
        raw_url = str(getattr(request, "url", ""))
        req_headers = _extract_headers_dict(getattr(request, "headers", None))

        raw_content: Any = None
        try:
            raw_content = getattr(request, "content", None)
        except Exception:
            raw_content = None
        if raw_content is None:
            aread = getattr(request, "aread", None)
            if callable(aread):
                raw_content = await aread()
            else:
                read = getattr(request, "read", None)
                if callable(read):
                    raw_content = read()

        eff_provider, req_payload, meta_req = self._build_request_record(
            method=method,
            url=raw_url,
            headers=req_headers or None,
            content=raw_content,
        )

        async def _execute() -> dict[str, Any]:
            if self._client is None or not callable(getattr(self._client, "send", None)):
                raise RuntimeError("Underlying async HTTP client does not implement send()")
            live_resp = await self._client.send(request, stream=stream, **kwargs)
            try:
                status = int(getattr(live_resp, "status_code", getattr(live_resp, "status", 200)))
                resp_headers = _extract_headers_dict(
                    getattr(live_resp, "headers", None), strip_hop_by_hop=True
                )
                if stream:
                    raw_chunks = await _collect_live_stream_chunks(live_resp)
                    return _build_stream_response_record(
                        status_code=status,
                        headers=resp_headers,
                        raw_chunks=raw_chunks,
                        scrub_enabled=self._vcr.scrub_enabled,
                    )
                raw_bytes = await _read_live_non_stream_bytes(live_resp)
                text_body = raw_bytes.decode(_encoding_from_headers(resp_headers), errors="replace")
                parsed_body = _parse_body_maybe_json(text_body)
                return {
                    "response": {
                        "status": status,
                        "headers": resp_headers,
                        "body": parsed_body if parsed_body is not None else "",
                    }
                }
            finally:
                await _aclose_if_possible(live_resp)

        interaction = await self._vcr.ainteract("http.fetch", eff_provider, req_payload, _execute)
        return self._interaction_to_response(
            interaction, request_meta=meta_req, pre_read=not stream
        )

    async def get(self, url: Any, **kwargs: Any) -> AsyncVCRHttpResponse:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: Any, **kwargs: Any) -> AsyncVCRHttpResponse:
        return await self.request("POST", url, **kwargs)

    async def put(self, url: Any, **kwargs: Any) -> AsyncVCRHttpResponse:
        return await self.request("PUT", url, **kwargs)

    async def patch(self, url: Any, **kwargs: Any) -> AsyncVCRHttpResponse:
        return await self.request("PATCH", url, **kwargs)

    async def delete(self, url: Any, **kwargs: Any) -> AsyncVCRHttpResponse:
        return await self.request("DELETE", url, **kwargs)

    async def head(self, url: Any, **kwargs: Any) -> AsyncVCRHttpResponse:
        return await self.request("HEAD", url, **kwargs)

    async def options(self, url: Any, **kwargs: Any) -> AsyncVCRHttpResponse:
        return await self.request("OPTIONS", url, **kwargs)

    async def aclose(self) -> None:
        self._closed = True
        if self._client is not None:
            await _aclose_if_possible(self._client)

    async def __aenter__(self) -> AsyncVCRHttpClient:
        aenter = getattr(self._client, "__aenter__", None)
        if callable(aenter):
            await aenter()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._closed = True
        aexit = getattr(self._client, "__aexit__", None)
        if callable(aexit):
            await aexit(exc_type, exc, tb)


def wrap_async_http_client(
    vcr: CassetteVCR,
    client: Any,
    *,
    provider: str | None = None,
) -> AsyncVCRHttpClient:
    """Wrap an httpx.AsyncClient-compatible client for async HTTP & streaming VCR replay."""
    return AsyncVCRHttpClient(vcr, client, provider=provider)
