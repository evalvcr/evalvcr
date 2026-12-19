# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/src/evalvcr/faults.py
# language: Python >= 3.10 | zero external deps | deterministic fault-injection & chaos replay engine

from __future__ import annotations

import copy
import math
from dataclasses import dataclass
from typing import Any, Callable, Sequence

from evalvcr.scrub import scrub_headers, scrub_text, scrub_value

DEFAULT_FAULT_SEED: int = 0x6D2B79F5

_VALID_INTERACTION_KINDS: frozenset[str] = frozenset(
    {
        "llm.chat",
        "llm.responses",
        "mcp.stdio",
        "mcp.http",
        "http.fetch",
        "agent.turn",
    }
)

_VALID_MATCHER_KEYS: frozenset[str] = frozenset(
    {
        "seq",
        "kind",
        "provider",
        "httpMethod",
        "targetIncludes",
        "mcpMethod",
        "mcpToolName",
        "occurrence",
        "probability",
    }
)

_DANGEROUS_KEYS: frozenset[str] = frozenset(
    {"__proto__", "constructor", "prototype"}
)

_MISSING = object()
_MAX_SAFE_INT = 9007199254740991


def _u32(value: int) -> int:
    return value & 0xFFFFFFFF


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_finite_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def create_seeded_rng(seed: int = DEFAULT_FAULT_SEED) -> Callable[[], float]:
    """Deterministic Mulberry32 PRNG using explicit 32-bit unsigned masking (matches TS 1:1)."""
    if not _is_strict_int(seed):
        raise ValueError(f"Invalid fault seed: expected an integer, got {seed!r}")
    state = _u32(seed)

    def _next_float() -> float:
        nonlocal state
        state = _u32(state + 0x6D2B79F5)
        t = _u32((state ^ (state >> 15)) * (1 | state))
        t = _u32(_u32(t + _u32((t ^ (t >> 7)) * (61 | t))) ^ t)
        return _u32(t ^ (t >> 14)) / 4294967296.0

    return _next_float


def _scrub_fault_headers(headers: dict[str, str]) -> dict[str, str]:
    normalized: dict[str, str] = {}
    for key, val in headers.items():
        lower = key.lower()
        if lower in _DANGEROUS_KEYS:
            continue
        normalized[lower] = val
    scrubbed = scrub_headers(normalized) or {}
    return {
        k.lower(): v
        for k, v in scrubbed.items()
        if k.lower() not in _DANGEROUS_KEYS
    }


def _merge_http_headers(
    defaults: dict[str, str],
    overrides: dict[str, str] | None = None,
) -> dict[str, str]:
    out: dict[str, str] = {
        k.lower(): v for k, v in defaults.items() if k.lower() not in _DANGEROUS_KEYS
    }
    if overrides is not None:
        if not isinstance(overrides, dict):
            raise ValueError("Invalid http_status fault: headers must be a dict")
        for key, val in overrides.items():
            if not isinstance(key, str) or key.lower() in _DANGEROUS_KEYS:
                continue
            if not isinstance(val, str):
                raise ValueError(
                    f"Invalid http_status fault: header {key!r} must be a string"
                )
            out[key.lower()] = val
    return out


class EvalVCRFaultError(RuntimeError):
    """Error raised when a deterministic fault rule aborts or truncates a replayed interaction."""

    def __init__(
        self,
        *,
        fault_id: str,
        fault_type: str,
        message: str,
        status: int | None = None,
        code: int | str | None = None,
        data: Any = _MISSING,
        headers: dict[str, str] | None = None,
        body: Any = _MISSING,
    ) -> None:
        clean_msg = scrub_text(message)
        super().__init__(clean_msg)
        self.fault_id = scrub_text(fault_id)
        self.fault_type = fault_type
        self.status = status
        self.code = code
        self.data = None if data is _MISSING else scrub_value(data)
        self.headers = _scrub_fault_headers(headers) if headers is not None else None
        self.body = None if body is _MISSING else scrub_value(body)


class EvalVCRTimeoutFaultError(EvalVCRFaultError, TimeoutError):
    """Timeout fault error matching both EvalVCRFaultError and built-in TimeoutError."""


@dataclass(frozen=True)
class AppliedFaultMeta:
    event: dict[str, Any]
    action: dict[str, Any]


class _FaultInteraction(dict[str, Any]):
    """JSON-serializable dict subclass carrying invisible synthetic fault metadata."""

    def __init__(self, data: dict[str, Any], meta: AppliedFaultMeta) -> None:
        super().__init__(data)
        self._evalvcr_fault_meta = meta


def get_applied_fault_meta(interaction: Any) -> AppliedFaultMeta | None:
    meta = getattr(interaction, "_evalvcr_fault_meta", None)
    return meta if isinstance(meta, AppliedFaultMeta) else None


def create_fault_error(meta: AppliedFaultMeta) -> EvalVCRFaultError:
    event = meta.event
    action = meta.action
    action_type = action["type"]
    rule_id = str(event["ruleId"])

    if action_type == "http_status":
        status = int(action["status"])
        body = action.get("body", _MISSING)
        body_msg: str | None = None
        if isinstance(body, dict):
            err_obj = body.get("error")
            if isinstance(err_obj, dict) and isinstance(err_obj.get("message"), str):
                body_msg = err_obj["message"]
        msg = (
            f"Injected HTTP {status} fault ({rule_id}): {body_msg}"
            if body_msg
            else f"Injected HTTP {status} fault ({rule_id})"
        )
        return EvalVCRFaultError(
            fault_id=rule_id,
            fault_type="http_status",
            message=msg,
            status=status,
            headers=action.get("headers"),
            body=body if "body" in action else _MISSING,
        )

    if action_type == "timeout":
        return EvalVCRTimeoutFaultError(
            fault_id=rule_id,
            fault_type="timeout",
            message=str(action.get("message", "Injected timeout fault")),
            code="ETIMEDOUT",
        )

    if action_type == "truncated_stream":
        keep_chunks = int(action["keepChunks"])
        err_msg = action.get("errorMessage")
        return EvalVCRFaultError(
            fault_id=rule_id,
            fault_type="truncated_stream",
            message=(
                str(err_msg)
                if err_msg is not None
                else f"Stream truncated after {keep_chunks} chunk(s)"
            ),
        )

    if action_type == "mcp_error":
        return EvalVCRFaultError(
            fault_id=rule_id,
            fault_type="mcp_error",
            message=str(action["message"]),
            code=int(action["code"]),
            data=action["data"] if "data" in action else _MISSING,
        )

    if action_type == "malformed_json":
        return EvalVCRFaultError(
            fault_id=rule_id,
            fault_type="malformed_json",
            message=f"Injected malformed JSON fault ({rule_id})",
            body=str(action.get("rawBody", "{truncated")),
        )

    raise ValueError(f"Unsupported fault action type: {action_type!r}")


def _validate_int_list(value: Any, field: str, min_value: int) -> set[int]:
    items = value if isinstance(value, (list, tuple)) else [value]
    if len(items) == 0:
        raise ValueError(f'Invalid fault matcher "{field}": sequence must not be empty')
    out: set[int] = set()
    for item in items:
        if not _is_strict_int(item) or item < min_value or item > _MAX_SAFE_INT:
            raise ValueError(
                f'Invalid fault matcher "{field}": expected integer >= {min_value}, got {item!r}'
            )
        out.add(item)
    return out


def _validate_kind_list(value: Any) -> set[str]:
    items = value if isinstance(value, (list, tuple)) else [value]
    if len(items) == 0:
        raise ValueError('Invalid fault matcher "kind": sequence must not be empty')
    out: set[str] = set()
    for item in items:
        if not isinstance(item, str) or item not in _VALID_INTERACTION_KINDS:
            raise ValueError(
                f'Invalid fault matcher "kind": unsupported interaction kind {item!r}'
            )
        out.add(item)
    return out


def _validate_non_empty_str(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"Invalid {label}: expected a non-empty string")
    return value


@dataclass
class _CompiledMatcher:
    seq: set[int] | None = None
    kind: set[str] | None = None
    provider: str | None = None
    http_method: str | None = None
    target_includes: str | None = None
    mcp_method: str | None = None
    mcp_tool_name: str | None = None
    occurrence: set[int] | None = None
    probability: float | None = None


@dataclass
class _CompiledRule:
    rule_id: str
    match: _CompiledMatcher
    action: dict[str, Any]
    consume_interaction: bool
    rng: Callable[[], float] | None
    match_count: int = 0


def _compile_matcher(raw_match: Any, rule_index: int) -> _CompiledMatcher:
    if not isinstance(raw_match, dict):
        raise ValueError(
            f'Invalid fault rule at index {rule_index}: "match" must be a dict'
        )
    keys = list(raw_match.keys())
    for key in keys:
        if not isinstance(key, str) or key in _DANGEROUS_KEYS:
            raise ValueError(
                f"Invalid fault rule at index {rule_index}: forbidden matcher key {key!r}"
            )
        if key not in _VALID_MATCHER_KEYS:
            raise ValueError(
                f'Invalid fault rule at index {rule_index}: unknown matcher key "{key}"'
            )
    if not keys:
        raise ValueError(
            f'Invalid fault rule at index {rule_index}: "match" must specify at least one predicate'
        )

    compiled = _CompiledMatcher()
    if "seq" in raw_match and raw_match["seq"] is not None:
        compiled.seq = _validate_int_list(raw_match["seq"], "seq", 0)
    if "kind" in raw_match and raw_match["kind"] is not None:
        compiled.kind = _validate_kind_list(raw_match["kind"])
    if "provider" in raw_match and raw_match["provider"] is not None:
        compiled.provider = _validate_non_empty_str(
            raw_match["provider"], 'fault matcher "provider"'
        )
    if "httpMethod" in raw_match and raw_match["httpMethod"] is not None:
        compiled.http_method = _validate_non_empty_str(
            raw_match["httpMethod"], 'fault matcher "httpMethod"'
        ).upper()
    if "targetIncludes" in raw_match and raw_match["targetIncludes"] is not None:
        compiled.target_includes = _validate_non_empty_str(
            raw_match["targetIncludes"], 'fault matcher "targetIncludes"'
        )
    if "mcpMethod" in raw_match and raw_match["mcpMethod"] is not None:
        compiled.mcp_method = _validate_non_empty_str(
            raw_match["mcpMethod"], 'fault matcher "mcpMethod"'
        )
    if "mcpToolName" in raw_match and raw_match["mcpToolName"] is not None:
        compiled.mcp_tool_name = _validate_non_empty_str(
            raw_match["mcpToolName"], 'fault matcher "mcpToolName"'
        )
    if "occurrence" in raw_match and raw_match["occurrence"] is not None:
        compiled.occurrence = _validate_int_list(
            raw_match["occurrence"], "occurrence", 1
        )
    if "probability" in raw_match and raw_match["probability"] is not None:
        prob = raw_match["probability"]
        if not _is_finite_number(prob) or float(prob) < 0.0 or float(prob) > 1.0:
            raise ValueError(
                f'Invalid fault matcher "probability": expected finite number in [0, 1], got {prob!r}'
            )
        compiled.probability = float(prob)

    has_predicate = any(
        val is not None
        for val in (
            compiled.seq,
            compiled.kind,
            compiled.provider,
            compiled.http_method,
            compiled.target_includes,
            compiled.mcp_method,
            compiled.mcp_tool_name,
            compiled.occurrence,
            compiled.probability,
        )
    )
    if not has_predicate:
        raise ValueError(
            f'Invalid fault rule at index {rule_index}: "match" must specify at least one predicate'
        )

    # Default occurrence to {1} when neither occurrence nor probability is set
    # so retry attempts recover cleanly unless configured otherwise.
    if compiled.occurrence is None and compiled.probability is None:
        compiled.occurrence = {1}

    return compiled


def _compile_action(raw_action: Any, rule_index: int) -> dict[str, Any]:
    if not isinstance(raw_action, dict):
        raise ValueError(
            f'Invalid fault rule at index {rule_index}: "action" must be a dict'
        )
    action_type = raw_action.get("type")

    if action_type == "http_status":
        status = raw_action.get("status")
        if not _is_strict_int(status) or status < 100 or status > 599:
            raise ValueError(
                f"Invalid http_status fault at index {rule_index}: "
                "status must be an integer between 100 and 599"
            )
        out: dict[str, Any] = {"type": "http_status", "status": status}
        if "headers" in raw_action and raw_action["headers"] is not None:
            raw_headers = raw_action["headers"]
            if not isinstance(raw_headers, dict):
                raise ValueError(
                    f"Invalid http_status fault at index {rule_index}: headers must be a dict"
                )
            validated: dict[str, str] = {}
            for key, val in raw_headers.items():
                if not isinstance(key, str) or key.lower() in _DANGEROUS_KEYS:
                    raise ValueError(
                        f"Invalid http_status fault at index {rule_index}: forbidden header key {key!r}"
                    )
                if not isinstance(val, str):
                    raise ValueError(
                        f"Invalid http_status fault at index {rule_index}: "
                        f"header {key!r} must be a string"
                    )
                validated[key.lower()] = val
            out["headers"] = _scrub_fault_headers(validated)
        if "body" in raw_action:
            out["body"] = scrub_value(raw_action["body"])
        return out

    if action_type == "timeout":
        delay_ms = 0.0
        if "delayMs" in raw_action and raw_action["delayMs"] is not None:
            raw_delay = raw_action["delayMs"]
            if not _is_finite_number(raw_delay) or float(raw_delay) < 0.0:
                raise ValueError(
                    f"Invalid timeout fault at index {rule_index}: "
                    "delayMs must be a finite number >= 0"
                )
            delay_ms = float(raw_delay)
        out = {"type": "timeout", "delayMs": delay_ms}
        if "message" in raw_action and raw_action["message"] is not None:
            if not isinstance(raw_action["message"], str):
                raise ValueError(
                    f"Invalid timeout fault at index {rule_index}: message must be a string"
                )
            out["message"] = scrub_text(raw_action["message"])
        return out

    if action_type == "truncated_stream":
        keep_chunks = raw_action.get("keepChunks")
        if (
            not _is_strict_int(keep_chunks)
            or keep_chunks < 0
            or keep_chunks > _MAX_SAFE_INT
        ):
            raise ValueError(
                f"Invalid truncated_stream fault at index {rule_index}: "
                "keepChunks must be a non-negative integer"
            )
        out = {"type": "truncated_stream", "keepChunks": keep_chunks}
        if "errorMessage" in raw_action and raw_action["errorMessage"] is not None:
            if not isinstance(raw_action["errorMessage"], str):
                raise ValueError(
                    f"Invalid truncated_stream fault at index {rule_index}: "
                    "errorMessage must be a string"
                )
            out["errorMessage"] = scrub_text(raw_action["errorMessage"])
        return out

    if action_type == "mcp_error":
        code = raw_action.get("code")
        if not _is_strict_int(code) or abs(code) > _MAX_SAFE_INT:
            raise ValueError(
                f"Invalid mcp_error fault at index {rule_index}: code must be an integer"
            )
        message = raw_action.get("message")
        if not isinstance(message, str):
            raise ValueError(
                f"Invalid mcp_error fault at index {rule_index}: message must be a string"
            )
        out = {
            "type": "mcp_error",
            "code": code,
            "message": scrub_text(message),
        }
        if "data" in raw_action:
            out["data"] = scrub_value(raw_action["data"])
        return out

    if action_type == "malformed_json":
        raw_body = raw_action.get("rawBody")
        if raw_body is not None and not isinstance(raw_body, str):
            raise ValueError(
                f"Invalid malformed_json fault at index {rule_index}: rawBody must be a string"
            )
        return {
            "type": "malformed_json",
            "rawBody": scrub_text(raw_body if raw_body is not None else "{truncated"),
        }

    raise ValueError(
        f"Invalid fault rule at index {rule_index}: unsupported action type {action_type!r}"
    )


def _compile_rule(raw_rule: Any, index: int) -> _CompiledRule:
    if not isinstance(raw_rule, dict):
        raise ValueError(
            f"Invalid fault rule at index {index}: expected a dict"
        )
    if "id" in raw_rule and raw_rule["id"] is not None:
        rule_id = scrub_text(
            _validate_non_empty_str(raw_rule["id"], f"fault rule id at index {index}")
        )
    else:
        rule_id = f"fault-{index}"

    consume = False
    if "consumeInteraction" in raw_rule and raw_rule["consumeInteraction"] is not None:
        if not isinstance(raw_rule["consumeInteraction"], bool):
            raise ValueError(
                f"Invalid fault rule at index {index}: consumeInteraction must be a boolean"
            )
        consume = raw_rule["consumeInteraction"]

    rng: Callable[[], float] | None = None
    if "seed" in raw_rule and raw_rule["seed"] is not None:
        rng = create_seeded_rng(raw_rule["seed"])

    return _CompiledRule(
        rule_id=rule_id,
        match=_compile_matcher(raw_rule.get("match"), index),
        action=_compile_action(raw_rule.get("action"), index),
        consume_interaction=consume,
        rng=rng,
    )


def validate_fault_rules(rules: Sequence[dict[str, Any]]) -> None:
    """Eagerly validate a sequence of fault rule dicts without mutating inputs."""
    if not isinstance(rules, (list, tuple)):
        raise ValueError(
            "Invalid faults configuration: expected a list or tuple of fault rule dicts"
        )
    for idx, rule in enumerate(rules):
        _compile_rule(rule, idx)


def _match_compiled_rule(
    rule: _CompiledRule,
    slot_index: int,
    kind: str,
    provider: str,
    request: dict[str, Any],
    scrubbed_target: str,
    fallback_rng: Callable[[], float],
) -> bool:
    m = rule.match
    if m.seq is not None and slot_index not in m.seq:
        return False
    if m.kind is not None and kind not in m.kind:
        return False
    if m.provider is not None and provider != m.provider:
        return False
    if m.http_method is not None:
        req_method = request.get("method")
        if not isinstance(req_method, str) or req_method.upper() != m.http_method:
            return False
    if m.target_includes is not None and m.target_includes not in scrubbed_target:
        return False

    mcp = request.get("mcp")
    mcp_method = mcp.get("method") if isinstance(mcp, dict) else None
    if m.mcp_method is not None and mcp_method != m.mcp_method:
        return False
    if m.mcp_tool_name is not None:
        if mcp_method != "tools/call":
            return False
        mcp_params = mcp.get("params") if isinstance(mcp, dict) else None
        tool_name = mcp_params.get("name") if isinstance(mcp_params, dict) else None
        if tool_name != m.mcp_tool_name:
            return False

    rule.match_count += 1

    if m.occurrence is not None and rule.match_count not in m.occurrence:
        return False
    if m.probability is not None:
        if m.probability == 0.0:
            return False
        if m.probability < 1.0:
            draw = rule.rng() if rule.rng is not None else fallback_rng()
            if not (draw < m.probability):
                return False
    return True


def _build_synthetic_interaction(
    recorded: dict[str, Any],
    request: dict[str, Any],
    event: dict[str, Any],
    action: dict[str, Any],
) -> _FaultInteraction:
    base: dict[str, Any] = {
        "seq": recorded["seq"],
        "kind": recorded["kind"],
        "provider": recorded["provider"],
        "fingerprint": recorded["fingerprint"],
        "timestamp": recorded["timestamp"],
        "durationMs": 0,
        "request": recorded["request"],
        "response": {},
    }
    action_type = action["type"]

    if action_type == "http_status":
        headers = (
            _scrub_fault_headers(action["headers"])
            if "headers" in action
            else {}
        )
        if (
            "body" in action
            and not isinstance(action["body"], str)
            and "content-type" not in headers
        ):
            headers["content-type"] = "application/json"
        resp: dict[str, Any] = {"status": action["status"]}
        if headers:
            resp["headers"] = headers
        if "body" in action:
            resp["body"] = scrub_value(action["body"])
        base["response"] = resp
    elif action_type == "malformed_json":
        base["response"] = {
            "status": 200,
            "headers": {"content-type": "application/json"},
            "body": scrub_text(str(action.get("rawBody", "{truncated"))),
        }
    elif action_type == "mcp_error":
        mcp_req = request.get("mcp")
        req_id = mcp_req.get("id") if isinstance(mcp_req, dict) else None
        err_payload: dict[str, Any] = {
            "code": action["code"],
            "message": scrub_text(str(action["message"])),
        }
        if "data" in action:
            err_payload["data"] = scrub_value(action["data"])
        base["response"] = {
            "mcp": {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": err_payload,
            }
        }
    elif action_type == "truncated_stream":
        rec_resp = recorded.get("response") if isinstance(recorded.get("response"), dict) else {}
        rec_sdk = rec_resp.get("sdk") if isinstance(rec_resp.get("sdk"), dict) else {}
        if isinstance(rec_sdk.get("chunks"), list):
            orig_chunks = list(rec_sdk["chunks"])
        elif isinstance(rec_resp.get("body"), list):
            orig_chunks = list(rec_resp["body"])
        else:
            orig_chunks = []
        sliced = copy.deepcopy(orig_chunks[: int(action["keepChunks"])])
        next_resp = dict(rec_resp)
        if isinstance(rec_resp.get("headers"), dict):
            next_resp["headers"] = dict(rec_resp["headers"])
        if isinstance(rec_resp.get("body"), list):
            next_resp["body"] = copy.deepcopy(sliced)
        next_sdk = dict(rec_sdk)
        next_sdk["chunks"] = sliced
        next_resp["sdk"] = next_sdk
        base["response"] = next_resp

    return _FaultInteraction(base, AppliedFaultMeta(event=event, action=action))


@dataclass(frozen=True)
class FaultMatchOutcome:
    event: dict[str, Any]
    action: dict[str, Any]
    consume_interaction: bool
    synthetic_interaction: _FaultInteraction | None = None


class FaultEngine:
    """Stateful deterministic fault evaluator scoped to a single CassetteVCR instance."""

    def __init__(
        self,
        rules: Sequence[dict[str, Any]] | None = None,
        seed: int = DEFAULT_FAULT_SEED,
    ) -> None:
        self._rng = create_seeded_rng(seed)
        if rules is None:
            self._rules: list[_CompiledRule] = []
        else:
            if not isinstance(rules, (list, tuple)):
                raise ValueError(
                    "Invalid faults configuration: expected a list or tuple of fault rule dicts"
                )
            self._rules = [_compile_rule(rule, idx) for idx, rule in enumerate(rules)]
        self._history: list[dict[str, Any]] = []
        self._attempt_counter = 0

    @property
    def has_rules(self) -> bool:
        return len(self._rules) > 0

    def evaluate(
        self,
        *,
        slot_index: int,
        kind: str,
        provider: str,
        request: dict[str, Any],
        recorded: dict[str, Any],
    ) -> FaultMatchOutcome | None:
        attempt = self._attempt_counter
        self._attempt_counter += 1
        if not self._rules:
            return None

        raw_target = request.get("target")
        scrubbed_target = scrub_text(
            raw_target if isinstance(raw_target, str) else str("" if raw_target is None else raw_target)
        )
        scrubbed_provider = scrub_text(provider)

        for rule in self._rules:
            if _match_compiled_rule(
                rule,
                slot_index,
                kind,
                provider,
                request,
                scrubbed_target,
                self._rng,
            ):
                event: dict[str, Any] = {
                    "attempt": attempt,
                    "ruleId": rule.rule_id,
                    "faultType": rule.action["type"],
                    "kind": kind,
                    "provider": scrubbed_provider,
                    "target": scrubbed_target,
                    "consumedInteraction": rule.consume_interaction,
                }
                self._history.append(event)
                if rule.action["type"] == "timeout":
                    return FaultMatchOutcome(
                        event=event,
                        action=rule.action,
                        consume_interaction=rule.consume_interaction,
                    )
                return FaultMatchOutcome(
                    event=event,
                    action=rule.action,
                    consume_interaction=rule.consume_interaction,
                    synthetic_interaction=_build_synthetic_interaction(
                        recorded, request, event, rule.action
                    ),
                )
        return None

    def get_history(self) -> list[dict[str, Any]]:
        return [dict(event) for event in self._history]


def _build_rule_base(
    match: dict[str, Any],
    *,
    rule_id: str | None = None,
    consume_interaction: bool = False,
    seed: int | None = None,
) -> dict[str, Any]:
    rule: dict[str, Any] = {"match": copy.deepcopy(match)}
    if rule_id is not None:
        rule["id"] = rule_id
    if consume_interaction:
        rule["consumeInteraction"] = True
    if seed is not None:
        rule["seed"] = seed
    return rule


def rate_limit_fault(
    match: dict[str, Any],
    *,
    retry_after: str = "1",
    message: str = "Rate limit exceeded",
    body: Any = _MISSING,
    headers: dict[str, str] | None = None,
    rule_id: str | None = None,
    consume_interaction: bool = False,
    seed: int | None = None,
) -> dict[str, Any]:
    """Built-in HTTP 429 rate-limit fault rule factory."""
    rule = _build_rule_base(
        match,
        rule_id=rule_id,
        consume_interaction=consume_interaction,
        seed=seed,
    )
    rule["action"] = {
        "type": "http_status",
        "status": 429,
        "headers": _merge_http_headers(
            {"content-type": "application/json", "retry-after": retry_after},
            headers,
        ),
        "body": (
            {"error": {"type": "rate_limit_error", "message": message}}
            if body is _MISSING
            else body
        ),
    }
    return rule


def service_unavailable_fault(
    match: dict[str, Any],
    *,
    message: str = "Service temporarily unavailable",
    body: Any = _MISSING,
    headers: dict[str, str] | None = None,
    rule_id: str | None = None,
    consume_interaction: bool = False,
    seed: int | None = None,
) -> dict[str, Any]:
    """Built-in HTTP 503 service-unavailable fault rule factory."""
    rule = _build_rule_base(
        match,
        rule_id=rule_id,
        consume_interaction=consume_interaction,
        seed=seed,
    )
    rule["action"] = {
        "type": "http_status",
        "status": 503,
        "headers": _merge_http_headers(
            {"content-type": "application/json"},
            headers,
        ),
        "body": (
            {"error": {"type": "service_unavailable", "message": message}}
            if body is _MISSING
            else body
        ),
    }
    return rule


def timeout_fault(
    match: dict[str, Any],
    *,
    message: str | None = None,
    delay_ms: float = 0,
    rule_id: str | None = None,
    consume_interaction: bool = False,
    seed: int | None = None,
) -> dict[str, Any]:
    """Built-in deterministic timeout fault rule factory (default delay_ms=0)."""
    rule = _build_rule_base(
        match,
        rule_id=rule_id,
        consume_interaction=consume_interaction,
        seed=seed,
    )
    action: dict[str, Any] = {"type": "timeout", "delayMs": delay_ms}
    if message is not None:
        action["message"] = message
    rule["action"] = action
    return rule


def truncated_stream_fault(
    match: dict[str, Any],
    keep_chunks: int,
    *,
    error_message: str | None = None,
    rule_id: str | None = None,
    consume_interaction: bool = False,
    seed: int | None = None,
) -> dict[str, Any]:
    """Built-in mid-stream truncation fault rule factory."""
    rule = _build_rule_base(
        match,
        rule_id=rule_id,
        consume_interaction=consume_interaction,
        seed=seed,
    )
    action: dict[str, Any] = {"type": "truncated_stream", "keepChunks": keep_chunks}
    if error_message is not None:
        action["errorMessage"] = error_message
    rule["action"] = action
    return rule


def mcp_tool_error_fault(
    match: dict[str, Any],
    message: str,
    *,
    code: int = -32000,
    data: Any = _MISSING,
    rule_id: str | None = None,
    consume_interaction: bool = False,
    seed: int | None = None,
) -> dict[str, Any]:
    """Built-in MCP JSON-RPC 2.0 tool error fault rule factory."""
    rule = _build_rule_base(
        match,
        rule_id=rule_id,
        consume_interaction=consume_interaction,
        seed=seed,
    )
    action: dict[str, Any] = {
        "type": "mcp_error",
        "code": code,
        "message": message,
    }
    if data is not _MISSING:
        action["data"] = data
    rule["action"] = action
    return rule


def malformed_json_fault(
    match: dict[str, Any],
    *,
    raw_body: str = "{truncated",
    rule_id: str | None = None,
    consume_interaction: bool = False,
    seed: int | None = None,
) -> dict[str, Any]:
    """Built-in malformed JSON body fault rule factory."""
    rule = _build_rule_base(
        match,
        rule_id=rule_id,
        consume_interaction=consume_interaction,
        seed=seed,
    )
    rule["action"] = {
        "type": "malformed_json",
        "rawBody": raw_body,
    }
    return rule
