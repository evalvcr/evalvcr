# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/src/evalvcr/pytest_plugin.py
# language: Python >= 3.10 | guarded optional pytest plugin (`pytest11` entry point)

from __future__ import annotations

from typing import Any, Iterator

from evalvcr.cassette import CassetteVCR, sanitize_cassette_name
from evalvcr.faults import DEFAULT_FAULT_SEED

try:
    import pytest  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - verified when pytest is absent
    pytest = None  # type: ignore[assignment]


def pytest_addoption(parser: Any) -> None:
    group = parser.getgroup("evalvcr", "Deterministic AI-agent & MCP VCR replay")
    group.addoption(
        "--evalvcr-mode",
        action="store",
        default=None,
        choices=("record", "replay", "auto", "strict"),
        help="VCR mode for evalvcr_cassette fixture (default: replay)",
    )
    group.addoption(
        "--evalvcr-cassette-dir",
        action="store",
        default=".evalvcr/cassettes",
        help="Directory for .evalvcr.json cassettes (default: .evalvcr/cassettes)",
    )
    group.addoption(
        "--evalvcr-profile",
        action="store",
        default=None,
        choices=("standard", "strict"),
        help="Verification profile for evalvcr_cassette fixture: standard (default) or strict",
    )


def pytest_configure(config: Any) -> None:
    config.addinivalue_line(
        "markers",
        "evalvcr(mode=..., cassette=..., profile=..., faults=..., fault_seed=...): configure evalvcr_cassette replay/record options",
    )


def resolve_cassette_options(request: Any) -> tuple[str, str, str]:
    config = getattr(request, "config", None)
    cli_mode = config.getoption("--evalvcr-mode") if config is not None else None
    cli_dir = (
        config.getoption("--evalvcr-cassette-dir")
        if config is not None
        else ".evalvcr/cassettes"
    )
    invocation = getattr(config, "invocation_params", None)
    invocation_args = list(getattr(invocation, "args", []) or [])
    mode_explicit = cli_mode is not None and (
        cli_mode != "replay"
        or "--evalvcr-mode" in invocation_args
        or any(arg.startswith("--evalvcr-mode=") for arg in invocation_args)
    )
    dir_explicit = any(
        arg == "--evalvcr-cassette-dir" or arg.startswith("--evalvcr-cassette-dir=")
        for arg in invocation_args
    )

    node = getattr(request, "node", None)
    marker = node.get_closest_marker("evalvcr") if node is not None else None
    marker_kwargs = dict(getattr(marker, "kwargs", {}) or {}) if marker is not None else {}

    if mode_explicit:
        mode = str(cli_mode)
    else:
        mode = str(marker_kwargs.get("mode") or "replay")
    if dir_explicit:
        cassette_dir = str(cli_dir or ".evalvcr/cassettes")
    else:
        cassette_dir = str(marker_kwargs.get("cassette_dir") or cli_dir or ".evalvcr/cassettes")
    raw_name = marker_kwargs.get("cassette")
    if not raw_name:
        raw_name = getattr(node, "nodeid", None) or getattr(node, "name", None) or "default"
    cassette_name = sanitize_cassette_name(str(raw_name))
    return cassette_name, mode, cassette_dir


def resolve_fault_options(request: Any) -> tuple[Any, int]:
    node = getattr(request, "node", None)
    marker = node.get_closest_marker("evalvcr") if node is not None else None
    marker_kwargs = dict(getattr(marker, "kwargs", {}) or {}) if marker is not None else {}
    faults = marker_kwargs.get("faults")
    raw_seed = marker_kwargs.get("fault_seed")
    fault_seed = DEFAULT_FAULT_SEED if raw_seed is None else raw_seed
    return faults, fault_seed


def resolve_profile_option(request: Any) -> str:
    config = getattr(request, "config", None)
    cli_profile: Any = None
    if config is not None:
        try:
            cli_profile = config.getoption("--evalvcr-profile")
        except (KeyError, ValueError):
            cli_profile = None
    if cli_profile is not None:
        return str(cli_profile)
    node = getattr(request, "node", None)
    marker = node.get_closest_marker("evalvcr") if node is not None else None
    marker_kwargs = dict(getattr(marker, "kwargs", {}) or {}) if marker is not None else {}
    marker_profile = marker_kwargs.get("profile")
    return str(marker_profile) if marker_profile is not None else "standard"


def _cassette_context(request: Any) -> Iterator[CassetteVCR]:
    cassette_name, mode, cassette_dir = resolve_cassette_options(request)
    faults, fault_seed = resolve_fault_options(request)
    profile = resolve_profile_option(request)
    vcr = CassetteVCR(
        cassette_name,
        cassette_dir=cassette_dir,
        mode=mode,
        profile=profile,
        faults=faults,
        fault_seed=fault_seed,
    )
    yield vcr

    rep_setup = getattr(getattr(request, "node", None), "rep_setup", None)
    rep_call = getattr(getattr(request, "node", None), "rep_call", None)
    test_failed = bool(getattr(rep_call, "failed", False))

    setup_ok = rep_setup is None or getattr(rep_setup, "outcome", None) == "passed"
    outcome = getattr(rep_call, "outcome", None)
    passed = setup_ok and (
        outcome == "passed"
        or (outcome is None and rep_setup is None and not test_failed)
    )

    if mode in ("record", "auto") and passed:
        vcr.save_if_dirty()
    if mode == "strict" and passed:
        vcr.verify_complete()


if pytest is not None:

    @pytest.hookimpl(hookwrapper=True, tryfirst=True)
    def pytest_runtest_makereport(item: Any, call: Any) -> Any:  # pragma: no cover
        outcome = yield
        rep = outcome.get_result()
        setattr(item, f"rep_{rep.when}", rep)

    @pytest.fixture
    def evalvcr_cassette(request: Any) -> Iterator[CassetteVCR]:
        yield from _cassette_context(request)

else:

    def evalvcr_cassette(request: Any) -> Iterator[CassetteVCR]:
        yield from _cassette_context(request)
