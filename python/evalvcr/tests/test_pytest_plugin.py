# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/tests/test_pytest_plugin.py
# language: Python >= 3.10 | unittest suite mocking pytest config/request/item for pytest_plugin

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from evalvcr.cassette import CassetteDriftError, InvalidCassetteError  # noqa: E402
from evalvcr.pytest_plugin import (  # noqa: E402
    _cassette_context,
    pytest_addoption,
    pytest_configure,
    resolve_cassette_options,
    resolve_profile_option,
)


class _MockGroup:
    def __init__(self) -> None:
        self.options: list[tuple[str, dict]] = []

    def addoption(self, name: str, **kwargs) -> None:
        self.options.append((name, kwargs))


class _MockParser:
    def __init__(self) -> None:
        self.groups: dict[str, _MockGroup] = {}

    def getgroup(self, name: str, _desc: str = "") -> _MockGroup:
        grp = _MockGroup()
        self.groups[name] = grp
        return grp


class _MockConfig:
    def __init__(
        self,
        mode: str = "replay",
        cassette_dir: str = ".evalvcr/cassettes",
        profile: str | None = None,
    ) -> None:
        self._opts: dict[str, object] = {
            "--evalvcr-mode": mode,
            "--evalvcr-cassette-dir": cassette_dir,
            "--evalvcr-profile": profile,
        }
        self.markers: list[str] = []

    def getoption(self, name: str) -> object:
        return self._opts[name]

    def addinivalue_line(self, _section: str, line: str) -> None:
        self.markers.append(line)


class _MockNode:
    def __init__(
        self,
        name: str,
        marker_kwargs: dict | None = None,
        failed: bool = False,
    ) -> None:
        self.name = name
        self._marker = (
            SimpleNamespace(kwargs=marker_kwargs) if marker_kwargs is not None else None
        )
        self.rep_call = SimpleNamespace(failed=failed)

    def get_closest_marker(self, name: str):
        if name == "evalvcr":
            return self._marker
        return None


class TestPytestPlugin(unittest.TestCase):
    def test_addoption_and_configure(self) -> None:
        parser = _MockParser()
        pytest_addoption(parser)
        opt_names = [name for name, _ in parser.groups["evalvcr"].options]
        self.assertIn("--evalvcr-mode", opt_names)
        self.assertIn("--evalvcr-cassette-dir", opt_names)
        self.assertIn("--evalvcr-profile", opt_names)
        profile_kwargs = dict(parser.groups["evalvcr"].options)["--evalvcr-profile"]
        self.assertEqual(profile_kwargs["choices"], ("standard", "strict"))
        self.assertIsNone(profile_kwargs["default"])

        cfg = _MockConfig()
        pytest_configure(cfg)
        self.assertTrue(any("evalvcr(" in m and "profile=" in m for m in cfg.markers))

    def test_fixture_record_and_strict_verify_complete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _MockConfig(mode="replay", cassette_dir=tmp)

            # Record via marker override
            req_rec = SimpleNamespace(
                config=cfg,
                node=_MockNode("test_demo", {"mode": "record", "cassette": "plugin-demo"}),
            )
            name, mode, cdir = resolve_cassette_options(req_rec)
            self.assertEqual((name, mode, cdir), ("plugin-demo", "record", tmp))

            gen = _cassette_context(req_rec)
            vcr = next(gen)
            vcr.interact(
                "http.fetch",
                "http",
                {"method": "GET", "target": "https://example.com"},
                lambda: {"response": {"status": 200, "body": "hi"}},
            )
            with self.assertRaises(StopIteration):
                next(gen)

            self.assertTrue((Path(tmp) / "plugin-demo.evalvcr.json").exists())

            # Strict mode with unconsumed interaction raises CassetteDriftError on teardown
            req_strict = SimpleNamespace(
                config=cfg,
                node=_MockNode("test_demo", {"mode": "strict", "cassette": "plugin-demo"}),
            )
            gen_strict = _cassette_context(req_strict)
            _ = next(gen_strict)
            with self.assertRaises(CassetteDriftError):
                next(gen_strict)

    def test_profile_option_resolution_and_strict_integrity_wiring(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Default profile is standard
            req_default = SimpleNamespace(
                config=_MockConfig(cassette_dir=tmp),
                node=_MockNode("test_default"),
            )
            self.assertEqual(resolve_profile_option(req_default), "standard")
            self.assertEqual(len(resolve_cassette_options(req_default)), 3)

            # Marker profile applies when CLI --evalvcr-profile is unset
            req_marker = SimpleNamespace(
                config=_MockConfig(cassette_dir=tmp, profile=None),
                node=_MockNode("test_marker", {"profile": "strict", "cassette": "prof-demo"}),
            )
            self.assertEqual(resolve_profile_option(req_marker), "strict")

            # CLI --evalvcr-profile overrides marker profile
            req_cli_override = SimpleNamespace(
                config=_MockConfig(cassette_dir=tmp, profile="standard"),
                node=_MockNode("test_override", {"profile": "strict", "cassette": "prof-demo"}),
            )
            self.assertEqual(resolve_profile_option(req_cli_override), "standard")

            # Write cassette without integrity block to prove profile="strict" reaches CassetteVCR
            cassette_file = Path(tmp) / "no-integrity.evalvcr.json"
            cassette_file.write_text(
                '{"schemaVersion":"evalvcr.cassette.v1","id":"id-1","name":"no-integrity",'
                '"createdAt":"2026-01-01T00:00:00.000Z","updatedAt":"2026-01-01T00:00:00.000Z",'
                '"runtime":{"language":"python","sdkVersion":"0.1.0"},'
                '"scrubbing":{"enabled":true,"redactedCount":0,"rulesApplied":[]},'
                '"interactions":[]}\n',
                encoding="utf-8",
            )

            # Standard profile loads legacy cassette without integrity
            req_std = SimpleNamespace(
                config=_MockConfig(mode="replay", cassette_dir=tmp, profile="standard"),
                node=_MockNode("test_std", {"cassette": "no-integrity"}),
            )
            gen_std = _cassette_context(req_std)
            vcr_std = next(gen_std)
            self.assertEqual(vcr_std.get_profile(), "standard")
            with self.assertRaises(StopIteration):
                next(gen_std)

            # Strict profile fails closed when integrity.digest is missing
            req_strict_prof = SimpleNamespace(
                config=_MockConfig(mode="strict", cassette_dir=tmp, profile="strict"),
                node=_MockNode("test_strict_prof", {"cassette": "no-integrity"}),
            )
            gen_strict_prof = _cassette_context(req_strict_prof)
            with self.assertRaises(InvalidCassetteError):
                next(gen_strict_prof)


if __name__ == "__main__":
    unittest.main()
