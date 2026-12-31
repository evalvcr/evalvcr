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

from evalvcr.cassette import CassetteDriftError  # noqa: E402
from evalvcr.pytest_plugin import (  # noqa: E402
    _cassette_context,
    pytest_addoption,
    pytest_configure,
    resolve_cassette_options,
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
    def __init__(self, mode: str = "replay", cassette_dir: str = ".evalvcr/cassettes") -> None:
        self._opts = {
            "--evalvcr-mode": mode,
            "--evalvcr-cassette-dir": cassette_dir,
        }
        self.markers: list[str] = []

    def getoption(self, name: str) -> str:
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

        cfg = _MockConfig()
        pytest_configure(cfg)
        self.assertTrue(any("evalvcr(" in m for m in cfg.markers))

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


if __name__ == "__main__":
    unittest.main()
