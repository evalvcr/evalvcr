# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/tests/test_mcp_server.py
# language: Python >= 3.10 | unittest + pytest suite for zero-dependency evalvcr MCP stdio server

from __future__ import annotations

import copy
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "python" / "evalvcr" / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from evalvcr import (  # noqa: E402
    EVALVCR_MCP_TOOLS,
    MCP_PROTOCOL_VERSION,
    SUPPORTED_MCP_PROTOCOL_VERSIONS,
    __version__,
    compute_fingerprint,
    create_mcp_server,
    diff_reports,
    run_mcp_stdio_server,
    validate_cassette_v1,
    validate_report_v1,
)

SAMPLE_CASSETTE_REL = (
    "examples/ts-agent-eval/cassettes/"
    "support-agent-mcp--refund-lookup-and-reply.evalvcr.json"
)
SAMPLE_CASSETTE_ABS = REPO_ROOT / SAMPLE_CASSETTE_REL
REPORT_FIXTURE_REL = "packages/core/test/fixtures/junit/report.json"
DRIFT_REPORT_FIXTURE_REL = "packages/core/test/fixtures/junit/drift-report.json"
TS_MCP_SERVER_SRC = REPO_ROOT / "packages" / "core" / "src" / "mcp-server.ts"


def _count_example_cassettes() -> int:
    return sum(1 for p in (REPO_ROOT / "examples").rglob("*.evalvcr.json") if p.is_file())


def _load_fixture_cassette() -> dict[str, Any]:
    raw = json.loads(SAMPLE_CASSETTE_ABS.read_text(encoding="utf-8"))
    checked = validate_cassette_v1(raw)
    assert checked.valid and checked.data is not None, f"Invalid fixture: {checked.errors}"
    return copy.deepcopy(checked.data)


def _load_fixture_report(rel_path: str) -> dict[str, Any]:
    raw = json.loads((REPO_ROOT / rel_path).read_text(encoding="utf-8"))
    checked = validate_report_v1(raw)
    assert checked.valid and checked.data is not None, f"Invalid fixture: {checked.errors}"
    return copy.deepcopy(checked.data)


def _make_clean_cassette(**overrides: Any) -> dict[str, Any]:
    req = {
        "method": "GET",
        "target": "https://example.test/ping",
    }
    cassette: dict[str, Any] = {
        "schemaVersion": "evalvcr.cassette.v1",
        "id": "cass-mcp-py-1",
        "name": "mcp-clean",
        "createdAt": "2026-12-10T00:00:00.000Z",
        "updatedAt": "2026-12-10T00:00:00.000Z",
        "runtime": {
            "language": "python",
            "sdkVersion": __version__,
            "pythonVersion": "3.12.4",
        },
        "scrubbing": {
            "enabled": True,
            "redactedCount": 0,
            "rulesApplied": [],
        },
        "interactions": [
            {
                "seq": 0,
                "kind": "http.fetch",
                "provider": "fetch",
                "fingerprint": compute_fingerprint("http.fetch", "fetch", req),
                "timestamp": "2026-12-10T00:00:00.000Z",
                "durationMs": 3,
                "request": req,
                "response": {"status": 200, "body": {"ok": True}},
            }
        ],
    }
    cassette.update(overrides)
    return cassette


def _make_report(**overrides: Any) -> dict[str, Any]:
    report: dict[str, Any] = {
        "schemaVersion": "evalvcr.report.v1",
        "runId": "run-mcp-1",
        "createdAt": "2026-12-10T00:00:00.000Z",
        "durationMs": 10,
        "mode": "replay",
        "runtime": {"language": "python", "version": "3.12.4"},
        "threshold": 0.7,
        "status": "passed",
        "exitCode": 0,
        "summary": {
            "suitesTotal": 1,
            "suitesPassed": 1,
            "casesTotal": 1,
            "casesPassed": 1,
            "casesFailed": 0,
            "trialsTotal": 1,
            "averageScore": 1,
            "passRate": 1,
            "totalDurationMs": 10,
            "totalTokens": 50,
            "totalCostUsd": 0.001,
            "findingsCount": 0,
            "findingsBySeverity": {"error": 0, "warning": 0, "info": 0},
        },
        "suites": [
            {
                "id": "suite-1",
                "name": "Suite One",
                "file": "evals/one_eval.py",
                "threshold": 0.7,
                "averageScore": 1,
                "passed": True,
                "durationMs": 10,
                "cases": [
                    {
                        "id": "case-1",
                        "name": "case-one",
                        "input": "hi",
                        "averageScore": 1,
                        "passed": True,
                        "durationMs": 10,
                        "trials": [
                            {
                                "trialIndex": 0,
                                "score": 1,
                                "passed": True,
                                "durationMs": 10,
                                "output": "hello",
                                "scores": [],
                                "traces": [],
                            }
                        ],
                    }
                ],
            }
        ],
        "findings": [],
    }
    report.update(overrides)
    return report


def _parse_tool_payload(test_case: unittest.TestCase, resp: dict[str, Any] | None) -> dict[str, Any]:
    test_case.assertIsNotNone(resp)
    assert resp is not None
    test_case.assertNotIn("error", resp)
    result = resp["result"]
    test_case.assertIs(result["isError"], False)
    test_case.assertEqual(len(result["content"]), 1)
    test_case.assertEqual(result["content"][0]["type"], "text")
    from_text = json.loads(result["content"][0]["text"])
    test_case.assertEqual(result["structuredContent"], from_text)
    return from_text


def _subprocess_env() -> dict[str, str]:
    env = dict(os.environ)
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{SRC_DIR}{os.pathsep}{existing}" if existing else str(SRC_DIR)
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _create_dir_link(target: Path, link_path: Path) -> bool:
    try:
        os.symlink(target, link_path, target_is_directory=True)
        return True
    except OSError:
        if sys.platform == "win32":
            proc = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(link_path), str(target)],
                capture_output=True,
                check=False,
            )
            return proc.returncode == 0
        return False


class _ChunkedBinaryReader(io.RawIOBase):
    """Yields predetermined byte chunks to test incremental UTF-8 and partial frames."""

    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = list(chunks)

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        if not self._chunks:
            return b""
        chunk = self._chunks.pop(0)
        if size is not None and size >= 0 and len(chunk) > size:
            self._chunks.insert(0, chunk[size:])
            return chunk[:size]
        return chunk


class _FailingOutputStream(io.RawIOBase):
    def writable(self) -> bool:
        return True

    def write(self, b: Any) -> int:
        raise BrokenPipeError("EPIPE")


class TestMcpProtocolLifecycle(unittest.TestCase):
    def test_initialize_negotiation_notifications_ping_and_tools_list(self) -> None:
        server = create_mcp_server(root_dir=REPO_ROOT)

        init_current = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": {"name": "test-client", "version": "1.0.0"},
                },
            }
        )
        assert init_current is not None
        self.assertEqual(init_current["jsonrpc"], "2.0")
        self.assertEqual(init_current["id"], 1)
        res = init_current["result"]
        self.assertEqual(res["protocolVersion"], "2025-11-25")
        self.assertEqual(res["capabilities"], {"tools": {"listChanged": False}})
        self.assertEqual(
            res["serverInfo"],
            {"name": "evalvcr", "title": "evalvcr", "version": __version__},
        )
        self.assertIsInstance(res["instructions"], str)
        self.assertTrue(len(res["instructions"]) > 0)

        for supported in SUPPORTED_MCP_PROTOCOL_VERSIONS:
            resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": f"init-{supported}",
                    "method": "initialize",
                    "params": {"protocolVersion": supported},
                }
            )
            assert resp is not None
            self.assertEqual(resp["result"]["protocolVersion"], supported)

        init_unknown = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "initialize",
                "params": {"protocolVersion": "2099-01-01"},
            }
        )
        assert init_unknown is not None
        self.assertEqual(init_unknown["result"]["protocolVersion"], MCP_PROTOCOL_VERSION)

        init_no_params = server.handle_message(
            {"jsonrpc": "2.0", "id": "init-bare", "method": "initialize"}
        )
        assert init_no_params is not None
        self.assertEqual(init_no_params["result"]["protocolVersion"], MCP_PROTOCOL_VERSION)

        self.assertIsNone(
            server.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"})
        )
        self.assertIsNone(
            server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "method": "notifications/cancelled",
                    "params": {"requestId": 99},
                }
            )
        )
        self.assertIsNone(
            server.handle_message({"jsonrpc": "2.0", "method": "custom/event"})
        )

        # notifications/initialized WITH an id returns empty result
        self.assertEqual(
            server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": "init-ack",
                    "method": "notifications/initialized",
                }
            ),
            {"jsonrpc": "2.0", "id": "init-ack", "result": {}},
        )

        for rpc_id in (3, 0, "", None):
            self.assertEqual(
                server.handle_message({"jsonrpc": "2.0", "id": rpc_id, "method": "ping"}),
                {"jsonrpc": "2.0", "id": rpc_id, "result": {}},
            )

        listed = server.handle_message({"jsonrpc": "2.0", "id": 4, "method": "tools/list"})
        assert listed is not None
        tools = listed["result"]["tools"]
        self.assertEqual(len(tools), 4)
        self.assertEqual(
            [t["name"] for t in tools],
            [
                "evalvcr_inspect_cassette",
                "evalvcr_verify_cassette",
                "evalvcr_scrub_check",
                "evalvcr_diff_reports",
            ],
        )
        for tool in tools:
            self.assertIs(tool["inputSchema"]["additionalProperties"], False)
            self.assertEqual(
                tool["annotations"],
                {
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": False,
                },
            )

        # Mutating returned tool copy must not corrupt EVALVCR_MCP_TOOLS
        tools[0]["name"] = "mutated"
        self.assertEqual(EVALVCR_MCP_TOOLS[0]["name"], "evalvcr_inspect_cassette")

        listed_cursor = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/list",
                "params": {"cursor": "page-1"},
            }
        )
        assert listed_cursor is not None
        self.assertEqual(len(listed_cursor["result"]["tools"]), 4)

    def test_standard_jsonrpc_errors(self) -> None:
        server = create_mcp_server(root_dir=REPO_ROOT)

        self.assertIsNone(server.handle_line("   "))
        self.assertIsNone(server.handle_line("\r\n"))

        parse_err = json.loads(server.handle_line("{not-json") or "")
        self.assertEqual(parse_err["jsonrpc"], "2.0")
        self.assertIsNone(parse_err["id"])
        self.assertEqual(parse_err["error"]["code"], -32700)

        nan_err = json.loads(server.handle_line('{"jsonrpc":"2.0","id":1,"method":"ping","x":NaN}') or "")
        self.assertEqual(nan_err["error"]["code"], -32700)

        for invalid_msg in ([], "hello", 42, None):
            resp = server.handle_message(invalid_msg)
            assert resp is not None
            self.assertEqual(resp["error"]["code"], -32600)

        for bad_id in ({"nested": True}, [1], True, False, float("nan"), float("inf")):
            resp = server.handle_message({"jsonrpc": "2.0", "id": bad_id, "method": "ping"})
            assert resp is not None
            self.assertIsNone(resp["id"])
            self.assertEqual(resp["error"]["code"], -32600)

        bad_version = server.handle_message({"jsonrpc": "1.0", "id": 1, "method": "ping"})
        assert bad_version is not None
        self.assertEqual(bad_version["error"]["code"], -32600)

        empty_method = server.handle_message({"jsonrpc": "2.0", "id": 1, "method": ""})
        assert empty_method is not None
        self.assertEqual(empty_method["error"]["code"], -32600)

        unknown_method = server.handle_message(
            {"jsonrpc": "2.0", "id": 5, "method": "resources/list"}
        )
        assert unknown_method is not None
        self.assertEqual(unknown_method["id"], 5)
        self.assertEqual(unknown_method["error"]["code"], -32601)

        # Invalid params for initialize & tools/list
        for bad_req in (
            {"jsonrpc": "2.0", "id": 10, "method": "initialize", "params": "bad"},
            {"jsonrpc": "2.0", "id": 11, "method": "initialize", "params": None},
            {"jsonrpc": "2.0", "id": 12, "method": "initialize", "params": {"protocolVersion": 123}},
            {"jsonrpc": "2.0", "id": 13, "method": "tools/list", "params": ["bad"]},
            {"jsonrpc": "2.0", "id": 14, "method": "tools/list", "params": {"cursor": 99}},
            {"jsonrpc": "2.0", "id": 15, "method": "tools/call", "params": None},
            {"jsonrpc": "2.0", "id": 16, "method": "tools/call", "params": {"name": ""}},
            {"jsonrpc": "2.0", "id": 17, "method": "tools/call", "params": {"name": "evalvcr_inspect_cassette"}},
            {"jsonrpc": "2.0", "id": 18, "method": "tools/call", "params": {"name": "evalvcr_inspect_cassette", "arguments": ["bad"]}},
            {"jsonrpc": "2.0", "id": 19, "method": "tools/call", "params": {"name": "evalvcr_inspect_cassette", "arguments": None}},
        ):
            resp = server.handle_message(bad_req)
            assert resp is not None
            self.assertEqual(resp["error"]["code"], -32602, msg=str(bad_req))

        for bogus_tool in ("nonexistent_tool", "__proto__", "constructor", "toString"):
            resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {"name": bogus_tool, "arguments": {}},
                }
            )
            assert resp is not None
            self.assertEqual(resp["error"]["code"], -32602, msg=bogus_tool)

        extra_arg = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {
                    "name": "evalvcr_inspect_cassette",
                    "arguments": {"path": SAMPLE_CASSETTE_REL, "cmd": "whoami"},
                },
            }
        )
        assert extra_arg is not None
        self.assertEqual(extra_arg["error"]["code"], -32602)
        self.assertIn("Unexpected argument", extra_arg["error"]["message"])


class TestMcpTools(unittest.TestCase):
    def test_inspect_cassette_clean_dirty_python_runtime_and_errors(self) -> None:
        repo_server = create_mcp_server(root_dir=REPO_ROOT)
        resp = repo_server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "evalvcr_inspect_cassette",
                    "arguments": {"path": SAMPLE_CASSETTE_REL},
                },
            }
        )
        inspected = _parse_tool_payload(self, resp)
        self.assertEqual(inspected["schemaVersion"], "evalvcr.cassette.v1")
        self.assertGreater(inspected["interactionCount"], 0)
        self.assertEqual(len(inspected["fingerprints"]), inspected["interactionCount"])
        for fp in inspected["fingerprints"]:
            self.assertRegex(fp, r"^[0-9a-f]{64}$")
        self.assertEqual(sum(inspected["kinds"].values()), inspected["interactionCount"])
        self.assertTrue(inspected["scrubbing"]["enabled"])
        self.assertTrue(inspected["scrubbing"]["clean"])
        self.assertEqual(inspected["scrubbing"]["unscrubbedCount"], 0)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            probe_val = "sk-proj-" + "InspectFixture1234567890"
            contact_addr = "leak-user" + "@example.com"
            dirty = _load_fixture_cassette()
            dirty["name"] = f"dirty-{probe_val}"
            dirty["interactions"][0]["request"]["target"] = (
                f"https://api.example.test/?api_key={probe_val}"
            )
            dirty["interactions"][0]["response"]["body"] = {"contact": contact_addr}

            dirty_file = tmp_path / "dirty.evalvcr.json"
            raw_on_disk = json.dumps(dirty, indent=2)
            dirty_file.write_text(raw_on_disk, encoding="utf-8")

            py_cassette = _make_clean_cassette(
                scrubbing={
                    "enabled": True,
                    "redactedCount": 2,
                    "rulesApplied": ["email", "bearer_token"],
                }
            )
            (tmp_path / "py.evalvcr.json").write_text(
                json.dumps(py_cassette, indent=2), encoding="utf-8"
            )
            (tmp_path / "malformed.evalvcr.json").write_text("{broken", encoding="utf-8")
            (tmp_path / "bad-schema.evalvcr.json").write_text(
                json.dumps({"schemaVersion": 123, "interactions": [{"bad": True}]}),
                encoding="utf-8",
            )
            (tmp_path / "subdir").mkdir()

            server = create_mcp_server(root_dir=tmp_path)

            dirty_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {
                        "name": "evalvcr_inspect_cassette",
                        "arguments": {"path": "dirty.evalvcr.json"},
                    },
                }
            )
            serialized = json.dumps(dirty_resp)
            self.assertNotIn(probe_val, serialized)
            self.assertNotIn(contact_addr, serialized)
            dirty_payload = _parse_tool_payload(self, dirty_resp)
            self.assertFalse(dirty_payload["scrubbing"]["clean"])
            self.assertGreaterEqual(dirty_payload["scrubbing"]["unscrubbedCount"], 3)
            self.assertEqual(dirty_file.read_text(encoding="utf-8"), raw_on_disk)

            py_payload = _parse_tool_payload(
                self,
                server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 12,
                        "method": "tools/call",
                        "params": {
                            "name": "evalvcr_inspect_cassette",
                            "arguments": {"path": "py.evalvcr.json"},
                        },
                    }
                ),
            )
            self.assertEqual(py_payload["runtime"]["pythonVersion"], "3.12.4")
            self.assertNotIn("nodeVersion", py_payload["runtime"])
            self.assertEqual(
                py_payload["scrubbing"]["rulesApplied"], ["email", "bearer_token"]
            )

            # Error paths: malformed JSON, bad schema, directory, maxFileBytes
            for idx, (target_name, expected_msg) in enumerate(
                (
                    ("malformed.evalvcr.json", "Malformed JSON"),
                    ("bad-schema.evalvcr.json", "Invalid Cassette v1"),
                    ("subdir", "Expected a file but got directory"),
                    ("no/such/deep/file.evalvcr.json", "File not found"),
                ),
                start=13,
            ):
                err_resp = server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": idx,
                        "method": "tools/call",
                        "params": {
                            "name": "evalvcr_inspect_cassette",
                            "arguments": {"path": target_name},
                        },
                    }
                )
                assert err_resp is not None
                self.assertTrue(err_resp["result"]["isError"])
                self.assertIn(expected_msg, err_resp["result"]["content"][0]["text"])

            tiny_server = create_mcp_server(root_dir=tmp_path, max_file_bytes=16)
            too_big = tiny_server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 19,
                    "method": "tools/call",
                    "params": {
                        "name": "evalvcr_inspect_cassette",
                        "arguments": {"path": "py.evalvcr.json"},
                    },
                }
            )
            assert too_big is not None
            self.assertTrue(too_big["result"]["isError"])
            self.assertIn(
                "exceeds maximum allowed size", too_big["result"]["content"][0]["text"]
            )

    def test_verify_cassette_clean_tampered_leaky_invalid_and_broken(self) -> None:
        repo_server = create_mcp_server(root_dir=REPO_ROOT)
        ok_data = _parse_tool_payload(
            self,
            repo_server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 20,
                    "method": "tools/call",
                    "params": {
                        "name": "evalvcr_verify_cassette",
                        "arguments": {"path": SAMPLE_CASSETTE_REL},
                    },
                }
            ),
        )
        self.assertEqual(ok_data["schemaVersion"], "evalvcr.cassette.v1")
        self.assertTrue(ok_data["valid"])
        self.assertTrue(ok_data["schemaValid"])
        self.assertTrue(ok_data["fingerprintsValid"])
        self.assertTrue(ok_data["scrubbedClean"])
        self.assertEqual(ok_data["unscrubbedCount"], 0)
        self.assertEqual(ok_data["mismatchedFingerprints"], [])
        self.assertEqual(ok_data["issues"], [])

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            tampered = _load_fixture_cassette()
            original_fp = tampered["interactions"][0]["fingerprint"]
            tampered["interactions"][0]["fingerprint"] = "0" * 64
            (tmp_path / "tampered.evalvcr.json").write_text(
                json.dumps(tampered), encoding="utf-8"
            )

            probe_val = "sk-ant-" + "api03-VerifyFixture1234567890"
            leaky = _load_fixture_cassette()
            leaky["interactions"][0]["response"]["body"] = {"leak": probe_val}
            (tmp_path / "leaky.evalvcr.json").write_text(
                json.dumps(leaky), encoding="utf-8"
            )

            (tmp_path / "bad-schema.evalvcr.json").write_text(
                json.dumps({"schemaVersion": 123, "interactions": [{"bad": True}]}),
                encoding="utf-8",
            )
            (tmp_path / "broken.evalvcr.json").write_text("{broken", encoding="utf-8")

            server = create_mcp_server(root_dir=tmp_path)

            tampered_data = _parse_tool_payload(
                self,
                server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 21,
                        "method": "tools/call",
                        "params": {
                            "name": "evalvcr_verify_cassette",
                            "arguments": {"path": "tampered.evalvcr.json"},
                        },
                    }
                ),
            )
            self.assertFalse(tampered_data["valid"])
            self.assertTrue(tampered_data["schemaValid"])
            self.assertFalse(tampered_data["fingerprintsValid"])
            self.assertEqual(
                tampered_data["mismatchedFingerprints"],
                [
                    {
                        "index": 0,
                        "seq": tampered["interactions"][0]["seq"],
                        "recorded": "0" * 64,
                        "expected": original_fp,
                    }
                ],
            )

            leaky_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 22,
                    "method": "tools/call",
                    "params": {
                        "name": "evalvcr_verify_cassette",
                        "arguments": {"path": "leaky.evalvcr.json"},
                    },
                }
            )
            self.assertNotIn(probe_val, json.dumps(leaky_resp))
            leaky_data = _parse_tool_payload(self, leaky_resp)
            self.assertFalse(leaky_data["valid"])
            self.assertFalse(leaky_data["scrubbedClean"])
            self.assertEqual(leaky_data["unscrubbedCount"], 1)

            bad_schema = _parse_tool_payload(
                self,
                server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 23,
                        "method": "tools/call",
                        "params": {
                            "name": "evalvcr_verify_cassette",
                            "arguments": {"path": "bad-schema.evalvcr.json"},
                        },
                    }
                ),
            )
            self.assertFalse(bad_schema["valid"])
            self.assertFalse(bad_schema["schemaValid"])
            self.assertIsNone(bad_schema["schemaVersion"])
            self.assertEqual(bad_schema["interactionCount"], 1)
            self.assertGreater(len(bad_schema["issues"]), 0)

            broken = _parse_tool_payload(
                self,
                server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 24,
                        "method": "tools/call",
                        "params": {
                            "name": "evalvcr_verify_cassette",
                            "arguments": {"path": "broken.evalvcr.json"},
                        },
                    }
                ),
            )
            self.assertFalse(broken["valid"])
            self.assertFalse(broken["schemaValid"])
            self.assertIn("Invalid JSON", broken["issues"][0])

    def test_scrub_check_files_dirs_pruning_disabled_flag_and_symlinks(self) -> None:
        repo_server = create_mcp_server(root_dir=REPO_ROOT)
        examples = _parse_tool_payload(
            self,
            repo_server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 30,
                    "method": "tools/call",
                    "params": {
                        "name": "evalvcr_scrub_check",
                        "arguments": {"path": "examples"},
                    },
                }
            ),
        )
        self.assertTrue(examples["clean"])
        self.assertEqual(examples["checkedFiles"], _count_example_cassettes())
        self.assertEqual(examples["dirtyFiles"], 0)
        self.assertEqual(examples["issueCount"], 0)

        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            tmp_path = Path(tmp)
            outside_path = Path(outside)

            shutil.copyfile(SAMPLE_CASSETTE_ABS, tmp_path / "clean.evalvcr.json")
            (tmp_path / "node_modules").mkdir()
            (tmp_path / "node_modules" / "ignored.evalvcr.json").write_text(
                "{should-be-pruned", encoding="utf-8"
            )

            probe_val = "ghp_" + "AbCdEf0123456789GhIjKlMnOpQr"
            contact_addr = "ops" + "@example.com"
            dirty = _load_fixture_cassette()
            dirty["interactions"][0]["response"]["body"] = {
                "note": f"val={probe_val} contact={contact_addr}"
            }
            dirty_file = tmp_path / "nested" / "dirty.evalvcr.json"
            dirty_file.parent.mkdir(parents=True, exist_ok=True)
            dirty_raw = json.dumps(dirty, indent=2)
            dirty_file.write_text(dirty_raw, encoding="utf-8")

            server = create_mcp_server(root_dir=tmp_path)
            dir_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 31,
                    "method": "tools/call",
                    "params": {"name": "evalvcr_scrub_check", "arguments": {"path": "."}},
                }
            )
            self.assertNotIn(probe_val, json.dumps(dir_resp))
            self.assertNotIn(contact_addr, json.dumps(dir_resp))
            dir_res = _parse_tool_payload(self, dir_resp)
            self.assertFalse(dir_res["clean"])
            self.assertEqual(dir_res["checkedFiles"], 2)
            self.assertEqual(dir_res["dirtyFiles"], 1)
            self.assertEqual(dir_res["issueCount"], 2)
            self.assertEqual(dirty_file.read_text(encoding="utf-8"), dirty_raw)

            single = _parse_tool_payload(
                self,
                server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 32,
                        "method": "tools/call",
                        "params": {
                            "name": "evalvcr_scrub_check",
                            "arguments": {"path": "clean.evalvcr.json"},
                        },
                    }
                ),
            )
            self.assertTrue(single["clean"])
            self.assertEqual(single["checkedFiles"], 1)

            (tmp_path / "empty").mkdir()
            empty_res = _parse_tool_payload(
                self,
                server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 33,
                        "method": "tools/call",
                        "params": {"name": "evalvcr_scrub_check", "arguments": {"path": "empty"}},
                    }
                ),
            )
            self.assertTrue(empty_res["clean"])
            self.assertEqual(empty_res["checkedFiles"], 0)

            # scrubbing.enabled=False -> changed without new redactions -> issueCount = 1
            scrub_disabled = _make_clean_cassette(
                scrubbing={"enabled": False, "redactedCount": 0, "rulesApplied": []}
            )
            (tmp_path / "scrub-disabled.evalvcr.json").write_text(
                json.dumps(scrub_disabled, indent=2) + "\n", encoding="utf-8"
            )
            disabled_res = _parse_tool_payload(
                self,
                server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 34,
                        "method": "tools/call",
                        "params": {
                            "name": "evalvcr_scrub_check",
                            "arguments": {"path": "scrub-disabled.evalvcr.json"},
                        },
                    }
                ),
            )
            self.assertFalse(disabled_res["clean"])
            self.assertEqual(disabled_res["dirtyFiles"], 1)
            self.assertEqual(disabled_res["issueCount"], 1)

            # Missing path -> isError=True
            missing = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 35,
                    "method": "tools/call",
                    "params": {
                        "name": "evalvcr_scrub_check",
                        "arguments": {"path": "no-such-path"},
                    },
                }
            )
            assert missing is not None
            self.assertTrue(missing["result"]["isError"])
            self.assertIn("Path not found", missing["result"]["content"][0]["text"])

            # Escaping & duplicate directory links during walk
            walk_dir = tmp_path / "walkroot"
            sub_dir = walk_dir / "sub"
            sub_dir.mkdir(parents=True)
            (sub_dir / "ok.evalvcr.json").write_text(
                json.dumps(_make_clean_cassette(), indent=2) + "\n", encoding="utf-8"
            )
            (outside_path / "outside.evalvcr.json").write_text("{not-valid", encoding="utf-8")

            escape_link = walk_dir / "escape-dir"
            dup_link = walk_dir / "dup-sub"
            _create_dir_link(outside_path, escape_link)
            _create_dir_link(sub_dir, dup_link)

            walk_server = create_mcp_server(root_dir=walk_dir)
            walk_res = _parse_tool_payload(
                self,
                walk_server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 36,
                        "method": "tools/call",
                        "params": {"name": "evalvcr_scrub_check", "arguments": {"path": "."}},
                    }
                ),
            )
            self.assertTrue(walk_res["clean"])
            self.assertEqual(walk_res["checkedFiles"], 1)

            # Clean up junctions before TemporaryDirectory cleanup on older Python/Windows
            for link in (escape_link, dup_link):
                if link.exists() or link.is_symlink():
                    try:
                        os.rmdir(link)
                    except OSError:
                        try:
                            link.unlink()
                        except OSError:
                            pass

    def test_diff_reports_deterministic_scrubbed_and_edge_cases(self) -> None:
        repo_server = create_mcp_server(root_dir=REPO_ROOT)

        same_diff = _parse_tool_payload(
            self,
            repo_server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 40,
                    "method": "tools/call",
                    "params": {
                        "name": "evalvcr_diff_reports",
                        "arguments": {
                            "baselinePath": REPORT_FIXTURE_REL,
                            "currentPath": REPORT_FIXTURE_REL,
                        },
                    },
                }
            ),
        )
        self.assertEqual(same_diff["schemaVersion"], "evalvcr.report-diff.v1")
        self.assertFalse(same_diff["hasRegression"])
        self.assertEqual(same_diff["deltas"]["averageScore"], 0)
        self.assertEqual(same_diff["deltas"]["passRate"], 0)
        self.assertEqual(same_diff["regressions"], [])
        self.assertEqual(same_diff["improvements"], [])
        self.assertEqual(same_diff["newFindings"], [])
        self.assertEqual(same_diff["resolvedFindings"], [])

        fixture_diff = _parse_tool_payload(
            self,
            repo_server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 41,
                    "method": "tools/call",
                    "params": {
                        "name": "evalvcr_diff_reports",
                        "arguments": {
                            "baselinePath": REPORT_FIXTURE_REL,
                            "currentPath": DRIFT_REPORT_FIXTURE_REL,
                        },
                    },
                }
            ),
        )
        self.assertTrue(fixture_diff["hasRegression"])
        self.assertLess(fixture_diff["deltas"]["averageScore"], 0)
        self.assertEqual(fixture_diff["counts"]["addedCases"], 6)
        self.assertEqual(fixture_diff["counts"]["removedCases"], 3)

        # Deterministic regression + improvement + secret scrubbing
        base_report = _load_fixture_report(REPORT_FIXTURE_REL)
        curr_report = copy.deepcopy(base_report)
        probe_val = "sk-proj-" + "ReportFindingFixture1234567890"
        curr_report["runId"] = "run-junit-2"
        curr_report["suites"][1]["cases"][0]["passed"] = False
        curr_report["suites"][1]["cases"][0]["averageScore"] = 0.25
        curr_report["suites"][0]["cases"][0]["passed"] = True
        curr_report["suites"][0]["cases"][0]["averageScore"] = 1
        curr_report["summary"]["averageScore"] = 0.45
        curr_report["summary"]["findingsCount"] = 4
        curr_report["summary"]["findingsBySeverity"]["error"] = 2
        curr_report["findings"].append(
            {
                "ruleId": "evalvcr/secret-leak",
                "severity": "error",
                "message": "Secret leaked in output",
                "evidence": f"Authorization: Bearer {probe_val}",
                "remediation": "Scrub token",
            }
        )

        diff_a = diff_reports(base_report, curr_report)
        self.assertTrue(diff_a["hasRegression"])
        self.assertEqual(diff_a["counts"]["regressedCases"], 1)
        self.assertEqual(diff_a["counts"]["improvedCases"], 1)
        self.assertEqual(diff_a["counts"]["newFindings"], 1)
        self.assertEqual(diff_a["regressions"][0]["suite"], "Smoke")
        self.assertEqual(diff_a["regressions"][0]["caseName"], "greets")
        self.assertEqual(diff_a["regressions"][0]["scoreDelta"], -0.75)
        self.assertTrue(diff_a["regressions"][0]["statusChanged"])
        self.assertEqual(diff_a["improvements"][0]["caseName"], "no-pii")
        self.assertNotIn(probe_val, json.dumps(diff_a))
        self.assertIn("[REDACTED:SECRET]", diff_a["newFindings"][0]["evidence"])

        # Reordering suites and findings yields byte-identical JSON
        reordered_base = copy.deepcopy(base_report)
        reordered_base["suites"].reverse()
        reordered_base["findings"].reverse()
        reordered_curr = copy.deepcopy(curr_report)
        reordered_curr["suites"].reverse()
        reordered_curr["findings"].reverse()
        self.assertEqual(
            json.dumps(diff_reports(reordered_base, reordered_curr)),
            json.dumps(diff_a),
        )

        # Edge cases: NaN severity fallback, malformed suites/cases, multiset findings
        edge_base = _make_report(
            status="failed",
            summary={
                "suitesTotal": 1,
                "suitesPassed": 0,
                "casesTotal": 2,
                "casesPassed": 1,
                "casesFailed": 1,
                "trialsTotal": 2,
                "averageScore": 0.8,
                "passRate": 0.5,
                "totalDurationMs": 10,
                "totalTokens": 10,
                "totalCostUsd": 0.001,
                "findingsCount": 2,
                "findingsBySeverity": {
                    "error": float("nan"),
                    "warning": float("nan"),
                    "info": float("nan"),
                },
            },
            suites=[
                None,
                {
                    "id": "",
                    "name": "",
                    "cases": [
                        None,
                        {"id": "", "name": "", "averageScore": float("nan"), "passed": True},
                        {"id": "", "name": "dup-case", "averageScore": 0.8, "passed": True},
                        {"id": "", "name": "dup-case", "averageScore": 0.8, "passed": True},
                    ],
                },
            ],
            findings=[
                {"ruleId": "evalvcr/dup", "severity": "info", "message": "Same", "remediation": "None"},
                {"ruleId": "evalvcr/dup", "severity": "info", "message": "Same", "remediation": "None"},
            ],
        )
        edge_curr = _make_report(
            status="error",
            summary=copy.deepcopy(edge_base["summary"]),
            suites=[{"id": "", "name": "Named Fallback Suite", "cases": None}],
            findings=[
                {"ruleId": None, "severity": "unknown", "message": None, "remediation": None},
                {"ruleId": None, "severity": "unknown", "message": None, "remediation": None},
            ],
        )
        edge_diff = diff_reports(edge_base, edge_curr)
        self.assertTrue(edge_diff["hasRegression"])
        self.assertEqual(edge_diff["counts"]["removedCases"], 3)
        self.assertEqual(edge_diff["counts"]["resolvedFindings"], 2)
        self.assertEqual(edge_diff["counts"]["newFindings"], 2)
        self.assertEqual(edge_diff["newFindings"][0]["severity"], "info")
        self.assertEqual(edge_diff["newFindings"][0]["ruleId"], "evalvcr/finding")

        clean_a = _make_report(suites=None, findings=None)
        with_info = _make_report(
            suites=[],
            findings=[{"ruleId": "evalvcr/info", "severity": "info", "message": "FYI", "remediation": "None"}],
        )
        self.assertFalse(diff_reports(clean_a, with_info)["hasRegression"])
        with_warn = _make_report(
            suites=[],
            findings=[{"ruleId": "evalvcr/warn", "severity": "warning", "message": "Warn", "remediation": "Fix"}],
        )
        self.assertTrue(diff_reports(clean_a, with_warn)["hasRegression"])

        # Wrong artifact types for baseline/current -> isError=True
        wrong_base = repo_server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 42,
                "method": "tools/call",
                "params": {
                    "name": "evalvcr_diff_reports",
                    "arguments": {
                        "baselinePath": SAMPLE_CASSETTE_REL,
                        "currentPath": REPORT_FIXTURE_REL,
                    },
                },
            }
        )
        assert wrong_base is not None
        self.assertTrue(wrong_base["result"]["isError"])
        self.assertIn("Invalid baseline Report v1", wrong_base["result"]["content"][0]["text"])

        wrong_curr = repo_server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 43,
                "method": "tools/call",
                "params": {
                    "name": "evalvcr_diff_reports",
                    "arguments": {
                        "baselinePath": REPORT_FIXTURE_REL,
                        "currentPath": SAMPLE_CASSETTE_REL,
                    },
                },
            }
        )
        assert wrong_curr is not None
        self.assertTrue(wrong_curr["result"]["isError"])
        self.assertIn("Invalid current Report v1", wrong_curr["result"]["content"][0]["text"])


class TestMcpSecurity(unittest.TestCase):
    def test_rejects_traversal_escapes_control_chars_uris_drives_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as outer, tempfile.TemporaryDirectory() as outside_dir:
            root_dir = Path(outer) / "workspace"
            root_dir.mkdir()
            outside_file = Path(outside_dir) / "outside.evalvcr.json"
            shutil.copyfile(SAMPLE_CASSETTE_ABS, outside_file)

            server = create_mcp_server(root_dir=root_dir)
            probe_val = "sk-proj-" + "PathErrorFixture1234567890"

            invalid_paths = [
                "",
                "   ",
                "../outside.evalvcr.json",
                "sub/../../outside.evalvcr.json",
                "..\\outside.evalvcr.json",
                "..",
                "clean.evalvcr.json\x00.txt",
                "clean.evalvcr.json\n",
                "\\\\evil-host\\share\\cassette.evalvcr.json",
                "//evil-host/share/cassette.evalvcr.json",
                "file:///etc/passwd",
                "https://example.com/cassette.evalvcr.json",
                "C:relative-drive.json",
                "Z:/outside-drive.evalvcr.json",
                "Z:\\outside-drive.evalvcr.json",
                f"{'a' * 4100}.json",
                str(outside_file),
                str(root_dir.parent),
                f"../{probe_val}.evalvcr.json",
            ]
            if sys.platform == "win32":
                invalid_paths.append("sub/cassette.evalvcr.json:hidden")

            for bad_path in invalid_paths:
                resp = server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 50,
                        "method": "tools/call",
                        "params": {
                            "name": "evalvcr_inspect_cassette",
                            "arguments": {"path": bad_path},
                        },
                    }
                )
                assert resp is not None
                self.assertIn("error", resp, msg=f"Expected error for path={bad_path!r}")
                self.assertEqual(resp["error"]["code"], -32602, msg=f"path={bad_path!r}")
                self.assertNotIn(probe_val, json.dumps(resp))

            # Missing required param for diff_reports -> -32602
            missing_param = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 51,
                    "method": "tools/call",
                    "params": {
                        "name": "evalvcr_diff_reports",
                        "arguments": {"baselinePath": "a.json"},
                    },
                }
            )
            assert missing_param is not None
            self.assertEqual(missing_param["error"]["code"], -32602)

            # File symlink escape (where permitted)
            escape_file_link = root_dir / "escape.evalvcr.json"
            try:
                os.symlink(outside_file, escape_file_link)
                file_symlink_created = True
            except OSError:
                file_symlink_created = False

            if file_symlink_created:
                esc_resp = server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 52,
                        "method": "tools/call",
                        "params": {
                            "name": "evalvcr_inspect_cassette",
                            "arguments": {"path": "escape.evalvcr.json"},
                        },
                    }
                )
                assert esc_resp is not None
                self.assertEqual(esc_resp["error"]["code"], -32602)
                self.assertIn("escapes workspace root", esc_resp["error"]["message"])

            # Directory symlink / Windows junction escape
            escape_dir_link = root_dir / "escape-dir"
            if _create_dir_link(Path(outside_dir), escape_dir_link):
                try:
                    for rel_escape in ("escape-dir/outside.evalvcr.json", "escape-dir/nonexistent.json"):
                        esc_dir_resp = server.handle_message(
                            {
                                "jsonrpc": "2.0",
                                "id": 53,
                                "method": "tools/call",
                                "params": {
                                    "name": "evalvcr_inspect_cassette",
                                    "arguments": {"path": rel_escape},
                                },
                            }
                        )
                        assert esc_dir_resp is not None
                        self.assertEqual(esc_dir_resp["error"]["code"], -32602)
                        self.assertIn("escapes workspace root", esc_dir_resp["error"]["message"])
                finally:
                    try:
                        os.rmdir(escape_dir_link)
                    except OSError:
                        try:
                            escape_dir_link.unlink()
                        except OSError:
                            pass

            # Missing file with PII email in filename -> scrubbed in tool error
            email = "secret-user@example.com"
            missing_pii = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 54,
                    "method": "tools/call",
                    "params": {
                        "name": "evalvcr_inspect_cassette",
                        "arguments": {"path": f"{email}-missing.evalvcr.json"},
                    },
                }
            )
            assert missing_pii is not None
            self.assertNotIn("error", missing_pii)
            self.assertTrue(missing_pii["result"]["isError"])
            text = missing_pii["result"]["content"][0]["text"]
            self.assertIn("File not found", text)
            self.assertNotIn(email, text)
            self.assertIn("[REDACTED:PII]", text)


class TestMcpStdioFraming(unittest.TestCase):
    def test_chunked_utf8_crlf_notifications_oversized_and_eof(self) -> None:
        req1 = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode("utf-8")
        utf8_req = (
            json.dumps({"jsonrpc": "2.0", "id": "ok-\U0001f600", "method": "ping"}, ensure_ascii=False)
            + "\n"
        ).encode("utf-8")
        emoji_idx = utf8_req.index(0xF0) + 2

        chunks = [
            req1[:12],
            req1[12:] + b"\r\n",
            (json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n").encode("utf-8"),
            b"\n",
            b"a" * 40,
            b"b" * 40,
            b"c" * 10 + b"\n",
            utf8_req[:emoji_idx],
            utf8_req[emoji_idx:],
            b"z" * 80,
        ]
        in_stream = _ChunkedBinaryReader(chunks)
        out_stream = io.BytesIO()

        code = run_mcp_stdio_server(
            root_dir=REPO_ROOT,
            input_stream=in_stream,
            output_stream=out_stream,
            max_message_bytes=64,
        )
        self.assertEqual(code, 0)

        lines = [line for line in out_stream.getvalue().decode("utf-8").split("\n") if line]
        responses = [json.loads(line) for line in lines]
        self.assertEqual(
            responses,
            [
                {"jsonrpc": "2.0", "id": 1, "result": {}},
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {
                        "code": -32600,
                        "message": "Invalid Request: message exceeds maximum size of 64 bytes.",
                    },
                },
                {"jsonrpc": "2.0", "id": "ok-\U0001f600", "result": {}},
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {
                        "code": -32600,
                        "message": "Invalid Request: message exceeds maximum size of 64 bytes.",
                    },
                },
            ],
        )

    def test_trailing_line_without_lf_truncated_utf8_text_stream_and_broken_pipe(self) -> None:
        # 1. Trailing valid line without LF + text stream
        text_in = io.StringIO(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}))
        text_out = io.StringIO()
        self.assertEqual(
            run_mcp_stdio_server(root_dir=REPO_ROOT, input_stream=text_in, output_stream=text_out),
            0,
        )
        self.assertEqual(
            json.loads(text_out.getvalue().strip()),
            {"jsonrpc": "2.0", "id": 2, "result": {}},
        )

        # 2. Truncated multi-byte UTF-8 at EOF -> -32700
        utf_in = io.BytesIO(bytes([0xE2, 0x82]))
        utf_out = io.BytesIO()
        self.assertEqual(
            run_mcp_stdio_server(root_dir=REPO_ROOT, input_stream=utf_in, output_stream=utf_out),
            0,
        )
        self.assertEqual(json.loads(utf_out.getvalue().decode("utf-8").strip())["error"]["code"], -32700)

        # 3. BrokenPipeError on output stream is swallowed cleanly
        bp_in = io.BytesIO((json.dumps({"jsonrpc": "2.0", "id": 3, "method": "ping"}) + "\n").encode("utf-8"))
        self.assertEqual(
            run_mcp_stdio_server(
                root_dir=REPO_ROOT,
                input_stream=bp_in,
                output_stream=_FailingOutputStream(),
            ),
            0,
        )

        # 4. OSError on input stream exits cleanly with 0 without flushing partial buffered tail
        class _InterruptingInputStream:
            mode = "rb"

            def __init__(self) -> None:
                self._calls = 0

            def read(self, _size: int = -1) -> bytes:
                self._calls += 1
                if self._calls == 1:
                    return b'{"jsonrpc":"2.0","id":4,"method":"ping"}'
                raise OSError("simulated read interruption")

        err_out = io.BytesIO()
        self.assertEqual(
            run_mcp_stdio_server(
                root_dir=REPO_ROOT,
                input_stream=_InterruptingInputStream(),
                output_stream=err_out,
            ),
            0,
        )
        self.assertEqual(err_out.getvalue(), b"")


class TestMcpSubprocessE2E(unittest.TestCase):
    def _run_mcp_proc(
        self,
        lines: list[str],
        *,
        cwd: Path = REPO_ROOT,
        extra_args: list[str] | None = None,
    ) -> subprocess.CompletedProcess[bytes]:
        payload = ("\n".join(lines) + "\n").encode("utf-8")
        return subprocess.run(
            [sys.executable, "-m", "evalvcr", "mcp", *(extra_args or [])],
            input=payload,
            cwd=str(cwd),
            env=_subprocess_env(),
            capture_output=True,
            check=False,
        )

    def test_real_stdio_e2e_all_four_tools_and_zero_stray_stdout(self) -> None:
        requests = [
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "clientInfo": {"name": "py-e2e-harness", "version": "1.0.0"},
                    },
                }
            ),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "evalvcr_inspect_cassette",
                        "arguments": {"path": SAMPLE_CASSETTE_REL},
                    },
                }
            ),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "evalvcr_verify_cassette",
                        "arguments": {"path": SAMPLE_CASSETTE_REL},
                    },
                }
            ),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {
                        "name": "evalvcr_scrub_check",
                        "arguments": {"path": "examples"},
                    },
                }
            ),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {
                        "name": "evalvcr_diff_reports",
                        "arguments": {
                            "baselinePath": REPORT_FIXTURE_REL,
                            "currentPath": DRIFT_REPORT_FIXTURE_REL,
                        },
                    },
                }
            ),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 8,
                    "method": "tools/call",
                    "params": {
                        "name": "evalvcr_inspect_cassette",
                        "arguments": {"path": "../../etc/passwd"},
                    },
                }
            ),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 9,
                    "method": "tools/call",
                    "params": {
                        "name": "evalvcr_verify_cassette",
                        "arguments": {"path": "examples/bad\x00path.json"},
                    },
                }
            ),
            "{broken-json",
        ]

        res = self._run_mcp_proc(requests)
        self.assertEqual(res.returncode, 0, msg=res.stderr.decode("utf-8", errors="replace"))
        self.assertEqual(res.stderr, b"")
        # Strict stdio purity: LF-terminated lines only, zero stray bytes
        self.assertNotIn(b"\r\n", res.stdout)
        stdout_lines = [line for line in res.stdout.decode("utf-8").split("\n") if line]
        self.assertEqual(len(stdout_lines), 10)

        parsed = [json.loads(line) for line in stdout_lines]
        self.assertEqual([m["id"] for m in parsed], [1, 2, 3, 4, 5, 6, 7, 8, 9, None])

        self.assertEqual(parsed[0]["result"]["protocolVersion"], "2025-11-25")
        self.assertEqual(parsed[0]["result"]["serverInfo"]["name"], "evalvcr")
        self.assertEqual(parsed[0]["result"]["serverInfo"]["version"], __version__)
        self.assertEqual(parsed[1]["result"], {})
        self.assertEqual(len(parsed[2]["result"]["tools"]), 4)

        inspected = _parse_tool_payload(self, parsed[3])
        self.assertEqual(inspected["schemaVersion"], "evalvcr.cassette.v1")
        self.assertTrue(inspected["scrubbing"]["clean"])

        verified = _parse_tool_payload(self, parsed[4])
        self.assertTrue(verified["valid"])
        self.assertTrue(verified["fingerprintsValid"])

        scrubbed = _parse_tool_payload(self, parsed[5])
        self.assertTrue(scrubbed["clean"])
        self.assertEqual(scrubbed["checkedFiles"], _count_example_cassettes())

        diffed = _parse_tool_payload(self, parsed[6])
        self.assertEqual(diffed["schemaVersion"], "evalvcr.report-diff.v1")
        self.assertTrue(diffed["hasRegression"])

        self.assertEqual(parsed[7]["error"]["code"], -32602)
        self.assertEqual(parsed[8]["error"]["code"], -32602)
        self.assertEqual(parsed[9]["error"]["code"], -32700)

    def test_interactive_unbuffered_pipe_roundtrip(self) -> None:
        proc = subprocess.Popen(
            [sys.executable, "-m", "evalvcr", "mcp", "--root", str(REPO_ROOT)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(REPO_ROOT),
            env=_subprocess_env(),
        )
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
        try:
            # Send ping WITHOUT closing stdin and verify immediate flushed response
            proc.stdin.write(
                (json.dumps({"jsonrpc": "2.0", "id": "live-1", "method": "ping"}) + "\n").encode("utf-8")
            )
            proc.stdin.flush()
            first_line = proc.stdout.readline()
            self.assertEqual(
                json.loads(first_line.decode("utf-8")),
                {"jsonrpc": "2.0", "id": "live-1", "result": {}},
            )

            proc.stdin.write(
                (json.dumps({"jsonrpc": "2.0", "id": "live-2", "method": "tools/list"}) + "\n").encode("utf-8")
            )
            proc.stdin.flush()
            second_line = proc.stdout.readline()
            self.assertEqual(len(json.loads(second_line.decode("utf-8"))["result"]["tools"]), 4)

            proc.stdin.close()
            rc = proc.wait(timeout=10)
            stderr_bytes = proc.stderr.read()
            self.assertEqual(rc, 0, msg=stderr_bytes.decode("utf-8", errors="replace"))
            self.assertEqual(stderr_bytes, b"")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            proc.stdout.close()
            proc.stderr.close()

    def test_root_flag_and_cli_error_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            local_cassette = tmp_path / "local.evalvcr.json"
            shutil.copyfile(SAMPLE_CASSETTE_ABS, local_cassette)

            res = self._run_mcp_proc(
                [
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/call",
                            "params": {
                                "name": "evalvcr_verify_cassette",
                                "arguments": {"path": "local.evalvcr.json"},
                            },
                        }
                    ),
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "tools/call",
                            "params": {
                                "name": "evalvcr_inspect_cassette",
                                "arguments": {"path": str(SAMPLE_CASSETTE_ABS)},
                            },
                        }
                    ),
                ],
                extra_args=["--root", str(tmp_path)],
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr.decode("utf-8", errors="replace"))
            self.assertEqual(res.stderr, b"")
            lines = [line for line in res.stdout.decode("utf-8").split("\n") if line]
            self.assertEqual(len(lines), 2)
            verified = _parse_tool_payload(self, json.loads(lines[0]))
            self.assertTrue(verified["valid"])
            escaped = json.loads(lines[1])
            self.assertEqual(escaped["error"]["code"], -32602)

            # CLI help & invalid usage checks
            help_res = subprocess.run(
                [sys.executable, "-m", "evalvcr", "--help"],
                env=_subprocess_env(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(help_res.returncode, 0)
            self.assertIn("mcp", help_res.stdout)

            mcp_help = subprocess.run(
                [sys.executable, "-m", "evalvcr", "mcp", "--help"],
                env=_subprocess_env(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(mcp_help.returncode, 0)
            self.assertIn("--root", mcp_help.stdout)

            bad_arg = subprocess.run(
                [sys.executable, "-m", "evalvcr", "mcp", "extra"],
                env=_subprocess_env(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad_arg.returncode, 2)
            self.assertEqual(bad_arg.stdout, "")
            self.assertIn("evalvcr:", bad_arg.stderr)
            self.assertNotIn("Traceback", bad_arg.stderr)

            bad_root = subprocess.run(
                [sys.executable, "-m", "evalvcr", "mcp", "--root", str(tmp_path / "missing-root")],
                env=_subprocess_env(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad_root.returncode, 2)
            self.assertEqual(bad_root.stdout, "")
            self.assertIn("evalvcr: Root directory not found", bad_root.stderr)

            file_root = subprocess.run(
                [sys.executable, "-m", "evalvcr", "mcp", "--root", str(local_cassette)],
                env=_subprocess_env(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(file_root.returncode, 2)
            self.assertEqual(file_root.stdout, "")
            self.assertIn("Expected a directory for --root", file_root.stderr)

            empty_root = subprocess.run(
                [sys.executable, "-m", "evalvcr", "mcp", "--root", "   "],
                env=_subprocess_env(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(empty_root.returncode, 2)
            self.assertEqual(empty_root.stdout, "")
            self.assertIn("Invalid --root path", empty_root.stderr)


class TestMcpCrossLanguageParity(unittest.TestCase):
    def test_python_tool_names_schemas_and_versions_match_typescript_source(self) -> None:
        self.assertTrue(TS_MCP_SERVER_SRC.is_file(), f"Missing {TS_MCP_SERVER_SRC}")
        ts_src = TS_MCP_SERVER_SRC.read_text(encoding="utf-8")

        proto_match = re.search(
            r'export const MCP_PROTOCOL_VERSION\s*=\s*"([^"]+)"', ts_src
        )
        self.assertIsNotNone(proto_match)
        assert proto_match is not None
        self.assertEqual(MCP_PROTOCOL_VERSION, proto_match.group(1))

        supported_block = re.search(
            r"export const SUPPORTED_MCP_PROTOCOL_VERSIONS[^=]*=\s*\[(.*?)\];",
            ts_src,
            re.DOTALL,
        )
        self.assertIsNotNone(supported_block)
        assert supported_block is not None
        ts_supported = tuple(re.findall(r'"([^"]+)"', supported_block.group(1)))
        self.assertEqual(SUPPORTED_MCP_PROTOCOL_VERSIONS, ts_supported)

        tools_block_match = re.search(
            r"export const EVALVCR_MCP_TOOLS:\s*readonly McpToolDefinition\[\]\s*=\s*\[(.*?)\n\];",
            ts_src,
            re.DOTALL,
        )
        self.assertIsNotNone(tools_block_match)
        assert tools_block_match is not None
        tools_block = tools_block_match.group(1)

        ts_tool_names = re.findall(r'name:\s*"(evalvcr_[a-z0-9_]+)"', tools_block)
        self.assertEqual([t["name"] for t in EVALVCR_MCP_TOOLS], ts_tool_names)

        ts_titles = re.findall(r'title:\s*"([^"]+)"', tools_block)
        self.assertEqual([t["title"] for t in EVALVCR_MCP_TOOLS], ts_titles)

        # Verify each tool's inputSchema properties & required fields match TypeScript 1:1
        ts_tool_chunks = re.split(r'(?=\{\s*\n\s*name:\s*"evalvcr_)', tools_block)
        ts_tool_chunks = [c for c in ts_tool_chunks if 'name: "evalvcr_' in c]
        self.assertEqual(len(ts_tool_chunks), len(EVALVCR_MCP_TOOLS))

        # Verify shared single-path schema helper in TypeScript matches single-path contract
        helper_match = re.search(
            r"function singlePathInputSchema\([^)]*\)[^{]*\{(.*?)\n\}",
            ts_src,
            re.DOTALL,
        )
        if helper_match is not None:
            helper_body = helper_match.group(1)
            self.assertIn("path:", helper_body)
            self.assertIn('required: ["path"]', helper_body)
            self.assertIn("additionalProperties: false", helper_body)

        for py_tool, ts_chunk in zip(EVALVCR_MCP_TOOLS, ts_tool_chunks):
            if "singlePathInputSchema(" in ts_chunk:
                self.assertIsNotNone(helper_match, msg=py_tool["name"])
                self.assertEqual(list(py_tool["inputSchema"]["properties"].keys()), ["path"])
                self.assertEqual(py_tool["inputSchema"]["required"], ["path"])
                self.assertIs(py_tool["inputSchema"]["additionalProperties"], False)
            else:
                props_match = re.search(
                    r"properties:\s*\{(.*?)\n\s*\},\s*\n\s*required:\s*\[(.*?)\]",
                    ts_chunk,
                    re.DOTALL,
                )
                self.assertIsNotNone(props_match, msg=py_tool["name"])
                assert props_match is not None
                ts_prop_keys = re.findall(r"^\s*([a-zA-Z_][a-zA-Z0-9_]*):\s*\{", props_match.group(1), re.MULTILINE)
                ts_required = re.findall(r'"([^"]+)"', props_match.group(2))
                self.assertEqual(list(py_tool["inputSchema"]["properties"].keys()), ts_prop_keys)
                self.assertEqual(py_tool["inputSchema"]["required"], ts_required)
                self.assertIn("additionalProperties: false", ts_chunk)
                self.assertIs(py_tool["inputSchema"]["additionalProperties"], False)

            # Verify top-level tool description matches TS verbatim
            desc_match = re.search(r'title:\s*"[^"]+",\s*description:\s*\n?\s*"([^"]+)"', ts_chunk)
            self.assertIsNotNone(desc_match, msg=py_tool["name"])
            assert desc_match is not None
            self.assertEqual(py_tool["description"], desc_match.group(1))


if __name__ == "__main__":
    unittest.main()
