# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/tests/test_mcp_filesystem_matrix.py
# language: Python >= 3.10 | zero external deps | EV-29 MCP-E01..E04 matrix

from __future__ import annotations

import errno
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

import evalvcr.mcp_server as mcp_server
from evalvcr.cassette import compute_cassette_integrity_digest
from evalvcr.mcp_server import (
    JSONRPC_INVALID_PARAMS,
    JSONRPC_INVALID_REQUEST,
    McpToolExecutionError,
    _is_within_root,
    _read_local_text_file,
    _validate_and_resolve_path,
    create_mcp_server,
    run_mcp_stdio_server,
)


def _minimal_cassette_dict() -> dict[str, Any]:
    cassette: dict[str, Any] = {
        "schemaVersion": "evalvcr.cassette.v1",
        "id": "cas_matrix_001",
        "name": "matrix-clean",
        "createdAt": "2026-01-01T00:00:00.000Z",
        "updatedAt": "2026-01-01T00:00:00.000Z",
        "runtime": {"language": "python", "sdkVersion": "0.1.0"},
        "scrubbing": {
            "enabled": True,
            "redactedCount": 0,
            "rulesApplied": [],
        },
        "interactions": [],
    }
    cassette["integrity"] = {
        "algorithm": "sha256",
        "digest": compute_cassette_integrity_digest(cassette),
    }
    return cassette


def _write_clean_cassette(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(_minimal_cassette_dict(), indent=2) + "\n",
        encoding="utf-8",
    )


def _try_symlink(target: Path, link_path: Path, *, is_dir: bool = False) -> bool:
    try:
        os.symlink(str(target), str(link_path), target_is_directory=is_dir)
        return True
    except OSError:
        return False


def _remove_link(link_path: Path) -> None:
    if not (link_path.exists() or link_path.is_symlink() or os.path.lexists(str(link_path))):
        return
    try:
        os.rmdir(link_path)
    except OSError:
        try:
            link_path.unlink()
        except OSError:
            pass


def _call_tool(
    server: Any,
    tool_name: str,
    arguments: dict[str, Any],
    req_id: int | str = 1,
) -> dict[str, Any]:
    resp = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        }
    )
    assert resp is not None
    return resp


def _clone_stat(
    base: os.stat_result,
    *,
    st_mode: int | None = None,
    st_ino: int | None = None,
    st_size: int | None = None,
) -> os.stat_result:
    return os.stat_result(
        (
            base.st_mode if st_mode is None else st_mode,
            base.st_ino if st_ino is None else st_ino,
            base.st_dev,
            base.st_nlink,
            base.st_uid,
            base.st_gid,
            base.st_size if st_size is None else st_size,
            base.st_atime,
            base.st_mtime,
            base.st_ctime,
        )
    )


class _StepByteReader(io.RawIOBase):
    """Stream returning fixed or explicit byte slices to exercise stdio framing."""

    def __init__(self, slices: list[bytes]) -> None:
        self._slices = list(slices)

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        if not self._slices:
            return b""
        head = self._slices.pop(0)
        if size is not None and size >= 0 and len(head) > size:
            self._slices.insert(0, head[size:])
            return head[:size]
        return head


class TestMcpE01SymlinkMatrix(unittest.TestCase):
    """MCP-E01: file/dir/nested/broken symlinks & cycles across all MCP tools."""

    def test_external_symlinks_rejected_and_skipped_in_scrub_walk(self) -> None:
        with tempfile.TemporaryDirectory() as outer:
            base = Path(outer)
            ws = base / "ws"
            outside = base / "outside"
            ws.mkdir()
            outside.mkdir()

            _write_clean_cassette(ws / "valid.evalvcr.json")
            secret_file = outside / "secret.evalvcr.json"
            secret_file.write_text("{corrupt-outside-secret", encoding="utf-8")

            links: list[Path] = []
            try:
                file_sym = ws / "file_escape.evalvcr.json"
                dir_sym = ws / "dir_escape"
                chain_mid = ws / "chain_mid.evalvcr.json"
                chain_top = ws / "chain_top.evalvcr.json"
                dir_chain_mid = ws / "dir_chain_mid"
                dir_chain_top = ws / "dir_chain_top"
                broken_file_sym = ws / "broken_ext.evalvcr.json"
                broken_dir_sym = ws / "broken_ext_dir"

                if not _try_symlink(secret_file, file_sym, is_dir=False):
                    self.skipTest("Platform requires elevated privilege for symlinks")

                links.append(file_sym)
                for target, link, is_dir in (
                    (outside, dir_sym, True),
                    (secret_file, chain_mid, False),
                    (chain_mid, chain_top, False),
                    (outside, dir_chain_mid, True),
                    (dir_chain_mid, dir_chain_top, True),
                    (outside / "missing.evalvcr.json", broken_file_sym, False),
                    (outside / "missing_dir", broken_dir_sym, True),
                ):
                    self.assertTrue(_try_symlink(target, link, is_dir=is_dir))
                    links.append(link)

                server = create_mcp_server(root_dir=ws)

                escape_paths = [
                    "file_escape.evalvcr.json",
                    "dir_escape",
                    "dir_escape/secret.evalvcr.json",
                    "dir_escape/nonexistent.evalvcr.json",
                    "chain_top.evalvcr.json",
                    "dir_chain_top/secret.evalvcr.json",
                    "broken_ext.evalvcr.json",
                    "broken_ext_dir",
                    "broken_ext_dir/child.evalvcr.json",
                ]
                for idx, rel in enumerate(escape_paths):
                    for tool in (
                        "evalvcr_inspect_cassette",
                        "evalvcr_verify_cassette",
                        "evalvcr_scrub_check",
                    ):
                        resp = _call_tool(server, tool, {"path": rel}, req_id=f"{tool}-{idx}")
                        self.assertIn("error", resp, msg=f"{tool} path={rel!r}")
                        self.assertEqual(resp["error"]["code"], JSONRPC_INVALID_PARAMS)
                        self.assertIn("escapes workspace root", resp["error"]["message"])

                    diff_resp = _call_tool(
                        server,
                        "evalvcr_diff_reports",
                        {"baselinePath": rel, "currentPath": "valid.evalvcr.json"},
                        req_id=f"diff-b-{idx}",
                    )
                    self.assertEqual(diff_resp["error"]["code"], JSONRPC_INVALID_PARAMS)

                    diff_cur = _call_tool(
                        server,
                        "evalvcr_diff_reports",
                        {"baselinePath": "valid.evalvcr.json", "currentPath": rel},
                        req_id=f"diff-c-{idx}",
                    )
                    self.assertEqual(diff_cur["error"]["code"], JSONRPC_INVALID_PARAMS)

                # Recursive scrub_check skips every escaping/broken symlink without failing
                walk = _call_tool(server, "evalvcr_scrub_check", {"path": "."}, req_id="walk")
                self.assertNotIn("error", walk)
                self.assertIs(walk["result"]["isError"], False)
                payload = walk["result"]["structuredContent"]
                self.assertTrue(payload["clean"])
                self.assertEqual(payload["checkedFiles"], 1)
                self.assertEqual(payload["files"][0]["file"], "valid.evalvcr.json")
            finally:
                for link in reversed(links):
                    _remove_link(link)

    def test_internal_symlink_cycles_do_not_loop_or_crash(self) -> None:
        with tempfile.TemporaryDirectory() as outer:
            ws = Path(outer) / "ws"
            sub = ws / "sub"
            sub.mkdir(parents=True)
            _write_clean_cassette(sub / "ok.evalvcr.json")

            loop_to_root = sub / "loop_root"
            cyc_a = ws / "cyc_a"
            cyc_b = ws / "cyc_b"
            links: list[Path] = []
            try:
                if not _try_symlink(ws, loop_to_root, is_dir=True):
                    self.skipTest("Platform requires elevated privilege for symlinks")
                links.append(loop_to_root)
                self.assertTrue(_try_symlink(cyc_b, cyc_a, is_dir=True))
                links.append(cyc_a)
                self.assertTrue(_try_symlink(cyc_a, cyc_b, is_dir=True))
                links.append(cyc_b)

                server = create_mcp_server(root_dir=ws)
                walk = _call_tool(server, "evalvcr_scrub_check", {"path": "."}, req_id="cycle")
                self.assertNotIn("error", walk)
                self.assertIs(walk["result"]["isError"], False)
                payload = walk["result"]["structuredContent"]
                self.assertTrue(payload["clean"])
                self.assertEqual(payload["checkedFiles"], 1)
                self.assertEqual(payload["files"][0]["file"], "sub/ok.evalvcr.json")

                direct_cyc = _call_tool(
                    server,
                    "evalvcr_inspect_cassette",
                    {"path": "cyc_a"},
                    req_id="direct-cycle",
                )
                self.assertNotIn("error", direct_cyc)
                self.assertIs(direct_cyc["result"]["isError"], True)
            finally:
                for link in reversed(links):
                    _remove_link(link)


class TestMcpE02PathAndJunctionMatrix(unittest.TestCase):
    """MCP-E02: sibling prefix, UNC, drive-relative, URI, Win guards, real junctions."""

    def test_sibling_prefix_unc_drive_relative_and_uri_schemes_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as outer:
            base = Path(outer)
            ws = base / "ws"
            sibling = base / "ws-evil"
            ws.mkdir()
            sibling.mkdir()
            _write_clean_cassette(ws / "in.evalvcr.json")
            evil_file = sibling / "evil.evalvcr.json"
            _write_clean_cassette(evil_file)

            server = create_mcp_server(root_dir=ws)
            bad_inputs = [
                str(evil_file),
                str(sibling),
                "\\\\srv\\share\\a.json",
                "//srv/share/a.json",
                "C:a.json",
                "d:nested\\b.evalvcr.json",
                "file:///etc/passwd",
                "file://localhost/tmp/a.json",
                "http://example.com/a.json",
            ]
            for idx, bad in enumerate(bad_inputs):
                resp = _call_tool(
                    server,
                    "evalvcr_inspect_cassette",
                    {"path": bad},
                    req_id=f"e02-{idx}",
                )
                self.assertIn("error", resp, msg=f"Expected -32602 for {bad!r}")
                self.assertEqual(resp["error"]["code"], JSONRPC_INVALID_PARAMS)

    def test_windows_ads_trailing_dot_space_reserved_devices_and_case_root(self) -> None:
        win_invalid = [
            "a.evalvcr.json:stream",
            "sub/a.evalvcr.json:hidden:$DATA",
            "a.evalvcr.json.",
            "a.evalvcr.json ",
            "sub./a.evalvcr.json",
            "sub /a.evalvcr.json",
            "CON",
            "NUL.json",
            "PRN",
            "AUX.evalvcr.json",
            "sub/COM1.evalvcr.json",
            "LPT1.txt",
        ]
        with tempfile.TemporaryDirectory() as outer:
            ws = Path(outer) / "WorkSpace"
            ws.mkdir()
            good = ws / "ok.evalvcr.json"
            _write_clean_cassette(good)
            server = create_mcp_server(root_dir=ws)

            if sys.platform == "win32":
                for idx, bad in enumerate(win_invalid):
                    resp = _call_tool(
                        server,
                        "evalvcr_inspect_cassette",
                        {"path": bad},
                        req_id=f"win-{idx}",
                    )
                    self.assertIn("error", resp, msg=f"Expected -32602 for {bad!r}")
                    self.assertEqual(resp["error"]["code"], JSONRPC_INVALID_PARAMS)

                # Case-insensitive root containment on win32 accepts uppercased inside path
                upper_resp = _call_tool(
                    server,
                    "evalvcr_inspect_cassette",
                    {"path": str(good).upper()},
                    req_id="win-case-ok",
                )
                self.assertNotIn("error", upper_resp)
                self.assertIs(upper_resp["result"]["isError"], False)
                self.assertEqual(upper_resp["result"]["structuredContent"]["id"], "cas_matrix_001")
            else:
                # Exercise Windows guard branches on POSIX CI as well
                with patch.object(mcp_server.sys, "platform", "win32"):
                    for bad in win_invalid:
                        with self.assertRaises(mcp_server.McpRpcError) as ctx:
                            _validate_and_resolve_path(bad, "path", str(ws))
                        self.assertEqual(ctx.exception.code, JSONRPC_INVALID_PARAMS)
                    self.assertTrue(_is_within_root("/Tmp/WorkSpace", "/tmp/workspace/ok.json"))
                    self.assertFalse(_is_within_root("/Tmp/WorkSpace", "/tmp/workspace-evil/ok.json"))

    @unittest.skipUnless(sys.platform == "win32", "Windows directory junctions require win32")
    def test_real_windows_directory_junction_escape_and_dangling_junction(self) -> None:
        with tempfile.TemporaryDirectory() as outer:
            base = Path(outer)
            ws = base / "ws"
            outside = base / "outside"
            outside_gone = base / "outside_gone"
            ws.mkdir()
            outside.mkdir()
            outside_gone.mkdir()

            _write_clean_cassette(ws / "in.evalvcr.json")
            (outside / "outside.evalvcr.json").write_text("{corrupt-outside", encoding="utf-8")

            junc = ws / "junc_escape"
            broken_junc = ws / "junc_broken"
            try:
                mk1 = subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(junc), str(outside)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(mk1.returncode, 0, msg=mk1.stderr or mk1.stdout)
                mk2 = subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(broken_junc), str(outside_gone)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(mk2.returncode, 0, msg=mk2.stderr or mk2.stdout)
                outside_gone.rmdir()

                server = create_mcp_server(root_dir=ws)
                for rel in (
                    "junc_escape",
                    "junc_escape/outside.evalvcr.json",
                    "junc_escape/missing.evalvcr.json",
                    "junc_broken",
                    "junc_broken/child.evalvcr.json",
                ):
                    resp = _call_tool(
                        server,
                        "evalvcr_inspect_cassette",
                        {"path": rel},
                        req_id=f"junc-{rel}",
                    )
                    self.assertIn("error", resp, msg=f"Expected -32602 for {rel!r}")
                    self.assertEqual(resp["error"]["code"], JSONRPC_INVALID_PARAMS)
                    self.assertIn("escapes workspace root", resp["error"]["message"])

                # Direct _read_local_text_file defense-in-depth rejects file via junction
                with self.assertRaises(McpToolExecutionError) as read_ctx:
                    _read_local_text_file(
                        str(junc / "outside.evalvcr.json"),
                        "junc_escape/outside.evalvcr.json",
                        4096,
                        os.path.realpath(str(ws)),
                    )
                self.assertIn("escapes workspace root", str(read_ctx.exception))

                # Recursive scrub_check skips both live and dangling escaping junctions
                walk = _call_tool(server, "evalvcr_scrub_check", {"path": "."}, req_id="junc-walk")
                self.assertNotIn("error", walk)
                self.assertIs(walk["result"]["isError"], False)
                payload = walk["result"]["structuredContent"]
                self.assertTrue(payload["clean"])
                self.assertEqual(payload["checkedFiles"], 1)
                self.assertEqual(payload["files"][0]["file"], "in.evalvcr.json")
            finally:
                _remove_link(junc)
                _remove_link(broken_junc)


class TestMcpE03FileReadHardening(unittest.TestCase):
    """MCP-E03: size cap, directory/non-regular, invalid UTF-8, O_NOFOLLOW & TOCTOU."""

    def test_oversized_directory_and_invalid_utf8_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as outer:
            ws = Path(outer) / "ws"
            subdir = ws / "folder"
            subdir.mkdir(parents=True)

            big_file = ws / "big.evalvcr.json"
            big_file.write_bytes(b"{" + b" " * 2048 + b"}")

            bad_utf8 = ws / "bad_utf8.evalvcr.json"
            bad_utf8.write_bytes(b"\xff\xfe\x80\x81")

            server = create_mcp_server(root_dir=ws, max_file_bytes=256)

            # Oversized file rejected by inspect and verify
            for tool in ("evalvcr_inspect_cassette", "evalvcr_verify_cassette"):
                res = _call_tool(server, tool, {"path": "big.evalvcr.json"}, req_id=f"big-{tool}")
                self.assertNotIn("error", res)
                self.assertIs(res["result"]["isError"], True)
                self.assertIn("exceeds maximum allowed size", res["result"]["content"][0]["text"])

            # Directory passed as file rejected by inspect and verify
            for tool in ("evalvcr_inspect_cassette", "evalvcr_verify_cassette"):
                res = _call_tool(server, tool, {"path": "folder"}, req_id=f"dir-{tool}")
                self.assertNotIn("error", res)
                self.assertIs(res["result"]["isError"], True)
                self.assertIn(
                    "Expected a file but got directory",
                    res["result"]["content"][0]["text"],
                )

            # Invalid UTF-8 rejected in inspect (tool error) and verify (valid=False)
            ins_utf8 = _call_tool(
                server,
                "evalvcr_inspect_cassette",
                {"path": "bad_utf8.evalvcr.json"},
                req_id="utf8-ins",
            )
            self.assertNotIn("error", ins_utf8)
            self.assertIs(ins_utf8["result"]["isError"], True)
            self.assertIn("Unable to read file", ins_utf8["result"]["content"][0]["text"])

            ver_utf8 = _call_tool(
                server,
                "evalvcr_verify_cassette",
                {"path": "bad_utf8.evalvcr.json"},
                req_id="utf8-ver",
            )
            self.assertNotIn("error", ver_utf8)
            self.assertIs(ver_utf8["result"]["isError"], False)
            ver_payload = ver_utf8["result"]["structuredContent"]
            self.assertIs(ver_payload["valid"], False)
            self.assertIs(ver_payload["schemaValid"], False)
            self.assertTrue(
                any("Unable to read file" in issue for issue in ver_payload["issues"])
            )

    def test_direct_read_hardening_nofollow_eloop_toctou_and_fd_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as outer:
            base = Path(outer)
            ws = base / "ws"
            outside = base / "outside"
            ws.mkdir()
            outside.mkdir()
            root_real = os.path.realpath(str(ws))

            inside_file = ws / "inside.json"
            inside_file.write_text('{"ok": true}', encoding="utf-8")
            outside_file = outside / "outside.json"
            outside_file.write_text('{"secret": true}', encoding="utf-8")

            # 1. Direct _read_local_text_file rejects real symlink (O_NOFOLLOW/ELOOP or lstat)
            sym = ws / "direct_sym.json"
            if _try_symlink(inside_file, sym, is_dir=False):
                try:
                    with self.assertRaises(McpToolExecutionError) as sym_ctx:
                        _read_local_text_file(str(sym), "direct_sym.json", 4096, root_real)
                    self.assertIn("Refusing to follow symlink", str(sym_ctx.exception))
                finally:
                    _remove_link(sym)

            # 2. Explicit ELOOP branch covered on all platforms (including Windows)
            with patch(
                "evalvcr.mcp_server.os.open",
                side_effect=OSError(errno.ELOOP, "Too many levels of symbolic links"),
            ):
                with self.assertRaises(McpToolExecutionError) as eloop_ctx:
                    _read_local_text_file(str(inside_file), "inside.json", 4096, root_real)
                self.assertIn("Refusing to follow symlink", str(eloop_ctx.exception))

            # 3. Direct call with outside path fails root_real check while fd is open & closes fd
            closed_fds: list[int] = []
            real_close = os.close

            def _tracking_close(fd: int) -> None:
                closed_fds.append(fd)
                real_close(fd)

            with patch("evalvcr.mcp_server.os.close", side_effect=_tracking_close):
                with self.assertRaises(McpToolExecutionError) as esc_ctx:
                    _read_local_text_file(str(outside_file), "outside.json", 4096, root_real)
                self.assertIn("escapes workspace root", str(esc_ctx.exception))
            self.assertEqual(len(closed_fds), 1)

            # 4. Simulated TOCTOU inode swap between open and lstat closes fd and rejects
            closed_fds.clear()
            real_lstat = os.lstat(str(inside_file))
            swapped_lstat = _clone_stat(real_lstat, st_ino=(real_lstat.st_ino or 1) + 999999)
            with (
                patch("evalvcr.mcp_server.os.lstat", return_value=swapped_lstat),
                patch("evalvcr.mcp_server.os.close", side_effect=_tracking_close),
            ):
                with self.assertRaises(McpToolExecutionError) as swap_ctx:
                    _read_local_text_file(str(inside_file), "inside.json", 4096, root_real)
                self.assertIn("changed during open", str(swap_ctx.exception))
            self.assertEqual(len(closed_fds), 1)

            # 5. Non-regular file (FIFO) rejected on fstat and fd closed
            closed_fds.clear()
            fifo_stat = _clone_stat(real_lstat, st_mode=stat.S_IFIFO | 0o600, st_size=0)
            with (
                patch("evalvcr.mcp_server.os.fstat", return_value=fifo_stat),
                patch("evalvcr.mcp_server.os.close", side_effect=_tracking_close),
            ):
                with self.assertRaises(McpToolExecutionError) as fifo_ctx:
                    _read_local_text_file(str(inside_file), "inside.json", 4096, root_real)
                self.assertIn("Unsupported path type", str(fifo_ctx.exception))
            self.assertEqual(len(closed_fds), 1)

            # 6. Growing/proc-like stream where fstat reports 0 bytes still enforces read cap
            zero_size_stat = _clone_stat(real_lstat, st_size=0)
            with patch("evalvcr.mcp_server.os.fstat", return_value=zero_size_stat):
                with self.assertRaises(McpToolExecutionError) as cap_ctx:
                    _read_local_text_file(str(inside_file), "inside.json", 4, root_real)
                self.assertIn("exceeds maximum allowed size", str(cap_ctx.exception))


class TestMcpE04StdioFramingMatrix(unittest.TestCase):
    """MCP-E04: 1-byte UTF-8 chunks, multi-frame chunks, and oversized recovery."""

    def test_one_byte_utf8_multiframe_and_oversized_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as outer:
            ws = Path(outer) / "ws"
            ws.mkdir()

            # 1-byte chunks splitting 2-byte, 3-byte, and 4-byte UTF-8 characters
            unicode_ping = (
                json.dumps(
                    {"jsonrpc": "2.0", "id": "café-€-🚀", "method": "ping"},
                    ensure_ascii=False,
                )
                + "\n"
            ).encode("utf-8")
            one_byte_slices = [bytes([b]) for b in unicode_ping]

            # Multi-frame single chunk (2 requests + 1 notification in 1 chunk)
            multi_chunk = (
                json.dumps({"jsonrpc": "2.0", "id": "m1", "method": "ping"})
                + "\n"
                + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})
                + "\n"
                + json.dumps({"jsonrpc": "2.0", "id": "m2", "method": "ping"})
                + "\n"
            ).encode("utf-8")

            # Oversized ASCII frame (>96 bytes) + oversized multi-byte UTF-8 frame
            # (30 x 4-byte emoji = 120 UTF-8 bytes > 96, though only 30 chars)
            # immediately followed in the same chunk by valid ping + tools/list
            oversized_ascii = (
                json.dumps({"jsonrpc": "2.0", "id": "big-a", "method": "x" * 140}) + "\n"
            ).encode("utf-8")
            oversized_utf8 = (
                json.dumps(
                    {"jsonrpc": "2.0", "id": "🚀" * 30, "method": "ping"},
                    ensure_ascii=False,
                )
                + "\n"
            ).encode("utf-8")
            after_oversized = (
                json.dumps({"jsonrpc": "2.0", "id": "after-1", "method": "ping"})
                + "\n"
                + json.dumps({"jsonrpc": "2.0", "id": "after-2", "method": "tools/list"})
                + "\n"
            ).encode("utf-8")

            in_stream = _StepByteReader(
                one_byte_slices
                + [multi_chunk]
                + [bytes([b]) for b in oversized_ascii[:32]]
                + [oversized_ascii[32:] + oversized_utf8 + after_oversized]
            )
            out_stream = io.BytesIO()

            rc = run_mcp_stdio_server(
                root_dir=ws,
                input_stream=in_stream,
                output_stream=out_stream,
                max_message_bytes=96,
            )
            self.assertEqual(rc, 0)

            responses = [
                json.loads(line)
                for line in out_stream.getvalue().decode("utf-8").splitlines()
                if line.strip()
            ]
            self.assertEqual(len(responses), 7)

            # Frame 1: 1-byte split multi-byte UTF-8 ping
            self.assertEqual(
                responses[0],
                {"jsonrpc": "2.0", "id": "café-€-🚀", "result": {}},
            )
            # Frames 2 & 3: multi-frame single chunk (notification omitted)
            self.assertEqual(responses[1], {"jsonrpc": "2.0", "id": "m1", "result": {}})
            self.assertEqual(responses[2], {"jsonrpc": "2.0", "id": "m2", "result": {}})
            # Frames 4 & 5: oversized ASCII and oversized multi-byte UTF-8 -> -32600
            for err_resp in (responses[3], responses[4]):
                self.assertIsNone(err_resp["id"])
                self.assertEqual(err_resp["error"]["code"], JSONRPC_INVALID_REQUEST)
                self.assertIn("exceeds maximum size of 96 bytes", err_resp["error"]["message"])
            # Frames 6 & 7: clean recovery after oversized frames
            self.assertEqual(responses[5], {"jsonrpc": "2.0", "id": "after-1", "result": {}})
            self.assertEqual(responses[6]["id"], "after-2")
            self.assertEqual(len(responses[6]["result"]["tools"]), 4)


if __name__ == "__main__":
    unittest.main()
