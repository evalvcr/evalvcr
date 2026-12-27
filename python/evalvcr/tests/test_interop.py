# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/tests/test_interop.py
# language: Python >= 3.10 | cross-language TS <-> Python Cassette v1 & Report v1 interop tests

from __future__ import annotations

import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from evalvcr.cassette import (  # noqa: E402
    CassetteVCR,
    canonical_json,
    compute_fingerprint,
    validate_cassette_v1,
    validate_report_v1,
)
from evalvcr.diff import (  # noqa: E402
    diff_cassettes, diff_reports, format_cassette_diff, format_report_diff,
)
from evalvcr.faults import create_seeded_rng  # noqa: E402
from evalvcr.normalizers import (  # noqa: E402
    apply_request_normalizers,
    iso8601_normalizer,
    unix_timestamp_normalizer,
    uuid_normalizer,
)
from evalvcr.interceptors import wrap_mcp_stdio  # noqa: E402
from evalvcr.runner import clear_registered_suites, define_eval, run_evals  # noqa: E402
from evalvcr.scorers import exact_match  # noqa: E402
from evalvcr.scrub import REDACTED_SECRET, scrub_value  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[3]
TS_SCHEMAS_JS = REPO_ROOT / "packages" / "core" / "dist" / "schemas.js"
TS_CASSETTE_JS = REPO_ROOT / "packages" / "core" / "dist" / "cassette.js"
TS_CLI_JS = REPO_ROOT / "packages" / "core" / "dist" / "cli.js"


class TestInterop(unittest.TestCase):
    def test_ts_generated_cassette_v1_replays_in_python(self) -> None:
        # Exact Cassette v1 schema with camelCase keys and MCP interaction (id=10 in TS)
        req_without_id = {
            "method": "POST",
            "target": "stdio://filesystem-mcp",
            "mcp": {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"path": "README.md"}},
                "transport": "stdio",
            },
        }
        fp = compute_fingerprint("mcp.stdio", "filesystem-mcp", req_without_id)

        ts_cassette = {
            "schemaVersion": "evalvcr.cassette.v1",
            "id": "ts-interop-1",
            "name": "mcp-interop",
            "createdAt": "2026-12-06T00:00:00.000Z",
            "updatedAt": "2026-12-06T00:00:00.000Z",
            "runtime": {
                "language": "typescript",
                "sdkVersion": "0.1.0",
                "nodeVersion": "v24.11.0",
            },
            "scrubbing": {
                "enabled": True,
                "redactedCount": 0,
                "rulesApplied": [],
            },
            "interactions": [
                {
                    "seq": 0,
                    "kind": "mcp.stdio",
                    "provider": "filesystem-mcp",
                    "fingerprint": fp,
                    "timestamp": "2026-12-06T00:00:00.000Z",
                    "durationMs": 4.5,
                    "request": req_without_id,
                    "response": {
                        "mcp": {
                            "jsonrpc": "2.0",
                            "id": 10,
                            "result": {"content": [{"type": "text", "text": "hello from TS"}]},
                        }
                    },
                }
            ],
        }

        with tempfile.TemporaryDirectory() as tmp:
            cpath = Path(tmp) / "mcp-interop.evalvcr.json"
            cpath.write_text(json.dumps(ts_cassette, indent=2), encoding="utf-8")

            with CassetteVCR("mcp-interop", cassette_path=cpath, mode="strict") as vcr:
                # Python uses a different request_id (99), fingerprint MUST still match!
                mcp_call = wrap_mcp_stdio(
                    vcr,
                    lambda _p: self.fail("live MCP handler must not run in strict replay"),
                    provider="filesystem-mcp",
                    target="stdio://filesystem-mcp",
                )
                resp = mcp_call(
                    "tools/call",
                    {"name": "read_file", "arguments": {"path": "README.md"}},
                    request_id=99,
                )
                self.assertEqual(resp["id"], 99)
                self.assertEqual(resp["result"]["content"][0]["text"], "hello from TS")

    def test_python_generated_cassette_and_report_camelcase_schema(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            clear_registered_suites()
            define_eval(
                "interop-suite",
                data=[{"name": "case-1", "input": "ping", "expected": "pong"}],
                task=lambda _inp, ctx: ctx.vcr.interact(
                    "llm.chat",
                    "openai",
                    {
                        "method": "POST",
                        "target": "https://api.openai.com/v1/chat/completions",
                        "body": {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "ping"}]},
                        "sdk": {"adapter": "openai", "model": "gpt-4o-mini", "operation": "chat.completions.create"},
                    },
                    lambda: {
                        "response": {"status": 200, "sdk": {"text": "pong"}},
                        "usage": {"inputTokens": 5, "outputTokens": 1, "totalTokens": 6, "costUsd": 0.0001},
                    },
                )["response"]["sdk"]["text"],
                scorers=[exact_match()],
                cassette_dir=tmp,
            )
            report = run_evals(mode="record", cassette_dir=tmp)
            self.assertTrue(validate_report_v1(report).valid)
            self.assertEqual(report["schemaVersion"], "evalvcr.report.v1")
            self.assertEqual(report["runtime"]["language"], "python")
            self.assertIn("suitesTotal", report["summary"])
            self.assertIn("findingsBySeverity", report["summary"])

            cassette_file = Path(tmp) / "interop-suite--case-1.evalvcr.json"
            cassette_data = json.loads(cassette_file.read_text(encoding="utf-8"))
            self.assertTrue(validate_cassette_v1(cassette_data).valid)

            # Live TS Node parity check when Node & M1 dist/schemas.js + dist/cassette.js exist
            node_bin = shutil.which("node")
            if node_bin and TS_SCHEMAS_JS.exists() and TS_CASSETTE_JS.exists():
                payload = {
                    "z": 1.0,
                    "a": -0.0,
                    "empty": "",
                    "flag": False,
                    "undef_like": None,
                    "\uffff": 1,
                    "\U00010437": 2,
                }
                req_for_fp = {
                    "method": "POST",
                    "target": "https://api.openai.com/v1/chat/completions",
                    "headers": {"Authorization": "Bearer " + "secret_value_1234567890"},
                    "body": {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "ping"}]},
                    "sdk": {"adapter": "openai", "model": "gpt-4o-mini", "operation": "chat.completions.create"},
                }
                py_canon = canonical_json(payload)
                py_fp = compute_fingerprint("llm.chat", "openai", req_for_fp)

                node_script = (
                    f"import {{ canonicalJson, computeFingerprint, validateCassetteV1, validateReportV1 }} "
                    f"from {json.dumps(TS_SCHEMAS_JS.as_uri())};"
                    f"import {{ VCREngine }} from {json.dumps(TS_CASSETTE_JS.as_uri())};"
                    f"import fs from 'node:fs';"
                    f"const tsCanon = canonicalJson({json.dumps(payload)});"
                    f"const tsFp = computeFingerprint('llm.chat', 'openai', {json.dumps(req_for_fp)});"
                    f"const cas = JSON.parse(fs.readFileSync({json.dumps(str(cassette_file))}, 'utf8'));"
                    f"const vc = validateCassetteV1(cas);"
                    f"const vr = validateReportV1({json.dumps(report)});"
                    f"const vcr = new VCREngine({{ name: 'interop', cassettePath: {json.dumps(str(cassette_file))}, mode: 'strict' }});"
                    f"const replayed = await vcr.interact({{ kind: 'llm.chat', provider: 'openai', request: {json.dumps(req_for_fp)}, execute: () => {{ throw new Error('no live'); }} }});"
                    f"vcr.verifyComplete();"
                    f"console.log(JSON.stringify({{ tsCanon, tsFp, vcValid: vc.valid, vrValid: vr.valid, replayedText: replayed.response.sdk.text }}));"
                )
                proc = subprocess.run(
                    [node_bin, "--input-type=module", "-e", node_script],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    check=True,
                )
                ts_res = json.loads(proc.stdout.strip())
                self.assertEqual(py_canon, ts_res["tsCanon"])
                self.assertEqual(py_fp, ts_res["tsFp"])
                self.assertTrue(ts_res["vcValid"])
                self.assertTrue(ts_res["vrValid"])
                self.assertEqual(ts_res["replayedText"], "pong")

    def test_report_budget_diff_matches_typescript_bytes(self) -> None:
        baseline = REPO_ROOT / "packages/core/test/fixtures/junit/report.json"
        before = json.loads(baseline.read_text(encoding="utf-8"))
        after = copy.deepcopy(before)
        after["summary"].update(averageScore=0.47, totalDurationMs=1170, totalTokens=1)
        after["suites"][0]["cases"][0]["averageScore"] = 0.01
        after["findings"].append(after["findings"][0])
        report = diff_reports(
            before, after, max_score_drop=0.02, max_latency_increase_pct=10,
            max_token_increase_pct=0, fail_on_new_finding="info",
        )
        self.assertEqual(len(report["budget"]["breaches"]), 4)
        with tempfile.TemporaryDirectory() as tmp:
            actual = Path(tmp) / "actual.json"
            actual.write_text(json.dumps(after), encoding="utf-8")
            for fmt in ("pretty", "markdown", "json"):
                for compact in (True, False):
                    with self.subTest(fmt=fmt, compact=compact):
                        args = [
                            "node", TS_CLI_JS, "diff", baseline, actual, "--format", fmt,
                            "--max-score-drop", "0.02", "--max-latency-increase-pct", "10",
                            "--max-token-increase-pct", "0", "--fail-on-new-finding", "info",
                        ]
                        if compact:
                            args.append("--compact")
                        ts = subprocess.run(args, capture_output=True)
                        self.assertEqual(ts.returncode, 1, ts.stderr)
                        rendered = format_report_diff(report, fmt, compact=compact)
                        self.assertEqual(rendered.encode("utf-8"), ts.stdout)

    def test_compact_cassette_diff_matches_typescript_bytes(self) -> None:
        self.assertTrue(TS_CLI_JS.exists(), "Run pnpm build before interop tests")
        with tempfile.TemporaryDirectory() as tmp:
            baseline = Path(tmp) / "baseline.json"
            actual = Path(tmp) / "actual.json"
            with CassetteVCR("diff", cassette_path=baseline, mode="record") as vcr:
                vcr.interact(
                    "http.fetch", "api", {"target": "/same"}, lambda: {"response": {"status": 200}}
                )
                vcr.interact(
                    "http.fetch", "api", {"target": "/items|stock"},
                    lambda: {"response": {"body": [2] * 6}},
                )
                mcp = wrap_mcp_stdio(vcr, lambda _: {"result": {"tools": [{"name": "old"}]}})
                mcp("tools/list", {})
            before = json.loads(baseline.read_text(encoding="utf-8"))
            after = copy.deepcopy(before)
            changed = after["interactions"][1]
            changed["request"]["target"] = ""
            changed["fingerprint"] = compute_fingerprint("http.fetch", "api", changed["request"])
            changed["response"]["body"] = [
                1.0, -0.0, 1e-7, 1.5e-5, 1e20, {"z": 0, "10": 1, "2": 2, "01": 3},
                10**21, 2**53 + 1, -(2**53 + 1), 10**308, True, False,
            ]
            after["interactions"][2]["response"]["mcp"]["result"]["tools"] = [{"name": "café|new"}]
            actual.write_text(json.dumps(after), encoding="utf-8")

            for right, data in ((baseline, before), (actual, after)):
                report = diff_cassettes(before, data)
                for fmt in ("pretty", "markdown", "json"):
                    with self.subTest(actual=right.name, fmt=fmt):
                        ts = subprocess.run(
                            ["node", TS_CLI_JS, "diff", baseline, right, "--compact", "--format", fmt],
                            capture_output=True,
                        )
                        self.assertEqual(ts.returncode, int(report["hasDrift"]), ts.stderr)
                        rendered = format_cassette_diff(report, fmt, compact=True)
                        self.assertEqual(rendered.encode("utf-8"), ts.stdout)

    def test_mcp_edge_case_and_streaming_conformance_vectors(self) -> None:
        fixture_path = (
            REPO_ROOT
            / "packages"
            / "core"
            / "test"
            / "fixtures"
            / "mcp-streaming-conformance.json"
        )
        fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
        self.assertEqual(fixture["schemaVersion"], "evalvcr.conformance.v1")

        py_vectors: list[dict[str, str]] = []
        for vec in fixture["vectors"]:
            norms = []
            ncfg = vec.get("normalizers") or {}
            if ncfg.get("uuidPaths"):
                norms.append(uuid_normalizer(paths=ncfg["uuidPaths"]))
            if ncfg.get("iso8601Paths"):
                norms.append(iso8601_normalizer(paths=ncfg["iso8601Paths"]))
            if ncfg.get("unixMsPaths"):
                norms.append(
                    unix_timestamp_normalizer(paths=ncfg["unixMsPaths"], unit="milliseconds")
                )
            ctx = {"kind": vec["kind"], "provider": vec["provider"]}
            norm_a = apply_request_normalizers(scrub_value(vec["requestA"]), norms, ctx)
            norm_b = apply_request_normalizers(scrub_value(vec["requestB"]), norms, ctx)
            for request, normalized in ((vec["requestA"], norm_a), (vec["requestB"], norm_b)):
                if "headers" in request:
                    headers = request["headers"].copy()
                    if "Authorization" in headers:
                        headers["Authorization"] = REDACTED_SECRET
                    self.assertEqual(normalized["headers"], headers, vec["id"])

            fp_a = compute_fingerprint(vec["kind"], vec["provider"], norm_a)
            fp_b = compute_fingerprint(vec["kind"], vec["provider"], norm_b)
            self.assertEqual(fp_a, fp_b, vec["id"])
            if "expectedFingerprint" in vec:
                self.assertEqual(fp_a, vec["expectedFingerprint"], vec["id"])

            response = scrub_value(vec["response"])
            expected_response = vec["response"].copy()
            if "expectedResponseHeaders" in vec:
                expected_response["headers"] = vec["expectedResponseHeaders"]
            self.assertEqual(response, expected_response, vec["id"])
            py_vectors.append(
                {
                    "id": vec["id"],
                    "canonA": canonical_json(norm_a),
                    "canonB": canonical_json(norm_b),
                    "canonResponse": canonical_json(response),
                    "fp": fp_a,
                }
            )

            # Verify record A -> strict replay B succeeds, preserving JSON-RPC error or SSE chunks.
            with tempfile.TemporaryDirectory() as tmp:
                with CassetteVCR(
                    vec["id"],
                    cassette_dir=tmp,
                    mode="record",
                    request_normalizers=norms or None,
                ) as rec:
                    rec.interact(
                        vec["kind"],
                        vec["provider"],
                        vec["requestA"],
                        lambda r=vec["response"]: {"response": r},
                    )
                with CassetteVCR(
                    vec["id"],
                    cassette_dir=tmp,
                    mode="strict",
                    request_normalizers=norms or None,
                ) as rep:
                    hit = rep.interact(
                        vec["kind"],
                        vec["provider"],
                        vec["requestB"],
                        lambda: self.fail("unexpected live fallback on conformance vector"),
                    )
                    self.assertEqual(hit["request"], norm_a, vec["id"])
                    self.assertEqual(hit["response"], response, vec["id"])
                    self.assertEqual(hit["fingerprint"], fp_a, vec["id"])

        node_bin = shutil.which("node")
        self.assertIsNotNone(node_bin, "Node.js is required for conformance tests")
        self.assertTrue(TS_SCHEMAS_JS.exists(), "Run pnpm build before interop tests")
        node_script = """
            import assert from 'node:assert/strict';
            import fs from 'node:fs';
            import { canonicalJson, computeFingerprint } from './schemas.js';
            import { scrubValue } from './scrub.js';
            import {
              applyRequestNormalizers, iso8601Normalizer, unixTimestampNormalizer, uuidNormalizer
            } from './normalizers.js';

            const fixture = JSON.parse(fs.readFileSync(process.argv[1], 'utf8'));
            const out = fixture.vectors.map((vec) => {
              const norms = [];
              const { uuidPaths, iso8601Paths, unixMsPaths } = vec.normalizers ?? {};
              if (uuidPaths?.length) norms.push(uuidNormalizer({ paths: uuidPaths }));
              if (iso8601Paths?.length) norms.push(iso8601Normalizer({ paths: iso8601Paths }));
              if (unixMsPaths?.length) {
                norms.push(unixTimestampNormalizer({ paths: unixMsPaths, unit: 'milliseconds' }));
              }
              const ctx = { kind: vec.kind, provider: vec.provider };
              const na = applyRequestNormalizers(scrubValue(vec.requestA), norms, ctx);
              const nb = applyRequestNormalizers(scrubValue(vec.requestB), norms, ctx);
              const fp = computeFingerprint(vec.kind, vec.provider, na);
              assert.equal(fp, computeFingerprint(vec.kind, vec.provider, nb), vec.id);
              return {
                id: vec.id,
                canonA: canonicalJson(na),
                canonB: canonicalJson(nb),
                canonResponse: canonicalJson(scrubValue(vec.response)),
                fp,
              };
            });
            console.log(JSON.stringify(out));
        """
        proc = subprocess.run(
            [node_bin, "--input-type=module", "-e", node_script, str(fixture_path)],
            cwd=TS_SCHEMAS_JS.parent,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(py_vectors, json.loads(proc.stdout))

    def test_fault_injection_prng_and_history_parity_with_typescript(self) -> None:
        node_bin = shutil.which("node")
        self.assertIsNotNone(node_bin, "Node.js is required for fault parity tests")
        ts_faults_js = REPO_ROOT / "packages" / "core" / "dist" / "faults.js"
        self.assertTrue(ts_faults_js.exists(), "Run pnpm build before interop tests")

        seeds = [
            -9007199254740991,
            -2147483648,
            -1,
            0,
            1,
            42,
            0x6D2B79F5,
            0xFFFFFFFF,
            2**32,
            9007199254740991,
        ]
        py_draws: dict[str, list[float]] = {}
        for seed in seeds:
            rng = create_seeded_rng(seed)
            py_draws[str(seed)] = [rng() for _ in range(25)]

        rules = [
            {
                "id": "prob-rl",
                "match": {"kind": "http.fetch", "targetIncludes": "/v1/chaos", "probability": 0.6},
                "action": {"type": "http_status", "status": 429, "headers": {"retry-after": "1"}},
            },
            {
                "id": "first-fallback",
                "match": {"seq": 0, "occurrence": 1},
                "action": {"type": "http_status", "status": 503},
            },
        ]
        fault_seed = 987654

        with tempfile.TemporaryDirectory() as tmp:
            cpath = Path(tmp) / "chaos-parity.evalvcr.json"
            with CassetteVCR("chaos-parity", cassette_path=cpath, mode="record") as vcr:
                vcr.interact(
                    "http.fetch",
                    "api.example.test",
                    {"method": "POST", "target": "https://api.example.test/v1/chaos"},
                    lambda: {"response": {"status": 200, "body": {"ok": True}}},
                )
            before_bytes = cpath.read_bytes()

            py_statuses: list[int] = []
            with CassetteVCR(
                "chaos-parity",
                cassette_path=cpath,
                mode="strict",
                faults=rules,
                fault_seed=fault_seed,
            ) as vcr:
                for _ in range(12):
                    hit = vcr.interact(
                        "http.fetch",
                        "api.example.test",
                        {"method": "POST", "target": "https://api.example.test/v1/chaos"},
                        lambda: self.fail("no live"),
                    )
                    st = int(hit["response"].get("status", 0))
                    py_statuses.append(st)
                    if st == 200:
                        break
                py_history = vcr.get_fault_history()

            node_script = """
                import fs from 'node:fs';
                import { createSeededRng } from './faults.js';
                import { VCREngine } from './cassette.js';
                const seeds = JSON.parse(process.argv[1]);
                const rules = JSON.parse(process.argv[2]);
                const cassettePath = process.argv[3];
                const faultSeed = Number(process.argv[4]);
                const draws = {};
                for (const s of seeds) {
                  const rng = createSeededRng(s);
                  draws[String(s)] = Array.from({ length: 25 }, () => rng());
                }
                const vcr = new VCREngine({ name: 'chaos-parity', cassettePath, mode: 'strict', faults: rules, faultSeed });
                const statuses = [];
                for (let i = 0; i < 12; i += 1) {
                  const hit = await vcr.interact({
                    kind: 'http.fetch',
                    provider: 'api.example.test',
                    request: { method: 'POST', target: 'https://api.example.test/v1/chaos' },
                    execute: () => { throw new Error('no live'); },
                  });
                  const st = hit.response.status ?? 0;
                  statuses.push(st);
                  if (st === 200) break;
                }
                vcr.verifyComplete();
                console.log(JSON.stringify({ draws, statuses, history: vcr.getFaultHistory() }));
            """
            proc = subprocess.run(
                [
                    node_bin,
                    "--input-type=module",
                    "-e",
                    node_script,
                    json.dumps(seeds),
                    json.dumps(rules),
                    str(cpath),
                    str(fault_seed),
                ],
                cwd=ts_faults_js.parent,
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            ts_out = json.loads(proc.stdout.strip())
            self.assertEqual(py_draws, ts_out["draws"])
            self.assertEqual(py_statuses, ts_out["statuses"])
            self.assertEqual(py_history, ts_out["history"])
            self.assertEqual(cpath.read_bytes(), before_bytes)

    def test_doctor_examples_cli_parity_with_typescript(self) -> None:
        self.assertTrue(TS_CLI_JS.exists(), "Run pnpm build before interop tests")
        node_bin = shutil.which("node")
        self.assertIsNotNone(node_bin, "Node.js is required for doctor interop tests")
        ts_proc = subprocess.run(
            [node_bin, str(TS_CLI_JS), "doctor", "examples", "--json"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(ts_proc.returncode, 0, ts_proc.stderr)
        env = dict(os.environ)
        env["PYTHONPATH"] = str(SRC_DIR)
        py_proc = subprocess.run(
            [sys.executable, "-m", "evalvcr", "doctor", "examples", "--json"],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(py_proc.returncode, 0, py_proc.stderr)
        self.assertEqual(json.loads(py_proc.stdout), json.loads(ts_proc.stdout))


if __name__ == "__main__":
    unittest.main()
