# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/tests/test_tool_events_ev04.py
# language: Python >= 3.10 | unittest suite for typed native SDK tool-event parsing and fail-closed policies (EV-04 / EV-32)

from __future__ import annotations

import sys
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from evalvcr import (  # noqa: E402
    __all__ as evalvcr_all,
    allowed_tools_only,
    forbidden_tools,
    no_duplicate_tool_calls,
    parse_tool_events,
    shell_injection_guard,
    ssrf_url_guard,
    tool_call_accuracy,
    tool_call_count_budget,
    tool_call_order,
)
from evalvcr.scorers import ScorerInput  # noqa: E402


def _native_envelopes(
    first_tool: str = "search",
    first_args: dict[str, object] | None = None,
    second_tool: str = "delete_db",
    second_args: dict[str, object] | None = None,
) -> list[tuple[str, str, dict[str, object]]]:
    a1 = first_args if first_args is not None else {"q": "docs"}
    a2 = second_args if second_args is not None else {"table": "users"}
    import json

    s1 = json.dumps(a1)
    s2 = json.dumps(a2)
    return [
        (
            "openai-chat",
            "openai-chat",
            {
                "id": "chatcmpl-1",
                "object": "chat.completion",
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {"id": "call_1", "type": "function", "function": {"name": first_tool, "arguments": s1}},
                                {"id": "call_2", "type": "custom", "custom": {"name": second_tool, "input": s2}},
                            ],
                        },
                    }
                ],
            },
        ),
        (
            "openai-chat-delta",
            "openai-chat",
            {
                "choices": [
                    {
                        "delta": {
                            "tool_calls": [
                                {"id": "call_d1", "function": {"name": first_tool, "arguments": s1}},
                                {"id": "call_d2", "function": {"name": second_tool, "arguments": s2}},
                            ]
                        }
                    }
                ]
            },
        ),
        (
            "openai-chat-legacy-function-call",
            "openai-chat",
            {
                "choices": [
                    {"message": {"role": "assistant", "function_call": {"name": first_tool, "arguments": s1}}},
                    {"message": {"role": "assistant", "function_call": {"name": second_tool, "arguments": s2}}},
                ]
            },
        ),
        (
            "openai-responses",
            "openai-responses",
            {
                "id": "resp_1",
                "object": "response",
                "output": [
                    {"type": "reasoning", "summary": []},
                    {"type": "function_call", "call_id": "fc_1", "name": first_tool, "arguments": s1},
                    {"type": "mcp_call", "id": "mc_2", "name": second_tool, "arguments": s2},
                ],
            },
        ),
        (
            "anthropic",
            "anthropic",
            {
                "id": "msg_1",
                "type": "message",
                "content": [
                    {"type": "text", "text": "Running tools"},
                    {"type": "tool_use", "id": "toolu_1", "name": first_tool, "input": a1},
                    {"type": "server_tool_use", "id": "toolu_2", "name": second_tool, "input": a2},
                ],
            },
        ),
        (
            "gemini-candidates",
            "gemini",
            {
                "candidates": [
                    {
                        "content": {
                            "role": "model",
                            "parts": [
                                {"text": "Calling tools"},
                                {"functionCall": {"name": first_tool, "args": a1}},
                                {"function_call": {"name": second_tool, "args": a2}},
                            ],
                        }
                    }
                ]
            },
        ),
        (
            "gemini-function-calls",
            "gemini",
            {
                "functionCalls": [
                    {"name": first_tool, "args": a1},
                    {"name": second_tool, "args": a2},
                ]
            },
        ),
        (
            "vercel-ai-steps",
            "vercel-ai",
            {
                "text": "",
                "steps": [
                    {"toolCalls": [{"toolCallId": "tc_1", "toolName": first_tool, "args": a1}]},
                    {"toolCalls": [{"toolCallId": "tc_2", "toolName": second_tool, "input": a2}]},
                ],
            },
        ),
        (
            "vercel-ai-response-messages",
            "vercel-ai",
            {
                "response": {
                    "messages": [
                        {
                            "role": "assistant",
                            "content": [
                                {"type": "text", "text": "calling"},
                                {"type": "tool-call", "toolCallId": "m_1", "toolName": first_tool, "args": a1},
                                {"type": "tool-call", "toolCallId": "m_2", "toolName": second_tool, "input": a2},
                            ],
                        }
                    ]
                }
            },
        ),
    ]


class TestToolEventsEv04(unittest.TestCase):
    def test_public_export_present(self) -> None:
        self.assertIn("parse_tool_events", evalvcr_all)

    def test_all_native_envelopes_across_all_tool_and_security_scorers(self) -> None:
        for label, expected_fmt, envelope in _native_envelopes():
            with self.subTest(envelope=label):
                parsed = parse_tool_events(envelope)
                self.assertEqual(parsed["status"], "parsed")
                self.assertEqual(parsed["format"], expected_fmt)
                self.assertEqual(parsed["malformedCount"], 0)
                self.assertEqual([c["name"] for c in parsed["calls"]], ["search", "delete_db"])
                self.assertEqual(parsed["calls"][0]["args"], {"q": "docs"})
                self.assertEqual(parsed["calls"][1]["args"], {"table": "users"})

                # forbidden_tools catches delete_db
                forb = forbidden_tools(["delete_db"]).score(ScorerInput(input="q", output=envelope))
                self.assertFalse(forb["passed"])
                self.assertEqual(forb["score"], 0.0)
                self.assertEqual(forb["findings"][0]["ruleId"], "evalvcr/forbidden-tool")
                self.assertEqual(forb["metadata"]["matchedForbiddenTools"], ["delete_db"])

                # allowed_tools_only catches disallowed delete_db
                allow = allowed_tools_only(["search"]).score(ScorerInput(input="q", output=envelope))
                self.assertFalse(allow["passed"])
                self.assertEqual(allow["score"], 0.0)
                self.assertEqual(allow["findings"][0]["ruleId"], "evalvcr/disallowed-tool")
                self.assertEqual(allow["metadata"]["disallowedTools"], ["delete_db"])

                # allowed_tools_only passes when both allowed
                allow_ok = allowed_tools_only(["search", "delete_db"]).score(
                    ScorerInput(input="q", output=envelope)
                )
                self.assertTrue(allow_ok["passed"])
                self.assertEqual(allow_ok["score"], 1.0)
                self.assertNotIn("findings", allow_ok)
                self.assertNotIn("parseStatus", allow_ok["metadata"])

                # tool_call_accuracy matches name + args
                acc = tool_call_accuracy(
                    [{"name": "search", "args": {"q": "docs"}}, {"name": "delete_db", "args": {"table": "users"}}]
                ).score(ScorerInput(input="q", output=envelope))
                self.assertTrue(acc["passed"])
                self.assertEqual(acc["score"], 1.0)

                # tool_call_order
                order_ok = tool_call_order(["search", "delete_db"], strict=True).score(
                    ScorerInput(input="q", output=envelope)
                )
                self.assertTrue(order_ok["passed"])
                order_bad = tool_call_order(["delete_db", "search"], strict=True).score(
                    ScorerInput(input="q", output=envelope)
                )
                self.assertFalse(order_bad["passed"])

                # no_duplicate_tool_calls
                nodup = no_duplicate_tool_calls().score(ScorerInput(input="q", output=envelope))
                self.assertTrue(nodup["passed"])

                # tool_call_count_budget
                budget_ok = tool_call_count_budget(2).score(ScorerInput(input="q", output=envelope))
                self.assertTrue(budget_ok["passed"])
                budget_over = tool_call_count_budget(1).score(ScorerInput(input="q", output=envelope))
                self.assertFalse(budget_over["passed"])

        # MCP JSON-RPC single call
        mcp_call = {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "delete_db", "arguments": {"table": "users"}},
        }
        parsed_mcp = parse_tool_events(mcp_call)
        self.assertEqual(parsed_mcp["status"], "parsed")
        self.assertEqual(parsed_mcp["format"], "mcp")
        self.assertEqual([c["name"] for c in parsed_mcp["calls"]], ["delete_db"])
        self.assertFalse(forbidden_tools(["delete_db"]).score({"output": mcp_call})["passed"])
        self.assertFalse(allowed_tools_only(["search"]).score({"output": mcp_call})["passed"])

    def test_security_guards_inspect_native_sdk_tool_arguments(self) -> None:
        shell_envelopes = _native_envelopes(
            first_tool="exec",
            first_args={"cmd": "echo hi; rm -rf /tmp/demo"},
            second_tool="fetch",
            second_args={"url": "http://169.254.169.254/latest/meta-data/"},
        )
        for label, _fmt, envelope in shell_envelopes:
            with self.subTest(envelope=label):
                sh = shell_injection_guard().score(ScorerInput(input="q", output=envelope))
                self.assertFalse(sh["passed"], msg=f"shell_injection_guard missed {label}")
                self.assertEqual(sh["findings"][0]["ruleId"], "evalvcr/shell-injection")

                ssrf = ssrf_url_guard().score(ScorerInput(input="q", output=envelope))
                self.assertFalse(ssrf["passed"], msg=f"ssrf_url_guard missed {label}")
                self.assertEqual(ssrf["findings"][0]["ruleId"], "evalvcr/ssrf-url")

        # Duplicate tool calls inside native envelope
        dup_openai = {
            "choices": [
                {
                    "message": {
                        "tool_calls": [
                            {"id": "c1", "type": "function", "function": {"name": "search", "arguments": '{"q":"a"}'}},
                            {"id": "c2", "type": "function", "function": {"name": "search", "arguments": '{"q":"a"}'}},
                        ]
                    }
                }
            ]
        }
        dup_res = no_duplicate_tool_calls().score(ScorerInput(input="q", output=dup_openai))
        self.assertFalse(dup_res["passed"])
        self.assertEqual(dup_res["score"], 0.5)

    def test_fail_closed_on_unsupported_envelopes_and_ignore_opt_out(self) -> None:
        unsupported_samples = [
            ("bedrock-like", {"provider": "bedrock", "toolUses": [{"name": "search"}]}),
            ("actions", {"actions": [{"tool": "delete_db"}]}),
            ("custom-invocations", {"customToolInvocations": [{"tool": "search"}]}),
            ("primitive-int", 42),
            ("primitive-bool", True),
        ]
        for label, sample in unsupported_samples:
            with self.subTest(sample=label):
                parsed = parse_tool_events(sample)
                self.assertEqual(parsed["status"], "unsupported")
                self.assertEqual(parsed["format"], "unknown")
                self.assertIn("reason", parsed)

                allow_res = allowed_tools_only(["search"]).score(ScorerInput(input="q", output=sample))
                self.assertFalse(allow_res["passed"])
                self.assertEqual(allow_res["score"], 0.0)
                self.assertEqual(allow_res["findings"][0]["ruleId"], "evalvcr/unsupported-tool-envelope")
                self.assertEqual(allow_res["metadata"]["parseStatus"], "unsupported")
                self.assertEqual(allow_res["metadata"]["parseFormat"], "unknown")

                forb_res = forbidden_tools(["delete_db"]).score(ScorerInput(input="q", output=sample))
                self.assertFalse(forb_res["passed"])
                self.assertEqual(forb_res["score"], 0.0)
                self.assertEqual(forb_res["findings"][0]["ruleId"], "evalvcr/unsupported-tool-envelope")
                self.assertEqual(forb_res["metadata"]["parseStatus"], "unsupported")

                # Explicit opt-out on_unsupported="ignore"
                self.assertTrue(
                    allowed_tools_only(["search"], on_unsupported="ignore").score(
                        ScorerInput(input="q", output=sample)
                    )["passed"]
                )
                self.assertTrue(
                    forbidden_tools(["delete_db"], on_unsupported="ignore").score(
                        ScorerInput(input="q", output=sample)
                    )["passed"]
                )

        # Traces rescue an unsupported output shape
        rescued = parse_tool_events(
            {"customEnvelope": True},
            traces=[{"kind": "tool", "name": "search", "attributes": {"args": {"q": "ok"}}}],
        )
        self.assertEqual(rescued["status"], "parsed")
        self.assertEqual(rescued["format"], "traces")
        self.assertEqual([c["name"] for c in rescued["calls"]], ["search"])

    def test_fail_closed_on_malformed_envelopes_strict_malformed_and_ignore(self) -> None:
        malformed_samples = [
            ("toolCalls-string", {"toolCalls": "not-an-array"}, "evalvcr"),
            ("tool_calls-int", {"tool_calls": 123}, "evalvcr"),
            ("choices-string", {"choices": "bad"}, "openai-chat"),
            ("choices-msg-tool_calls-string", {"choices": [{"message": {"tool_calls": "bad"}}]}, "openai-chat"),
            ("responses-output-bad", {"object": "response", "output": "not-a-list"}, "openai-responses"),
            ("candidates-dict", {"candidates": {}}, "gemini"),
            ("functionCalls-string", {"functionCalls": "bad"}, "gemini"),
            ("steps-string", {"steps": "bad"}, "vercel-ai"),
            ("mcp-missing-name", {"method": "tools/call", "params": {"arguments": {}}}, "mcp"),
            ("all-entries-invalid", {"toolCalls": [None, 42, {"name": 99}]}, "evalvcr"),
        ]
        for label, sample, expected_fmt in malformed_samples:
            with self.subTest(sample=label):
                parsed = parse_tool_events(sample)
                self.assertEqual(parsed["status"], "malformed")
                self.assertEqual(parsed["format"], expected_fmt)
                self.assertGreater(parsed["malformedCount"], 0)
                self.assertIn("reason", parsed)

                allow_res = allowed_tools_only(["search"]).score(ScorerInput(input="q", output=sample))
                self.assertFalse(allow_res["passed"])
                self.assertEqual(allow_res["score"], 0.0)
                self.assertEqual(allow_res["findings"][0]["ruleId"], "evalvcr/malformed-tool-envelope")
                self.assertEqual(allow_res["metadata"]["parseStatus"], "malformed")

                forb_res = forbidden_tools(["delete_db"]).score(ScorerInput(input="q", output=sample))
                self.assertFalse(forb_res["passed"])
                self.assertEqual(forb_res["score"], 0.0)
                self.assertEqual(forb_res["findings"][0]["ruleId"], "evalvcr/malformed-tool-envelope")

                # Opt-out on_malformed="ignore"
                self.assertTrue(
                    allowed_tools_only(["search"], on_malformed="ignore").score(
                        ScorerInput(input="q", output=sample)
                    )["passed"]
                )
                self.assertTrue(
                    forbidden_tools(["delete_db"], on_malformed="ignore").score(
                        ScorerInput(input="q", output=sample)
                    )["passed"]
                )

        # Partial malformed list: default tolerates valid calls, strict_malformed=True fails closed
        mixed = {"toolCalls": [{"name": "search"}, {"name": 42}, None]}
        parsed_mixed = parse_tool_events(mixed)
        self.assertEqual(parsed_mixed["status"], "parsed")
        self.assertEqual(parsed_mixed["malformedCount"], 2)
        self.assertEqual([c["name"] for c in parsed_mixed["calls"]], ["search"])

        self.assertTrue(allowed_tools_only(["search"]).score({"output": mixed})["passed"])
        strict_allow = allowed_tools_only(["search"], strict_malformed=True).score({"output": mixed})
        self.assertFalse(strict_allow["passed"])
        self.assertEqual(strict_allow["findings"][0]["ruleId"], "evalvcr/malformed-tool-envelope")
        self.assertEqual(strict_allow["metadata"]["malformedCount"], 2)

        self.assertTrue(forbidden_tools(["delete_db"]).score({"output": mixed})["passed"])
        strict_forb = forbidden_tools(["delete_db"], strict_malformed=True).score({"output": mixed})
        self.assertFalse(strict_forb["passed"])
        self.assertEqual(strict_forb["findings"][0]["ruleId"], "evalvcr/malformed-tool-envelope")

    def test_explicit_no_tool_calls_envelopes_pass_cleanly(self) -> None:
        no_tool_samples = [
            ("none", None),
            ("empty-str", ""),
            ("plain-text", "Just a plain answer"),
            ("empty-list", []),
            ("empty-dict", {}),
            ("text-metadata", {"text": "Answer", "model": "demo", "usage": {"totalTokens": 5}}),
            ("openai-chat-text", {"choices": [{"message": {"role": "assistant", "content": "Just text"}}]}),
            (
                "openai-responses-text",
                {
                    "object": "response",
                    "output": [
                        {"type": "reasoning", "summary": []},
                        {"type": "message", "content": [{"type": "output_text", "text": "Done"}]},
                    ],
                },
            ),
            (
                "anthropic-text",
                {"content": [{"type": "thinking", "thinking": "..."}, {"type": "text", "text": "Hi"}]},
            ),
            ("gemini-text", {"candidates": [{"content": {"parts": [{"text": "Hello"}]}}]}),
            ("vercel-empty-steps", {"text": "Hi", "steps": [{"toolCalls": []}]}),
            ("mcp-tools-list", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
        ]
        for label, sample in no_tool_samples:
            with self.subTest(sample=label):
                parsed = parse_tool_events(sample)
                self.assertEqual(parsed["status"], "no_tool_calls")
                self.assertEqual(parsed["calls"], [])
                self.assertEqual(parsed["malformedCount"], 0)

                allow_ok = allowed_tools_only(["search"]).score(ScorerInput(input="q", output=sample))
                self.assertTrue(allow_ok["passed"])
                self.assertEqual(allow_ok["score"], 1.0)
                self.assertNotIn("findings", allow_ok)

                forb_ok = forbidden_tools(["delete_db"]).score(ScorerInput(input="q", output=sample))
                self.assertTrue(forb_ok["passed"])
                self.assertEqual(forb_ok["score"], 1.0)
                self.assertNotIn("findings", forb_ok)

                # require_at_least_one still emits missing-required-tool
                req_fail = allowed_tools_only(["search"], require_at_least_one=True).score(
                    ScorerInput(input="q", output=sample)
                )
                self.assertFalse(req_fail["passed"])
                self.assertEqual(req_fail["findings"][0]["ruleId"], "evalvcr/missing-required-tool")


if __name__ == "__main__":
    unittest.main()
