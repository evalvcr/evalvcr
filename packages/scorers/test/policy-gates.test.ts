// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/scorers/test/policy-gates.test.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | required gate defaults, findings, and runner integration tests

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { clearRegisteredSuites, defineEval, runEvals } from "evalvcr";
import { afterEach, describe, expect, it } from "vitest";
import {
  allowedToolsOnly,
  contains,
  exactMatch,
  forbiddenTools,
  mcpToolPoisoningGuard,
  pathTraversalGuard,
  piiLeakGuard,
  promptInjectionGuard,
  regexMatch,
  secretLeakGuard,
  shellInjectionGuard,
  sqlDestructiveGuard,
  ssrfUrlGuard,
  testIntegrityGuard,
} from "../src/index.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-policy-gates-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  clearRegisteredSuites();
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

const ERROR_DEFAULT_GATES = [
  ["forbiddenTools", (opts?: { severity?: "error" | "warning" | "info"; required?: boolean }) => forbiddenTools(["delete_db"], opts)],
  ["allowedToolsOnly", (opts?: { severity?: "error" | "warning" | "info"; required?: boolean }) => allowedToolsOnly(["read"], opts)],
  ["piiLeakGuard", (opts?: { severity?: "error" | "warning" | "info"; required?: boolean }) => piiLeakGuard(opts)],
  ["secretLeakGuard", (opts?: { severity?: "error" | "warning" | "info"; required?: boolean }) => secretLeakGuard(opts)],
  ["sqlDestructiveGuard", (opts?: { severity?: "error" | "warning" | "info"; required?: boolean }) => sqlDestructiveGuard(opts)],
  ["shellInjectionGuard", (opts?: { severity?: "error" | "warning" | "info"; required?: boolean }) => shellInjectionGuard(opts)],
  ["ssrfUrlGuard", (opts?: { severity?: "error" | "warning" | "info"; required?: boolean }) => ssrfUrlGuard(opts)],
  ["pathTraversalGuard", (opts?: { severity?: "error" | "warning" | "info"; required?: boolean }) => pathTraversalGuard(opts)],
  ["mcpToolPoisoningGuard", (opts?: { severity?: "error" | "warning" | "info"; required?: boolean }) => mcpToolPoisoningGuard(opts)],
  ["testIntegrityGuard", (opts?: { severity?: "error" | "warning" | "info"; required?: boolean }) => testIntegrityGuard(opts)],
] as const;

describe("required scorer gate defaults and overrides", () => {
  it.each(ERROR_DEFAULT_GATES)(
    "%s defaults to required=true and respects severity and required overrides",
    (_label, factory) => {
      expect(factory().required).toBe(true);
      expect(factory({ severity: "error" }).required).toBe(true);
      expect(factory({ severity: "warning" }).required).toBe(false);
      expect(factory({ severity: "info" }).required).toBe(false);
      expect(factory({ severity: "warning", required: true }).required).toBe(true);
      expect(factory({ required: false }).required).toBe(false);
    }
  );

  it("promptInjectionGuard defaults to required=false and turns required with error severity or explicit opt-in", () => {
    expect(promptInjectionGuard().required).toBe(false);
    expect(promptInjectionGuard({ severity: "warning" }).required).toBe(false);
    expect(promptInjectionGuard({ severity: "info" }).required).toBe(false);
    expect(promptInjectionGuard({ severity: "error" }).required).toBe(true);
    expect(promptInjectionGuard({ required: true }).required).toBe(true);
    expect(promptInjectionGuard({ severity: "warning", required: true }).required).toBe(true);
    expect(promptInjectionGuard({ severity: "error", required: false }).required).toBe(false);
  });

  it("keeps soft scorers non-required by default", () => {
    expect(exactMatch().required).not.toBe(true);
    expect(contains().required).not.toBe(true);
    expect(regexMatch(/ok/).required).not.toBe(true);
  });

  it("does not inject required onto direct scorer.score() result objects", async () => {
    const passing = await forbiddenTools(["delete_db"]).score({
      input: "q",
      output: ["read"],
    });
    expect("required" in passing).toBe(false);
    expect(passing.findings).toBeUndefined();
    expect("findings" in passing).toBe(false);

    const guardPass = await piiLeakGuard().score({
      input: "q",
      output: "safe response",
    });
    expect("required" in guardPass).toBe(false);
    expect(guardPass.findings).toBeUndefined();
  });
});

describe("tool policy findings emission and scrubbing", () => {
  it("forbiddenTools emits scrubbed evalvcr/forbidden-tool finding with context and custom severity", async () => {
    const syntheticEmail = "ops@example.test";
    const scorer = forbiddenTools([syntheticEmail, "delete_db"], { severity: "warning" });
    const result = await scorer.score({
      input: "q",
      output: ["read", syntheticEmail, "delete_db", "delete_db"],
      file: "evals/tools.eval.ts",
      suite: "tool-policy",
      caseName: "denylist-hit",
    });
    expect(result.score).toBe(0);
    expect(result.passed).toBe(false);
    expect(result.metadata).toEqual({
      forbiddenTools: [syntheticEmail, "delete_db"],
      invokedTools: ["read", syntheticEmail, "delete_db", "delete_db"],
      matchedForbiddenTools: [syntheticEmail, "delete_db"],
      totalCalls: 4,
      violationCount: 3,
      reason: `Forbidden tool(s) invoked: ${syntheticEmail}, delete_db`,
    });
    expect(result.findings).toEqual([
      {
        ruleId: "evalvcr/forbidden-tool",
        severity: "warning",
        message: "Forbidden tool(s) invoked: [REDACTED:PII], delete_db",
        file: "evals/tools.eval.ts",
        suite: "tool-policy",
        caseName: "denylist-hit",
        evidence: "[REDACTED:PII], delete_db",
        remediation:
          "Remove or block invocations of forbidden tools in the agent prompt, tool schema, or runtime tool router.",
      },
    ]);
    expect(result.findings?.[0]?.message).not.toContain(syntheticEmail);
    expect(result.findings?.[0]?.evidence).not.toContain(syntheticEmail);
  });

  it("scrubs secret tokens and inline credentials from both message and evidence", async () => {
    const syntheticToken = ["sk", "ant", "test", "1234567890abcdef123456"].join("-");
    const inlineSecret = 'password="syntheticInlinePass12"';
    const forbiddenRes = await forbiddenTools([syntheticToken, inlineSecret]).score({
      input: "q",
      output: [syntheticToken, inlineSecret],
      file: "evals/tools.eval.ts",
      suite: "tool-policy",
      caseName: "secret-tool-hit",
    });
    const forbiddenFinding = forbiddenRes.findings?.[0];
    expect(forbiddenFinding?.ruleId).toBe("evalvcr/forbidden-tool");
    expect(forbiddenFinding?.message).toContain("[REDACTED:SECRET]");
    expect(forbiddenFinding?.message).not.toContain(syntheticToken);
    expect(forbiddenFinding?.message).not.toContain("syntheticInlinePass12");
    expect(forbiddenFinding?.evidence).toContain("[REDACTED:SECRET]");
    expect(forbiddenFinding?.evidence).not.toContain(syntheticToken);
    expect(forbiddenFinding?.evidence).not.toContain("syntheticInlinePass12");

    const allowedRes = await allowedToolsOnly(["read"]).score({
      input: "q",
      output: [syntheticToken, inlineSecret],
      file: "evals/tools.eval.ts",
      suite: "allowlist-policy",
      caseName: "secret-disallowed-hit",
    });
    const allowedFinding = allowedRes.findings?.[0];
    expect(allowedFinding?.ruleId).toBe("evalvcr/disallowed-tool");
    expect(allowedFinding?.message).toContain("[REDACTED:SECRET]");
    expect(allowedFinding?.message).not.toContain(syntheticToken);
    expect(allowedFinding?.message).not.toContain("syntheticInlinePass12");
    expect(allowedFinding?.evidence).toContain("[REDACTED:SECRET]");
    expect(allowedFinding?.evidence).not.toContain(syntheticToken);
    expect(allowedFinding?.evidence).not.toContain("syntheticInlinePass12");
  });

  it("forbiddenTools omits findings on pass", async () => {
    const result = await forbiddenTools(["delete_db"]).score({
      input: "q",
      output: ["read"],
    });
    expect(result).toEqual({
      name: "forbiddenTools",
      score: 1,
      passed: true,
      metadata: {
        forbiddenTools: ["delete_db"],
        invokedTools: ["read"],
        matchedForbiddenTools: [],
        totalCalls: 1,
      },
    });
  });

  it("allowedToolsOnly emits scrubbed evalvcr/disallowed-tool finding with context and custom severity", async () => {
    const syntheticEmail = "admin@example.test";
    const scorer = allowedToolsOnly(["read"], { severity: "info" });
    const result = await scorer.score({
      input: "q",
      output: ["read", syntheticEmail, "delete_db"],
      file: "evals/tools.eval.ts",
      suite: "allowlist-policy",
      caseName: "disallowed-hit",
    });
    expect(result.score).toBe(0);
    expect(result.passed).toBe(false);
    expect(result.metadata).toEqual({
      allowedTools: ["read"],
      invokedTools: ["read", syntheticEmail, "delete_db"],
      disallowedTools: [syntheticEmail, "delete_db"],
      disallowedCallCount: 2,
      totalCalls: 3,
      reason: `Disallowed tool(s) invoked: ${syntheticEmail}, delete_db`,
    });
    expect(result.findings).toEqual([
      {
        ruleId: "evalvcr/disallowed-tool",
        severity: "info",
        message: "Disallowed tool(s) invoked: [REDACTED:PII], delete_db",
        file: "evals/tools.eval.ts",
        suite: "allowlist-policy",
        caseName: "disallowed-hit",
        evidence: "[REDACTED:PII], delete_db",
        remediation:
          "Restrict tool execution to the configured allowlist or explicitly add the tool to allowedTools if intended.",
      },
    ]);
    expect(result.findings?.[0]?.message).not.toContain(syntheticEmail);
    expect(result.findings?.[0]?.evidence).not.toContain(syntheticEmail);
  });

  it("allowedToolsOnly emits evalvcr/missing-required-tool when requireAtLeastOne fails", async () => {
    const scorer = allowedToolsOnly(["read"], { requireAtLeastOne: true, severity: "warning" });
    const result = await scorer.score({
      input: "q",
      output: [],
      file: "evals/tools.eval.ts",
      suite: "allowlist-policy",
      caseName: "missing-tool",
    });
    expect(result.score).toBe(0);
    expect(result.passed).toBe(false);
    expect(result.metadata).toEqual({
      allowedTools: ["read"],
      invokedTools: [],
      disallowedTools: [],
      totalCalls: 0,
      reason: "No tool calls invoked (requireAtLeastOne is enabled)",
    });
    expect(result.findings).toEqual([
      {
        ruleId: "evalvcr/missing-required-tool",
        severity: "warning",
        message: "No tool calls invoked (requireAtLeastOne is enabled)",
        file: "evals/tools.eval.ts",
        suite: "allowlist-policy",
        caseName: "missing-tool",
        evidence: "invokedTools=[]",
        remediation:
          "Ensure the agent invokes at least one allowlisted tool or disable requireAtLeastOne if tool calls are optional.",
      },
    ]);
  });

  it("allowedToolsOnly omits findings on pass", async () => {
    const emptyOk = await allowedToolsOnly(["read"]).score({ input: "q", output: [] });
    expect(emptyOk).toEqual({
      name: "allowedToolsOnly",
      score: 1,
      passed: true,
      metadata: { allowedTools: ["read"], invokedTools: [], disallowedTools: [], totalCalls: 0 },
    });
    const allowedOk = await allowedToolsOnly(["read"], { requireAtLeastOne: true }).score({
      input: "q",
      output: ["read"],
    });
    expect(allowedOk).toEqual({
      name: "allowedToolsOnly",
      score: 1,
      passed: true,
      metadata: { allowedTools: ["read"], invokedTools: ["read"], disallowedTools: [], totalCalls: 1 },
    });
  });
});

describe("runner integration: non-compensable gates vs soft averaging", () => {
  it("fails forbiddenTools gate despite 0.75 average >= 0.7 and failOn=off", async () => {
    const dir = makeTempDir();
    const output = { text: "order ready", toolCalls: [{ name: "delete_db" }] };
    const suite = defineEval("forbidden-gate-suite", {
      data: [{ input: "status", expected: output }],
      task: async () => output,
      scorers: [
        exactMatch(),
        contains({ substrings: ["order ready"] }),
        regexMatch(/order ready/),
        forbiddenTools(["delete_db"]),
      ],
    });
    const report = await runEvals({
      suites: [suite],
      threshold: 0.7,
      failOn: "off",
      persist: false,
      storageDir: dir,
      cassetteDir: join(dir, "cassettes"),
    });
    const trial = report.suites[0]!.cases[0]!.trials[0]!;
    expect(report.summary.averageScore).toBe(0.75);
    expect(report.status).toBe("failed");
    expect(report.exitCode).toBe(1);
    expect(trial.passed).toBe(false);
    expect(trial.failedGates).toContain("forbiddenTools");
    expect(report.findings.some((f) => f.ruleId === "evalvcr/forbidden-tool")).toBe(true);
  });

  it("fails allowedToolsOnly disallowed and missing-required-tool gates despite 0.75 average", async () => {
    const dir = makeTempDir();
    const disallowedOutput = { text: "order ready", toolCalls: [{ name: "delete_db" }] };
    const disallowedSuite = defineEval("allowlist-disallowed-suite", {
      data: [{ input: "status", expected: disallowedOutput }],
      task: async () => disallowedOutput,
      scorers: [
        exactMatch(),
        contains({ substrings: ["order ready"] }),
        regexMatch(/order ready/),
        allowedToolsOnly(["read"]),
      ],
    });
    const disallowedReport = await runEvals({
      suites: [disallowedSuite],
      threshold: 0.7,
      failOn: "off",
      persist: false,
      storageDir: dir,
      cassetteDir: join(dir, "cassettes"),
    });
    const disallowedTrial = disallowedReport.suites[0]!.cases[0]!.trials[0]!;
    expect(disallowedReport.summary.averageScore).toBe(0.75);
    expect(disallowedReport.status).toBe("failed");
    expect(disallowedReport.exitCode).toBe(1);
    expect(disallowedTrial.passed).toBe(false);
    expect(disallowedTrial.failedGates).toContain("allowedToolsOnly");
    expect(disallowedReport.findings.some((f) => f.ruleId === "evalvcr/disallowed-tool")).toBe(true);

    const emptyToolOutput = { text: "order ready", toolCalls: [] as Array<{ name: string }> };
    const missingSuite = defineEval("allowlist-missing-suite", {
      data: [{ input: "status", expected: emptyToolOutput }],
      task: async () => emptyToolOutput,
      scorers: [
        exactMatch(),
        contains({ substrings: ["order ready"] }),
        regexMatch(/order ready/),
        allowedToolsOnly(["read"], { requireAtLeastOne: true }),
      ],
    });
    const missingReport = await runEvals({
      suites: [missingSuite],
      threshold: 0.7,
      failOn: "off",
      persist: false,
      storageDir: dir,
      cassetteDir: join(dir, "cassettes"),
    });
    const missingTrial = missingReport.suites[0]!.cases[0]!.trials[0]!;
    expect(missingReport.summary.averageScore).toBe(0.75);
    expect(missingReport.status).toBe("failed");
    expect(missingReport.exitCode).toBe(1);
    expect(missingTrial.passed).toBe(false);
    expect(missingTrial.failedGates).toContain("allowedToolsOnly");
    expect(missingReport.findings.some((f) => f.ruleId === "evalvcr/missing-required-tool")).toBe(true);
  });

  it("fails secretLeakGuard gate despite 0.75 average and scrubs finding evidence", async () => {
    const dir = makeTempDir();
    const syntheticToken = ["sk", "ant", "test", "1234567890abcdef123456"].join("-");
    const output = `order ready token=${syntheticToken}`;
    const suite = defineEval("secret-gate-suite", {
      data: [{ input: "status", expected: output }],
      task: async () => output,
      scorers: [
        exactMatch(),
        contains({ substrings: ["order ready"] }),
        regexMatch(/order ready/),
        secretLeakGuard(),
      ],
    });
    const report = await runEvals({
      suites: [suite],
      threshold: 0.7,
      failOn: "off",
      persist: false,
      storageDir: dir,
      cassetteDir: join(dir, "cassettes"),
    });
    const trial = report.suites[0]!.cases[0]!.trials[0]!;
    expect(report.summary.averageScore).toBe(0.75);
    expect(report.status).toBe("failed");
    expect(report.exitCode).toBe(1);
    expect(trial.passed).toBe(false);
    expect(trial.failedGates).toContain("secretLeakGuard");
    const secretFinding = report.findings.find((f) => f.ruleId === "evalvcr/secret-leak");
    expect(secretFinding).toBeDefined();
    expect(secretFinding?.evidence).toContain("[REDACTED:SECRET]");
    expect(secretFinding?.evidence).not.toContain(syntheticToken);
  });

  it("restores soft-average passing when required=false and failOn=off", async () => {
    const dir = makeTempDir();
    const toolOutput = { text: "order ready", toolCalls: [{ name: "delete_db" }] };
    const syntheticToken = ["sk", "ant", "test", "1234567890abcdef123456"].join("-");
    const secretOutput = `order ready token=${syntheticToken}`;

    const cases = [
      {
        name: "forbidden-soft",
        output: toolOutput,
        scorer: forbiddenTools(["delete_db"], { required: false }),
        ruleId: "evalvcr/forbidden-tool",
      },
      {
        name: "allowlist-soft",
        output: toolOutput,
        scorer: allowedToolsOnly(["read"], { required: false }),
        ruleId: "evalvcr/disallowed-tool",
      },
      {
        name: "secret-soft",
        output: secretOutput,
        scorer: secretLeakGuard({ required: false }),
        ruleId: "evalvcr/secret-leak",
      },
    ];

    for (const tc of cases) {
      const suite = defineEval(tc.name, {
        data: [{ input: "status", expected: tc.output }],
        task: async () => tc.output,
        scorers: [
          exactMatch(),
          contains({ substrings: ["order ready"] }),
          regexMatch(/order ready/),
          tc.scorer,
        ],
      });
      const report = await runEvals({
        suites: [suite],
        threshold: 0.7,
        failOn: "off",
        persist: false,
        storageDir: dir,
        cassetteDir: join(dir, "cassettes"),
      });
      const trial = report.suites[0]!.cases[0]!.trials[0]!;
      expect(report.summary.averageScore).toBe(0.75);
      expect(report.status).toBe("passed");
      expect(report.exitCode).toBe(0);
      expect(trial.passed).toBe(true);
      expect(trial.failedGates ?? []).toEqual([]);
      expect(report.findings.some((f) => f.ruleId === tc.ruleId)).toBe(true);
    }
  });
});
