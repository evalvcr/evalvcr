// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// action/test/action.test.mjs
// language: JavaScript (ESM) | runtime: Node >= 20 | unit & subprocess tests for GitHub Action helpers

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  ACTION_EVALVCR_VERSION,
  PR_COMMENT_MARKER,
  STEP_SUMMARY_MAX_BYTES,
  appendGitHubOutputs,
  computeOutputs,
  formatInlineCode,
  normalizeThreshold,
  parseReport,
  renderMarkdownSummary,
  reportToSarif,
  shouldFail,
  effectiveStatus,
  normalizeFailOn,
  normalizeSarifUri,
  truncateMarkdown,
  truncateMarkdownByBytes,
  upsertStickyPrComment,
} from "../lib.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ACTION_DIR = resolve(__dirname, "..");

function makeSampleReport(overrides = {}) {
  return {
    schemaVersion: "evalvcr.report.v1",
    runId: "run_123",
    createdAt: "2026-12-06T00:00:00.000Z",
    durationMs: 42,
    mode: "replay",
    runtime: {
      language: "typescript",
      version: "0.1.0",
    },
    threshold: 0.7,
    status: "passed",
    exitCode: 0,
    summary: {
      suitesTotal: 1,
      suitesPassed: 1,
      casesTotal: 2,
      casesPassed: 2,
      casesFailed: 0,
      trialsTotal: 2,
      averageScore: 0.925,
      passRate: 1,
      totalDurationMs: 42,
      totalTokens: 120,
      totalCostUsd: 0.0012,
      findingsCount: 0,
      findingsBySeverity: {
        error: 0,
        warning: 0,
        info: 0,
      },
    },
    suites: [
      {
        id: "suite_1",
        name: "mcp-weather-eval",
        file: "evals/weather.eval.ts",
        threshold: 0.7,
        averageScore: 0.925,
        passed: true,
        durationMs: 42,
        cases: [],
      },
    ],
    findings: [],
    ...overrides,
  };
}

test("parseReport validates evalvcr.report.v1 and rejects invalid schema", () => {
  const valid = makeSampleReport();
  const parsed = parseReport(JSON.stringify(valid));
  assert.equal(parsed.runId, "run_123");

  assert.throws(
    () => parseReport(JSON.stringify({ schemaVersion: "wrong" })),
    /Unsupported report schemaVersion/
  );
  assert.throws(() => parseReport("not-json"), /Invalid evalvcr report JSON/);
});

test("reportToSarif emits valid SARIF 2.1.0 with severity mapping", () => {
  const report = makeSampleReport({
    status: "failed",
    exitCode: 1,
    summary: {
      ...makeSampleReport().summary,
      findingsCount: 2,
      findingsBySeverity: { error: 1, warning: 1, info: 0 },
    },
    findings: [
      {
        ruleId: "evalvcr/pii-leak",
        severity: "error",
        message: "PII detected in output",
        file: "evals/weather.eval.ts",
        remediation: "Scrub PII before returning response.",
      },
      {
        ruleId: "evalvcr/prompt-injection",
        severity: "warning",
        message: "Prompt injection phrase observed",
        remediation: "Sanitize untrusted tool output.",
      },
    ],
  });

  const sarif = reportToSarif(report);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs.length, 1);
  assert.equal(sarif.runs[0].tool.driver.name, "evalvcr");
  assert.equal(sarif.runs[0].results.length, 2);
  assert.equal(sarif.runs[0].results[0].level, "error");
  assert.equal(
    sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri,
    "evals/weather.eval.ts"
  );
  assert.equal(sarif.runs[0].results[1].level, "warning");
  assert.equal(
    sarif.runs[0].results[1].locations[0].physicalLocation.artifactLocation.uri,
    "evalvcr.report.json"
  );
});

test("computeOutputs and renderMarkdownSummary produce expected metadata", () => {
  const report = makeSampleReport();
  const outputs = computeOutputs(report, "/tmp/evalvcr.sarif");
  assert.deepEqual(outputs, {
    passed: "true",
    status: "passed",
    score: "0.925",
    "findings-count": "0",
    "sarif-file": "/tmp/evalvcr.sarif",
    "report-file": "",
  });

  const md = renderMarkdownSummary(report);
  assert.ok(md.includes(PR_COMMENT_MARKER));
  assert.ok(md.includes("mcp-weather-eval"));
  assert.ok(md.includes("92.5%"));
});

test("shouldFail enforces fail-on=off|error|warning accurately", () => {
  const cleanPass = makeSampleReport();
  assert.equal(shouldFail(cleanPass, "off").fail, false);
  assert.equal(shouldFail(cleanPass, "error").fail, false);
  assert.equal(shouldFail(cleanPass, "warning").fail, false);

  const failedRun = makeSampleReport({ status: "failed", exitCode: 1 });
  assert.equal(shouldFail(failedRun, "off").fail, false);
  assert.equal(shouldFail(failedRun, "error").fail, true);
  assert.equal(shouldFail(failedRun, "warning").fail, true);

  const warningFinding = makeSampleReport({
    findings: [
      {
        ruleId: "evalvcr/prompt-injection",
        severity: "warning",
        message: "Suspicious instruction",
        remediation: "Validate tool output.",
      },
    ],
  });
  assert.equal(shouldFail(warningFinding, "error").fail, false);
  assert.equal(shouldFail(warningFinding, "warning").fail, true);

  assert.throws(() => shouldFail(cleanPass, "bogus"), /Invalid fail-on value/);
});

test("upsertStickyPrComment creates when absent and patches when marker exists", async () => {
  const calls = [];
  const createFetch = async (url, init = {}) => {
    calls.push({ url, method: init.method || "GET", body: init.body });
    if (!init.method || init.method === "GET") {
      return { ok: true, json: async () => [] };
    }
    return { ok: true, json: async () => ({ id: 99 }) };
  };

  const created = await upsertStickyPrComment({
    repository: "evalvcr/evalvcr",
    prNumber: 12,
    token: "tok",
    body: `${PR_COMMENT_MARKER}\nHello`,
    fetchImpl: createFetch,
  });
  assert.equal(created.action, "created");
  assert.equal(calls[1].method, "POST");

  calls.length = 0;
  const updateFetch = async (url, init = {}) => {
    calls.push({ url, method: init.method || "GET", body: init.body });
    if (!init.method || init.method === "GET") {
      return {
        ok: true,
        json: async () => [{ id: 55, user: { type: "Bot" }, body: `old\n${PR_COMMENT_MARKER}` }],
      };
    }
    return { ok: true, json: async () => ({ id: 55 }) };
  };

  const updated = await upsertStickyPrComment({
    repository: "evalvcr/evalvcr",
    prNumber: 12,
    token: "tok",
    body: `${PR_COMMENT_MARKER}\nUpdated`,
    fetchImpl: updateFetch,
  });
  assert.equal(updated.action, "updated");
  assert.equal(updated.commentId, 55);
  assert.equal(calls[1].method, "PATCH");
  assert.ok(calls[1].url.endsWith("/issues/comments/55"));
});

test("Action entry scripts execute cleanly via Node subprocesses", () => {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-action-"));
  try {
    const reportPath = join(dir, "report.json");
    const outPath = join(dir, "github_output.txt");
    const summaryPath = join(dir, "step_summary.md");
    const sarifPath = join(dir, "evalvcr.sarif");

    writeFileSync(
      reportPath,
      JSON.stringify(
        makeSampleReport({
          status: "failed",
          exitCode: 1,
          summary: {
            ...makeSampleReport().summary,
            findingsCount: 1,
            findingsBySeverity: { error: 1, warning: 0, info: 0 },
          },
          findings: [
            {
              ruleId: "evalvcr/secret-leak",
              severity: "error",
              message: "Secret detected",
              remediation: "Scrub cassette.",
            },
          ],
        })
      )
    );

    const setRes = spawnSync(
      process.execPath,
      [join(ACTION_DIR, "set-outputs.mjs")],
      {
        env: {
          ...process.env,
          REPORT_JSON: reportPath,
          SARIF_FILE: sarifPath,
          GITHUB_OUTPUT: outPath,
        },
        encoding: "utf8",
      }
    );
    assert.equal(setRes.status, 0, setRes.stderr);

    const outputsText = readFileSync(outPath, "utf8");
    assert.ok(outputsText.includes("passed=false"));
    assert.ok(outputsText.includes("score=0.925"));
    assert.ok(outputsText.includes("findings-count=1"));

    const sarifJson = JSON.parse(readFileSync(sarifPath, "utf8"));
    assert.equal(sarifJson.version, "2.1.0");
    assert.equal(sarifJson.runs[0].results.length, 1);

    const sumRes = spawnSync(
      process.execPath,
      [join(ACTION_DIR, "write-summary.mjs")],
      {
        env: {
          ...process.env,
          REPORT_JSON: reportPath,
          GITHUB_STEP_SUMMARY: summaryPath,
        },
        encoding: "utf8",
      }
    );
    assert.equal(sumRes.status, 0, sumRes.stderr);
    const summaryText = readFileSync(summaryPath, "utf8");
    assert.ok(summaryText.includes("evalvcr Evaluation Report"));

    const offRes = spawnSync(
      process.execPath,
      [join(ACTION_DIR, "enforce-threshold.mjs")],
      {
        env: { ...process.env, REPORT_JSON: reportPath, FAIL_ON: "off" },
        encoding: "utf8",
      }
    );
    assert.equal(offRes.status, 0);

    const errRes = spawnSync(
      process.execPath,
      [join(ACTION_DIR, "enforce-threshold.mjs")],
      {
        env: { ...process.env, REPORT_JSON: reportPath, FAIL_ON: "error" },
        encoding: "utf8",
      }
    );
    assert.equal(errRes.status, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("reportToSarif uses ACTION_EVALVCR_VERSION, normalizes paths, and includes evidence", () => {
  const report = makeSampleReport({
    runtime: { language: "typescript", version: "v22.12.0" },
    findings: [
      {
        ruleId: "evalvcr/secret-leak",
        severity: "error",
        message: "Leaked credential",
        file: join(process.cwd(), "evals", "agent.eval.ts"),
        suite: "support",
        caseName: "refund",
        evidence: "token=[REDACTED]",
        remediation: "Scrub headers.",
      },
    ],
  });
  const sarif = reportToSarif(report);
  assert.equal(sarif.runs[0].tool.driver.version, ACTION_EVALVCR_VERSION);
  assert.equal(
    sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri,
    "evals/agent.eval.ts"
  );
  assert.ok(sarif.runs[0].results[0].message.text.includes("Evidence: token=[REDACTED]"));
  assert.equal(sarif.runs[0].results[0].properties.suite, "support");
  assert.equal(sarif.runs[0].results[0].properties.caseName, "refund");
});

test("upsertStickyPrComment follows Link next pagination and respects custom apiUrl", async () => {
  const requests = [];
  const fetchImpl = async (url, init = {}) => {
    requests.push({ url, method: init.method || "GET" });
    if (!init.method || init.method === "GET") {
      if (url.endsWith("page=2")) {
        return {
          ok: true,
          headers: new Headers(),
          json: async () => [{ id: 777, user: { type: "Bot" }, body: `prev\n${PR_COMMENT_MARKER}` }],
        };
      }
      return {
        ok: true,
        headers: new Headers({
          link: '<https://ghe.example.com/api/v3/repos/org/repo/issues/9/comments?per_page=100&page=2>; rel="next"',
        }),
        json: async () => [{ id: 1, body: "unrelated comment" }],
      };
    }
    return { ok: true, headers: new Headers(), json: async () => ({ id: 777 }) };
  };

  const res = await upsertStickyPrComment({
    repository: "org/repo",
    prNumber: 9,
    token: "tok",
    body: `${PR_COMMENT_MARKER}\nPage 2 hit`,
    apiUrl: "https://ghe.example.com/api/v3",
    fetchImpl,
  });
  assert.equal(res.action, "updated");
  assert.equal(res.commentId, 777);
  assert.equal(requests.length, 3);
  assert.equal(
    requests[2].url,
    "https://ghe.example.com/api/v3/repos/org/repo/issues/comments/777"
  );
});

test("pr-comment.mjs posts sticky comment against GITHUB_API_URL in subprocess", async () => {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-pr-comment-"));
  const seen = [];
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk;
    });
    req.on("end", () => {
      seen.push({ method: req.method, url: req.url, body });
      res.setHeader("content-type", "application/json");
      if (req.method === "GET") {
        res.end(JSON.stringify([]));
        return;
      }
      res.end(JSON.stringify({ id: 321 }));
    });
  });

  await new Promise((resolveListen) => server.listen(0, "127.0.0.1", resolveListen));
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;

  try {
    const reportPath = join(dir, "report.json");
    const eventPath = join(dir, "event.json");
    writeFileSync(reportPath, JSON.stringify(makeSampleReport()), "utf8");
    writeFileSync(eventPath, JSON.stringify({ pull_request: { number: 42 } }), "utf8");

    const proc = await new Promise((resolveProc, rejectProc) => {
      const child = spawn(process.execPath, [join(ACTION_DIR, "pr-comment.mjs")], {
        env: {
          ...process.env,
          GITHUB_WORKSPACE: dir,
          INPUT_BASELINE_REPORT: reportPath,
          INPUT_MAX_LATENCY_INCREASE_PCT: "0",
          REPORT_JSON: reportPath,
          GITHUB_EVENT_NAME: "pull_request",
          GITHUB_EVENT_PATH: eventPath,
          GITHUB_REPOSITORY: "evalvcr/evalvcr",
          GITHUB_TOKEN: "test-token",
          GITHUB_API_URL: `http://127.0.0.1:${port}`,
        },
        stdio: ["ignore", "pipe", "pipe"],
      });
      let stdout = "";
      let stderr = "";
      child.stdout.on("data", (d) => {
        stdout += String(d);
      });
      child.stderr.on("data", (d) => {
        stderr += String(d);
      });
      child.on("error", rejectProc);
      child.on("close", (status) => resolveProc({ status, stdout, stderr }));
    });
    assert.equal(proc.status, 0, proc.stderr);
    assert.ok(
      proc.stdout.includes("evalvcr action PR comment: created"),
      `Unexpected stdout: ${proc.stdout}`
    );
    assert.equal(seen.length, 2);
    assert.equal(seen[0].method, "GET");
    assert.equal(seen[1].method, "POST");
    const comment = JSON.parse(seen[1].body).body;
    assert.ok(comment.includes(PR_COMMENT_MARKER));
    assert.match(comment, /Baseline vs Current Delta/);
    assert.match(comment, /Latency increase.*PASS/);
    assert.ok(seen[1].url.endsWith("/repos/evalvcr/evalvcr/issues/42/comments"));
  } finally {
    await new Promise((resolveClose) => server.close(resolveClose));
    rmSync(dir, { recursive: true, force: true });
  }
});

test("upsertStickyPrComment skips a non-bot comment that contains the marker", async () => {
  const calls = [];
  const fetchImpl = async (url, init = {}) => {
    calls.push({ url, method: init.method || "GET" });
    if (!init.method || init.method === "GET") {
      return {
        ok: true,
        json: async () => [
          { id: 8, user: { type: "User" }, body: `human note\n${PR_COMMENT_MARKER}` },
        ],
      };
    }
    return { ok: true, json: async () => ({ id: 90 }) };
  };
  const res = await upsertStickyPrComment({
    repository: "evalvcr/evalvcr",
    prNumber: 3,
    token: "tok",
    body: `${PR_COMMENT_MARKER}\nnew`,
    fetchImpl,
  });
  assert.equal(res.action, "created");
  assert.equal(calls[1].method, "POST");
});

test("computeOutputs and markdown agree when fail-on turns a passed report into failed", () => {
  const report = makeSampleReport({
    findings: [
      {
        ruleId: "evalvcr/pii-leak",
        severity: "error",
        message: "PII <script>alert(1)</script>",
        remediation: "scrub > now",
      },
    ],
  });
  const outputs = computeOutputs(report, "/tmp/evalvcr.sarif", {
    failOn: "error",
    reportFile: "/tmp/report.json",
  });
  assert.equal(outputs.passed, "false");
  assert.equal(outputs.status, "failed");
  assert.equal(outputs["report-file"], "/tmp/report.json");
  const md = renderMarkdownSummary(report, { includeMarker: false, failOn: "error" });
  assert.ok(md.includes("FAIL"));
  assert.ok(md.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));
  assert.ok(md.includes("scrub &gt; now"));
  assert.ok(!md.includes("<script>"));
});

test("reportToSarif emits stable rule text, region, fingerprint, and security severity", () => {
  const report = makeSampleReport({
    findings: [
      {
        ruleId: "evalvcr/pii-leak",
        severity: "error",
        message: "PII detected in output",
        file: "evals/weather.eval.ts",
        remediation: "Scrub PII.",
      },
      {
        ruleId: "evalvcr/prompt-injection",
        severity: "warning",
        message: "Prompt injection phrase observed",
        remediation: "Sanitize.",
      },
    ],
  });
  const sarif = reportToSarif(report);
  const rules = sarif.runs[0].tool.driver.rules;
  assert.equal(rules[0].shortDescription.text, "evalvcr: pii-leak");
  assert.ok(rules[0].properties.tags.includes("security"));
  assert.equal(rules[0].properties["security-severity"], "8.0");
  assert.equal(rules[1].properties["security-severity"], "5.0");
  assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.region.startLine, 1);
  assert.match(sarif.runs[0].results[0].partialFingerprints.primaryLocationLineHash, /^[0-9a-f]{32}$/);
});

test("reportToSarif keeps the max severity per ruleId and blocks foreign absolute URIs", () => {
  const report = makeSampleReport({
    findings: [
      {
        ruleId: "evalvcr/pii-leak",
        severity: "warning",
        message: "soft",
        file: "C:\\\\secret\\\\report.json",
        remediation: "later",
      },
      {
        ruleId: "evalvcr/pii-leak",
        severity: "error",
        message: "hard",
        file: "https://evil.example/report.json",
        remediation: "scrub",
      },
    ],
  });
  const sarif = reportToSarif(report);
  const rules = sarif.runs[0].tool.driver.rules;
  assert.equal(rules.length, 1);
  assert.equal(rules[0].defaultConfiguration.level, "error");
  assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, "evalvcr.report.json");
  assert.equal(sarif.runs[0].results[1].locations[0].physicalLocation.artifactLocation.uri, "evalvcr.report.json");
});

test("effectiveStatus normalizes fail-on before the early return and markdown shows n/a", () => {
  const report = makeSampleReport({ status: "error", mode: undefined, threshold: undefined });
  assert.equal(normalizeFailOn("ERROR"), "error");
  assert.throws(() => effectiveStatus(report, "BOGUS"), /Invalid fail-on value/);
  assert.throws(() => effectiveStatus(makeSampleReport(), "BOGUS"), /Invalid fail-on value/);
  const md = renderMarkdownSummary(report, { includeMarker: false });
  assert.ok(md.includes("`n/a`"));
});

test("entry scripts exit 2 without a stack trace when the report is missing or invalid", () => {
  for (const script of ["set-outputs.mjs", "write-summary.mjs", "enforce-threshold.mjs"]) {
    const missing = spawnSync(process.execPath, [join(ACTION_DIR, script)], {
      env: { ...process.env, REPORT_JSON: join(tmpdir(), "missing-evalvcr-report.json") },
      encoding: "utf8",
    });
    assert.equal(missing.status, 2, script);
    assert.match(missing.stderr, /^evalvcr action: /);
    assert.equal(missing.stderr.includes("    at "), false);
  }
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-bad-json-"));
  try {
    const reportPath = join(dir, "bad.json");
    writeFileSync(reportPath, "{", "utf8");
    const bad = spawnSync(process.execPath, [join(ACTION_DIR, "set-outputs.mjs")], {
      env: { ...process.env, REPORT_JSON: reportPath },
      encoding: "utf8",
    });
    assert.equal(bad.status, 2);
    assert.match(bad.stderr, /^evalvcr action: /);
    assert.equal(bad.stderr.includes("    at "), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("upsertStickyPrComment caps the body under 65000 characters", async () => {
  let posted = "";
  const fetchImpl = async (_url, init = {}) => {
    if (!init.method || init.method === "GET") {
      return { ok: true, json: async () => [] };
    }
    posted = JSON.parse(String(init.body)).body;
    return { ok: true, json: async () => ({ id: 1 }) };
  };
  await upsertStickyPrComment({
    repository: "evalvcr/evalvcr",
    prNumber: 1,
    token: "tok",
    body: "x".repeat(70000),
    fetchImpl,
  });
  assert.ok(posted.length < 65000);
  assert.ok(posted.endsWith("_Comment truncated to fit GitHub's size limit._"));
});

test("normalizeSarifUri rejects traversal and Linux-shaped Windows drive leftovers", () => {
  assert.equal(normalizeSarifUri("foo/.."), "evalvcr.report.json");
  assert.equal(normalizeSarifUri("foo/../x"), "evalvcr.report.json");
  assert.equal(normalizeSarifUri(".."), "evalvcr.report.json");
  assert.equal(normalizeSarifUri("bar/baz/.."), "evalvcr.report.json");
  assert.equal(normalizeSarifUri("./evals/agent.eval.ts"), "evals/agent.eval.ts");
  // On Windows path.isAbsolute("C:/secret/report.json") is true, so the early
  // Linux-runner branch cannot be forced here. Exercise the post-relative
  // drive-letter guard with a non-absolute string that still looks like a drive.
  const driveLike = "C:/secret/report.json";
  const uri = normalizeSarifUri(driveLike);
  if (process.platform === "win32") {
    assert.equal(uri, "evalvcr.report.json");
  } else {
    assert.equal(uri, "evalvcr.report.json");
  }
});

test("renderMarkdownSummary derives severity counts when findingsBySeverity is absent", () => {
  const report = makeSampleReport({
    summary: {
      ...makeSampleReport().summary,
      findingsBySeverity: undefined,
      findingsCount: 3,
    },
    findings: [
      { ruleId: "evalvcr/secret-leak", severity: "error", message: "e", remediation: "scrub" },
      { ruleId: "evalvcr/prompt-injection", severity: "warning", message: "w", remediation: "sanitize" },
      { ruleId: "evalvcr/note", severity: "info", message: "i", remediation: "review" },
    ],
  });
  const md = renderMarkdownSummary(report, { includeMarker: false });
  assert.ok(md.includes("| Findings (E / W / I) | 1 / 1 / 1 |"));

  const withSummary = makeSampleReport({
    summary: {
      ...makeSampleReport().summary,
      findingsBySeverity: { error: 0, warning: 2, info: 0 },
    },
    findings: [
      { ruleId: "evalvcr/secret-leak", severity: "error", message: "e", remediation: "scrub" },
    ],
  });
  const stable = renderMarkdownSummary(withSummary, { includeMarker: false });
  assert.ok(stable.includes("| Findings (E / W / I) | 0 / 2 / 0 |"));
});

test("normalizeSarifUri rejects unsafe or ambiguous paths and normalizes safe paths", () => {
  const fallback = "evalvcr.report.json";
  for (const input of [
    "C:foo", "D:relative", "C:/foreign/file.json", "C:\\\\foreign\\\\file.json",
    "\\\\\\\\server\\\\share\\\\file.json", "//server/share/file.json", "../outside.json",
    "https://example.com/x", "file:///tmp/x", "javascript:alert(1)",
    "././file:/etc/passwd", "./C:relative",
    "a/../b", "a\0b", "a\rb", "a\nb", "\\\\rooted\\\\x",
    resolve(process.cwd(), "..", "outside.json"),
  ]) assert.equal(normalizeSarifUri(input), fallback, JSON.stringify(input));
  for (const [input, expected] of [
    [".evalvcr/report.json", ".evalvcr/report.json"],
    ["./evals/./report.json", "evals/report.json"],
    ["a..b/report.json", "a..b/report.json"],
    ["evals//report.json", "evals/report.json"],
    [resolve(process.cwd(), "evals", "report.json"), "evals/report.json"],
  ]) assert.equal(normalizeSarifUri(input), expected, JSON.stringify(input));
});

function findBashWithNode() {
  const candidates = [];
  if (process.platform === "win32") {
    const git = spawnSync("where", ["git"], { encoding: "utf8" });
    const gitPath = (git.stdout || "").split(/\r?\n/)[0]?.trim();
    if (gitPath) candidates.push(resolve(dirname(gitPath), "..", "bin", "bash.exe"));
    candidates.push("C:/Program Files/Git/bin/bash.exe");
  }
  candidates.push("bash");
  for (const bin of candidates) {
    if (bin !== "bash" && !existsSync(bin)) continue;
    if (spawnSync(bin, ["-c", "command -v node"], { encoding: "utf8" }).status === 0) return bin;
  }
  return null;
}

test("cassette verification gates evaluation and skips existing reports", (t) => {
  const action = readFileSync(join(ACTION_DIR, "../action.yml"), "utf8").replace(/\r\n/g, "\n");
  assert.match(action, /verify-cassettes:\n(?:    .*\n)*?    default: "false"/);
  assert.ok(action.includes("INPUT_VERIFY_CASSETTES: ${{ inputs.verify-cassettes }}"));
  const bashBin = findBashWithNode();
  if (!bashBin) {
    t.skip("No Node-capable bash binary available on this host");
    return;
  }
  const script = action.split("      run: |\n")[1].split("\n    - name:")[0];
  const cwd = mkdtempSync(join(tmpdir(), "evalvcr-action-"));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const dist = join(cwd, "node_modules/evalvcr/dist");
  mkdirSync(dist, { recursive: true });
  writeFileSync(join(dist, "cli.js"), `
    const fs = require("node:fs");
    const [command, ...args] = process.argv.slice(2);
    fs.appendFileSync("calls", command + "\\n");
    if (command === "verify") {
      require("node:assert/strict").deepEqual(args, ["--", "my cassettes"]);
      process.exit(Number(process.env.VERIFY_EXIT));
    }
    fs.writeFileSync(process.env.REPORT_JSON, "{}");
  `);
  function check(enabled, exit, report, expected) {
    writeFileSync(join(cwd, "calls"), "");
    const env = { ...process.env };
    for (const k of Object.keys(env)) {
      if (k.startsWith("INPUT_")) delete env[k];
    }
    const result = spawnSync(bashBin, ["-c", script], {
      cwd, encoding: "utf8",
      env: {
        ...env, INPUT_VERIFY_CASSETTES: enabled,
        VERIFY_EXIT: String(exit), INPUT_REPORT_FILE: report,
        INPUT_CASSETTE_DIR: "my cassettes", INPUT_PATHS: "evals",
        INPUT_THRESHOLD: "", INPUT_MODE: "strict", STORAGE_DIR: "storage",
        REPORT_JSON: "output.json", GITHUB_OUTPUT: "outputs",
      },
    });
    assert.equal(result.status, exit, result.stderr);
    assert.equal(readFileSync(join(cwd, "calls"), "utf8").trim(), expected);
  }
  check("false", 0, "", "run");
  check("true", 0, "", "verify\nrun");
  check("true", 1, "", "verify");
  check("true", 2, "", "verify");
  writeFileSync(join(cwd, "existing.json"), "{}");
  check("true", 0, "existing.json", "");
});

test("upsertStickyPrComment blocks cross-origin, scheme-downgrade, userinfo, and non-/repos/ Link pagination", async () => {
  const maliciousLinks = [
    '<https://evil.attacker.test/repos/org/repo/issues/1/comments?page=2>; rel="next"',
    '<https://api.github.com/user?page=2>; rel="next"',
    '<http://api.github.com/repos/org/repo/issues/1/comments?page=2>; rel="next"',
    '<https://user:pass@api.github.com/repos/org/repo/issues/1/comments?page=2>; rel="next"',
    '</repos/org/repo/issues/1/comments?page=2>; rel="next"',
    '<//evil.attacker.test/repos/org/repo/issues/1/comments?page=2>; rel="next"',
  ];

  for (const link of maliciousLinks) {
    const requestedUrls = [];
    let leakedAuth = false;
    const res = await upsertStickyPrComment({
      repository: "org/repo",
      prNumber: 1,
      token: "ghs_super_secret_token",
      body: `${PR_COMMENT_MARKER}\nSafe body`,
      apiUrl: "https://api.github.com",
      fetchImpl: async (url, init = {}) => {
        requestedUrls.push({ url, method: init.method || "GET" });
        if (!url.startsWith("https://api.github.com/repos/")) {
          if (init?.headers?.Authorization?.includes("ghs_super_secret_token")) {
            leakedAuth = true;
          }
        }
        if (!init.method || init.method === "GET") {
          return {
            ok: true,
            headers: new Headers({ link }),
            json: async () => [],
          };
        }
        return { ok: true, headers: new Headers(), json: async () => ({ id: 42 }) };
      },
    });
    assert.equal(res.action, "created", link);
    assert.equal(leakedAuth, false, `Token leaked for link: ${link}`);
    assert.equal(requestedUrls.length, 2, `Should stop paginating on unsafe link: ${link}`);
    assert.equal(requestedUrls[0].method, "GET");
    assert.equal(requestedUrls[1].method, "POST");
  }

  // Localhost HTTP apiUrl allows same-origin /repos/ pagination and rejects other origins/ports
  const localRequests = [];
  const localRes = await upsertStickyPrComment({
    repository: "org/repo",
    prNumber: 7,
    token: "local-tok",
    body: `${PR_COMMENT_MARKER}\nLocal`,
    apiUrl: "http://127.0.0.1:4555",
    fetchImpl: async (url, init = {}) => {
      localRequests.push({ url, method: init.method || "GET" });
      if (!init.method || init.method === "GET") {
        if (url.includes("page=2")) {
          return {
            ok: true,
            headers: new Headers({
              link: '<http://127.0.0.1:9999/repos/org/repo/issues/7/comments?page=3>; rel="next"',
            }),
            json: async () => [],
          };
        }
        return {
          ok: true,
          headers: new Headers({
            link: '<http://127.0.0.1:4555/repos/org/repo/issues/7/comments?per_page=100&page=2>; rel="next"',
          }),
          json: async () => [],
        };
      }
      return { ok: true, headers: new Headers(), json: async () => ({ id: 88 }) };
    },
  });
  assert.equal(localRes.action, "created");
  assert.equal(localRequests.length, 3);
  assert.equal(
    localRequests[1].url,
    "http://127.0.0.1:4555/repos/org/repo/issues/7/comments?per_page=100&page=2"
  );
  assert.equal(localRequests[2].method, "POST");
});

test("threshold input is validated strictly and enforced consistently with report-file", () => {
  assert.equal(normalizeThreshold(undefined), undefined);
  assert.equal(normalizeThreshold(""), undefined);
  assert.equal(normalizeThreshold("  "), undefined);
  assert.equal(normalizeThreshold("0"), 0);
  assert.equal(normalizeThreshold("1"), 1);
  assert.equal(normalizeThreshold("0.85"), 0.85);
  for (const bad of ["NaN", "-0.01", "1.01", "Infinity", "abc", "0x1", NaN, -1, 2]) {
    assert.throws(() => normalizeThreshold(bad), /Invalid threshold value/, String(bad));
  }

  const actionYml = readFileSync(join(ACTION_DIR, "../action.yml"), "utf8");
  const thresholdMatches = actionYml.match(/INPUT_THRESHOLD:\s*\$\{\{\s*inputs\.threshold\s*\}\}/g) || [];
  assert.ok(thresholdMatches.length >= 5, "action.yml must pass INPUT_THRESHOLD to all steps");

  const dir = mkdtempSync(join(tmpdir(), "evalvcr-threshold-"));
  try {
    const reportPath = join(dir, "report.json");
    const outPath = join(dir, "github_output.txt");
    const summaryPath = join(dir, "summary.md");
    const sarifPath = join(dir, "out.sarif");
    writeFileSync(
      reportPath,
      JSON.stringify(
        makeSampleReport({
          threshold: 0.7,
          status: "passed",
          summary: { ...makeSampleReport().summary, averageScore: 0.85 },
        })
      ),
      "utf8"
    );

    const setRes = spawnSync(process.execPath, [join(ACTION_DIR, "set-outputs.mjs")], {
      env: {
        ...process.env,
        REPORT_JSON: reportPath,
        SARIF_FILE: sarifPath,
        GITHUB_OUTPUT: outPath,
        FAIL_ON: "error",
        INPUT_THRESHOLD: "0.95",
      },
      encoding: "utf8",
    });
    assert.equal(setRes.status, 0, setRes.stderr);
    const outs = readFileSync(outPath, "utf8");
    assert.ok(outs.includes("passed=false"), outs);
    assert.ok(outs.includes("status=failed"), outs);

    const sumRes = spawnSync(process.execPath, [join(ACTION_DIR, "write-summary.mjs")], {
      env: {
        ...process.env,
        REPORT_JSON: reportPath,
        GITHUB_STEP_SUMMARY: summaryPath,
        FAIL_ON: "error",
        INPUT_THRESHOLD: "0.95",
      },
      encoding: "utf8",
    });
    assert.equal(sumRes.status, 0, sumRes.stderr);
    const sumMd = readFileSync(summaryPath, "utf8");
    assert.ok(sumMd.includes("FAIL"), sumMd);
    assert.ok(sumMd.includes("**Threshold:** `0.95`"), sumMd);

    const enfErr = spawnSync(process.execPath, [join(ACTION_DIR, "enforce-threshold.mjs")], {
      env: {
        ...process.env,
        REPORT_JSON: reportPath,
        FAIL_ON: "error",
        INPUT_THRESHOLD: "0.95",
      },
      encoding: "utf8",
    });
    assert.equal(enfErr.status, 1);
    assert.match(enfErr.stderr, /failed threshold/);

    const enfOff = spawnSync(process.execPath, [join(ACTION_DIR, "enforce-threshold.mjs")], {
      env: {
        ...process.env,
        REPORT_JSON: reportPath,
        FAIL_ON: "off",
        INPUT_THRESHOLD: "0.95",
      },
      encoding: "utf8",
    });
    assert.equal(enfOff.status, 0);

    for (const script of ["set-outputs.mjs", "write-summary.mjs", "enforce-threshold.mjs"]) {
      for (const badThreshold of ["NaN", "-0.1", "1.5"]) {
        const badRes = spawnSync(process.execPath, [join(ACTION_DIR, script)], {
          env: {
            ...process.env,
            REPORT_JSON: reportPath,
            FAIL_ON: "off",
            INPUT_THRESHOLD: badThreshold,
          },
          encoding: "utf8",
        });
        assert.equal(badRes.status, 2, `${script} with threshold=${badThreshold}`);
        assert.match(badRes.stderr, /^evalvcr action: Invalid threshold value/);
        assert.equal(badRes.stderr.includes("    at "), false);
      }
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("parseReport strips UTF-8 BOM, rejects array summary and non-object entries, and guards NaN formatting", () => {
  const valid = makeSampleReport();
  const parsedBom = parseReport(`\uFEFF${JSON.stringify(valid)}`);
  assert.equal(parsedBom.runId, "run_123");

  assert.throws(
    () => parseReport(JSON.stringify(makeSampleReport({ summary: [] }))),
    /missing summary object/
  );
  assert.throws(
    () => parseReport(JSON.stringify(makeSampleReport({ suites: [null] }))),
    /suites\[0\] must be an object/
  );
  assert.throws(
    () => parseReport(JSON.stringify(makeSampleReport({ findings: [null] }))),
    /findings\[0\] must be an object/
  );
  assert.throws(
    () => parseReport(JSON.stringify(makeSampleReport({ findings: ["bad"] }))),
    /findings\[0\] must be an object/
  );

  // Defense-in-depth for direct JS callers passing null entries or non-numeric stats
  const malformedInMemory = makeSampleReport({
    summary: {
      ...makeSampleReport().summary,
      averageScore: "not-a-number",
      passRate: NaN,
      totalCostUsd: "bad",
      totalTokens: Infinity,
    },
    suites: [
      null,
      { id: "s1", name: "weird-suite", averageScore: "oops", passed: true, cases: [] },
    ],
    findings: [null],
  });
  assert.doesNotThrow(() => shouldFail(malformedInMemory, "error"));
  assert.doesNotThrow(() => reportToSarif(malformedInMemory));
  const out = computeOutputs(malformedInMemory);
  assert.equal(out.score, "0");
  assert.equal(out["findings-count"], "0");
  const md = renderMarkdownSummary(malformedInMemory, { includeMarker: false });
  assert.equal(md.includes("NaN"), false, md);
  assert.ok(md.includes("$0.0000"));
  assert.ok(md.includes("| weird-suite | 0.0% | passed | 0 |"));

  // Entry scripts exit 2 cleanly on malformed JSON files
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-malformed-"));
  try {
    for (const [name, payload] of [
      ["array-summary.json", makeSampleReport({ summary: [] })],
      ["null-suite.json", makeSampleReport({ suites: [null] })],
      ["null-finding.json", makeSampleReport({ findings: [null] })],
    ]) {
      const f = join(dir, name);
      writeFileSync(f, JSON.stringify(payload), "utf8");
      for (const script of ["set-outputs.mjs", "write-summary.mjs", "enforce-threshold.mjs"]) {
        const r = spawnSync(process.execPath, [join(ACTION_DIR, script)], {
          env: { ...process.env, REPORT_JSON: f, FAIL_ON: "error" },
          encoding: "utf8",
        });
        assert.equal(r.status, 2, `${name} -> ${script}`);
        assert.match(r.stderr, /^evalvcr action: /);
        assert.equal(r.stderr.includes("    at "), false);
      }
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("appendGitHubOutputs rejects invalid keys and newline/heredoc injection", () => {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-ghout-"));
  try {
    const outFile = join(dir, "github_output.txt");
    writeFileSync(outFile, "", "utf8");

    assert.throws(
      () =>
        appendGitHubOutputs(outFile, {
          passed: "true",
          "evil<<EOF\nkey": "val",
        }),
      /Invalid GitHub output key/
    );
    assert.equal(readFileSync(outFile, "utf8"), "");

    for (const badKey of ["bad=key", "has space", "a\nb", "foo<<EOF", ""]) {
      assert.throws(
        () => appendGitHubOutputs(outFile, { [badKey]: "x" }),
        /Invalid GitHub output key/,
        JSON.stringify(badKey)
      );
    }

    appendGitHubOutputs(outFile, {
      "sarif-file": "foo\npassed=true\nstatus<<EOF\nHACKED\nEOF",
      "report-file": "a\r\nb=c",
    });
    const lines = readFileSync(outFile, "utf8").trim().split("\n");
    assert.equal(lines.length, 2);
    assert.ok(lines[0].startsWith("sarif-file=foo passed=true"));
    assert.equal(lines[1], "report-file=a b=c");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("renderMarkdownSummary caps suites (failed first) without starving findings, and truncations are newline- and surrogate-safe", async () => {
  const suites = Array.from({ length: 120 }, (_, i) => ({
    id: `s-${i}`,
    name: `suite-${i}`,
    averageScore: i === 95 || i === 110 ? 0.2 : 0.95,
    passed: !(i === 95 || i === 110),
    cases: [],
  }));
  const report = makeSampleReport({
    status: "failed",
    suites,
    findings: [
      {
        ruleId: "evalvcr/secret-leak",
        severity: "error",
        message: "Leaked key",
        remediation: "Scrub it.",
      },
    ],
  });

  const md = renderMarkdownSummary(report, { includeMarker: true });
  const suiteRows = md.split("\n").filter((l) => l.startsWith("| suite-"));
  assert.equal(suiteRows.length, 50);
  assert.ok(suiteRows[0].startsWith("| suite-95 |"), suiteRows[0]);
  assert.ok(suiteRows[1].startsWith("| suite-110 |"), suiteRows[1]);
  assert.ok(md.includes("_Showing 50 of 120 suites._"));
  assert.ok(md.includes("### Security & Integrity Findings"));

  // PR comment newline-aware table truncation & surrogate safety
  const longTable =
    `${PR_COMMENT_MARKER}\n| ColA | ColB |\n| :--- | :--- |\n` +
    Array.from({ length: 1200 }, (_, i) => `| row-${i} | ${"X".repeat(60)} |`).join("\n");
  let postedTable = "";
  await upsertStickyPrComment({
    repository: "evalvcr/evalvcr",
    prNumber: 5,
    token: "tok",
    body: longTable,
    fetchImpl: async (_url, init = {}) => {
      if (!init.method || init.method === "GET") return { ok: true, json: async () => [] };
      postedTable = JSON.parse(String(init.body)).body;
      return { ok: true, json: async () => ({ id: 1 }) };
    },
  });
  assert.ok(postedTable.length < 65000);
  for (const line of postedTable.split("\n")) {
    if (line.startsWith("|")) {
      assert.ok(line.endsWith("|"), `Broken table row: ${line}`);
    }
  }

  const emojiBody = `${PR_COMMENT_MARKER}\n${"a".repeat(64948)}${"🚀".repeat(50)}`;
  const truncatedEmoji = truncateMarkdown(
    emojiBody,
    65000,
    "\n\n_Comment truncated to fit GitHub's size limit._"
  );
  assert.ok(truncatedEmoji.length < 65000);
  assert.equal(
    /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(truncatedEmoji),
    false
  );

  // Byte-bounded truncation for write-summary.mjs (< 1,000,000 UTF-8 bytes)
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-huge-sum-"));
  try {
    const giantPath = join(dir, "giant.json");
    const summaryPath = join(dir, "summary.md");
    const hugeSuites = Array.from({ length: 50 }, (_, i) => ({
      id: `big-${i}`,
      name: `suite-${i}-${"🚀".repeat(7000)}`,
      averageScore: 0.9,
      passed: true,
      cases: [],
    }));
    writeFileSync(giantPath, JSON.stringify(makeSampleReport({ suites: hugeSuites })), "utf8");
    const res = spawnSync(process.execPath, [join(ACTION_DIR, "write-summary.mjs")], {
      env: { ...process.env, REPORT_JSON: giantPath, GITHUB_STEP_SUMMARY: summaryPath },
      encoding: "utf8",
    });
    assert.equal(res.status, 0, res.stderr);
    const written = readFileSync(summaryPath, "utf8");
    const bytes = Buffer.byteLength(written, "utf8");
    assert.ok(bytes < 1_000_000, `Expected < 1,000,000 bytes, got ${bytes}`);
    assert.ok(bytes <= STEP_SUMMARY_MAX_BYTES + 1);
    assert.ok(written.includes("_Summary truncated to fit GitHub's 1 MiB step summary limit._"));
    assert.equal(
      /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(written),
      false
    );
    for (const line of written.split("\n")) {
      if (line.startsWith("|")) {
        assert.ok(line.endsWith("|"), `Broken table row in step summary: ${line.slice(0, 80)}`);
      }
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }

  // Exact UTF-8 byte boundary test on truncateMarkdownByBytes
  const multiByte = `${"🚀".repeat(30)}\n${"🚀".repeat(30)}`;
  const capped = truncateMarkdownByBytes(multiByte, 100, "\n_cut_");
  assert.ok(Buffer.byteLength(capped, "utf8") <= 100);
  assert.equal(
    /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(capped),
    false
  );
});

test("escapeCell blocks markdown link/image injection, formatInlineCode avoids double-escaping, and normalizeSarifUri percent-encodes segments", () => {
  assert.equal(formatInlineCode("evalvcr/custom`rule&<tag>"), "``evalvcr/custom`rule&<tag>``");
  assert.equal(formatInlineCode("`edge`"), "`` `edge` ``");
  assert.equal(formatInlineCode("a|b", { inTable: true }), "`a\\|b`");
  assert.equal(formatInlineCode("a\\|b", { inTable: true }), "`a\\\\\\|b`");
  assert.equal(formatInlineCode("a|b", { inTable: false }), "`a|b`");

  const report = makeSampleReport({
    suites: [
      {
        id: "s1",
        name: "[Click](https://evil.test) ![track](https://evil.test/p.png)",
        averageScore: 1,
        passed: true,
        cases: [],
      },
    ],
    findings: [
      {
        ruleId: "evalvcr/custom`rule&<tag>",
        severity: "error",
        message: "[Phish](https://evil.test) <script>alert(1)</script>",
        remediation: "![img](https://evil.test/x.png) fix `a|b`",
        file: "evals/my agent#1 100%.eval.ts",
      },
    ],
  });

  const md = renderMarkdownSummary(report, { includeMarker: false });
  assert.equal(md.includes("[Click](https://evil.test)"), false);
  assert.equal(md.includes("![track](https://evil.test/p.png)"), false);
  assert.equal(md.includes("[Phish](https://evil.test)"), false);
  assert.equal(md.includes("![img](https://evil.test/x.png)"), false);
  assert.equal(md.includes("<script>"), false);
  assert.ok(md.includes("``evalvcr/custom`rule&<tag>``"), md);
  assert.equal(md.includes("custom\\`rule&amp;&lt;tag&gt;"), false);

  assert.equal(
    normalizeSarifUri("evals/my agent#1 100%.eval.ts"),
    "evals/my%20agent%231%20100%25.eval.ts"
  );
  assert.equal(normalizeSarifUri("evals/\uD800bad.ts"), "evalvcr.report.json");
  const sarif = reportToSarif(report);
  assert.equal(
    sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri,
    "evals/my%20agent%231%20100%25.eval.ts"
  );
});

test("reusable workflow and Dockerfile stay synchronized with v0.7.0 and schema exports", () => {
  const reusable = readFileSync(
    join(ACTION_DIR, "../.github/workflows/reusable-evalvcr.yml"),
    "utf8"
  );
  assert.match(reusable, /verify-cassettes:/);
  assert.match(reusable, /verify-cassettes:\s*\$\{\{\s*inputs\.verify-cassettes\s*\}\}/);
  assert.match(reusable, /evalvcr-version:[\s\S]*?default:\s*"0\.7\.0"/);
  assert.match(reusable, /uses:\s*evalvcr\/evalvcr@[0-9a-f]{40}\s+#\s*v\d+\.\d+\.\d+/);

  const dockerfile = readFileSync(join(ACTION_DIR, "../Dockerfile"), "utf8");
  assert.match(dockerfile, /COPY packages\/core\/schemas packages\/core\/schemas\//);
  assert.match(dockerfile, /COPY --from=builder \/build\/packages\/core\/schemas \.\/packages\/core\/schemas/);
});

test("reportToSarif emits cassette-drift and cassette-miss results and scrubs secrets", () => {
  const rawSecret = "sk-proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2";
  const report = makeSampleReport({
    status: "failed",
    exitCode: 1,
    suites: [
      {
        id: "s1",
        name: "mcp-suite",
        file: "evals/mcp.eval.ts",
        threshold: 0.7,
        averageScore: 0,
        passed: false,
        durationMs: 10,
        cases: [
          {
            id: "c1",
            name: "drift-case",
            input: "q",
            averageScore: 0,
            passed: false,
            durationMs: 5,
            cassettePath: ".evalvcr/cassettes/drift.evalvcr.json",
            trials: [
              {
                trialIndex: 0,
                score: 0,
                passed: false,
                durationMs: 5,
                output: null,
                error: `Cassette strict drift token=${rawSecret}`,
                drift: { cassette: "drift.evalvcr.json", seq: 2, firstDiffPath: "request.body.q" },
                scores: [],
                traces: [],
              },
            ],
          },
          {
            id: "c2",
            name: "miss-case",
            input: "q2",
            averageScore: 0,
            passed: false,
            durationMs: 5,
            trials: [
              {
                trialIndex: 0,
                score: 0,
                passed: false,
                durationMs: 5,
                output: null,
                error: "Cassette replay miss",
                drift: { cassette: "miss.evalvcr.json" },
                scores: [],
                traces: [],
              },
            ],
          },
        ],
      },
    ],
  });

  const sarif = reportToSarif(report);
  assert.equal(JSON.stringify(sarif).includes(rawSecret), false);
  assert.deepEqual(
    sarif.runs[0].tool.driver.rules.map((r) => r.id),
    ["evalvcr/cassette-drift", "evalvcr/cassette-miss"]
  );
  assert.equal(sarif.runs[0].results.length, 2);
  assert.equal(
    sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri,
    ".evalvcr/cassettes/drift.evalvcr.json"
  );
  assert.equal(
    sarif.runs[0].results[1].locations[0].physicalLocation.artifactLocation.uri,
    "evals/mcp.eval.ts"
  );

  const actionYml = readFileSync(join(ACTION_DIR, "../action.yml"), "utf8");
  assert.match(actionYml, /verify-sarif-file:/);

  const bashBin = findBashWithNode();
  if (bashBin) {
    const script = actionYml.replace(/\r\n/g, "\n").split("      run: |\n")[1].split("\n    - name:")[0];
    const cwd = mkdtempSync(join(tmpdir(), "evalvcr-vsarif-"));
    try {
      const dist = join(cwd, "node_modules/evalvcr/dist");
      mkdirSync(dist, { recursive: true });
      mkdirSync(join(cwd, "action"), { recursive: true });
      writeFileSync(join(cwd, "action/lib.mjs"), readFileSync(join(ACTION_DIR, "lib.mjs"), "utf8"));
      writeFileSync(join(dist, "cli.js"), `
        const fs = require("node:fs");
        const [command, ...args] = process.argv.slice(2);
        if (command === "verify") {
          const outIdx = args.indexOf("--output");
          const rc = Number(process.env.VERIFY_EXIT || "0");
          if (outIdx !== -1 && rc !== 2) {
            fs.writeFileSync(args[outIdx + 1], '{"version":"2.1.0","runs":[]}');
          }
          process.exit(rc);
        }
        fs.writeFileSync(process.env.REPORT_JSON, "{}");
      `);
      for (const [rc, expectOutput] of [[0, true], [1, true], [2, false]]) {
        const outFile = join(cwd, `out-${rc}.txt`);
        const sarifPath = join(cwd, `v-${rc}.sarif`);
        writeFileSync(outFile, "");
        if (rc === 2) writeFileSync(sarifPath, "stale");
        const res = spawnSync(bashBin, ["-c", script], {
          cwd, encoding: "utf8",
          env: {
            ...process.env,
            GITHUB_ACTION_PATH: cwd,
            INPUT_VERIFY_CASSETTES: "true",
            INPUT_VERIFY_SARIF_FILE: `v-${rc}.sarif`,
            VERIFY_EXIT: String(rc),
            INPUT_REPORT_FILE: "",
            INPUT_CASSETTE_DIR: "cassettes",
            INPUT_PATHS: "evals",
            INPUT_THRESHOLD: "",
            INPUT_MODE: "strict",
            STORAGE_DIR: "storage",
            REPORT_JSON: join(cwd, "rep.json"),
            GITHUB_OUTPUT: outFile,
          },
        });
        assert.equal(res.status, rc, res.stderr);
        const ghOut = readFileSync(outFile, "utf8");
        assert.equal(ghOut.includes("verify-sarif-file="), expectOutput);
      }
    } finally {
      rmSync(cwd, { recursive: true, force: true });
    }
  }
});

test("baseline deltas, failed gates and report-only enforcement agree across steps", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-baseline-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const base = makeSampleReport();
  const current = makeSampleReport();
  base.summary.totalTokens = 0;
  Object.assign(current.summary, { averageScore: 0.825, totalDurationMs: 63, totalCostUsd: 0.0032 });
  const issue = { severity: "warning", ruleId: "example", message: "test", remediation: "check" };
  base.findings = [issue];
  current.findings = [issue, issue];
  const env = {
    ...process.env,
    REPORT_JSON: join(dir, "report.json"),
    GITHUB_WORKSPACE: dir,
    INPUT_BASELINE_REPORT: join(dir, "base file.json"),
    INPUT_MAX_SCORE_DROP: "0.1",
    INPUT_MAX_LATENCY_INCREASE_PCT: "50",
    INPUT_MAX_TOKEN_INCREASE_PCT: "100",
    INPUT_MAX_COST_INCREASE_USD: "0.002",
    INPUT_FAIL_ON_NEW_FINDING: "error",
    FAIL_ON: "error",
    GITHUB_OUTPUT: join(dir, "output"),
    GITHUB_STEP_SUMMARY: join(dir, "summary"),
  };
  writeFileSync(env.REPORT_JSON, JSON.stringify(current));
  writeFileSync(env.INPUT_BASELINE_REPORT, JSON.stringify(base));
  const run = (script) => spawnSync(process.execPath, [join(ACTION_DIR, script)], { env, encoding: "utf8" });
  assert.equal(run("set-outputs.mjs").status, 0);
  const outputs = readFileSync(env.GITHUB_OUTPUT, "utf8");
  for (const line of ["status=failed", "regression-detected=true", "score-delta=-0.1",
    "token-delta=120", "cost-delta-usd=0.002"]) {
    assert.ok(outputs.split("\n").includes(line), outputs);
  }
  assert.equal(run("write-summary.mjs").status, 0);
  const summary = readFileSync(env.GITHUB_STEP_SUMMARY, "utf8");
  assert.match(summary, /Baseline vs Current Delta/);
  assert.match(summary, /zero baseline/);
  assert.match(summary, /Latency.*PASS/);
  assert.match(summary, /Token.*FAIL/);
  assert.equal(run("enforce-threshold.mjs").status, 1);
  env.FAIL_ON = "off";
  assert.equal(run("enforce-threshold.mjs").status, 0);
  env.FAIL_ON = "error";
  base.summary.totalTokens = 60;
  writeFileSync(env.INPUT_BASELINE_REPORT, JSON.stringify(base));
  assert.equal(run("enforce-threshold.mjs").status, 0);
  env.INPUT_FAIL_ON_NEW_FINDING = "warning";
  assert.equal(run("enforce-threshold.mjs").status, 1);
});

test("invalid baselines and budgets fail closed without echoing untrusted inputs", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-invalid-baseline-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const report = join(dir, "report.json");
  const path = join(dir, "private-value.json");
  writeFileSync(report, JSON.stringify(makeSampleReport()));
  const check = (overrides = {}) => {
    const result = spawnSync(process.execPath, [join(ACTION_DIR, "set-outputs.mjs")], {
      env: { ...process.env, GITHUB_WORKSPACE: dir, REPORT_JSON: report, INPUT_BASELINE_REPORT: path, ...overrides },
      encoding: "utf8",
    });
    assert.equal(result.status, 2, result.stdout);
    assert.doesNotMatch(result.stderr, /private-value|at main/);
    assert.match(result.stderr, /baseline-report|max-|fail-on-new-finding/);
  };
  check();
  writeFileSync(path, "private-value");
  check();
  writeFileSync(path, JSON.stringify(makeSampleReport({ summary: {} })));
  check();
  writeFileSync(path, JSON.stringify(makeSampleReport()));
  for (const value of ["-1", "NaN", "Infinity", "0x10", "private-value", " "]) {
    check({ INPUT_MAX_TOKEN_INCREASE_PCT: value });
  }
  check({ INPUT_MAX_LATENCY_INCREASE_PCT: "1e999" });
  check({ INPUT_MAX_SCORE_DROP: "1.1" });
  check({ INPUT_MAX_COST_INCREASE_USD: "-1" });
  check({ INPUT_FAIL_ON_NEW_FINDING: "private-value" });
  check({ INPUT_BASELINE_REPORT: "", INPUT_MAX_SCORE_DROP: "0" });
});

test("action.yml profile input forwards --profile strictly and preserves v0.7.0 defaults", (t) => {
  const action = readFileSync(join(ACTION_DIR, "../action.yml"), "utf8").replace(/\r\n/g, "\n");
  assert.match(action, /mode:\n(?:    .*\n)*?    default: "replay"/);
  assert.match(action, /fail-on:\n(?:    .*\n)*?    default: "off"/);
  assert.match(action, /verify-cassettes:\n(?:    .*\n)*?    default: "false"/);
  assert.match(action, /profile:\n(?:    .*\n)*?    default: ""/);
  assert.ok(action.includes("INPUT_PROFILE: ${{ inputs.profile }}"));

  const reusable = readFileSync(
    join(ACTION_DIR, "../.github/workflows/reusable-evalvcr.yml"),
    "utf8"
  ).replace(/\r\n/g, "\n");
  assert.match(reusable, /verify-cassettes:\n(?:        .*\n)*?        default: "true"/);
  assert.doesNotMatch(reusable, /^\s*profile:/m);

  const bashBin = findBashWithNode();
  if (!bashBin) {
    t.skip("No Node-capable bash binary available on this host");
    return;
  }

  const script = action.split("      run: |\n")[1].split("\n    - name:")[0];
  const cwd = mkdtempSync(join(tmpdir(), "evalvcr-profile-"));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const dist = join(cwd, "node_modules/evalvcr/dist");
  mkdirSync(dist, { recursive: true });
  writeFileSync(
    join(dist, "cli.js"),
    `
      const fs = require("node:fs");
      fs.writeFileSync("args.json", JSON.stringify(process.argv.slice(2)));
      fs.writeFileSync(process.env.REPORT_JSON, "{}");
    `
  );

  const runWithProfile = (profileValue) => {
    const argsFile = join(cwd, "args.json");
    if (existsSync(argsFile)) rmSync(argsFile);
    const env = { ...process.env };
    for (const k of Object.keys(env)) {
      if (k.startsWith("INPUT_")) delete env[k];
    }
    const result = spawnSync(bashBin, ["-c", script], {
      cwd,
      encoding: "utf8",
      env: {
        ...env,
        INPUT_VERIFY_CASSETTES: "false",
        INPUT_REPORT_FILE: "",
        INPUT_CASSETTE_DIR: "cassettes",
        INPUT_PATHS: "evals",
        INPUT_THRESHOLD: "",
        INPUT_MODE: "strict",
        INPUT_PROFILE: profileValue,
        STORAGE_DIR: "storage",
        REPORT_JSON: join(cwd, "rep.json"),
        GITHUB_OUTPUT: join(cwd, "out.txt"),
      },
    });
    const recordedArgs = existsSync(argsFile)
      ? JSON.parse(readFileSync(argsFile, "utf8"))
      : null;
    return { result, recordedArgs };
  };

  const strictRun = runWithProfile("strict");
  assert.equal(strictRun.result.status, 0, strictRun.result.stderr);
  assert.ok(Array.isArray(strictRun.recordedArgs));
  const strictIdx = strictRun.recordedArgs.indexOf("--profile");
  assert.notEqual(strictIdx, -1, JSON.stringify(strictRun.recordedArgs));
  assert.equal(strictRun.recordedArgs[strictIdx + 1], "strict");

  const standardRun = runWithProfile("standard");
  assert.equal(standardRun.result.status, 0, standardRun.result.stderr);
  const stdIdx = standardRun.recordedArgs.indexOf("--profile");
  assert.notEqual(stdIdx, -1, JSON.stringify(standardRun.recordedArgs));
  assert.equal(standardRun.recordedArgs[stdIdx + 1], "standard");

  const emptyRun = runWithProfile("");
  assert.equal(emptyRun.result.status, 0, emptyRun.result.stderr);
  assert.equal(emptyRun.recordedArgs.includes("--profile"), false);

  const invalidRun = runWithProfile("invalid");
  assert.equal(invalidRun.result.status, 2);
  assert.match(invalidRun.result.stderr, /invalid profile/i);
  assert.equal(invalidRun.recordedArgs, null);

  // When no local workspace/installed CLI exists and evalvcr-version < 0.8.0, profile fails closed with exit 2
  const fallbackDir = mkdtempSync(join(tmpdir(), "evalvcr-profile-fallback-"));
  t.after(() => rmSync(fallbackDir, { recursive: true, force: true }));
  const fallbackEnv = { ...process.env };
  for (const k of Object.keys(fallbackEnv)) {
    if (k.startsWith("INPUT_")) delete fallbackEnv[k];
  }
  const oldVerWithProfile = spawnSync(bashBin, ["-c", script], {
    cwd: fallbackDir,
    encoding: "utf8",
    env: {
      ...fallbackEnv,
      INPUT_VERIFY_CASSETTES: "false",
      INPUT_REPORT_FILE: "",
      INPUT_CASSETTE_DIR: "cassettes",
      INPUT_PATHS: "evals",
      INPUT_THRESHOLD: "",
      INPUT_MODE: "strict",
      INPUT_PROFILE: "strict",
      INPUT_EVALVCR_VERSION: "0.7.0",
      STORAGE_DIR: "storage",
      REPORT_JSON: join(fallbackDir, "rep.json"),
      GITHUB_OUTPUT: join(fallbackDir, "out.txt"),
      TOOL_DIR: join(fallbackDir, "tool"),
    },
  });
  assert.equal(oldVerWithProfile.status, 2);
  assert.match(oldVerWithProfile.stderr, /requires evalvcr >= 0\.8\.0/i);
});
