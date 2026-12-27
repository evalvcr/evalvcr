// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// action/pr-comment.mjs
// language: JavaScript (ESM) | runtime: Node >= 20 | posts/updates opt-in sticky PR comment

import { readFileSync } from "node:fs";
import {
  compareBaseline,
  readReportFile,
  renderMarkdownSummary,
  upsertStickyPrComment,
} from "./lib.mjs";

function resolvePrNumberFromEvent(eventPath) {
  if (process.env.PR_NUMBER) {
    return Number(process.env.PR_NUMBER);
  }
  if (!eventPath) {
    return undefined;
  }
  try {
    const payload = JSON.parse(readFileSync(eventPath, "utf8"));
    return payload?.pull_request?.number;
  } catch {
    return undefined;
  }
}

async function main() {
  const reportPath = process.env.REPORT_JSON || process.env.RESULTS_JSON;
  if (!reportPath) {
    console.error("evalvcr action: REPORT_JSON is required");
    process.exit(2);
  }

  const eventName = process.env.GITHUB_EVENT_NAME || "";
  if (eventName && eventName !== "pull_request") {
    console.log(
      `evalvcr action: skipping PR comment on event "${eventName}" (only pull_request is supported)`
    );
    return;
  }

  const prNumber = resolvePrNumberFromEvent(process.env.GITHUB_EVENT_PATH);
  const repository = process.env.GITHUB_REPOSITORY;
  const token = process.env.GITHUB_TOKEN;

  if (!prNumber || !repository || !token) {
    console.log(
      "evalvcr action: skipping PR comment (no pull_request context or token)"
    );
    return;
  }

  const report = readReportFile(reportPath);
  const body = renderMarkdownSummary(report, {
    includeMarker: true,
    failOn: process.env.FAIL_ON || "off",
    threshold: process.env.INPUT_THRESHOLD,
    comparison: compareBaseline(report),
  });
  const result = await upsertStickyPrComment({
    repository,
    prNumber,
    token,
    body,
    apiUrl: process.env.GITHUB_API_URL || "https://api.github.com",
  });

  console.log(`evalvcr action PR comment: ${result.action}`);
}

main().catch((err) => {
  console.error(`::warning::evalvcr action PR comment failed: ${err.message}`);
  process.exit(0);
});
