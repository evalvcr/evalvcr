// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// action/write-summary.mjs
// language: JavaScript (ESM) | runtime: Node >= 20 | writes Markdown report into $GITHUB_STEP_SUMMARY

import { appendFileSync } from "node:fs";
import {
  STEP_SUMMARY_MAX_BYTES,
  compareBaseline,
  readReportFile,
  renderMarkdownSummary,
  truncateMarkdownByBytes,
} from "./lib.mjs";

const SUMMARY_TRUNCATION_NOTICE =
  "\n\n_Summary truncated to fit GitHub's 1 MiB step summary limit._";

function main() {
  try {
    const reportPath = process.env.REPORT_JSON || process.env.RESULTS_JSON;
    if (!reportPath) {
      console.error("evalvcr action: REPORT_JSON is required");
      process.exit(2);
    }

    const report = readReportFile(reportPath);
    const rawMarkdown = renderMarkdownSummary(report, {
      includeMarker: false,
      failOn: process.env.FAIL_ON || "off",
      threshold: process.env.INPUT_THRESHOLD,
      comparison: compareBaseline(report),
    });
    const markdown = truncateMarkdownByBytes(
      rawMarkdown,
      STEP_SUMMARY_MAX_BYTES,
      SUMMARY_TRUNCATION_NOTICE
    );

    const summaryPath = process.env.GITHUB_STEP_SUMMARY;
    if (summaryPath) {
      appendFileSync(summaryPath, `${markdown}\n`, "utf8");
    } else {
      process.stdout.write(markdown);
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    console.error(`evalvcr action: ${message}`);
    process.exit(2);
  }
}

main();
