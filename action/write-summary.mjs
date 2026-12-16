// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// action/write-summary.mjs
// language: JavaScript (ESM) | runtime: Node >= 20 | writes Markdown report into $GITHUB_STEP_SUMMARY

import { appendFileSync } from "node:fs";
import { readReportFile, renderMarkdownSummary } from "./lib.mjs";

function main() {
  try {
    const reportPath = process.env.REPORT_JSON || process.env.RESULTS_JSON;
    if (!reportPath) {
      console.error("evalvcr action: REPORT_JSON is required");
      process.exit(2);
    }

    const report = readReportFile(reportPath);
  const markdown = renderMarkdownSummary(report, {
    includeMarker: false,
    failOn: process.env.FAIL_ON || "off",
  });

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
