// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// action/enforce-threshold.mjs
// language: JavaScript (ESM) | runtime: Node >= 20 | enforces fail-on threshold against evalvcr.report.v1

import { compareBaseline, readReportFile, shouldFail } from "./lib.mjs";

function main() {
  try {
    const reportPath = process.env.REPORT_JSON || process.env.RESULTS_JSON;
    if (!reportPath) {
      console.error("evalvcr action: REPORT_JSON is required");
      process.exit(2);
    }

    const failOn = process.env.FAIL_ON || "off";
    const report = readReportFile(reportPath);
    const decision = shouldFail(report, failOn, {
      threshold: process.env.INPUT_THRESHOLD,
      comparison: compareBaseline(report),
    });

    if (decision.fail) {
      console.error(`evalvcr action failed: ${decision.reason}`);
      process.exit(1);
    }

    console.log(`evalvcr action passed: ${decision.reason}`);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    console.error(`evalvcr action: ${message}`);
    process.exit(2);
  }
}

main();
