// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// action/set-outputs.mjs
// language: JavaScript (ESM) | runtime: Node >= 20 | sets GitHub Action outputs and generates SARIF 2.1.0

import { resolve } from "node:path";
import {
  appendGitHubOutputs,
  computeOutputs,
  compareBaseline,
  readReportFile,
  writeSarifFile,
} from "./lib.mjs";

function main() {
  try {
    const reportPath = process.env.REPORT_JSON || process.env.RESULTS_JSON;
    if (!reportPath) {
      console.error("evalvcr action: REPORT_JSON is required");
      process.exit(2);
    }

    const report = readReportFile(reportPath);
    const sarifTarget = process.env.SARIF_FILE
      ? resolve(process.env.SARIF_FILE)
      : "";

    const outputs = computeOutputs(report, sarifTarget, {
      reportFile: resolve(reportPath),
      failOn: process.env.FAIL_ON || "off",
      threshold: process.env.INPUT_THRESHOLD,
      comparison: compareBaseline(report),
    });

    let writtenSarif = "";
    if (sarifTarget) {
      writtenSarif = writeSarifFile(report, sarifTarget);
    }
    outputs["sarif-file"] = String(writtenSarif || "");

    appendGitHubOutputs(process.env.GITHUB_OUTPUT, outputs);

    console.log(
      `evalvcr action outputs: passed=${outputs.passed}, score=${outputs.score}, findings-count=${outputs["findings-count"]}`
    );
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    console.error(`evalvcr action: ${message}`);
    process.exit(2);
  }
}

main();
