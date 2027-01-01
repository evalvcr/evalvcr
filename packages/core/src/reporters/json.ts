// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/reporters/json.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | ReportV1 JSON serializer

import { sanitizeReportForPersistence } from "../scrub.js";
import type { ReportV1 } from "../types.js";

export function toJson(
  report: ReportV1,
  pretty = true,
  opts?: { sanitize?: boolean }
): string {
  const target =
    opts?.sanitize === false ? report : sanitizeReportForPersistence(report);
  return pretty
    ? `${JSON.stringify(target, null, 2)}\n`
    : JSON.stringify(target);
}
