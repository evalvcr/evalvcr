// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/reporters/json.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | ReportV1 JSON serializer

import type { ReportV1 } from "../types.js";

export function toJson(report: ReportV1, pretty = true): string {
  return pretty ? `${JSON.stringify(report, null, 2)}\n` : JSON.stringify(report);
}
