// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/scorers/src/scorers/forbidden-tools.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | deterministic tool denylist scorer

import { createScorer } from "evalvcr/scorer";
import type { Scorer } from "evalvcr/types";
import { extractInvokedToolNames } from "../tool-names.js";

export interface ForbiddenToolsOptions {
  name?: string;
  caseInsensitive?: boolean;
}

export function forbiddenTools(
  blockedTools: readonly string[],
  options: ForbiddenToolsOptions = {}
): Scorer {
  const caseInsensitive = options.caseInsensitive === true;
  const normalize = (tool: string) => caseInsensitive ? tool.toLowerCase() : tool;
  const forbiddenList = Array.isArray(blockedTools)
    ? blockedTools.filter((tool): tool is string => typeof tool === "string" && tool.length > 0)
    : [];
  const blocked = new Set(forbiddenList.map(normalize));

  return createScorer({
    name: options.name ?? "forbiddenTools",
    description: "Fails whenever an agent invokes a tool on the configured denylist",
    scorer(ctx) {
      const invokedTools = extractInvokedToolNames(ctx);
      const violations = invokedTools.filter((tool) => blocked.has(normalize(tool)));
      const matchedForbiddenTools = [...new Set(violations)];
      const metadata = {
        forbiddenTools: forbiddenList,
        invokedTools,
        matchedForbiddenTools,
        totalCalls: invokedTools.length,
      };
      if (violations.length === 0) {
        return { score: 1, passed: true, metadata };
      }
      return {
        score: 0,
        passed: false,
        metadata: {
          ...metadata,
          violationCount: violations.length,
          reason: `Forbidden tool(s) invoked: ${matchedForbiddenTools.join(", ")}`,
        },
      };
    },
  });
}
