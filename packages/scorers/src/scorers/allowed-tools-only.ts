// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/scorers/src/scorers/allowed-tools-only.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | deterministic tool allowlist scorer

import { createScorer } from "evalvcr/scorer";
import type { Scorer } from "evalvcr/types";
import { extractInvokedToolNames } from "../tool-names.js";

export interface AllowedToolsOnlyOptions {
  name?: string;
  requireAtLeastOne?: boolean;
  caseInsensitive?: boolean;
}

export function allowedToolsOnly(allowedTools: readonly string[], options: AllowedToolsOnlyOptions = {}): Scorer {
  const name = options.name ?? "allowedToolsOnly";
  const requireAtLeastOne = options.requireAtLeastOne === true;
  const normalize = (tool: string): string => (options.caseInsensitive === true ? tool.toLowerCase() : tool);
  const allowedList = Array.isArray(allowedTools) ? allowedTools.filter((t): t is string => typeof t === "string" && t.length > 0) : [];
  const allowedSet = new Set(allowedList.map(normalize));

  return createScorer({
    name,
    description: "Fails whenever an agent invokes any tool outside the configured allowlist",
    scorer(ctx) {
      const invokedTools = extractInvokedToolNames(ctx);
      if (invokedTools.length === 0) {
        return requireAtLeastOne
          ? { score: 0, passed: false, metadata: { allowedTools: allowedList, invokedTools, disallowedTools: [], totalCalls: 0, reason: "No tool calls invoked (requireAtLeastOne is enabled)" } }
          : { score: 1, passed: true, metadata: { allowedTools: allowedList, invokedTools, disallowedTools: [], totalCalls: 0 } };
      }
      const disallowedTools: string[] = [];
      let disallowedCallCount = 0;
      for (const tool of invokedTools) {
        if (!allowedSet.has(normalize(tool))) {
          disallowedCallCount += 1;
          if (!disallowedTools.includes(tool)) disallowedTools.push(tool);
        }
      }
      if (disallowedTools.length === 0) {
        return { score: 1, passed: true, metadata: { allowedTools: allowedList, invokedTools, disallowedTools, totalCalls: invokedTools.length } };
      }
      const reason = `Disallowed tool(s) invoked: ${disallowedTools.join(", ")}`;
      return { score: 0, passed: false, metadata: { allowedTools: allowedList, invokedTools, disallowedTools, disallowedCallCount, totalCalls: invokedTools.length, reason } };
    },
  });
}
