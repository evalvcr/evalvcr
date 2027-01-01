// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/scorers/src/tool-names.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | shared tool allowlist and denylist extraction

import type { ScorerInput } from "evalvcr/types";
import { parseToolEvents, type ParsedToolEvents } from "./tool-events.js";

export function parseInvokedToolEvents(ctx: ScorerInput): ParsedToolEvents {
  return parseToolEvents(ctx.output, ctx.traces);
}

export function extractInvokedToolNames(ctx: ScorerInput): string[] {
  return parseInvokedToolEvents(ctx).calls.map((call) => call.name);
}
