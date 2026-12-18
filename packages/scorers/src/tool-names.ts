// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/scorers/src/tool-names.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | shared tool allowlist and denylist extraction

import type { ScorerInput } from "evalvcr/types";

function readToolName(item: unknown): string | null {
  if (typeof item === "string") return item.length > 0 ? item : null;
  if (!item || typeof item !== "object" || Array.isArray(item)) return null;
  const rec = item as Record<string, unknown>;
  const fn = rec.function;
  const fnName = fn && typeof fn === "object" && !Array.isArray(fn) ? (fn as Record<string, unknown>).name : undefined;
  const raw = rec.name ?? rec.toolName ?? fnName;
  return typeof raw === "string" && raw.length > 0 ? raw : null;
}

export function extractInvokedToolNames(ctx: ScorerInput): string[] {
  const src = ctx.output;
  const rec = src && typeof src === "object" && !Array.isArray(src) ? (src as Record<string, unknown>) : null;
  const list = Array.isArray(src) ? src : Array.isArray(rec?.toolCalls) ? rec.toolCalls : Array.isArray(rec?.tool_calls) ? rec.tool_calls : [];
  const names = list.map(readToolName).filter((n): n is string => n !== null);
  if (names.length === 0 && Array.isArray(rec?.content)) {
    for (const b of rec.content) {
      const name = b && typeof b === "object" && (b as Record<string, unknown>).type === "tool_use" ? readToolName(b) : null;
      if (name) names.push(name);
    }
  }
  if (names.length > 0 || !Array.isArray(ctx.traces)) return names;
  for (const span of ctx.traces) {
    if (!span || (span.kind !== "tool" && span.kind !== "mcp")) continue;
    const attrs = span.attributes as Record<string, unknown> | undefined;
    if (span.kind === "mcp" && typeof attrs?.mcpMethod === "string" && attrs.mcpMethod !== "tools/call") continue;
    const raw = attrs?.toolName ?? attrs?.name ?? span.name;
    if (typeof raw === "string" && raw.length > 0) names.push(raw);
  }
  return names;
}
