// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/src/scrub.ts
// language: TypeScript | runtime: Browser SPA (ES2022) | re-exports isomorphic core scrubber with iterative complexity bounds

import {
  getScrubPresetRules,
  isSensitiveFieldKey,
  passesLuhn,
  REDACTED_PII,
  REDACTED_SECRET,
  SENSITIVE_HEADER_NAMES,
  scrubText,
  scrubValueDetailed as coreScrubValueDetailed,
  type ScrubOptions,
  type ScrubPreset,
  type ScrubRule,
} from "../../../packages/core/src/scrub-core.js";
import {
  boundedCloneIterative,
  resolveTraversalBudget,
  type ResolvedTraversalBudget,
  type TraversalBudget,
} from "./complexity";

export {
  getScrubPresetRules,
  isSensitiveFieldKey,
  passesLuhn,
  REDACTED_PII,
  REDACTED_SECRET,
  SENSITIVE_HEADER_NAMES,
  scrubText,
};
export type { ScrubOptions, ScrubPreset, ScrubRule };

function isSpecialPassthrough(value: object): boolean {
  return (
    value instanceof Date ||
    value instanceof RegExp ||
    value instanceof Map ||
    value instanceof Set ||
    (typeof Headers !== "undefined" && value instanceof Headers) ||
    (typeof URLSearchParams !== "undefined" && value instanceof URLSearchParams)
  );
}

function fitsTraversalBudget(
  root: unknown,
  resolved: ResolvedTraversalBudget
): boolean {
  if (root === null || typeof root !== "object") {
    return true;
  }
  type CheckFrame =
    | { kind: "enter"; value: unknown; depth: number }
    | { kind: "leave"; obj: object };

  const ancestors = new Set<object>();
  const stack: CheckFrame[] = [{ kind: "enter", value: root, depth: 0 }];
  let nodesVisited = 0;

  while (stack.length > 0) {
    const frame = stack.pop()!;
    if (frame.kind === "leave") {
      ancestors.delete(frame.obj);
      continue;
    }
    nodesVisited += 1;
    if (nodesVisited > resolved.maxNodes) {
      return false;
    }
    const val = frame.value;
    if (val === null || typeof val !== "object") {
      continue;
    }
    if (ancestors.has(val) || isSpecialPassthrough(val)) {
      continue;
    }
    if (frame.depth >= resolved.maxDepth) {
      return false;
    }
    ancestors.add(val);
    stack.push({ kind: "leave", obj: val });
    if (Array.isArray(val)) {
      if (nodesVisited + val.length > resolved.maxNodes) {
        return false;
      }
      for (let i = val.length - 1; i >= 0; i -= 1) {
        stack.push({ kind: "enter", value: val[i], depth: frame.depth + 1 });
      }
    } else {
      const keys = Object.keys(val);
      if (nodesVisited + keys.length > resolved.maxNodes) {
        return false;
      }
      const rec = val as Record<string, unknown>;
      for (let i = keys.length - 1; i >= 0; i -= 1) {
        stack.push({
          kind: "enter",
          value: rec[keys[i]!],
          depth: frame.depth + 1,
        });
      }
    }
  }
  return true;
}

export function scrubValueDetailed<T>(
  value: T,
  fieldPrefix = "",
  options?: ScrubOptions,
  budget?: TraversalBudget
): ReturnType<typeof coreScrubValueDetailed<T>> {
  const resolved = resolveTraversalBudget(budget);
  const target = fitsTraversalBudget(value, resolved)
    ? value
    : (boundedCloneIterative(value, resolved, {
        isPassthrough: isSpecialPassthrough,
      }) as T);
  return coreScrubValueDetailed(target, fieldPrefix, options);
}

export function scrubValue<T>(
  value: T,
  options?: ScrubOptions,
  budget?: TraversalBudget
): T {
  return scrubValueDetailed(value, "", options, budget).value as T;
}
