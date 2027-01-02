// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/src/complexity.ts
// language: TypeScript | runtime: Browser SPA (ES2022) | traversal depth, node & diff complexity budgets

export const DEFAULT_MAX_TRAVERSAL_DEPTH = 64;
export const DEFAULT_MAX_TRAVERSAL_NODES = 100_000;
export const DEFAULT_MAX_DIFF_ITEMS = 10_000;

export interface TraversalBudget {
  maxDepth?: number;
  maxNodes?: number;
  maxDiffs?: number;
}

export interface ResolvedTraversalBudget {
  maxDepth: number;
  maxNodes: number;
  maxDiffs: number;
}

export interface BoundedCloneOptions {
  initialAncestors?: ReadonlyMap<object, number> | ReadonlySet<object>;
  preserveNonPlain?: boolean;
  isPassthrough?: (value: object) => boolean;
}

function clampPositiveInt(
  value: number | undefined,
  fallback: number,
  maxCap: number
): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    return fallback;
  }
  const floored = Math.floor(value);
  if (floored < 1) {
    return 1;
  }
  return Math.min(floored, maxCap);
}

export function resolveTraversalBudget(
  budget?: TraversalBudget
): ResolvedTraversalBudget {
  return {
    maxDepth: clampPositiveInt(
      budget?.maxDepth,
      DEFAULT_MAX_TRAVERSAL_DEPTH,
      10_000
    ),
    maxNodes: clampPositiveInt(
      budget?.maxNodes,
      DEFAULT_MAX_TRAVERSAL_NODES,
      10_000_000
    ),
    maxDiffs: clampPositiveInt(
      budget?.maxDiffs,
      DEFAULT_MAX_DIFF_ITEMS,
      1_000_000
    ),
  };
}

function isPlainRecordObject(value: object): boolean {
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function boundedCloneIterative(
  root: unknown,
  resolved: ResolvedTraversalBudget,
  options: BoundedCloneOptions = {}
): unknown {
  const initialAncestors = options.initialAncestors;
  const preserveNonPlain = options.preserveNonPlain === true;
  const isPassthrough = options.isPassthrough;

  if (root === null || typeof root !== "object") return root;
  if (initialAncestors?.has(root)) return "[CIRCULAR]";
  if (isPassthrough?.(root) || root instanceof Date) return root;
  if (preserveNonPlain && !Array.isArray(root) && !isPlainRecordObject(root)) {
    return root;
  }

  type CloneFrame =
    | {
        kind: "enter";
        value: unknown;
        depth: number;
        assign: (v: unknown) => void;
      }
    | { kind: "leave"; obj: object };

  let result: unknown;
  const activeAncestors = new Set<object>();
  const stack: CloneFrame[] = [
    {
      kind: "enter",
      value: root,
      depth: 0,
      assign: (v) => {
        result = v;
      },
    },
  ];
  let nodesVisited = 0;

  while (stack.length > 0) {
    const frame = stack.pop()!;
    if (frame.kind === "leave") {
      activeAncestors.delete(frame.obj);
      continue;
    }
    nodesVisited += 1;
    if (nodesVisited > resolved.maxNodes) {
      frame.assign("[MAX_NODES]");
      continue;
    }
    const val = frame.value;
    if (val === null || typeof val !== "object") {
      frame.assign(val);
      continue;
    }
    if (initialAncestors?.has(val) || activeAncestors.has(val)) {
      frame.assign("[CIRCULAR]");
      continue;
    }
    if (isPassthrough?.(val) || val instanceof Date) {
      frame.assign(val);
      continue;
    }
    if (preserveNonPlain && !Array.isArray(val) && !isPlainRecordObject(val)) {
      frame.assign(val);
      continue;
    }
    if (frame.depth >= resolved.maxDepth) {
      frame.assign("[MAX_DEPTH]");
      continue;
    }
    activeAncestors.add(val);
    const remaining = Math.max(0, resolved.maxNodes - nodesVisited);
    if (Array.isArray(val)) {
      const out: unknown[] = [];
      frame.assign(out);
      stack.push({ kind: "leave", obj: val });
      const truncated = val.length > remaining;
      const limit = truncated ? remaining : val.length;
      if (truncated) {
        out[limit] = "[MAX_NODES]";
      }
      for (let i = limit - 1; i >= 0; i -= 1) {
        const idx = i;
        stack.push({
          kind: "enter",
          value: val[idx],
          depth: frame.depth + 1,
          assign: (v) => {
            out[idx] = v;
          },
        });
      }
      continue;
    }
    const out: Record<string, unknown> = {};
    frame.assign(out);
    stack.push({ kind: "leave", obj: val });
    const keys = Object.keys(val);
    const rec = val as Record<string, unknown>;
    const truncated = keys.length > remaining;
    const limit = truncated ? remaining : keys.length;
    if (truncated) {
      Object.defineProperty(out, "__truncated__", {
        value: "[MAX_NODES]",
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    for (let i = limit - 1; i >= 0; i -= 1) {
      const key = keys[i]!;
      stack.push({
        kind: "enter",
        value: rec[key],
        depth: frame.depth + 1,
        assign: (v) => {
          Object.defineProperty(out, key, {
            value: v,
            enumerable: true,
            writable: true,
            configurable: true,
          });
        },
      });
    }
  }

  return result;
}
