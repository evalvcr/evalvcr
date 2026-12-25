// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/normalizers.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | opt-in shape-preserving request normalizers

import type {
  CassetteInteractionRequestV1,
  InteractionKind,
  RequestNormalizer,
  RequestNormalizerContext,
  ValueNormalizer,
  ValueNormalizerContext,
} from "./types.js";

export type {
  RequestNormalizer,
  RequestNormalizerContext,
  ValueNormalizer,
  ValueNormalizerContext,
};

export interface ShapeNormalizerOptions {
  paths?: string[];
  placeholder?: string;
  inline?: boolean;
}

export interface UnixTimestampNormalizerOptions {
  paths?: string[];
  unit?: "auto" | "seconds" | "milliseconds";
  secondsPlaceholder?: string;
  millisecondsPlaceholder?: string;
}

export interface PatternNormalizerOptions {
  pattern: RegExp;
  placeholder: string;
  paths?: string[];
  inline?: boolean;
}

export interface VolatileFieldsPresetOptions {
  keys?: readonly string[];
  extraKeys?: readonly string[];
  paths?: readonly string[];
}

export const DEFAULT_VOLATILE_KEYS: readonly string[] = [
  "id",
  "created",
  "request_id",
  "timestamp",
];

export const MAX_WALK_DEPTH = 64;

const UUID_EXACT_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const UUID_INLINE_RE =
  /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi;

const ISO8601_EXACT_RE =
  /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(?:[Zz]|[+-](\d{2}):(\d{2}))$/;
const ISO8601_INLINE_RE =
  /\b(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(?:[Zz]|[+-](\d{2}):(\d{2}))(?![0-9A-Za-z])/g;

const UNIX_SECONDS_MIN = 1_000_000_000;
const UNIX_SECONDS_MAX = 9_999_999_999;
const UNIX_MILLIS_MIN = 1_000_000_000_000;
const UNIX_MILLIS_MAX = 9_999_999_999_999;

function tokenizePath(path: string): string[] {
  if (!path) return [];
  const tokens: string[] = [];
  let i = 0;
  let start = 0;
  while (i < path.length) {
    const ch = path[i];
    if (ch === ".") {
      if (i > start) tokens.push(path.slice(start, i));
      i += 1;
      start = i;
    } else if (ch === "[") {
      if (i > start) tokens.push(path.slice(start, i));
      const close = path.indexOf("]", i + 1);
      if (close === -1) {
        tokens.push(path.slice(i));
        return tokens;
      }
      if (close > i + 1) tokens.push(path.slice(i + 1, close));
      i = close + 1;
      start = i;
    } else {
      i += 1;
    }
  }
  if (start < path.length) tokens.push(path.slice(start));
  return tokens;
}

export function matchesNormalizerPath(
  path: string,
  patterns?: readonly string[]
): boolean {
  if (!patterns || patterns.length === 0) return true;
  const pathTokens = tokenizePath(path);
  for (const pattern of patterns) {
    const patternTokens = tokenizePath(pattern);
    if (patternTokens.length !== pathTokens.length) continue;
    let matched = true;
    for (let i = 0; i < patternTokens.length; i += 1) {
      if (patternTokens[i] !== "*" && patternTokens[i] !== pathTokens[i]) {
        matched = false;
        break;
      }
    }
    if (matched) return true;
  }
  return false;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function setSafeProp(
  obj: Record<string, unknown>,
  key: string,
  value: unknown
): void {
  Object.defineProperty(obj, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  });
}

function cloneAndWalkValue(
  node: unknown,
  path: string,
  depth: number,
  ancestors: WeakSet<object>,
  context: RequestNormalizerContext,
  transform: ValueNormalizer,
  propertyKey?: string
): unknown {
  if (depth >= MAX_WALK_DEPTH) return node;
  if (node === null || typeof node !== "object") {
    return transform(node, { kind: context.kind, provider: context.provider, path, propertyKey });
  }
  if (ancestors.has(node)) return "[CIRCULAR]";

  ancestors.add(node);
  try {
    if (Array.isArray(node)) {
      const mapped = node.map((item, idx) =>
        cloneAndWalkValue(
          item,
          `${path}[${idx}]`,
          depth + 1,
          ancestors,
          context,
          transform
        )
      );
      return transform(mapped, { kind: context.kind, provider: context.provider, path });
    }
    if (node instanceof Date) {
      return transform(new Date(node.getTime()), {
        kind: context.kind,
        provider: context.provider,
        path,
      });
    }
    if (isPlainObject(node)) {
      const out: Record<string, unknown> = {};
      for (const key of Object.keys(node)) {
        const nextPath = path ? `${path}.${key}` : key;
        setSafeProp(
          out,
          key,
          cloneAndWalkValue(node[key], nextPath, depth + 1, ancestors, context, transform, key)
        );
      }
      return transform(out, { kind: context.kind, provider: context.provider, path });
    }
    return transform(node, { kind: context.kind, provider: context.provider, path });
  } finally {
    ancestors.delete(node);
  }
}

export function mapRequestValues(
  request: CassetteInteractionRequestV1,
  context: RequestNormalizerContext,
  transform: ValueNormalizer
): CassetteInteractionRequestV1 {
  const ancestors = new WeakSet<object>();
  const rawTarget = cloneAndWalkValue(
    request.target,
    "target",
    0,
    ancestors,
    context,
    transform
  );
  const nextTarget =
    typeof rawTarget === "string"
      ? rawTarget
      : rawTarget === undefined || rawTarget === null
        ? request.target
        : String(rawTarget);

  const out: CassetteInteractionRequestV1 = {
    ...(request.method !== undefined ? { method: request.method } : {}),
    target: nextTarget,
    ...(request.headers !== undefined ? { headers: { ...request.headers } } : {}),
  };

  if (request.body !== undefined) {
    out.body = cloneAndWalkValue(
      request.body,
      "body",
      0,
      ancestors,
      context,
      transform
    );
  }

  if (request.mcp !== undefined) {
    out.mcp = {
      ...request.mcp,
      ...(request.mcp.params !== undefined
        ? {
            params: cloneAndWalkValue(
              request.mcp.params,
              "mcp.params",
              0,
              ancestors,
              context,
              transform
            ),
          }
        : {}),
    };
  }

  if (request.sdk !== undefined) {
    out.sdk = { ...request.sdk };
  }

  return out;
}

function isLeapYear(year: number): boolean {
  return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
}

function daysInMonth(year: number, month: number): number {
  switch (month) {
    case 2:
      return isLeapYear(year) ? 29 : 28;
    case 4:
    case 6:
    case 9:
    case 11:
      return 30;
    default:
      return 31;
  }
}

function isValidIsoParts(match: RegExpExecArray | RegExpMatchArray): boolean {
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  if (month < 1 || month > 12) return false;
  if (day < 1 || day > daysInMonth(year, month)) return false;
  if (hour < 0 || hour > 23) return false;
  if (minute < 0 || minute > 59) return false;
  if (second < 0 || second > 60) return false;
  if (match[7] !== undefined && match[8] !== undefined) {
    const offHour = Number(match[7]);
    const offMinute = Number(match[8]);
    if (offHour < 0 || offHour > 23 || offMinute < 0 || offMinute > 59) {
      return false;
    }
  }
  return true;
}

export function isExactUuid(value: string): boolean {
  return UUID_EXACT_RE.test(value);
}

export function hasInlineUuid(value: string): boolean {
  UUID_INLINE_RE.lastIndex = 0;
  try {
    return UUID_INLINE_RE.test(value);
  } finally {
    UUID_INLINE_RE.lastIndex = 0;
  }
}

export function isExactIso8601(value: string): boolean {
  const match = ISO8601_EXACT_RE.exec(value);
  return match !== null && isValidIsoParts(match);
}

export function hasInlineIso8601(value: string): boolean {
  ISO8601_INLINE_RE.lastIndex = 0;
  try {
    let match: RegExpExecArray | null;
    while ((match = ISO8601_INLINE_RE.exec(value)) !== null) {
      const exact = ISO8601_EXACT_RE.exec(match[0]);
      if (exact !== null && isValidIsoParts(exact)) {
        return true;
      }
    }
    return false;
  } finally {
    ISO8601_INLINE_RE.lastIndex = 0;
  }
}

export function classifyUnixTimestamp(
  value: unknown
): "seconds" | "milliseconds" | null {
  if (typeof value !== "number" || !Number.isSafeInteger(value)) {
    return null;
  }
  if (value >= UNIX_SECONDS_MIN && value <= UNIX_SECONDS_MAX) {
    return "seconds";
  }
  if (value >= UNIX_MILLIS_MIN && value <= UNIX_MILLIS_MAX) {
    return "milliseconds";
  }
  return null;
}

export function uuidNormalizer(
  options: ShapeNormalizerOptions = {}
): RequestNormalizer {
  const placeholder = options.placeholder ?? "<uuid>";
  const inline = options.inline ?? false;
  const paths = options.paths;
  return (request, context) =>
    mapRequestValues(request, context, (value, ctx) => {
      if (typeof value !== "string" || !matchesNormalizerPath(ctx.path, paths)) {
        return value;
      }
      if (inline) {
        return value.replace(UUID_INLINE_RE, () => placeholder);
      }
      return UUID_EXACT_RE.test(value) ? placeholder : value;
    });
}

export function iso8601Normalizer(
  options: ShapeNormalizerOptions = {}
): RequestNormalizer {
  const placeholder = options.placeholder ?? "<iso8601>";
  const inline = options.inline ?? false;
  const paths = options.paths;
  return (request, context) =>
    mapRequestValues(request, context, (value, ctx) => {
      if (typeof value !== "string" || !matchesNormalizerPath(ctx.path, paths)) {
        return value;
      }
      if (inline) {
        return value.replace(ISO8601_INLINE_RE, (...args) => {
          const full = args[0] as string;
          const match = ISO8601_EXACT_RE.exec(full);
          return match && isValidIsoParts(match) ? placeholder : full;
        });
      }
      const match = ISO8601_EXACT_RE.exec(value);
      return match && isValidIsoParts(match) ? placeholder : value;
    });
}

export function unixTimestampNormalizer(
  options: UnixTimestampNormalizerOptions = {}
): RequestNormalizer {
  const unit = options.unit ?? "auto";
  const secondsPlaceholder = options.secondsPlaceholder ?? "<unix-s>";
  const millisecondsPlaceholder = options.millisecondsPlaceholder ?? "<unix-ms>";
  const paths = options.paths;
  return (request, context) =>
    mapRequestValues(request, context, (value, ctx) => {
      if (
        typeof value !== "number" ||
        !Number.isSafeInteger(value) ||
        !matchesNormalizerPath(ctx.path, paths)
      ) {
        return value;
      }
      if (
        (unit === "auto" || unit === "seconds") &&
        value >= UNIX_SECONDS_MIN &&
        value <= UNIX_SECONDS_MAX
      ) {
        return secondsPlaceholder;
      }
      if (
        (unit === "auto" || unit === "milliseconds") &&
        value >= UNIX_MILLIS_MIN &&
        value <= UNIX_MILLIS_MAX
      ) {
        return millisecondsPlaceholder;
      }
      return value;
    });
}

export function patternNormalizer(
  options: PatternNormalizerOptions
): RequestNormalizer {
  if (!(options.pattern instanceof RegExp)) {
    throw new TypeError("patternNormalizer requires a RegExp pattern");
  }
  const placeholder = options.placeholder;
  const inline = options.inline ?? false;
  const paths = options.paths;
  const baseFlags = options.pattern.flags.replace(/[gy]/g, "");
  const exactRe = new RegExp(
    `^(?:${options.pattern.source})$`,
    baseFlags.replace(/m/g, "")
  );
  const globalRe = new RegExp(options.pattern.source, `${baseFlags}g`);

  return (request, context) =>
    mapRequestValues(request, context, (value, ctx) => {
      if (typeof value !== "string" || !matchesNormalizerPath(ctx.path, paths)) {
        return value;
      }
      if (inline) {
        globalRe.lastIndex = 0;
        return value.replace(globalRe, () => placeholder);
      }
      exactRe.lastIndex = 0;
      return exactRe.test(value) ? placeholder : value;
    });
}

export function fieldNormalizer(
  paths: readonly string[],
  transform: ValueNormalizer
): RequestNormalizer {
  if (!Array.isArray(paths) || paths.length === 0) {
    throw new TypeError("fieldNormalizer requires at least one path");
  }
  const scopedPaths = [...paths];
  return (request, context) =>
    mapRequestValues(request, context, (value, ctx) => {
      if (!matchesNormalizerPath(ctx.path, scopedPaths)) {
        return value;
      }
      return transform(value, ctx);
    });
}

function normalizeVolatileScalar(value: unknown): unknown {
  if (typeof value === "string") {
    if (["<uuid>", "<iso8601>", "<unix-s>", "<unix-ms>", "<int>", "<string>"].includes(value)) return value;
    if (UUID_EXACT_RE.test(value)) {
      return "<uuid>";
    }
    const isoMatch = ISO8601_EXACT_RE.exec(value);
    if (isoMatch && isValidIsoParts(isoMatch)) {
      return "<iso8601>";
    }
    return "<string>";
  }
  if (typeof value === "number" && Number.isSafeInteger(value)) {
    if (value >= UNIX_SECONDS_MIN && value <= UNIX_SECONDS_MAX) {
      return "<unix-s>";
    }
    if (value >= UNIX_MILLIS_MIN && value <= UNIX_MILLIS_MAX) {
      return "<unix-ms>";
    }
    return "<int>";
  }
  return value;
}

export function volatileFieldsPreset(
  options: VolatileFieldsPresetOptions = {}
): RequestNormalizer {
  const keySet = new Set<string>(options.keys ?? DEFAULT_VOLATILE_KEYS);
  for (const extra of options.extraKeys ?? []) {
    keySet.add(extra);
  }
  const paths = options.paths?.length ? [...options.paths] : undefined;

  return (request, context) =>
    mapRequestValues(request, context, (value, ctx) => {
      const leaf = ctx.propertyKey;
      if (leaf === undefined || !keySet.has(leaf)) {
        return value;
      }
      if (!matchesNormalizerPath(ctx.path, paths)) {
        return value;
      }
      return normalizeVolatileScalar(value);
    });
}

export function applyRequestNormalizers(
  request: CassetteInteractionRequestV1,
  normalizers: readonly RequestNormalizer[],
  context: RequestNormalizerContext
): CassetteInteractionRequestV1 {
  let current = mapRequestValues(request, context, (val) => val);
  for (const normalizer of normalizers) {
    current = normalizer(current, context);
  }
  return current;
}
