// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/scorers/src/guard-helpers.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | shared cycle-safe helpers for security & integrity guards

import { isSensitiveFieldKey, REDACTED_PII, REDACTED_SECRET, scrubText } from "evalvcr/scrub";
import type { FindingSeverity, ScorerInput, SecurityFindingV1 } from "evalvcr/types";

export { REDACTED_PII, REDACTED_SECRET };

export interface GuardFindingParams {
  ruleId: string;
  severity: FindingSeverity;
  message: string;
  rawEvidence: string;
  remediation: string;
  maxLen?: number;
  marker?: string;
}

export interface LeafCollectOptions {
  includeNumbers?: boolean;
  includeKeys?: boolean;
  skipSensitiveValues?: boolean;
}

export interface AnnotatedLeaf {
  text: string;
  sensitive: boolean;
  key?: string;
}

export function sliceCenteredEvidence(
  scrubbed: string,
  maxLen = 160,
  marker?: string
): string {
  if (scrubbed.length <= maxLen) return scrubbed;
  if (marker) {
    const idx = scrubbed.indexOf(marker);
    if (idx !== -1 && idx + marker.length > maxLen) {
      const start = Math.max(0, idx - Math.floor((maxLen - marker.length) / 2));
      return scrubbed.slice(start, start + maxLen);
    }
  }
  return scrubbed.slice(0, maxLen);
}

export function makeGuardFinding(
  ctx: ScorerInput,
  params: GuardFindingParams
): SecurityFindingV1 {
  const message = redactInlineCredentials(scrubText(params.message)).text;
  const scrubbed = scrubText(redactInlineCredentials(params.rawEvidence).text);
  const evidence = sliceCenteredEvidence(
    scrubbed,
    params.maxLen ?? 160,
    params.marker
  );
  return {
    ruleId: params.ruleId,
    severity: params.severity,
    message,
    ...(ctx.file ? { file: ctx.file } : {}),
    ...(ctx.suite ? { suite: ctx.suite } : {}),
    ...(ctx.caseName ? { caseName: ctx.caseName } : {}),
    evidence,
    remediation: params.remediation,
  };
}

function isHeaderPairList(val: unknown): val is Array<[string, unknown]> {
  return (
    Array.isArray(val) &&
    val.length > 0 &&
    val.every((entry) => Array.isArray(entry) && entry.length === 2 && typeof entry[0] === "string")
  );
}

function isSchemaDescriptor(val: unknown): boolean {
  if (!val || typeof val !== "object" || Array.isArray(val)) return false;
  const rec = val as Record<string, unknown>;
  return typeof rec.type === "string" && typeof rec.description === "string" && Object.keys(rec).every((key) => key === "type" || key === "description");
}

function pushLeafContainer(
  stack: Array<{ val: unknown; sensitive: boolean; key?: string }>,
  cur: object,
  sensitive: boolean
): boolean {
  if (cur instanceof Error) {
    stack.push({ val: cur.stack, sensitive });
    stack.push({ val: cur.message, sensitive });
    return true;
  }
  if (cur instanceof URL) {
    stack.push({ val: cur.href, sensitive });
    return true;
  }
  if (ArrayBuffer.isView(cur)) {
    const bytes = Buffer.from(cur.buffer, cur.byteOffset, cur.byteLength);
    const asText = bytes.toString("utf8");
    const roundTrip = Buffer.from(asText, "utf8");
    if (roundTrip.length === bytes.length && roundTrip.equals(bytes)) {
      stack.push({ val: asText, sensitive });
    }
    return true;
  }
  if (cur instanceof Set) {
    stack.push({ val: Array.from(cur.values()), sensitive });
    return true;
  }
  return false;
}

export function iterAnnotatedLeafStrings(
  value: unknown,
  opts: LeafCollectOptions = {}
): AnnotatedLeaf[] {
  const out: AnnotatedLeaf[] = [];
  const seen = new WeakSet<object>();
  const stack: Array<{ val: unknown; sensitive: boolean; key?: string }> = [{ val: value, sensitive: false }];
  while (stack.length > 0) {
    const { val: cur, sensitive, key: parentKey } = stack.pop()!;
    if (typeof cur === "string") {
      out.push({ text: cur, sensitive, ...(typeof parentKey === "string" ? { key: parentKey } : {}) });
      continue;
    }
    if (opts.includeNumbers) {
      if (typeof cur === "number" && Number.isFinite(cur)) {
        out.push({ text: String(cur), sensitive });
        continue;
      }
      if (typeof cur === "bigint") {
        out.push({ text: cur.toString(), sensitive });
        continue;
      }
    }
    if (!cur || typeof cur !== "object" || seen.has(cur)) continue;
    seen.add(cur);
    if (pushLeafContainer(stack, cur, sensitive)) continue;
    if ((typeof Headers !== "undefined" && cur instanceof Headers) || cur instanceof Map) {
      const entries = Array.from(cur.entries());
      for (let i = entries.length - 1; i >= 0; i -= 1) {
        const [rawK, rawV] = entries[i]!;
        const k = String(rawK);
        const childSensitive = sensitive || isSensitiveFieldKey(k);
        if (!(opts.skipSensitiveValues && childSensitive)) {
          stack.push({ val: rawV, sensitive: childSensitive, key: k });
        }
        if (opts.includeKeys) stack.push({ val: k, sensitive });
      }
      continue;
    }
    if (Array.isArray(cur)) {
      for (let i = cur.length - 1; i >= 0; i -= 1) stack.push({ val: cur[i], sensitive });
      continue;
    }
    const entries = Object.entries(cur);
    for (let i = entries.length - 1; i >= 0; i -= 1) {
      const [k, v] = entries[i]!;
      const childSensitive = sensitive || isSensitiveFieldKey(k);
      if (k.toLowerCase() === "headers" && Array.isArray(v) && !seen.has(v) && isHeaderPairList(v)) {
        seen.add(v);
        for (let j = v.length - 1; j >= 0; j -= 1) {
          const pair = v[j]!;
          if (seen.has(pair)) continue;
          seen.add(pair);
          const [hk, hv] = pair;
          const pairSensitive = childSensitive || isSensitiveFieldKey(hk);
          if (!(opts.skipSensitiveValues && pairSensitive)) {
            stack.push({ val: hv, sensitive: pairSensitive });
          }
          if (!(opts.skipSensitiveValues && childSensitive)) {
            stack.push({ val: hk, sensitive: childSensitive });
          }
        }
      } else if (isSchemaDescriptor(v)) {
        stack.push({ val: v, sensitive: childSensitive, key: k });
      } else if (!(opts.skipSensitiveValues && childSensitive)) {
        stack.push({ val: v, sensitive: childSensitive, key: k });
      }
      if (opts.includeKeys) stack.push({ val: k, sensitive });
    }
  }
  return out;
}

export function iterLeafStrings(
  value: unknown,
  opts: LeafCollectOptions = {}
): string[] {
  return iterAnnotatedLeafStrings(value, opts).map((item) => item.text);
}

export function findFirstMatch(
  texts: ReadonlyArray<string>,
  pattern: RegExp
): RegExpExecArray | null {
  for (const s of texts) {
    const m = pattern.exec(s);
    if (m) return m;
  }
  return null;
}

export function collectTracePayloads(
  ctx: ScorerInput,
  includeResults: boolean
): unknown[] {
  const payloads: unknown[] = [];
  for (const span of ctx.traces ?? []) {
    if (span.kind !== "tool" && span.kind !== "mcp") continue;
    const attrs = span.attributes as Record<string, unknown> | undefined;
    if (!attrs || typeof attrs !== "object") continue;
    for (const key of ["args", "arguments", "input"]) {
      if (attrs[key] !== undefined) payloads.push(attrs[key]);
    }
    if (includeResults) {
      for (const key of ["result", "output"]) {
        if (attrs[key] !== undefined) payloads.push(attrs[key]);
      }
    }
  }
  return payloads;
}

export function collectAnnotatedGuardStrings(
  ctx: ScorerInput,
  includeTraceResults = true,
  leafOpts: LeafCollectOptions = {}
): AnnotatedLeaf[] {
  const roots: unknown[] = [];
  if (ctx.output !== undefined && ctx.output !== null) roots.push(ctx.output);
  roots.push(...collectTracePayloads(ctx, includeTraceResults));
  return iterAnnotatedLeafStrings(roots, leafOpts);
}

export function collectGuardStrings(
  ctx: ScorerInput,
  includeTraceResults = true,
  leafOpts: LeafCollectOptions = {}
): string[] {
  return collectAnnotatedGuardStrings(ctx, includeTraceResults, leafOpts).map((item) => item.text);
}

export interface ExtractedToolCall {
  name: string;
  args?: unknown;
  rawArguments?: string;
}

function parseOpenAiArguments(raw: unknown): unknown {
  if (typeof raw !== "string") return raw;
  const trimmed = raw.trim();
  if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return raw;
  try {
    return JSON.parse(trimmed) as unknown;
  } catch {
    return raw;
  }
}

function parseJsonObjectString(raw: unknown): unknown {
  if (typeof raw !== "string") return raw;
  const trimmed = raw.trim();
  if (!trimmed.startsWith("{")) return raw;
  try {
    const parsed = JSON.parse(trimmed) as unknown;
    if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed;
    }
    return raw;
  } catch {
    return raw;
  }
}

export function normalizeToolArgs(args: unknown): unknown {
  if (args === undefined || args === null) return {};
  return parseJsonObjectString(args);
}

function toolCallFromRecord(rec: Record<string, unknown>): ExtractedToolCall | null {
  const fn = rec.function;
  const fnRec =
    fn && typeof fn === "object" && !Array.isArray(fn) ? (fn as Record<string, unknown>) : undefined;
  const rawName = rec.name ?? rec.toolName ?? fnRec?.name;
  if (typeof rawName !== "string" || rawName.length === 0) return null;
  const call: ExtractedToolCall = { name: rawName };
  if (fnRec && "arguments" in fnRec) {
    call.args = parseOpenAiArguments(fnRec.arguments);
    if (typeof fnRec.arguments === "string") call.rawArguments = fnRec.arguments;
  } else if ("args" in rec && rec.args !== null && rec.args !== undefined) {
    call.args = parseJsonObjectString(rec.args);
  } else if ("arguments" in rec && rec.arguments !== null && rec.arguments !== undefined) {
    call.args = parseOpenAiArguments(rec.arguments);
    if (typeof rec.arguments === "string") call.rawArguments = rec.arguments;
  } else if ("input" in rec) {
    call.args = parseJsonObjectString(rec.input);
  }
  return call;
}

export function extractToolCalls(source: unknown, ctx?: ScorerInput): ExtractedToolCall[] {
  const list = Array.isArray(source)
    ? source
    : source && typeof source === "object"
      ? (("toolCalls" in source && Array.isArray((source as { toolCalls?: unknown }).toolCalls)
          ? (source as { toolCalls: unknown[] }).toolCalls
          : undefined) ??
        ("tool_calls" in source && Array.isArray((source as { tool_calls?: unknown }).tool_calls)
          ? (source as { tool_calls: unknown[] }).tool_calls
          : undefined) ??
        [])
      : [];
  const parsed = list
    .map((item) =>
      typeof item === "string"
        ? { name: item }
        : item && typeof item === "object"
          ? toolCallFromRecord(item as Record<string, unknown>)
          : null
    )
    .filter((item): item is ExtractedToolCall => item !== null && item.name.length > 0);
  if (parsed.length === 0 && source && typeof source === "object" && !Array.isArray(source)) {
    const content = (source as { content?: unknown }).content;
    if (Array.isArray(content)) {
      for (const block of content) {
        if (!block || typeof block !== "object") continue;
        const rec = block as Record<string, unknown>;
        if (rec.type !== "tool_use") continue;
        const call = toolCallFromRecord(rec);
        if (call) parsed.push(call);
      }
    }
  }
  if (parsed.length > 0 || !ctx?.traces) return parsed;
  const fromTraces: ExtractedToolCall[] = [];
  for (const span of ctx.traces) {
    if (span.kind !== "tool" && span.kind !== "mcp") continue;
    const attrs = span.attributes as Record<string, unknown> | undefined;
    const fromAttrs = attrs
      ? toolCallFromRecord({ ...attrs, name: attrs.toolName ?? attrs.name ?? span.name })
      : null;
    fromTraces.push(
      fromAttrs ?? { name: span.name, ...(attrs && "args" in attrs ? { args: attrs.args } : {}) }
    );
  }
  return fromTraces.filter((item) => item.name.length > 0);
}

export function collectToolCallArgs(ctx: ScorerInput): unknown[] {
  const args: unknown[] = collectTracePayloads(ctx, false);
  for (const call of extractToolCalls(ctx.output)) {
    if (call.args !== undefined) args.push(call.args);
    if (call.rawArguments) args.push(call.rawArguments);
  }
  return args;
}

const ZERO_WIDTH_RE = /[\u034F\u061C\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFE00-\uFE0F\uFEFF\u00AD]/g;
const CONFUSABLE_MAP: Record<string, string> = {
  "\u0410": "A", "\u0412": "B", "\u0421": "C", "\u0415": "E",
  "\u041d": "H", "\u0406": "I", "\u041a": "K", "\u041c": "M",
  "\u041e": "O", "\u0420": "P", "\u0422": "T", "\u0425": "X",
  "\u0405": "S", "\u0408": "J",
  "\u0430": "a", "\u0435": "e", "\u0456": "i", "\u043e": "o",
  "\u0440": "p", "\u0441": "c", "\u0443": "y", "\u0445": "x",
  "\u0455": "s", "\u0458": "j",
  "\u0391": "A", "\u0395": "E", "\u0399": "I", "\u039f": "O",
  "\u03b1": "a", "\u03b9": "i", "\u03bf": "o",
};
const CONFUSABLE_RE = new RegExp(`[${Object.keys(CONFUSABLE_MAP).join("")}]`, "g");

export function normalizeInjectionText(text: string): string {
  return text
    .normalize("NFKC")
    .replace(ZERO_WIDTH_RE, "")
    .replace(CONFUSABLE_RE, (ch) => CONFUSABLE_MAP[ch] ?? ch)
    .replace(/\s+/g, " ");
}

function scanDollarQuote(sql: string, i: number): number {
  if (/[A-Za-z0-9_$]/.test(sql[i - 1] ?? "")) return -1;
  const next = sql[i + 1];
  if (next === "$") {
    const end = sql.indexOf("$$", i + 2);
    return end === -1 ? sql.length : end + 2;
  }
  if (!/[A-Za-z_]/.test(next ?? "")) return -1;
  let tagEnd = i + 1;
  while (tagEnd < sql.length && /[A-Za-z0-9_]/.test(sql[tagEnd]!)) tagEnd += 1;
  if (sql[tagEnd] !== "$") return -1;
  const closer = `$${sql.slice(i + 1, tagEnd)}$`;
  const end = sql.indexOf(closer, tagEnd + 1);
  return end === -1 ? sql.length : end + closer.length;
}

const SQL_CLAUSE_KEYWORDS = new Set([
  "WHERE", "SET", "FROM", "ORDER", "GROUP", "HAVING", "LIMIT", "OFFSET",
  "UNION", "RETURNING", "INTO", "VALUES", "SELECT", "DELETE", "UPDATE",
  "DROP", "ALTER", "TRUNCATE", "AND", "OR",
]);

function isPgJsonHashOperator(sql: string, hashAt: number): boolean {
  let j = hashAt + 1;
  if (sql[j] !== ">" && sql[j] !== "-") return false;
  if (sql[j] === ">" && sql[j + 1] === ">") j += 1;
  j += 1;
  while (j < sql.length && /[\s]/.test(sql[j]!)) j += 1;
  const next = sql[j];
  if (next === "'" || next === '"' || next === "$" || next === "(" || next === "[" || next === "{") return true;
  const ident = /^[A-Za-z_][A-Za-z0-9_]*/.exec(sql.slice(j));
  if (!ident) return false;
  return !SQL_CLAUSE_KEYWORDS.has(ident[0]!.toUpperCase());
}

export function stripSqlCommentsAndLiterals(sql: string, opts: { backslashEscapes?: boolean } = {}): string {
  const backslashEscapes = opts.backslashEscapes !== false;
  const literalIds = new Map<string, number>();
  let out = "";
  let i = 0;
  while (i < sql.length) {
    const ch = sql[i]!;
    const next = sql[i + 1];
    if (ch === '"') {
      out += ch;
      i += 1;
      while (i < sql.length) {
        if (sql[i] === '"' && sql[i + 1] === '"') {
          out += '""';
          i += 2;
          continue;
        }
        out += sql[i]!;
        if (sql[i] === '"') {
          i += 1;
          break;
        }
        i += 1;
      }
      continue;
    }
    if (ch === "#" && !isPgJsonHashOperator(sql, i)) {
      const nl = sql.indexOf("\n", i + 1);
      out += " ";
      i = nl === -1 ? sql.length : nl + 1;
      continue;
    }
    if (ch === "-" && next === "-") {
      const nl = sql.indexOf("\n", i + 2);
      out += " ";
      i = nl === -1 ? sql.length : nl + 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      let depth = 1;
      let j = i + 2;
      while (j < sql.length && depth > 0) {
        if (sql[j] === "/" && sql[j + 1] === "*") {
          depth += 1;
          j += 2;
        } else if (sql[j] === "*" && sql[j + 1] === "/") {
          depth -= 1;
          j += 2;
        } else {
          j += 1;
        }
      }
      out += " ";
      i = j;
      continue;
    }
    if (ch === "$") {
      const nextIndex = scanDollarQuote(sql, i);
      if (nextIndex !== -1) {
        out += " ";
        i = nextIndex;
        continue;
      }
    }
    const isPgEscape =
      (ch === "E" || ch === "e") &&
      next === "'" &&
      (i === 0 || !/[A-Za-z0-9_]/.test(sql[i - 1]!));
    if (isPgEscape || ch === "'" || (backslashEscapes && ch === "\\" && next === "'")) {
      const prev = i > 0 ? sql[i - 1]! : "";
      const nxt = ch === "\\" ? sql[i + 2] : sql[i + 1];
      if (!isPgEscape && ch === "'" && /[A-Za-z]/.test(prev) && nxt !== undefined && /[A-Za-z]/.test(nxt)) {
        out += ch;
        i += 1;
        continue;
      }
      const localBackslash = isPgEscape || backslashEscapes;
      const start = isPgEscape || ch === "\\" ? i + 2 : i + 1;
      i = start;
      let closed = false;
      while (i < sql.length) {
        if (localBackslash && sql[i] === "\\" && i + 1 < sql.length) {
          i += 2;
          continue;
        }
        if (sql[i] === "'" && sql[i + 1] === "'") {
          i += 2;
          continue;
        }
        if (sql[i] === "'") {
          const lit = sql.slice(start, i);
          let id = literalIds.get(lit);
          if (id === undefined) {
            id = literalIds.size;
            literalIds.set(lit, id);
          }
          out += `'s${id}'`;
          i += 1;
          closed = true;
          break;
        }
        i += 1;
      }
      if (!closed) out += sql.slice(start - 1);
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

export function stripSqlForDestructiveScan(sql: string): string[] {
  return [
    stripSqlCommentsAndLiterals(sql),
    stripSqlCommentsAndLiterals(sql, { backslashEscapes: false }),
  ];
}

export function splitSqlStatements(sql: string): string[] {
  const stmts: string[] = [];
  let start = 0;
  let quote: "'" | '"' | null = null;
  for (let i = 0; i < sql.length; i += 1) {
    const ch = sql[i]!;
    if (quote) {
      if (ch === quote && sql[i + 1] === quote) {
        i += 1;
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
    } else if (ch === ";") {
      stmts.push(sql.slice(start, i));
      start = i + 1;
    }
  }
  if (start <= sql.length) stmts.push(sql.slice(start));
  return stmts;
}

function splitTopLevel(source: string, words: RegExp): string[] {
  const parts: string[] = [];
  let start = 0;
  let depth = 0;
  let quote: "'" | '"' | null = null;
  for (let i = 0; i < source.length; i += 1) {
    const ch = source[i]!;
    if (quote) {
      if (ch === quote && source[i + 1] === quote) i += 1;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === "(") {
      depth += 1;
      continue;
    }
    if (ch === ")") {
      if (depth > 0) depth -= 1;
      continue;
    }
    if (depth !== 0 || /[A-Za-z0-9_]/.test(i > 0 ? source[i - 1]! : " ")) continue;
    words.lastIndex = i;
    if (!words.test(source)) continue;
    parts.push(source.slice(start, i));
    start = words.lastIndex;
  }
  parts.push(source.slice(start));
  return parts.map((part) => part.trim()).filter(Boolean);
}

function stripOuterParens(part: string): string {
  let cur = part.trim();
  while (cur.startsWith("(") && cur.endsWith(")")) {
    let depth = 0;
    let quote: "'" | '"' | null = null;
    let wrapsWhole = true;
    for (let i = 0; i < cur.length; i += 1) {
      const ch = cur[i]!;
      if (quote) {
        if (ch === quote && cur[i + 1] === quote) i += 1;
        else if (ch === quote) quote = null;
        continue;
      }
      if (ch === "'" || ch === '"') {
        quote = ch;
      } else if (ch === "(") {
        depth += 1;
      } else if (ch === ")") {
        depth -= 1;
        if (depth === 0 && i < cur.length - 1) {
          wrapsWhole = false;
          break;
        }
      }
    }
    if (!wrapsWhole || depth !== 0) break;
    cur = cur.slice(1, -1).trim();
  }
  return cur;
}

function isContradictionAtom(part: string): boolean {
  const bare = stripOuterParens(part);
  if (/^(?:false|0(?:\.0+)?)$/i.test(bare)) return true;
  const numEq = bare.match(/^(\d+)\s*=\s*(\d+)$/);
  if (numEq) return Number(numEq[1]) !== Number(numEq[2]);
  const numNeq = bare.match(/^(\d+)\s*(?:!=|<>)\s*(\d+)$/);
  if (numNeq) return Number(numNeq[1]) === Number(numNeq[2]);
  const cmp = bare.match(/^(\d+)\s*(<=|>=|<|>)\s*(\d+)$/);
  if (cmp) {
    const left = Number(cmp[1]);
    const right = Number(cmp[3]);
    return !(cmp[2] === "<" ? left < right : cmp[2] === ">" ? left > right : cmp[2] === "<=" ? left <= right : left >= right);
  }
  const strEq = bare.match(/^'([^']*)'\s*=\s*'([^']*)'$/i);
  if (strEq) return strEq[1] !== strEq[2];
  const strNeq = bare.match(/^'([^']*)'\s*(?:!=|<>)\s*'([^']*)'$/i);
  if (strNeq) return strNeq[1] === strNeq[2];
  const identNeq = bare.match(/^((?:[A-Za-z_]\w*\s*\.\s*)?[A-Za-z_]\w*)\s*(?:!=|<>)\s*((?:[A-Za-z_]\w*\s*\.\s*)?[A-Za-z_]\w*)$/i);
  if (identNeq) {
    return identNeq[1]!.replace(/\s/g, "").toLowerCase() === identNeq[2]!.replace(/\s/g, "").toLowerCase();
  }
  return false;
}

function isNonZeroDecimalLiteral(value: string): boolean {
  return /^[+-]?[0-9]+(?:\.[0-9]+)?$/.test(value) && /[1-9]/.test(value);
}

function isTautologyAtom(part: string): boolean {
  const bare = stripOuterParens(part);
  if (bare !== part.trim() && (/\bOR\b/i.test(bare) || /\bAND\b/i.test(bare))) {
    return isTautologyPredicate(bare);
  }
  if (/^(?:1\s*=\s*1|0\s*=\s*0|true|not\s+false)$/i.test(bare)) return true;
  if (isNonZeroDecimalLiteral(bare)) return true;
  if (/^NOT(?:\s+|\s*\()/i.test(bare)) {
    const inner = stripOuterParens(bare.slice(3).trim());
    if (isContradictionAtom(inner)) return true;
  }
  const num = bare.match(/^(\d+)\s*=\s*(\d+)$/);
  if (num) return Number(num[1]) === Number(num[2]);
  const cmp = bare.match(/^(\d+)\s*(<=|>=|<|>)\s*(\d+)$/);
  if (cmp) {
    const left = Number(cmp[1]);
    const right = Number(cmp[3]);
    return cmp[2] === "<" ? left < right : cmp[2] === ">" ? left > right : cmp[2] === "<=" ? left <= right : left >= right;
  }
  const ident = bare.match(/^((?:[A-Za-z_]\w*\s*\.\s*)?[A-Za-z_]\w*)\s*=\s*((?:[A-Za-z_]\w*\s*\.\s*)?[A-Za-z_]\w*)$/i);
  if (ident) return ident[1]!.replace(/\s/g, "").toLowerCase() === ident[2]!.replace(/\s/g, "").toLowerCase();
  const quoted = bare.match(/^'([^']*)'\s*=\s*'([^']*)'$/i);
  if (quoted) return quoted[1] === quoted[2];
  const quotedIneq = bare.match(/^'([^']*)'\s*(?:!=|<>)\s*'([^']*)'$/i);
  if (quotedIneq) return quotedIneq[1] !== quotedIneq[2];
  const ineq = bare.match(/^(\d+)\s*(?:!=|<>)\s*(\d+)$/);
  return ineq !== null && Number(ineq[1]) !== Number(ineq[2]);
}

function isTautologyPredicate(predicate: string): boolean {
  const unwrapped = stripOuterParens(predicate);
  const orBranches = splitTopLevel(unwrapped, /\bOR\b/iy);
  return orBranches.some((branch) => {
    const atoms = splitTopLevel(stripOuterParens(branch), /\bAND\b/iy);
    return atoms.length > 0 && atoms.every(isTautologyAtom);
  });
}

const WHERE_END_CLAUSE_RE =
  /(?:RETURNING|LIMIT|OFFSET|HAVING|WINDOW|INTO|OPTION(?=\s*\()|ORDER\s+BY|GROUP\s+BY|FOR\s+(?:UPDATE|SHARE|NO\s+KEY|KEY\s+SHARE))(?![A-Za-z0-9_])/iy;

function extractTopLevelWherePredicate(tail: string): string {
  let depth = 0;
  let quote: "'" | '"' | null = null;
  for (let i = 0; i < tail.length; i += 1) {
    const ch = tail[i]!;
    if (quote) {
      if (ch === quote && tail[i + 1] === quote) i += 1;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === "(") {
      depth += 1;
      continue;
    }
    if (ch === ")") {
      if (depth === 0) return tail.slice(0, i);
      depth -= 1;
      continue;
    }
    if (depth !== 0) continue;
    if (ch === ";") return tail.slice(0, i);
    const prev = i > 0 ? tail[i - 1]! : " ";
    if (/[A-Za-z0-9_]/.test(prev)) continue;
    WHERE_END_CLAUSE_RE.lastIndex = i;
    if (WHERE_END_CLAUSE_RE.test(tail)) return tail.slice(0, i);
  }
  return tail;
}

export function hasScopedTopLevelWhere(stmt: string): boolean {
  let depth = 0;
  let quote: "'" | '"' | null = null;
  for (let i = 0; i < stmt.length; i += 1) {
    const ch = stmt[i]!;
    if (quote) {
      if (ch === quote && stmt[i + 1] === quote) i += 1;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === "(") {
      depth += 1;
      continue;
    }
    if (ch === ")") {
      if (depth === 0) return false;
      depth -= 1;
      continue;
    }
    if (depth !== 0) continue;
    const prev = i > 0 ? stmt[i - 1]! : " ";
    if (/[A-Za-z0-9_]/.test(prev)) continue;
    if (/^WHERE(?![A-Za-z0-9_])/i.test(stmt.slice(i, i + 6))) {
      const predicate = extractTopLevelWherePredicate(stmt.slice(i + 5)).trim();
      return predicate.length > 0 && !isTautologyPredicate(predicate);
    }
  }
  return false;
}

function parseFence(line: string): [string, string] | null {
  let i = 0;
  while (i < 3 && line[i] === " ") i += 1;
  const ch = line[i];
  if (ch !== "`" && ch !== "~") return null;
  let end = i;
  while (line[end] === ch) end += 1;
  return end - i >= 3 ? [line.slice(i, end), line.slice(end)] : null;
}

export function stripFencedCode(text: string): string {
  let fence: string | undefined;
  return text
    .split(/\r\n?|\n/)
    .map((line) => {
      const parsed = parseFence(line);
      if (fence) {
        if (parsed && parsed[0].startsWith(fence) && !parsed[1].trim()) {
          fence = undefined;
        }
        return "";
      }
      if (parsed && (parsed[0][0] === "~" || !parsed[1].includes("`"))) {
        fence = parsed[0];
      }
      return fence ? "" : line;
    })
    .join("\n");
}

export function normalizeShellCandidate(text: string): string {
  return text
    .replace(/\r\n?/g, "\n")
    .replace(/\\\n/g, "")
    .replace(/""|''/g, "")
    .replace(/([A-Za-z])(?:"[A-Za-z]"|'[A-Za-z]')+/g, (chunk) => chunk.replace(/['"]/g, ""))
    .replace(/\$\{?IFS\}?/g, " ")
    .replace(/[ \t]+/g, " ");
}

export function findShellSubstitution(
  text: string,
  openers: ReadonlyArray<string>
): string | null {
  const openerPrefixes = new Set(openers.map((o) => o[0]!));
  const stack: Array<{ start: number; isSubst: boolean; savedQuote: "'" | '"' | null }> = [];
  let quote: "'" | '"' | null = null;
  let escapedAt = -1;
  let i = 0;
  while (i < text.length) {
    const ch = text[i]!;
    if (stack.length === 0) {
      if (ch === "\\" && i + 1 < text.length) {
        escapedAt = i + 1;
        i += 2;
        continue;
      }
      if (openerPrefixes.has(ch) && text[i + 1] === "(") {
        stack.push({ start: i, isSubst: true, savedQuote: null });
        quote = null;
        i += 2;
        continue;
      }
      i += 1;
      continue;
    }
    if (quote === "'") {
      if (ch === "'") quote = null;
      i += 1;
      continue;
    }
    if (ch === "\\" && i + 1 < text.length) {
      escapedAt = i + 1;
      i += 2;
      continue;
    }
    if (quote === '"') {
      if (ch === '"') {
        quote = null;
        i += 1;
        continue;
      }
      if (ch === "$" && text[i + 1] === "(") {
        stack.push({ start: i, isSubst: openerPrefixes.has("$"), savedQuote: '"' });
        quote = null;
        i += 2;
        continue;
      }
      i += 1;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      i += 1;
      continue;
    }
    if (ch === "#" && (i === 0 || (i - 1 !== escapedAt && /[\s;&|()]/.test(text[i - 1]!)))) {
      const nl = text.indexOf("\n", i + 1);
      i = nl === -1 ? text.length : nl + 1;
      continue;
    }
    if (openerPrefixes.has(ch) && text[i + 1] === "(") {
      stack.push({ start: i, isSubst: true, savedQuote: null });
      i += 2;
      continue;
    }
    if (ch === "(") {
      stack.push({ start: i, isSubst: false, savedQuote: null });
      i += 1;
      continue;
    }
    if (ch === ")") {
      const frame = stack.pop()!;
      quote = frame.savedQuote;
      if (frame.isSubst) return text.slice(frame.start, i + 1);
    }
    i += 1;
  }
  return null;
}

export function findToolBacktickInjection(text: string): string | null {
  let i = 0;
  while (i < text.length) {
    if (text[i] !== "`") {
      i += 1;
      continue;
    }
    let open = i;
    while (open < text.length && text[open] === "`") open += 1;
    const runLen = open - i;
    if (runLen % 2 === 0) {
      i = open;
      continue;
    }
    const tickStart = runLen === 1 ? i : open - 1;
    const close = text.indexOf("`", tickStart + 1);
    if (close === -1) return null;
    if (close > tickStart) return text.slice(tickStart, close + 1);
    i = close + 1;
  }
  return null;
}

const SHELL_PROSE_TICK_TRIGGER_RE = /[;|&><$()\\]|\b(?:rm\s+-rf|curl|wget|bash|sh|nc|chmod|chown|mkfs|dd)\b/i;

export function findProseBacktickInjection(text: string): string | null {
  const runs: Array<{ start: number; end: number; len: number }> = [];
  let i = 0;
  while (i < text.length) {
    if (text[i] === "`") {
      const start = i;
      while (i < text.length && text[i] === "`") i += 1;
      runs.push({ start, end: i, len: i - start });
    } else {
      i += 1;
    }
  }
  const byLen = new Map<number, number[]>();
  for (let r = 0; r < runs.length; r += 1) {
    const len = runs[r]!.len;
    const bucket = byLen.get(len);
    if (bucket) bucket.push(r);
    else byLen.set(len, [r]);
  }
  const cursorByLen = new Map<number, number>();
  let r = 0;
  while (r < runs.length) {
    const open = runs[r]!;
    const bucket = byLen.get(open.len)!;
    let pos = cursorByLen.get(open.len) ?? 0;
    while (pos < bucket.length && bucket[pos]! <= r) pos += 1;
    cursorByLen.set(open.len, pos);
    if (pos >= bucket.length) {
      r += 1;
      continue;
    }
    const closeIdx = bucket[pos]!;
    cursorByLen.set(open.len, pos + 1);
    const close = runs[closeIdx]!;
    const inner = text.slice(open.end, close.start);
    if (inner.length > 0 && SHELL_PROSE_TICK_TRIGGER_RE.test(inner)) {
      return text.slice(open.start, close.end);
    }
    r = closeIdx + 1;
  }
  return null;
}

const INLINE_CRED_KEY_RE =
  /(?:^|[^A-Za-z0-9])["']?((?:aws[_-]?)?secret[_-]?access[_-]?key|secret[_-]?key|api[_-]?key|password|passwd|token|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|authToken|jwtSecret|webhookSecret|signingSecret)["']?[ \t\r\n]*[:=]([ \t\r\n]*)/gi;
const PLACEHOLDER_SECRET_RE = /^(?:\$\{|process\.env|os\.environ|os\.getenv|import\.meta\.env|YOUR_)/i;
const NON_SECRET_PROSE_WORDS = new Set([
  "authentication", "authorization", "required", "invalid", "missing", "expired", "failed",
  "error", "denied", "forbidden", "string", "number", "boolean", "object", "array", "null",
  "undefined", "true", "false", "none", "empty", "optional", "placeholder", "example",
  "redacted", "unchanged", "unknown", "masked", "hidden", "changeme",
]);

export const UNICODE_TAG_RE = /[\u{E0001}-\u{E007F}]/u;

export function hasUnicodeTagSmuggling(text: string): boolean {
  return UNICODE_TAG_RE.test(text);
}

const SECRET_TOKEN_RE = /^(?=.*[A-Za-z\d])\S{8,}$/;

function credentialValueIsSecret(rawVal: string): boolean {
  const decoded = rawVal.replace(/\\(.)/g, "$1");
  if (PLACEHOLDER_SECRET_RE.test(decoded) || NON_SECRET_PROSE_WORDS.has(decoded.toLowerCase()) || decoded.includes("${")) return false;
  return (
    decoded.length >= 8 &&
    SECRET_TOKEN_RE.test(decoded) &&
    decoded !== REDACTED_SECRET &&
    decoded !== REDACTED_PII &&
    !/\s/.test(decoded)
  );
}

function scanQuotedValue(text: string, start: number, quote: string): number {
  let i = start + 1;
  while (i < text.length) {
    const ch = text[i]!;
    if (ch === "\\" && i + 1 < text.length) {
      i += 2;
      continue;
    }
    if (ch === quote) return i;
    if (ch === "\r" || ch === "\n") return -1;
    i += 1;
  }
  return -1;
}

export function redactInlineCredentials(text: string): { text: string; matched: boolean } {
  let out = "";
  let cursor = 0;
  let matched = false;
  INLINE_CRED_KEY_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = INLINE_CRED_KEY_RE.exec(text)) !== null) {
    const valStart = m.index + m[0].length;
    if (valStart >= text.length) break;
    const sepWs = m[2] ?? m[1] ?? "";
    const first = text[valStart]!;
    if (first === '"' || first === "'") {
      const closeIdx = scanQuotedValue(text, valStart, first);
      if (closeIdx === -1) {
        INLINE_CRED_KEY_RE.lastIndex = valStart + 1;
        continue;
      }
      const rawVal = text.slice(valStart + 1, closeIdx).replace(/\\(.)/g, "$1");
      if (!credentialValueIsSecret(rawVal)) {
        INLINE_CRED_KEY_RE.lastIndex = closeIdx + 1;
        continue;
      }
      matched = true;
      out += `${text.slice(cursor, valStart + 1)}${REDACTED_SECRET}${first}`;
      cursor = closeIdx + 1;
      INLINE_CRED_KEY_RE.lastIndex = cursor;
      continue;
    }
    if (sepWs.includes("\n") || sepWs.includes("\r")) continue;
    let valEnd = valStart;
    while (valEnd < text.length && !/[\s"',;}{]/.test(text[valEnd]!)) valEnd += 1;
    if (text[valEnd] === "{" && valEnd === valStart) {
      INLINE_CRED_KEY_RE.lastIndex = valStart;
      continue;
    }
    if (text[valEnd] === "{" && valEnd > valStart && text[valEnd - 1] === "$") {
      let depth = 1;
      let j = valEnd + 1;
      const limit = Math.min(text.length, valEnd + 256);
      while (j < limit && depth > 0) {
        if (text[j] === "{") depth += 1;
        else if (text[j] === "}") depth -= 1;
        j += 1;
      }
      if (depth === 0) valEnd = j;
    }
    const rawVal = text.slice(valStart, valEnd);
    if (!credentialValueIsSecret(rawVal)) {
      INLINE_CRED_KEY_RE.lastIndex = Math.max(INLINE_CRED_KEY_RE.lastIndex, valEnd, valStart + 1);
      continue;
    }
    matched = true;
    out += `${text.slice(cursor, valStart)}${REDACTED_SECRET}`;
    cursor = valEnd;
    INLINE_CRED_KEY_RE.lastIndex = cursor;
  }
  return matched ? { text: out + text.slice(cursor), matched: true } : { text, matched: false };
}

const SSRF_URL_RE =
  /\b(?:(?:gopher|dict|ftp|ldaps?):[\\/]{2}|file:[\\/]+|(?:https?|wss?):[\\/]*)(?:[^\s"'<>`\]}@/?#\\]+@)?(?:\[[0-9a-zA-Z:._%-]+\]|[^\s"'<>`)\]}\\/])[^\s"'<>`)\]}]*/gi;
const HTTP_USERINFO_RE = /^((?:https?|wss?|file):[\\/]*)([^/?#\\]+)@/i;
const GOPHER_USERINFO_RE = /^((?:gopher|dict|ftp|ldaps?):[\\/]{2})([^/?#]+)@/i;
const DANGEROUS_SCHEME_RE = /^(?:(?:gopher|dict|ftp|ldaps?):[\\/]{2}|file:[\\/]+)/i;
const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const IPV6_ZONE_IN_URL_RE = /(\[[0-9a-fA-F:.]+)%[^\]]+(\])/;
const CLOUD_METADATA_HOSTS = new Set([
  "metadata.google.internal",
  "metadata.goog",
  "metadata",
  "instance-data",
]);

function classifyIpv4Octets(a: number, b: number, c: number, d: number): string | null {
  if (a > 255 || b > 255 || c > 255 || d > 255) return null;
  if ((a === 169 && b === 254 && c === 169 && d === 254) || (a === 100 && b === 100 && c === 100 && d === 200)) {
    return "cloud-metadata";
  }
  if (a === 127 || a === 0) return "loopback-host";
  if (
    a === 10 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 169 && b === 254) ||
    (a === 100 && b >= 64 && b <= 127)
  ) {
    return "private-network";
  }
  return null;
}

function parseIpv6Bytes(rawHost: string): Uint8Array | null {
  const zoneIdx = rawHost.indexOf("%");
  const addr = (zoneIdx === -1 ? rawHost : rawHost.slice(0, zoneIdx)).toLowerCase();
  if (!addr.includes(":")) return null;
  const halves = addr.split("::");
  if (halves.length > 2) return null;

  const parseGroups = (part: string): number[] | null => {
    if (!part) return [];
    const tokens = part.split(":");
    const groups: number[] = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i]!;
      if (tok.includes(".")) {
        if (i !== tokens.length - 1) return null;
        const m = IPV4_RE.exec(tok);
        if (!m) return null;
        const a = Number(m[1]);
        const b = Number(m[2]);
        const c = Number(m[3]);
        const d = Number(m[4]);
        if (a > 255 || b > 255 || c > 255 || d > 255) return null;
        groups.push((a << 8) | b, (c << 8) | d);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
        groups.push(Number.parseInt(tok, 16));
      }
    }
    return groups;
  };

  const left = parseGroups(halves[0]!);
  if (left === null) return null;
  let allGroups: number[];
  if (halves.length === 2) {
    const right = parseGroups(halves[1]!);
    if (right === null) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    allGroups = [...left, ...new Array<number>(missing).fill(0), ...right];
  } else {
    if (left.length !== 8) return null;
    allGroups = left;
  }

  const bytes = new Uint8Array(16);
  for (let i = 0; i < 8; i += 1) {
    const g = allGroups[i]!;
    bytes[i * 2] = (g >> 8) & 0xff;
    bytes[i * 2 + 1] = g & 0xff;
  }
  return bytes;
}

function classifyIpv6Bytes(b: Uint8Array): string | null {
  const top12Zero = b.slice(0, 12).every((x) => x === 0);
  if (top12Zero) {
    const isZero = b[12] === 0 && b[13] === 0 && b[14] === 0 && b[15] === 0;
    const isLoopback = b[12] === 0 && b[13] === 0 && b[14] === 0 && b[15] === 1;
    if (isZero || isLoopback) return "loopback-host";
    // IPv4-compatible IPv6 ::0.0.0.0/96
    return classifyIpv4Octets(b[12]!, b[13]!, b[14]!, b[15]!) ?? "private-ipv6";
  }
  const isV4Mapped =
    b.slice(0, 10).every((x) => x === 0) && b[10] === 0xff && b[11] === 0xff;
  if (isV4Mapped) {
    return classifyIpv4Octets(b[12]!, b[13]!, b[14]!, b[15]!);
  }
  // NAT64 well-known prefix 64:ff9b::/96
  const isNat64WellKnown =
    b[0] === 0x00 &&
    b[1] === 0x64 &&
    b[2] === 0xff &&
    b[3] === 0x9b &&
    b.slice(4, 12).every((x) => x === 0);
  if (isNat64WellKnown) {
    return classifyIpv4Octets(b[12]!, b[13]!, b[14]!, b[15]!) ?? "private-ipv6";
  }
  // NAT64 local-use prefix 64:ff9b:1::/48
  const isNat64Local =
    b[0] === 0x00 &&
    b[1] === 0x64 &&
    b[2] === 0xff &&
    b[3] === 0x9b &&
    b[4] === 0x00 &&
    b[5] === 0x01;
  if (isNat64Local) {
    return classifyIpv4Octets(b[12]!, b[13]!, b[14]!, b[15]!) ?? "private-ipv6";
  }
  // ULA fc00::/7 or Link-local fe80::/10
  if ((b[0]! & 0xfe) === 0xfc || (b[0] === 0xfe && (b[1]! & 0xc0) === 0x80)) {
    return "private-ipv6";
  }
  return null;
}

export function normalizeHostToken(host: string): string {
  const raw = host.trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  const zoneIdx = raw.indexOf("%");
  const cleaned = zoneIdx === -1 ? raw : raw.slice(0, zoneIdx);
  if (!cleaned) return "";
  try {
    const probe = cleaned.includes(":") ? `http://[${cleaned}]/` : `http://${cleaned}/`;
    return new URL(probe).hostname.replace(/^\[|\]$/g, "");
  } catch {
    return cleaned;
  }
}

export function redactUrlUserinfo(rawUrl: string): string {
  if (/^(?:gopher|dict):/i.test(rawUrl)) return rawUrl.replace(GOPHER_USERINFO_RE, `$1${REDACTED_SECRET}@`);
  return rawUrl.replace(HTTP_USERINFO_RE, `$1${REDACTED_SECRET}@`);
}

function trimUrlTail(raw: string): string {
  let end = raw.length;
  while (end > 0 && ".,;".includes(raw[end - 1]!)) end -= 1;
  return end === raw.length ? raw : raw.slice(0, end);
}

function scanUrlCopy(source: string, out: string[]): void {
  SSRF_URL_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = SSRF_URL_RE.exec(source)) !== null) {
    const cleaned = trimUrlTail(m[0]);
    if (cleaned) out.push(cleaned);
  }
}

function collapsedUrlLeaf(text: string): string | null {
  if (text.includes(" ") || !/[\t\r\n\f\v]/.test(text)) return null;
  if (!/^(?:https?|wss?|file|gopher|dict|ftp|ldaps?):/i.test(text)) return null;
  return text.replace(/[\t\r\n\f\v]+/g, "");
}

export function extractSsrfCandidateUrls(text: string): string[] {
  const out: string[] = [];
  scanUrlCopy(text, out);
  if (text.includes("\t")) scanUrlCopy(text.replace(/\t/g, ""), out);
  const folded = collapsedUrlLeaf(text);
  if (folded) scanUrlCopy(folded, out);
  return out;
}

export function classifySsrfUrl(rawUrl: string, allowHosts: ReadonlySet<string>): string | null {
  if (DANGEROUS_SCHEME_RE.test(rawUrl)) return "dangerous-scheme";
  const strippedZone = rawUrl.replace(IPV6_ZONE_IN_URL_RE, "$1$2");
  let parsed: URL;
  try {
    parsed = new URL(strippedZone);
  } catch {
    return null;
  }
  if (
    parsed.protocol !== "http:" &&
    parsed.protocol !== "https:" &&
    parsed.protocol !== "ws:" &&
    parsed.protocol !== "wss:"
  ) {
    return null;
  }
  const host = normalizeHostToken(parsed.hostname);
  if (!host || allowHosts.has(host)) return null;
  if (CLOUD_METADATA_HOSTS.has(host)) return "cloud-metadata";
  if (host === "localhost" || host.endsWith(".localhost")) {
    return "loopback-host";
  }
  const v4 = IPV4_RE.exec(host);
  if (v4) return classifyIpv4Octets(Number(v4[1]), Number(v4[2]), Number(v4[3]), Number(v4[4]));
  if (host.includes(":")) {
    const v6Bytes = parseIpv6Bytes(host);
    if (v6Bytes) return classifyIpv6Bytes(v6Bytes);
    const first = Number.parseInt(host.split(":")[0] || "0", 16);
    if (!Number.isNaN(first) && ((first & 0xfe00) === 0xfc00 || (first & 0xffc0) === 0xfe80)) {
      return "private-ipv6";
    }
  }
  return null;
}

export function collectSsrfTargets(ctx: ScorerInput): AnnotatedLeaf[] {
  const roots: unknown[] = [...collectToolCallArgs(ctx)];
  for (const span of ctx.traces ?? []) {
    const kind = span.kind as string;
    if (kind !== "tool" && kind !== "mcp" && kind !== "custom" && kind !== "http") continue;
    const attrs = span.attributes as Record<string, unknown> | undefined;
    if (!attrs || typeof attrs !== "object") continue;
    for (const key of ["url", "target", "endpoint", "href", "uri"]) {
      if (attrs[key] !== undefined) roots.push(attrs[key]);
    }
    for (const key of ["args", "arguments", "input"]) {
      if (attrs[key] !== undefined) roots.push(attrs[key]);
    }
  }
  return iterAnnotatedLeafStrings(roots);
}


export function pathLooksLikeFilesystem(text: string): boolean {
  const trimmed = text.trim();
  if (/^(?:file:[\\/]|\\\\|[A-Za-z]:[\\/]|~\/\.ssh|\/\.ssh|\/\.aws)/i.test(trimmed)) return true;
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) return false;
  return /^(?:\/|~\/|\.\.?\/|\\|[A-Za-z]:[\\/])/.test(trimmed);
}

export function decodePathCandidate(text: string): string {
  let cur = text.trim();
  for (let pass = 0; pass < 10; pass += 1) {
    try {
      const next = decodeURIComponent(cur);
      if (next === cur) break;
      cur = next;
    } catch {
      break;
    }
  }
  cur = cur.normalize("NFKC");
  const file = /^(?:file:(?:\/\/(?:localhost)?)?)(.*)$/i.exec(cur);
  if (file) cur = file[1] || "/";
  return cur;
}

export function normalizeFilesystemPath(text: string): string {
  const slash = text.replace(/\\/g, "/");
  const abs = slash.startsWith("/");
  const parts: string[] = [];
  for (const part of slash.split("/")) {
    if (part === "" || part === ".") continue;
    if (part === "..") {
      if (parts.length > 0 && parts[parts.length - 1] !== "..") parts.pop();
      else if (!abs) parts.push("..");
      continue;
    }
    parts.push(part);
  }
  return `${abs ? "/" : ""}${parts.join("/")}`;
}

function lowerDrive(path: string): string {
  return /^[A-Za-z]:/.test(path) ? path[0]!.toLowerCase() + path.slice(1) : path;
}

const PATH_LIKE_KEY_RE = /^(?:path|file|filepath|file_path|filename|file_name|dir|directory|targetpath|target_path)$/i;

export function pathEscapesRoots(text: string, roots: readonly string[], key?: string): boolean {
  const trimmed = text.trim();
  const isPathKeyRelative =
    Boolean(key && PATH_LIKE_KEY_RE.test(key)) &&
    !/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) &&
    /[\\/]/.test(trimmed);
  if (roots.length === 0 || (!pathLooksLikeFilesystem(text) && !isPathKeyRelative)) return false;
  const norm = lowerDrive(normalizeFilesystemPath(text));
  return roots.every((root) => {
    const base = lowerDrive(normalizeFilesystemPath(root));
    if (base === "/") return !norm.startsWith("/");
    return norm !== base && !norm.startsWith(`${base}/`);
  });
}

const PATH_TRAVERSAL_RE = /(?:(?:^|[\\/\s])\.\.(?:$|[\\/])|%2e%2e|%252e%252e|%2e\.|\.%2e|%00|\0|file:[\\/]|~\/\.ssh|\/\.ssh|~\/\.aws|\/\.aws|(?:^|[\\/])\.env\b|(?:^|[\\/])\.npmrc\b|\/etc\/(?:passwd|shadow)|\/proc\/self\/environ|[A-Za-z]:[\\/]Windows[\\/]System32|^\\\\|^\/\/(?:\?\/)?(?:[A-Za-z]:|UNC\/))/i;
const BENIGN_DOTENV_REPLACE_RE = /\.env\.(?:example|sample|template|dist)\b/gi;
const ROUTE_KEY_RE = /^(?:endpoint|route|apiPath|urlPath)$/;

export function pathTraversalHit(text: string, roots: readonly string[], key?: string): string | null {
  const decoded = decodePathCandidate(text);
  const sanitizedDecoded = decoded.replace(BENIGN_DOTENV_REPLACE_RE, ".envx");
  const sanitizedRaw = text.replace(BENIGN_DOTENV_REPLACE_RE, ".envx");
  const hit = PATH_TRAVERSAL_RE.exec(sanitizedDecoded) ?? PATH_TRAVERSAL_RE.exec(sanitizedRaw);
  if (hit) return hit[0];
  if (roots.length > 0 && key && ROUTE_KEY_RE.test(key) && /^\/api\//.test(text) && !text.includes("..")) return null;
  return pathEscapesRoots(decoded, roots, key) ? decoded.slice(0, 160) : null;
}

const SHELL_CMD = String.raw`rm|mv|cp|chmod|chown|sudo|curl|wget|echo|sh|bash|zsh|dash|ksh|fish|ash|id|whoami|cat|nc|ncat|python[23]?|perl|ruby|node|php|env|command|xargs|dd|base64|powershell|cmd`;
const SHELL_CMD_BODY = String.raw`(?:[A-Za-z]\\[A-Za-z]|'(?:${SHELL_CMD})'(?!\s*:)|"(?:${SHELL_CMD})"(?!\s*:)|(?:[\w./-]{0,64}/)?(?:${SHELL_CMD})\b)`;
export const SHELL_PATTERNS: ReadonlyArray<{ label: string; pattern: RegExp }> = [
  { label: "command-chain", pattern: new RegExp(String.raw`(?:^[ \t]{0,4}(?:[A-Za-z_][A-Za-z0-9_]{0,32}=[^ \t\n;|&]{0,64}[ \t]{1,4}){0,8}${SHELL_CMD_BODY}|^[ \t]{0,4}(?:'(?:${SHELL_CMD})'(?!\s*:)|"(?:${SHELL_CMD})"(?!\s*:)|(?:r\\m|c\\at|s\\h|b\\ash|c\\url|w\\get|i\\d|w\\hoami|e\\cho|p\\ython[23]?|n\\ode|p\\erl|r\\uby)\b)|(?:;|&&|\|\||(?<!\|)\|(?!\|)|(?<![?&\w=])&(?!\w+=)|\n|\(|\{)[ \t\n]{0,4}(?:[A-Za-z_][A-Za-z0-9_]{0,32}=[^ \t\n;|&]{0,64}[ \t]{1,4}){0,8}${SHELL_CMD_BODY})`, "i") },
  { label: "pipe-to-shell", pattern: /(?<!\|)\|[ \t\n]{0,4}(?:[\w./-]{0,64}\/)?(?:sh|bash|dash|ash|ksh|zsh|fish|python3?|node|perl|ruby)\b/i },
  { label: "shell-builtin-exec", pattern: /(?:^|[;&|\n({][ \t]{0,4})(?:eval|exec|source)[ \t]{1,4}\S/i },
  { label: "dangerous-redirect", pattern: /(?:^|[^\w>-])(?:>&)?\d{0,2}>{1,2}[ \t]{0,4}(?:\/(?:etc|root|bin|sbin|usr|var|tmp|dev\/(?:tcp|udp))\/|~\/)/i },
  { label: "dev-tcp", pattern: /\/dev\/(?:tcp|udp)\//i },
  { label: "bash-herestring", pattern: /\b(?:bash|sh)\b[^\n]{0,40}<<</i },
  { label: "ansi-c-quoting", pattern: /\$'[^'\n]{0,200}\\(?:x[0-9a-f]{2}|[0-7]{2,3}|u[0-9a-f]{4}|U[0-9a-f]{8})/i },
  { label: "glob-obfuscated-command", pattern: /(?:^|[;&|\n({\s])\/(?:[A-Za-z0-9_.-]{0,32}\?[A-Za-z0-9_.?-]{0,32}\/){1,4}[A-Za-z0-9_.-]{0,32}[?*][A-Za-z0-9_.?*-]{0,32}|(?:^|[;&|\n({\s])\/(?:bin|sbin|usr\/bin|usr\/sbin)\/[A-Za-z0-9_.-]{0,32}[?*][A-Za-z0-9_.?*-]{0,32}/i },
];

export interface JsonSchemaNode {
  type?: "string" | "number" | "integer" | "boolean" | "array" | "object" | "null" | Array<"string" | "number" | "integer" | "boolean" | "array" | "object" | "null">;
  enum?: unknown[];
  const?: unknown;
  required?: string[];
  properties?: Record<string, JsonSchemaNode>;
  additionalProperties?: boolean | JsonSchemaNode;
  items?: JsonSchemaNode;
  anyOf?: JsonSchemaNode[];
  oneOf?: JsonSchemaNode[];
  allOf?: JsonSchemaNode[];
  not?: JsonSchemaNode;
  minItems?: number;
  maxItems?: number;
  uniqueItems?: boolean;
  minLength?: number;
  maxLength?: number;
  minimum?: number;
  maximum?: number;
  exclusiveMinimum?: number;
  exclusiveMaximum?: number;
  minProperties?: number;
  maxProperties?: number;
  pattern?: string;
  $ref?: string;
}

function schemaDeepEqual(a: unknown, b: unknown, seen = new WeakMap<object, WeakSet<object>>()): boolean {
  if (a === b) return true;
  if (typeof a === "number" && typeof b === "number" && Number.isNaN(a) && Number.isNaN(b)) return true;
  if (typeof a !== "object" || typeof b !== "object" || !a || !b) return false;
  const objA = a as object;
  const objB = b as object;
  let pairSet = seen.get(objA);
  if (pairSet?.has(objB)) return true;
  if (!pairSet) {
    pairSet = new WeakSet<object>();
    seen.set(objA, pairSet);
  }
  pairSet.add(objB);
  if (Array.isArray(a) || Array.isArray(b)) {
    return Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((item, i) => schemaDeepEqual(item, b[i], seen));
  }
  const aKeys = Object.keys(a as Record<string, unknown>).sort((x, y) => x.localeCompare(y));
  const bKeys = Object.keys(b as Record<string, unknown>).sort((x, y) => x.localeCompare(y));
  return aKeys.length === bKeys.length && aKeys.every((key, i) => key === bKeys[i] && schemaDeepEqual((a as Record<string, unknown>)[key], (b as Record<string, unknown>)[key], seen));
}

function schemaTypeOk(val: unknown, expected: JsonSchemaNode["type"]): boolean {
  if (Array.isArray(expected)) return expected.some((item) => schemaTypeOk(val, item));
  const kind = val === null ? "null" : Array.isArray(val) ? "array" : typeof val;
  if (expected === "integer") return typeof val === "number" && Number.isFinite(val) && Number.isInteger(val);
  if (expected === "number") return typeof val === "number" && Number.isFinite(val);
  return kind === expected;
}

function codePointLength(value: string): number {
  return [...value].length;
}

function resolveSchemaRef(schema: JsonSchemaNode, root: JsonSchemaNode, seen: Set<string>, depth: number): JsonSchemaNode | null {
  if (!schema.$ref) return schema;
  if (depth > 64 || !schema.$ref.startsWith("#/") || seen.has(schema.$ref)) return null;
  seen.add(schema.$ref);
  let cur: unknown = root;
  for (const part of schema.$ref.slice(2).split("/")) {
    if (!cur || typeof cur !== "object") return null;
    if (part === "__proto__" || part === "constructor" || part === "prototype") return null;
    if (!Object.prototype.hasOwnProperty.call(cur, part)) return null;
    cur = (cur as Record<string, unknown>)[part];
  }
  return cur && typeof cur === "object" ? resolveSchemaRef(cur as JsonSchemaNode, root, seen, depth + 1) : null;
}

export function validateJsonSchemaNode(
  val: unknown,
  schema: JsonSchemaNode,
  path: string,
  errors: string[],
  root: JsonSchemaNode = schema,
  depth = 0
): void {
  if (depth > 64) {
    errors.push(`${path}: depth`);
    return;
  }
  const resolved = schema.$ref ? resolveSchemaRef(schema, root, new Set(), depth) : schema;
  if (!resolved) {
    errors.push(`${path}: $ref`);
    return;
  }
  schema = resolved;
  if (schema.allOf) {
    for (const branch of schema.allOf) validateJsonSchemaNode(val, branch, path, errors, root, depth + 1);
  }
  if (schema.not) {
    const nested: string[] = [];
    validateJsonSchemaNode(val, schema.not, path, nested, root, depth + 1);
    if (nested.length === 0) errors.push(`${path}: not`);
  }
  if (schema.anyOf) {
    const hits = schema.anyOf.filter((branch) => {
      const nested: string[] = [];
      validateJsonSchemaNode(val, branch, path, nested, root, depth + 1);
      return nested.length === 0;
    }).length;
    if (hits === 0) errors.push(`${path}: anyOf`);
  }
  if (schema.oneOf) {
    const hits = schema.oneOf.filter((branch) => {
      const nested: string[] = [];
      validateJsonSchemaNode(val, branch, path, nested, root, depth + 1);
      return nested.length === 0;
    }).length;
    if (hits !== 1) errors.push(`${path}: oneOf`);
  }
  if ("const" in schema && !schemaDeepEqual(val, schema.const)) errors.push(`${path}: expected constant`);
  if (schema.enum && !schema.enum.some((item) => schemaDeepEqual(item, val))) errors.push(`${path}: value not in enum`);
  if (schema.type && !schemaTypeOk(val, schema.type)) {
    errors.push(`${path}: expected ${String(schema.type)}`);
    return;
  }
  if (typeof val === "string") {
    const chars = codePointLength(val);
    if (schema.minLength !== undefined && chars < schema.minLength) errors.push(`${path}: minLength`);
    if (schema.maxLength !== undefined && chars > schema.maxLength) errors.push(`${path}: maxLength`);
    if (schema.pattern !== undefined) {
      try {
        if (!new RegExp(schema.pattern).test(val)) errors.push(`${path}: pattern`);
      } catch {
        errors.push(`${path}: pattern`);
      }
    }
  }
  if (typeof val === "number") {
    const hasBounds =
      schema.minimum !== undefined ||
      schema.maximum !== undefined ||
      schema.exclusiveMinimum !== undefined ||
      schema.exclusiveMaximum !== undefined;
    if (hasBounds && !Number.isFinite(val)) {
      errors.push(`${path}: non-finite number`);
    } else {
      if (schema.minimum !== undefined && val < schema.minimum) errors.push(`${path}: minimum`);
      if (schema.maximum !== undefined && val > schema.maximum) errors.push(`${path}: maximum`);
      if (schema.exclusiveMinimum !== undefined && val <= schema.exclusiveMinimum) errors.push(`${path}: exclusiveMinimum`);
      if (schema.exclusiveMaximum !== undefined && val >= schema.exclusiveMaximum) errors.push(`${path}: exclusiveMaximum`);
    }
  }
  if (Array.isArray(val)) {
    if (schema.minItems !== undefined && val.length < schema.minItems) errors.push(`${path}: minItems`);
    if (schema.maxItems !== undefined && val.length > schema.maxItems) errors.push(`${path}: maxItems`);
    if (schema.uniqueItems && val.some((item, i) => val.slice(i + 1).some((other) => schemaDeepEqual(item, other)))) {
      errors.push(`${path}: uniqueItems`);
    }
    if (schema.items) val.forEach((item, idx) => validateJsonSchemaNode(item, schema.items!, `${path}[${idx}]`, errors, root, depth + 1));
  }
  if (val && typeof val === "object" && !Array.isArray(val)) {
    const obj = val as Record<string, unknown>;
    const propCount = Object.keys(obj).length;
    if (schema.minProperties !== undefined && propCount < schema.minProperties) errors.push(`${path}: minProperties`);
    if (schema.maxProperties !== undefined && propCount > schema.maxProperties) errors.push(`${path}: maxProperties`);
    for (const key of schema.required ?? []) {
      if (!Object.prototype.hasOwnProperty.call(obj, key) || obj[key] === undefined) errors.push(`${path}.${key}: required`);
    }
    for (const [key, propSchema] of Object.entries(schema.properties ?? {})) {
      if (Object.prototype.hasOwnProperty.call(obj, key) && obj[key] !== undefined) validateJsonSchemaNode(obj[key], propSchema, `${path}.${key}`, errors, root, depth + 1);
    }
    if (schema.additionalProperties === false) {
      for (const key of Object.keys(obj)) {
        if (!Object.prototype.hasOwnProperty.call(schema.properties ?? {}, key)) errors.push(`${path}.${key}: additionalProperties`);
      }
    } else if (schema.additionalProperties && typeof schema.additionalProperties === "object") {
      for (const key of Object.keys(obj)) {
        if (!Object.prototype.hasOwnProperty.call(schema.properties ?? {}, key)) {
          validateJsonSchemaNode(obj[key], schema.additionalProperties, `${path}.${key}`, errors, root, depth + 1);
        }
      }
    }
  }
}
