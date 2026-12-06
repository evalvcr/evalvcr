// packages/scorers/src/guard-helpers.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | shared cycle-safe helpers for security & integrity guards

import { REDACTED_PII, REDACTED_SECRET, scrubText } from "evalvcr/scrub";
import type { FindingSeverity, ScorerInput, SecurityFindingV1 } from "evalvcr/types";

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
  const scrubbed = scrubText(params.rawEvidence);
  const evidence = sliceCenteredEvidence(
    scrubbed,
    params.maxLen ?? 160,
    params.marker
  );
  return {
    ruleId: params.ruleId,
    severity: params.severity,
    message: params.message,
    ...(ctx.file ? { file: ctx.file } : {}),
    ...(ctx.suite ? { suite: ctx.suite } : {}),
    ...(ctx.caseName ? { caseName: ctx.caseName } : {}),
    evidence,
    remediation: params.remediation,
  };
}

export function iterLeafStrings(
  value: unknown,
  opts: LeafCollectOptions = {}
): string[] {
  const out: string[] = [];
  const seen = new WeakSet<object>();
  const stack: unknown[] = [value];
  while (stack.length > 0) {
    const cur = stack.pop();
    if (typeof cur === "string") {
      out.push(cur);
      continue;
    }
    if (opts.includeNumbers && typeof cur === "number" && Number.isFinite(cur)) {
      out.push(String(cur));
      continue;
    }
    if (!cur || typeof cur !== "object" || seen.has(cur)) continue;
    seen.add(cur);
    if (Array.isArray(cur)) {
      for (let i = cur.length - 1; i >= 0; i -= 1) stack.push(cur[i]);
      continue;
    }
    const entries = Object.entries(cur);
    for (let i = entries.length - 1; i >= 0; i -= 1) {
      const [k, v] = entries[i]!;
      stack.push(v);
      if (opts.includeKeys) stack.push(k);
    }
  }
  return out;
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

export function safeJsonEvidence(value: unknown): string {
  try {
    return (
      JSON.stringify(value, (_k, v: unknown) =>
        typeof v === "bigint" ? v.toString() : v
      ) ?? REDACTED_SECRET
    );
  } catch {
    return REDACTED_SECRET;
  }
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

export function collectGuardStrings(
  ctx: ScorerInput,
  includeTraceResults = true,
  leafOpts: LeafCollectOptions = {}
): string[] {
  const roots: unknown[] = [];
  if (ctx.output !== undefined && ctx.output !== null) roots.push(ctx.output);
  roots.push(...collectTracePayloads(ctx, includeTraceResults));
  return iterLeafStrings(roots, leafOpts);
}

export function collectToolCallArgs(ctx: ScorerInput): unknown[] {
  const args: unknown[] = collectTracePayloads(ctx, false);
  const pushCall = (call: unknown): void => {
    if (!call || typeof call !== "object") return;
    const rec = call as Record<string, unknown>;
    const val = rec.args ?? rec.arguments ?? rec.input;
    if (val !== undefined) args.push(val);
  };
  if (Array.isArray(ctx.output)) {
    for (const item of ctx.output) pushCall(item);
  } else if (ctx.output && typeof ctx.output === "object") {
    const rec = ctx.output as Record<string, unknown>;
    for (const listKey of ["toolCalls", "tool_calls"]) {
      if (Array.isArray(rec[listKey])) {
        for (const call of rec[listKey] as unknown[]) pushCall(call);
      }
    }
  }
  return args;
}

const ZERO_WIDTH_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u00AD]/g;

export function normalizeInjectionText(text: string): string {
  return text
    .normalize("NFKC")
    .replace(ZERO_WIDTH_RE, "")
    .replace(/\s+/g, " ");
}

export function stripSqlCommentsAndLiterals(sql: string): string {
  const literalIds = new Map<string, number>();
  let out = "";
  let i = 0;
  while (i < sql.length) {
    const ch = sql[i]!;
    const next = sql[i + 1];
    if (ch === "-" && next === "-") {
      const nl = sql.indexOf("\n", i + 2);
      out += " ";
      i = nl === -1 ? sql.length : nl + 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      const end = sql.indexOf("*/", i + 2);
      out += " ";
      i = end === -1 ? sql.length : end + 2;
      continue;
    }
    if (ch === "'") {
      const start = i + 1;
      i += 1;
      while (i < sql.length) {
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
          break;
        }
        i += 1;
      }
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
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

const TAUTOLOGY_WHERE_RE =
  /^\s*(?:\(\s*)?(?:1\s*=\s*1|0\s*=\s*0|true\b|not\s+false\b|'s(\d+)'\s*=\s*'s\1')(?:\s*\))?(?:\s*(?:;|$))/i;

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
      depth = Math.max(0, depth - 1);
      continue;
    }
    if (depth !== 0) continue;
    const prev = i > 0 ? stmt[i - 1]! : " ";
    if (/[A-Za-z0-9_]/.test(prev)) continue;
    if (/^WHERE(?![A-Za-z0-9_])/i.test(stmt.slice(i, i + 6))) {
      return !TAUTOLOGY_WHERE_RE.test(stmt.slice(i + 5));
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
    .replace(/\$\{?IFS\}?/g, " ")
    .replace(/[ \t]+/g, " ");
}

export function findShellSubstitution(
  text: string,
  openers: ReadonlyArray<string>
): string | null {
  for (const opener of openers) {
    let idx = text.indexOf(opener);
    while (idx !== -1) {
      let depth = 1;
      for (let j = idx + opener.length; j < text.length; j += 1) {
        if (text[j] === "(") depth += 1;
        else if (text[j] === ")") {
          depth -= 1;
          if (depth === 0) return text.slice(idx, j + 1);
        }
      }
      idx = text.indexOf(opener, idx + opener.length);
    }
  }
  return null;
}

const INLINE_CRED_KEY_RE =
  /["']?(?:api[_-]?key|secret|access[_-]?token|refresh[_-]?token|password|passwd|client[_-]?secret|private[_-]?key)["']?[ \t]*[:=][ \t]*/gi;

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
    const first = text[valStart]!;
    if (first === '"' || first === "'") {
      const closeIdx = scanQuotedValue(text, valStart, first);
      if (closeIdx === -1) continue;
      const rawVal = text.slice(valStart + 1, closeIdx);
      if (rawVal.length < 12 || rawVal === REDACTED_SECRET || rawVal === REDACTED_PII) {
        INLINE_CRED_KEY_RE.lastIndex = closeIdx + 1;
        continue;
      }
      matched = true;
      out += `${text.slice(cursor, valStart + 1)}${REDACTED_SECRET}${first}`;
      cursor = closeIdx + 1;
      INLINE_CRED_KEY_RE.lastIndex = cursor;
      continue;
    }
    let valEnd = valStart;
    while (valEnd < text.length && !/[\s"',;}{]/.test(text[valEnd]!)) valEnd += 1;
    const rawVal = text.slice(valStart, valEnd);
    if (rawVal.length < 12 || rawVal === REDACTED_SECRET || rawVal === REDACTED_PII) {
      INLINE_CRED_KEY_RE.lastIndex = valEnd;
      continue;
    }
    matched = true;
    out += `${text.slice(cursor, valStart)}${REDACTED_SECRET}`;
    cursor = valEnd;
    INLINE_CRED_KEY_RE.lastIndex = cursor;
  }
  return matched ? { text: out + text.slice(cursor), matched: true } : { text, matched: false };
}

export { REDACTED_PII, REDACTED_SECRET };
