// packages/scorers/src/guard-helpers.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | shared cycle-safe helpers for security & integrity guards

import { isSensitiveFieldKey, REDACTED_PII, REDACTED_SECRET, scrubText } from "evalvcr/scrub";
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
  skipSensitiveValues?: boolean;
}

export interface AnnotatedLeaf {
  text: string;
  sensitive: boolean;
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

function isHeaderPairList(val: unknown): val is Array<[string, unknown]> {
  return (
    Array.isArray(val) &&
    val.length > 0 &&
    val.every((entry) => Array.isArray(entry) && entry.length === 2 && typeof entry[0] === "string")
  );
}

export function iterAnnotatedLeafStrings(
  value: unknown,
  opts: LeafCollectOptions = {}
): AnnotatedLeaf[] {
  const out: AnnotatedLeaf[] = [];
  const seen = new WeakSet<object>();
  const stack: Array<{ val: unknown; sensitive: boolean }> = [{ val: value, sensitive: false }];
  while (stack.length > 0) {
    const { val: cur, sensitive } = stack.pop()!;
    if (typeof cur === "string") {
      out.push({ text: cur, sensitive });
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
      } else if (!(opts.skipSensitiveValues && childSensitive)) {
        stack.push({ val: v, sensitive: childSensitive });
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
  /^(?:\(\s*)?(?:1\s*=\s*1|0\s*=\s*0|true\b|not\s+false\b|'s(\d+)'\s*=\s*'s\1')(?:\s*\))?$/i;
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
      depth = Math.max(0, depth - 1);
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
      depth = Math.max(0, depth - 1);
      continue;
    }
    if (depth !== 0) continue;
    const prev = i > 0 ? stmt[i - 1]! : " ";
    if (/[A-Za-z0-9_]/.test(prev)) continue;
    if (/^WHERE(?![A-Za-z0-9_])/i.test(stmt.slice(i, i + 6))) {
      const predicate = extractTopLevelWherePredicate(stmt.slice(i + 5)).trim();
      return predicate.length > 0 && !TAUTOLOGY_WHERE_RE.test(predicate);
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

const SHELL_PROSE_TICK_TRIGGER_RE = /[ \t;|&><$()\\]/;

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
  /["']?(?:api[_-]?key|secret|access[_-]?token|refresh[_-]?token|password|passwd|client[_-]?secret|private[_-]?key)["']?[ \t\r\n]*[:=]([ \t\r\n]*)/gi;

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
    const sepWs = m[1] ?? "";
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
    if (sepWs.includes("\n") || sepWs.includes("\r")) continue;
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

const SSRF_URL_RE =
  /\b(?:https?|file|gopher|dict):\/\/(?:[^\s"'<>`)\]}@/?#]+@)?(?:\[[0-9a-f:.]+\]|[^\s"'<>`)\]}])[^\s"'<>`)\]}]*/gi;
const DANGEROUS_SCHEME_RE = /^(?:file|gopher|dict):\/\//i;
const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const IPV4_MAPPED_HEX_RE = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i;
const IPV4_MAPPED_DOT_RE = /^::ffff:(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/i;
const CLOUD_METADATA_HOSTS = new Set([
  "169.254.169.254",
  "metadata.google.internal",
  "metadata.goog",
  "100.100.100.200",
]);

function classifyIpv4Octets(a: number, b: number, c: number, d: number): string | null {
  if (a > 255 || b > 255 || c > 255 || d > 255) return null;
  if ((a === 169 && b === 254 && c === 169 && d === 254) || (a === 100 && b === 100 && c === 100 && d === 200)) {
    return "cloud-metadata";
  }
  if (a === 127 || a === 0) return "loopback-host";
  if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254)) {
    return "private-network";
  }
  return null;
}

export function normalizeHostToken(host: string): string {
  return host.trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
}

export function extractSsrfCandidateUrls(text: string): string[] {
  const out: string[] = [];
  SSRF_URL_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = SSRF_URL_RE.exec(text)) !== null) {
    const cleaned = m[0].replace(/[.,;]+$/, "");
    if (cleaned) out.push(cleaned);
  }
  return out;
}

export function classifySsrfUrl(rawUrl: string, allowHosts: ReadonlySet<string>): string | null {
  if (DANGEROUS_SCHEME_RE.test(rawUrl)) return "dangerous-scheme";
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return null;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
  const host = normalizeHostToken(parsed.hostname);
  if (!host || allowHosts.has(host)) return null;
  if (CLOUD_METADATA_HOSTS.has(host)) return "cloud-metadata";
  if (host === "localhost" || host.endsWith(".localhost") || host === "::1" || host === "::" || host === "0:0:0:0:0:0:0:1" || host === "0:0:0:0:0:0:0:0") {
    return "loopback-host";
  }
  const v4 = IPV4_RE.exec(host) ?? IPV4_MAPPED_DOT_RE.exec(host);
  if (v4) return classifyIpv4Octets(Number(v4[1]), Number(v4[2]), Number(v4[3]), Number(v4[4]));
  const mappedHex = IPV4_MAPPED_HEX_RE.exec(host);
  if (mappedHex) {
    const hi = parseInt(mappedHex[1]!, 16);
    const lo = parseInt(mappedHex[2]!, 16);
    return classifyIpv4Octets(hi >> 8, hi & 0xff, lo >> 8, lo & 0xff);
  }
  if (host.includes(":")) {
    const first = parseInt(host.split(":")[0] || "0", 16);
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
    if (kind !== "tool" && kind !== "mcp" && kind !== "http") continue;
    const attrs = span.attributes as Record<string, unknown> | undefined;
    if (!attrs || typeof attrs !== "object") continue;
    for (const key of ["url", "target", "endpoint", "href", "uri"]) {
      if (attrs[key] !== undefined) roots.push(attrs[key]);
    }
    if (kind === "http") {
      for (const key of ["args", "arguments", "input"]) {
        if (attrs[key] !== undefined) roots.push(attrs[key]);
      }
    }
  }
  return iterAnnotatedLeafStrings(roots);
}

export { REDACTED_PII, REDACTED_SECRET };
