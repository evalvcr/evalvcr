// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/src/scrub.ts
// language: TypeScript | runtime: Browser SPA (ES2022) | browser-side deterministic secret & PII scrubber

export const REDACTED_SECRET = "[REDACTED:SECRET]";
export const REDACTED_PII = "[REDACTED:PII]";

const HEADER_LIST =
  "authorization proxy-authorization x-api-key api-key apikey anthropic-api-key x-anthropic-api-key openai-api-key x-openai-api-key x-goog-api-key x-gemini-api-key google-api-key gemini-api-key cookie set-cookie x-auth-token x-access-token x-secret-key x-api-secret x-session-token x-csrf-token x-xsrf-token x-amz-security-token ocp-apim-subscription-key private-token x-gitlab-token x-github-token";

const FIELD_KEY_LIST =
  "apikey password passwd passphrase secret clientsecret appsecret webhooksecret signingsecret jwtsecret secretkey secretaccesskey awssecretaccesskey privatekey accesstoken refreshtoken idtoken authtoken sessiontoken awssessiontoken bearertoken apitoken csrftoken oauthtoken connectionstring databaseurl dburl";

export const SENSITIVE_HEADER_NAMES: ReadonlySet<string> = new Set(HEADER_LIST.split(" "));
const SENSITIVE_KEY_NAMES: ReadonlySet<string> = new Set(FIELD_KEY_LIST.split(" "));

const URL_CRED_RE =
  /\b([a-z][a-z0-9+.-]{1,15}:\/\/[^:@\s/"'<>]+:)([^@\s/"'<>]+)(@)/gi;

const URL_QUERY_SECRET_RE =
  /((?:^|[?&#;\n])(?:api[_-]?key|access[_-]?key|private[_-]?key|secret[_-]?key|signing[_-]?secret|webhook[_-]?secret|secret|token|password|passwd|pwd|auth|sig|signature|x-amz-security-token|aws[_-]?session[_-]?token|key|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|session[_-]?token|oauth[_-]?token|bot[_-]?token|client[_-]?secret|x-amz-signature)(?:=|%3[Dd]))([^&# \t\r\n"'<>]+)/gi;

const PEM_TAG_RE = /-----(BEGIN|END) /gi;
const PEM_DISALLOWED_LABEL_RE = /[^A-Z0-9 -]/;
const PEM_META_HEADER_RE = /^(?:proc-type|dek-info|version|comment):/i;
const PEM_B64_LINE_RE = /^[A-Za-z0-9+/=]{16,}$/;
const PEM_MAX_LABEL_PREFIX = 48;
const PEM_MAX_HEADER_SPAN = 72;

interface PemToken {
  readonly kind: "BEGIN" | "END";
  readonly tag: string;
  readonly from: number;
  readonly to: number;
}

function scanPemTokens(source: string): PemToken[] {
  const tokens: PemToken[] = [];
  PEM_TAG_RE.lastIndex = 0;
  let hit = PEM_TAG_RE.exec(source);
  while (hit !== null) {
    const start = hit.index;
    const afterPrefix = start + hit[0].length;
    const slice = source.slice(afterPrefix, afterPrefix + PEM_MAX_HEADER_SPAN);
    const closeAt = slice.indexOf("-----");
    if (closeAt !== -1) {
      const upperTag = slice.slice(0, closeAt).toUpperCase();
      let tail = "";
      if (upperTag.endsWith("PRIVATE KEY BLOCK")) {
        tail = "PRIVATE KEY BLOCK";
      } else if (upperTag.endsWith("PRIVATE KEY")) {
        tail = "PRIVATE KEY";
      }
      if (tail) {
        const lead = upperTag.slice(0, upperTag.length - tail.length);
        if (lead.length <= PEM_MAX_LABEL_PREFIX && !PEM_DISALLOWED_LABEL_RE.test(lead)) {
          tokens.push({
            kind: hit[1]!.toUpperCase() === "BEGIN" ? "BEGIN" : "END",
            tag: upperTag,
            from: start,
            to: afterPrefix + closeAt + 5,
          });
        }
      }
    }
    hit = PEM_TAG_RE.exec(source);
  }
  return tokens;
}

function measureUnclosedPemBody(source: string, bodyStart: number, limit: number): number {
  let idx = bodyStart;
  if (idx < limit && source[idx] === "\r") idx += 1;
  if (idx >= limit || source[idx] !== "\n") return -1;
  idx += 1;
  let lastValidEnd = -1;
  while (idx < limit) {
    const nl = source.indexOf("\n", idx);
    const stop = nl === -1 || nl > limit ? limit : nl;
    const trimmed = source.slice(idx, stop).trim();
    if (trimmed.length === 0) {
      if (lastValidEnd === -1) break;
      idx = stop + 1;
      continue;
    }
    if (!PEM_META_HEADER_RE.test(trimmed) && !PEM_B64_LINE_RE.test(trimmed)) {
      break;
    }
    lastValidEnd = stop;
    idx = stop + 1;
  }
  return lastValidEnd;
}

function scrubPemKeyMaterial(source: string): string {
  if (!/-----begin /i.test(source)) return source;
  const tokens = scanPemTokens(source);
  if (tokens.length === 0) return source;

  const parts: string[] = [];
  let cursor = 0;
  let changed = false;

  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i]!;
    if (tok.kind !== "BEGIN" || tok.from < cursor) continue;

    const next = tokens[i + 1];
    if (next && next.kind === "END" && next.tag === tok.tag) {
      parts.push(source.slice(cursor, tok.from), REDACTED_SECRET);
      cursor = next.to;
      changed = true;
      i += 1;
      continue;
    }

    const bound = next ? next.from : source.length;
    const unclosedStop = measureUnclosedPemBody(source, tok.to, bound);
    if (unclosedStop !== -1) {
      parts.push(source.slice(cursor, tok.from), REDACTED_SECRET);
      cursor = unclosedStop;
      changed = true;
    }
  }

  if (!changed) return source;
  parts.push(source.slice(cursor));
  return parts.join("");
}

const TOKEN_PATTERNS: readonly RegExp[] = [
  /\bBearer[ \t]{1,8}[A-Za-z0-9._~+/=:-]{16,}/gi,
  /\bBasic[ \t]{1,8}[A-Za-z0-9+/]{12,}={0,2}/gi,
  /(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{16,}/g,
  /(?<![A-Za-z0-9])sk-(?:proj-|svcacct-|admin-|live_|test_)?[A-Za-z0-9_-]{16,}/g,
  /(?<![A-Za-z0-9_])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}/g,
  /(?<![A-Za-z0-9_])whsec_[A-Za-z0-9]{16,}/g,
  /(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{20,}/g,
  /(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{20,}/g,
  /(?<![A-Za-z0-9_])glpat-[A-Za-z0-9_-]{16,}/g,
  /(?<![A-Za-z0-9_])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])/g,
  /(?<![A-Za-z0-9_])AIza[0-9A-Za-z_-]{35,}/g,
  /(?<![A-Za-z0-9_])xox[baprs]-[0-9A-Za-z-]{10,}/g,
  /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}={0,2}(?![A-Za-z0-9_-])/g,
  /(?<![A-Za-z0-9_])(?:hf|gsk|npm)_[A-Za-z0-9]{20,}/g,
];

const US_SSN_RE = /(?<![0-9])[0-9]{3}-[0-9]{2}-[0-9]{4}(?![0-9])/g;
const EMAIL_RE =
  /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{2,253}\.[A-Za-z]{2,24}(?![A-Za-z0-9])/g;

const MAX_WALK_DEPTH = 64;

export function isSensitiveFieldKey(key: string): boolean {
  const lower = key.toLowerCase();
  return (
    SENSITIVE_HEADER_NAMES.has(lower) ||
    SENSITIVE_KEY_NAMES.has(lower.replace(/[_-]/g, ""))
  );
}

export function scrubText(input: string): string {
  let out = scrubPemKeyMaterial(input).replace(
    URL_CRED_RE,
    (full, prefix: string, pass: string, at: string) =>
      pass === REDACTED_SECRET || pass === REDACTED_PII
        ? full
        : `${prefix}${REDACTED_SECRET}${at}`
  );

  if (out.includes("=") || out.toLowerCase().includes("%3d")) {
    out = out.replace(URL_QUERY_SECRET_RE, (full, prefix: string, val: string) =>
      val === REDACTED_SECRET || val === REDACTED_PII
        ? full
        : `${prefix}${REDACTED_SECRET}`
    );
  }
  for (const rx of TOKEN_PATTERNS) {
    out = out.replace(rx, REDACTED_SECRET);
  }
  out = out.replace(US_SSN_RE, (match) => {
    const [area, group, serial] = match.split("-");
    const areaNum = Number.parseInt(area ?? "", 10);
    return area === "000" || area === "666" || areaNum >= 900 || group === "00" || serial === "0000"
      ? match
      : REDACTED_PII;
  });
  return out.replace(EMAIL_RE, REDACTED_PII);
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function redactFieldValue(
  value: unknown,
  seen: WeakSet<object>,
  depth: number
): unknown {
  if (typeof value === "string") return value.length === 0 ? value : REDACTED_SECRET;
  if (typeof value === "number" || typeof value === "bigint") return REDACTED_SECRET;
  if (typeof value !== "object" || value === null) return value;
  if (seen.has(value) || depth >= MAX_WALK_DEPTH) return REDACTED_SECRET;
  if (Array.isArray(value)) return value.map(() => REDACTED_SECRET);
  if (isPlainRecord(value)) {
    seen.add(value);
    try {
      const redacted: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(value)) {
        Object.defineProperty(redacted, k, {
          value: redactFieldValue(v, seen, depth + 1),
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
      return redacted;
    } finally {
      seen.delete(value);
    }
  }
  return REDACTED_SECRET;
}

function scrubNode(node: unknown, seen: WeakSet<object>, depth: number): unknown {
  if (typeof node === "string") return scrubText(node);
  if (typeof node !== "object" || node === null) return node;
  if (seen.has(node)) return "[CIRCULAR]";
  if (depth >= MAX_WALK_DEPTH) return "[MAX_DEPTH]";

  seen.add(node);
  try {
    if (Array.isArray(node)) {
      return node.map((item) => scrubNode(item, seen, depth + 1));
    }
    if (isPlainRecord(node)) {
      const cloned: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(node)) {
        Object.defineProperty(cloned, k, {
          value: isSensitiveFieldKey(k)
            ? redactFieldValue(v, seen, depth + 1)
            : scrubNode(v, seen, depth + 1),
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
      return cloned;
    }
    return node;
  } finally {
    seen.delete(node);
  }
}

export function scrubValue<T>(value: T): T {
  return scrubNode(value, new WeakSet<object>(), 0) as T;
}
