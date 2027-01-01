// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/scrub-core.ts
// language: TypeScript | runtime: Isomorphic ES2022 (Node >= 20 + Browser) | deterministic 7-step ASCII scrubber

export const REDACTED_SECRET = "[REDACTED:SECRET]";
export const REDACTED_PII = "[REDACTED:PII]";

export type ScrubPreset = "vi-VN";

export interface ScrubRule {
  id: string;
  pattern: RegExp;
  replacement?: string;
}

export interface ScrubOptions {
  presets?: readonly ScrubPreset[];
  customRules?: readonly ScrubRule[];
}

const VI_VN_PRESET_RULES: readonly ScrubRule[] = Object.freeze([
  Object.freeze({
    id: "vi-vn-phone",
    pattern:
      /(?<![0-9A-Za-z])(?:(?:\+84[ .-]?|0)(?:3|5|7|8|9)[0-9](?:[ .-]?[0-9]){7}|84[ .-](?:3|5|7|8|9)[0-9](?:[ .-]?[0-9]){7})(?![0-9])/g,
    replacement: REDACTED_PII,
  }),
  Object.freeze({
    id: "vi-vn-cccd",
    pattern: /(?<![0-9])0(?:0[1-9]|[1-8][0-9]|9[0-6])[0-9]{9}(?![0-9])/g,
    replacement: REDACTED_PII,
  }),
]);

export function getScrubPresetRules(preset: ScrubPreset): readonly ScrubRule[] {
  if (preset === "vi-VN") {
    return VI_VN_PRESET_RULES.map((rule) => ({
      id: rule.id,
      pattern: new RegExp(rule.pattern.source, rule.pattern.flags),
      replacement: rule.replacement,
    }));
  }
  return [];
}

function resolveExtraScrubRules(options?: ScrubOptions): readonly ScrubRule[] {
  if (!options) return [];
  const rules: ScrubRule[] = [];
  if (options.presets) {
    for (const preset of options.presets) {
      rules.push(...getScrubPresetRules(preset));
    }
  }
  if (options.customRules) {
    rules.push(...options.customRules);
  }
  return rules;
}

export const SENSITIVE_HEADER_NAMES: ReadonlySet<string> = new Set([
  "authorization",
  "proxy-authorization",
  "x-api-key",
  "api-key",
  "apikey",
  "anthropic-api-key",
  "x-anthropic-api-key",
  "openai-api-key",
  "x-openai-api-key",
  "x-goog-api-key",
  "x-gemini-api-key",
  "google-api-key",
  "gemini-api-key",
  "cookie",
  "set-cookie",
  "x-auth-token",
  "x-access-token",
  "x-secret-key",
  "x-api-secret",
  "x-session-token",
  "x-csrf-token",
  "x-xsrf-token",
  "x-amz-security-token",
  "ocp-apim-subscription-key",
  "private-token",
  "x-gitlab-token",
  "x-github-token",
]);

const SENSITIVE_KEY_NAMES: ReadonlySet<string> = new Set([
  "apikey",
  "password",
  "passwd",
  "pwd",
  "matkhau",
  "passphrase",
  "secret",
  "clientsecret",
  "appsecret",
  "webhooksecret",
  "signingsecret",
  "jwtsecret",
  "secretkey",
  "secretaccesskey",
  "awssecretaccesskey",
  "privatekey",
  "accesstoken",
  "refreshtoken",
  "idtoken",
  "authtoken",
  "sessiontoken",
  "awssessiontoken",
  "bearertoken",
  "apitoken",
  "csrftoken",
  "oauthtoken",
  "connectionstring",
  "databaseurl",
  "dburl",
  "openaiapikey",
  "anthropicapikey",
  "googleapikey",
  "geminiapikey",
  "dbpassword",
  "databasepassword",
  "userpassword",
  "stripesecret",
  "stripesecretkey",
  "githubtoken",
  "gitlabtoken",
]);

const DB_SCHEMES: ReadonlySet<string> = new Set([
  "postgres",
  "postgresql",
  "mysql",
  "mariadb",
  "mongodb",
  "mongodb+srv",
  "redis",
  "rediss",
  "amqp",
  "amqps",
  "mssql",
  "clickhouse",
]);

const URL_CRED_SCHEMES: ReadonlySet<string> = new Set([
  ...DB_SCHEMES,
  "http",
  "https",
  "ftp",
  "ftps",
  "sftp",
  "ws",
  "wss",
  "smtps",
  "ldaps",
  "ssh",
]);

type NormalizeSensitiveKey<S extends string> = S extends `${infer A}_${infer B}`
  ? NormalizeSensitiveKey<`${A}${B}`>
  : S extends `${infer A}-${infer B}`
    ? NormalizeSensitiveKey<`${A}${B}`>
    : Lowercase<S>;

type SensitiveHeaderName =
  | "authorization"
  | "proxy-authorization"
  | "x-api-key"
  | "api-key"
  | "apikey"
  | "anthropic-api-key"
  | "x-anthropic-api-key"
  | "openai-api-key"
  | "x-openai-api-key"
  | "x-goog-api-key"
  | "x-gemini-api-key"
  | "google-api-key"
  | "gemini-api-key"
  | "cookie"
  | "set-cookie"
  | "x-auth-token"
  | "x-access-token"
  | "x-secret-key"
  | "x-api-secret"
  | "x-session-token"
  | "x-csrf-token"
  | "x-xsrf-token"
  | "x-amz-security-token"
  | "ocp-apim-subscription-key"
  | "private-token"
  | "x-gitlab-token"
  | "x-github-token";

type SensitiveNormalizedKey =
  | "apikey"
  | "password"
  | "passwd"
  | "pwd"
  | "matkhau"
  | "passphrase"
  | "secret"
  | "clientsecret"
  | "appsecret"
  | "webhooksecret"
  | "signingsecret"
  | "jwtsecret"
  | "secretkey"
  | "secretaccesskey"
  | "awssecretaccesskey"
  | "privatekey"
  | "accesstoken"
  | "refreshtoken"
  | "idtoken"
  | "authtoken"
  | "sessiontoken"
  | "awssessiontoken"
  | "bearertoken"
  | "apitoken"
  | "csrftoken"
  | "oauthtoken"
  | "connectionstring"
  | "databaseurl"
  | "dburl"
  | "openaiapikey"
  | "anthropicapikey"
  | "googleapikey"
  | "geminiapikey"
  | "dbpassword"
  | "databasepassword"
  | "userpassword"
  | "stripesecret"
  | "stripesecretkey"
  | "githubtoken"
  | "gitlabtoken";

export type RedactedSensitiveValue<T> =
  0 extends 1 & T
    ? unknown
    : T extends string | number | bigint | URL | URLSearchParams | ReadonlyMap<unknown, unknown>
      ? string
      : T extends ReadonlyArray<unknown> | ReadonlySet<unknown>
        ? string[]
        : T extends object
          ? { [K in keyof T]: RedactedSensitiveValue<T[K]> } | string
          : T;

export type ScrubbedValue<T> =
  0 extends 1 & T
    ? unknown
    : T extends string | number | boolean | null | undefined | symbol | bigint
      ? T
      : T extends URL
        ? string
        : T extends Date | ArrayBufferView
          ? T
          : T extends Error
            ? { name: string; message: string }
            : T extends ReadonlySet<infer U>
              ? Array<ScrubbedValue<U>>
              : T extends ReadonlyMap<unknown, infer V>
                ? Record<string, ScrubbedValue<V> | RedactedSensitiveValue<V>>
                : T extends Headers
                  ? Record<string, string>
                  : T extends URLSearchParams
                    ? Record<string, string | string[]>
                    : T extends ReadonlyArray<infer U>
                    ? Array<ScrubbedValue<U>>
                    : T extends object
                      ? {
                          [K in keyof T]: K extends string
                            ? string extends K
                              ? ScrubbedValue<T[K]>
                              : Lowercase<K> extends SensitiveHeaderName
                                ? RedactedSensitiveValue<T[K]>
                                : NormalizeSensitiveKey<K> extends SensitiveNormalizedKey
                                  ? RedactedSensitiveValue<T[K]>
                                  : ScrubbedValue<T[K]>
                            : ScrubbedValue<T[K]>;
                        }
                      : unknown;

export interface ScrubDetailedResult<T> {
  value: T;
  redactedCount: number;
  rulesApplied: string[];
  scrubbedFields: string[];
}

export interface ScrubTextDetailedResult {
  text: string;
  redactedCount: number;
  rulesApplied: string[];
}

const PEM_BEGIN_PREFIX_LOWER = "-----begin ";
const PEM_END_PREFIX_LOWER = "-----end ";
const PEM_SUFFIXES_LOWER = ["private key block-----", "private key-----"] as const;
const MAX_PEM_LABEL_LENGTH = 48;
const MAX_WALK_DEPTH = 64;

function isPemLabelSegment(segment: string): boolean {
  if (segment.length > MAX_PEM_LABEL_LENGTH) return false;
  for (let i = 0; i < segment.length; i += 1) {
    const code = segment.charCodeAt(i);
    const ok =
      code === 32 ||
      code === 45 ||
      (code >= 48 && code <= 57) ||
      (code >= 65 && code <= 90) ||
      (code >= 97 && code <= 122);
    if (!ok) return false;
  }
  return true;
}

interface PemMarker {
  start: number;
  end: number;
  label: string;
}

function findPemMarker(
  lowerInput: string,
  prefixLower: string,
  fromIndex: number,
  limit = lowerInput.length
): PemMarker | null {
  let pos = fromIndex;
  while (pos < limit) {
    const start = lowerInput.indexOf(prefixLower, pos);
    if (start === -1 || start >= limit) return null;
    const labelStart = start + prefixLower.length;
    const windowEnd = Math.min(limit, labelStart + MAX_PEM_LABEL_LENGTH + 24);
    const windowStr = lowerInput.slice(labelStart, windowEnd);
    for (const suffix of PEM_SUFFIXES_LOWER) {
      const idx = windowStr.indexOf(suffix);
      if (idx !== -1 && isPemLabelSegment(windowStr.slice(0, idx))) {
        return {
          start,
          end: labelStart + idx + suffix.length,
          label: `${windowStr.slice(0, idx)}${suffix}`,
        };
      }
    }
    pos = labelStart;
  }
  return null;
}

function isPemBodyLine(line: string): boolean {
  const trimmed = line.trim();
  if (trimmed.length === 0) return false;
  if (/^(?:Proc-Type|DEK-Info|Version|Comment):/i.test(trimmed)) return true;
  return /^[A-Za-z0-9+/=]{16,}$/.test(trimmed);
}

function findUnclosedPemEnd(input: string, afterBegin: number, limit = input.length): number {
  let pos = afterBegin;
  if (pos < limit && (input[pos] === "\r" || input[pos] === "\n")) {
    if (input[pos] === "\r") pos += 1;
    if (pos >= limit || input[pos] !== "\n") return -1;
    pos += 1;
    let bodyEnd = -1;
    while (pos < limit) {
      const nl = input.indexOf("\n", pos);
      const lineEnd = nl === -1 || nl > limit ? limit : nl;
      const line = input.slice(pos, lineEnd);
      if (line.trim().length === 0 && bodyEnd !== -1) {
        pos = lineEnd + 1;
        continue;
      }
      if (!isPemBodyLine(line)) break;
      bodyEnd = lineEnd;
      pos = lineEnd + 1;
    }
    return bodyEnd;
  }

  // Handle JSON-escaped newlines (\r\n or \n) inside serialized strings
  if (input.startsWith("\\r\\n", pos)) {
    pos += 4;
  } else if (input.startsWith("\\n", pos)) {
    pos += 2;
  } else {
    return -1;
  }

  let bodyEnd = -1;
  while (pos < limit) {
    let lineEnd = limit;
    let sepLen = 0;
    let hitQuote = false;
    for (let j = pos; j < limit; j += 1) {
      if (input[j] === '"') {
        lineEnd = j;
        hitQuote = true;
        break;
      }
      if (input[j] === "\\" && j + 1 < limit) {
        if (input[j + 1] === "r" && j + 3 < limit && input[j + 2] === "\\" && input[j + 3] === "n") {
          lineEnd = j;
          sepLen = 4;
          break;
        }
        if (input[j + 1] === "n") {
          lineEnd = j;
          sepLen = 2;
          break;
        }
      }
    }
    const line = input.slice(pos, lineEnd);
    if (line.trim().length === 0 && bodyEnd !== -1 && sepLen > 0) {
      pos = lineEnd + sepLen;
      continue;
    }
    if (!isPemBodyLine(line)) break;
    bodyEnd = lineEnd;
    if (hitQuote || sepLen === 0) break;
    pos = lineEnd + sepLen;
  }
  return bodyEnd;
}

function redactPemPrivateKeys(input: string): { text: string; count: number } {
  const lowerInput = input.toLowerCase();
  if (!lowerInput.includes(PEM_BEGIN_PREFIX_LOWER)) return { text: input, count: 0 };
  let out = "";
  let cursor = 0;
  let count = 0;
  while (cursor < input.length) {
    const begin = findPemMarker(lowerInput, PEM_BEGIN_PREFIX_LOWER, cursor);
    if (!begin) break;
    const nextBegin = findPemMarker(lowerInput, PEM_BEGIN_PREFIX_LOWER, begin.end);
    const limit = nextBegin ? nextBegin.start : input.length;
    let matchedEnd: PemMarker | null = null;
    let endSearch = begin.end;
    while (endSearch < limit) {
      const candidate = findPemMarker(lowerInput, PEM_END_PREFIX_LOWER, endSearch, limit);
      if (!candidate) break;
      if (candidate.label === begin.label) {
        matchedEnd = candidate;
        break;
      }
      endSearch = candidate.end;
    }
    if (matchedEnd) {
      out += input.slice(cursor, begin.start) + REDACTED_SECRET;
      cursor = matchedEnd.end;
      count += 1;
      continue;
    }
    const unclosedEnd = findUnclosedPemEnd(input, begin.end, limit);
    if (unclosedEnd !== -1) {
      out += input.slice(cursor, begin.start) + REDACTED_SECRET;
      cursor = unclosedEnd;
      count += 1;
      continue;
    }
    out += input.slice(cursor, begin.end);
    cursor = begin.end;
  }
  return count === 0 ? { text: input, count: 0 } : { text: out + input.slice(cursor), count };
}

function isAsciiSchemeChar(code: number): boolean {
  return (
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    (code >= 48 && code <= 57) ||
    code === 43 ||
    code === 45 ||
    code === 46
  );
}

function isUrlBoundary(code: number): boolean {
  return (
    code <= 32 ||
    code === 47 ||
    code === 63 ||
    code === 35 ||
    code === 34 ||
    code === 39 ||
    code === 60 ||
    code === 62 ||
    code === 41 ||
    code === 125 ||
    code === 44 ||
    code === 59 ||
    code === 96 ||
    code === 92
  );
}

function redactUrlCredentials(
  input: string
): { text: string; dbCount: number; urlCount: number } {
  if (!input.includes("://") || !input.includes("@")) {
    return { text: input, dbCount: 0, urlCount: 0 };
  }
  let out = "";
  let cursor = 0;
  let searchFrom = 0;
  let dbCount = 0;
  let urlCount = 0;
  while (searchFrom < input.length) {
    const sep = input.indexOf("://", searchFrom);
    if (sep === -1) break;
    searchFrom = sep + 3;
    let sStart = sep;
    while (sStart > 0 && sep - sStart < 16 && isAsciiSchemeChar(input.charCodeAt(sStart - 1))) {
      sStart -= 1;
    }
    if (sStart > 0 && isAsciiSchemeChar(input.charCodeAt(sStart - 1))) continue;
    const scheme = input.slice(sStart, sep).toLowerCase();
    if (!URL_CRED_SCHEMES.has(scheme)) continue;

    let authEnd = sep + 3;
    while (authEnd < input.length) {
      const marker = [REDACTED_SECRET, REDACTED_PII].find((m) => input.startsWith(m, authEnd));
      if (marker) {
        authEnd += marker.length;
        continue;
      }
      if (isUrlBoundary(input.charCodeAt(authEnd))) break;
      authEnd += 1;
    }
    const auth = input.slice(sep + 3, authEnd);
    const atIdx = auth.lastIndexOf("@");
    if (atIdx === -1) continue;
    const userInfo = auth.slice(0, atIdx);
    let colonIdx = -1;
    for (let i = 0; i < userInfo.length; i += 1) {
      const marker = [REDACTED_SECRET, REDACTED_PII].find((value) => userInfo.startsWith(value, i));
      if (marker) i += marker.length - 1;
      else if (userInfo[i] === ":") { colonIdx = i; break; }
    }
    if (colonIdx === -1 || colonIdx === userInfo.length - 1) continue;
    const passStart = sep + 3 + colonIdx + 1;
    const passEnd = sep + 3 + atIdx;
    if ([REDACTED_SECRET, REDACTED_PII].includes(input.slice(passStart, passEnd))) continue;

    out += input.slice(cursor, passStart) + REDACTED_SECRET;
    cursor = passEnd;
    searchFrom = authEnd;
    if (DB_SCHEMES.has(scheme)) dbCount += 1;
    else urlCount += 1;
  }
  if (dbCount === 0 && urlCount === 0) return { text: input, dbCount: 0, urlCount: 0 };
  return { text: out + input.slice(cursor), dbCount, urlCount };
}

const URL_QUERY_SECRET_RE =
  /((?:^|[?&#;\n])(?:(?:api[_-]?key|access[_-]?key|private[_-]?key|secret[_-]?key|signing[_-]?secret|webhook[_-]?secret|secret|token|password|passwd|pwd|auth|sig|signature|x-amz-security-token|aws[_-]?session[_-]?token)|(?:key|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|session[_-]?token|oauth[_-]?token|bot[_-]?token|client[_-]?secret|x-amz-signature))(?:=|%3[Dd]))([^&# \t\r\n"'<>]+)/gi;

function trimQuerySecretValue(value: string, followedByQuote: boolean): string {
  let end = value.length;
  if (end > 0 && followedByQuote && value.charCodeAt(end - 1) === 92) {
    end -= 1;
  }
  let open = 0;
  let close = 0;
  for (let i = 0; i < end; i += 1) {
    const code = value.charCodeAt(i);
    if (code === 40) open += 1;
    else if (code === 41) close += 1;
  }
  while (end > 0 && value.charCodeAt(end - 1) === 41 && open < close) {
    end -= 1;
    close -= 1;
  }
  return value.slice(0, end);
}

const TOKEN_PATTERNS: ReadonlyArray<RegExp> = [
  /\bBearer[ \t]{1,8}[A-Za-z0-9._~+/=:-]{16,}/gi,
  /\bBasic[ \t]{1,8}[A-Za-z0-9+/]{12,}={0,2}/gi,
  /(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{16,}/g,
  /(?<![A-Za-z0-9])sk-(?:proj-|svcacct-|admin-|live_|test_)?[A-Za-z0-9_-]{16,}/g,
  /(?<![A-Za-z0-9_])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}/g,
  /(?<![A-Za-z0-9_])whsec_[A-Za-z0-9]{16,}/g,
  /(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{20,}/g,
  /(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{20,}/g,
  /(?<![A-Za-z0-9_])glpat-[A-Za-z0-9_-]{16,}/g,
  /(?<![A-Za-z0-9_])lin_api_[A-Za-z0-9]{16,}/g,
  /(?<![A-Za-z0-9_])sbp_[A-Za-z0-9]{16,}/g,
  /(?<![A-Za-z0-9_])npg_[A-Za-z0-9]{16,}/g,
  /(?<![A-Za-z0-9_])SG\.[A-Za-z0-9_-]{22,}\.[A-Za-z0-9_-]{22,}/g,
  /(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])/g,
  /(?<![A-Za-z0-9_])(?:FwoGZXIvYXdz|IQoJb3JpZ2luX2Vj)[A-Za-z0-9+/=]{40,}/g,
  /(?<![A-Za-z0-9_])AIza[0-9A-Za-z_-]{35,}/g,
  /(?<![A-Za-z0-9_])ya29\.[0-9A-Za-z._-]{16,}/g,
  /(?<![A-Za-z0-9_])xox[baprs]-[0-9A-Za-z-]{10,}/g,
  /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}={0,2}(?![A-Za-z0-9_-])/g,
  /(?<![A-Za-z0-9_])(?:hf|gsk|npm)_[A-Za-z0-9]{20,}/g,
  /(?<![A-Za-z0-9_])(?:pplx|xai|pypi)-[A-Za-z0-9_-]{20,}/g,
];

const US_SSN_RE = /(?<![0-9])[0-9]{3}-[0-9]{2}-[0-9]{4}(?![0-9])/g;

const CARD_CANDIDATE_RE =
  /(?<![0-9])(?:[0-9]{4}[ .-][0-9]{4}[ .-][0-9]{4}[ .-][0-9]{4}[ .-][0-9]{3}|[0-9]{4}[ .-][0-9]{4}[ .-][0-9]{4}[ .-][0-9]{4}|[0-9]{4}[ .-][0-9]{6}[ .-][0-9]{5}|[0-9]{13,19})(?![0-9])/g;

export function passesLuhn(digits: string): boolean {
  if (!/^[0-9]{13,19}$/.test(digits)) {
    return false;
  }
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let d = digits.charCodeAt(i) - 48;
    if (shouldDouble) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

function isKnownCardIin(digits: string): boolean {
  const len = digits.length;
  const p2 = Number(digits.slice(0, 2));
  const p3 = Number(digits.slice(0, 3));
  const p4 = Number(digits.slice(0, 4));
  if (digits[0] === "4" && (len === 13 || len === 16 || len === 19)) return true;
  if (len === 16 && ((p2 >= 51 && p2 <= 55) || (p4 >= 2221 && p4 <= 2720))) return true;
  if (len === 15 && (p2 === 34 || p2 === 37)) return true;
  if (len >= 16 && len <= 19 && (p4 === 6011 || p2 === 65 || (p3 >= 644 && p3 <= 649))) return true;
  if (len >= 16 && len <= 19 && p4 >= 3528 && p4 <= 3589) return true;
  if (len >= 14 && len <= 19 && ((p3 >= 300 && p3 <= 305) || p2 === 36 || p2 === 38)) return true;
  return len >= 16 && len <= 19 && p2 === 62;
}

function isAsciiAlphaNum(code: number): boolean {
  return (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122)
  );
}

function isEmailLocalChar(code: number): boolean {
  return (
    isAsciiAlphaNum(code) ||
    code === 46 ||
    code === 95 ||
    code === 37 ||
    code === 43 ||
    code === 45
  );
}

const UNICODE_EMAIL_LOCAL_CHAR_RE = /^[\p{L}\p{M}\p{N}]$/u;

function readPrevCodePoint(
  input: string,
  endIdx: number
): { start: number; ch: string; code: number } {
  const low = input.charCodeAt(endIdx - 1);
  if (low >= 0xdc00 && low <= 0xdfff && endIdx >= 2) {
    const high = input.charCodeAt(endIdx - 2);
    if (high >= 0xd800 && high <= 0xdbff) {
      const ch = input.slice(endIdx - 2, endIdx);
      return { start: endIdx - 2, ch, code: ch.codePointAt(0)! };
    }
  }
  return { start: endIdx - 1, ch: input[endIdx - 1]!, code: low };
}

function isEmailLocalCodePoint(ch: string, code: number): boolean {
  if (code < 0x80) {
    return isEmailLocalChar(code);
  }
  return UNICODE_EMAIL_LOCAL_CHAR_RE.test(ch);
}

function isEmailDomainChar(code: number): boolean {
  return isAsciiAlphaNum(code) || code === 45 || code === 46;
}

function isValidEmailDomain(domain: string): boolean {
  if (domain.length < 4 || domain.length > 253) return false;
  const labels = domain.split(".");
  if (labels.length < 2) return false;
  const tld = labels[labels.length - 1]!;
  if (tld.length < 2 || tld.length > 24 || !/^[A-Za-z]+$/.test(tld)) return false;
  for (const label of labels) {
    if (label.length === 0 || label.length > 63) return false;
    if (label.startsWith("-") || label.endsWith("-")) return false;
  }
  return true;
}

function redactEmails(input: string): { text: string; count: number } {
  if (!input.includes("@")) return { text: input, count: 0 };
  let out = "";
  let cursor = 0;
  let searchFrom = 0;
  let count = 0;
  while (searchFrom < input.length) {
    const at = input.indexOf("@", searchFrom);
    if (at === -1) break;
    searchFrom = at + 1;

    let localStart = at;
    let cpCount = 0;
    while (localStart > cursor && cpCount < 64) {
      const prev = readPrevCodePoint(input, localStart);
      if (!isEmailLocalCodePoint(prev.ch, prev.code)) break;
      localStart = prev.start;
      cpCount += 1;
    }
    if (localStart === at) continue;
    if (localStart > cursor) {
      const prev = readPrevCodePoint(input, localStart);
      if (isEmailLocalCodePoint(prev.ch, prev.code)) continue;
    }
    const local = input.slice(localStart, at);
    if (local.startsWith(".") || local.endsWith(".") || local.includes("..")) continue;

    let domEnd = at + 1;
    while (domEnd < input.length && domEnd - (at + 1) < 253 && isEmailDomainChar(input.charCodeAt(domEnd))) {
      domEnd += 1;
    }
    while (
      domEnd > at + 1 &&
      (input.charCodeAt(domEnd - 1) === 46 || input.charCodeAt(domEnd - 1) === 45)
    ) {
      domEnd -= 1;
    }
    if (domEnd < input.length && isAsciiAlphaNum(input.charCodeAt(domEnd))) continue;
    const domain = input.slice(at + 1, domEnd);
    if (!isValidEmailDomain(domain)) continue;
    if (local === "git" && input.charCodeAt(domEnd) === 58) continue;
    const tld = domain.slice(domain.lastIndexOf(".") + 1).toLowerCase();
    if (
      (tld === "png" || tld === "jpg" || tld === "jpeg" || tld === "webp" || tld === "svg" || tld === "gif" || tld === "avif" || tld === "ico" || tld === "mp4" || tld === "pdf" || tld === "css" || tld === "js" || tld === "ts" || tld === "json") &&
      (local === "2x" || local === "3x" || domain.startsWith("2x.") || domain.startsWith("3x."))
    ) {
      continue;
    }

    out += input.slice(cursor, localStart) + REDACTED_PII;
    cursor = domEnd;
    searchFrom = domEnd;
    count += 1;
  }
  return count === 0 ? { text: input, count: 0 } : { text: out + input.slice(cursor), count };
}

function redactCardCandidate(match: string): { text: string; matched: boolean } {
  const digits = match.replace(/[ .-]/g, "");
  if (isKnownCardIin(digits) && passesLuhn(digits)) {
    return { text: REDACTED_PII, matched: true };
  }
  for (let i = match.length - 1; i >= 0; i -= 1) {
    const ch = match[i];
    if (ch !== " " && ch !== "-" && ch !== ".") continue;
    const prefix = match.slice(0, i);
    const prefixDigits = prefix.replace(/[ .-]/g, "");
    if (prefixDigits.length < 13) break;
    if (isKnownCardIin(prefixDigits) && passesLuhn(prefixDigits)) {
      return { text: `${REDACTED_PII}${match.slice(i)}`, matched: true };
    }
  }
  return { text: match, matched: false };
}

export function recordRule(rules: string[], ruleId: string): void {
  if (!rules.includes(ruleId)) {
    rules.push(ruleId);
  }
}

function isAsciiHexDigit(code: number): boolean {
  return (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 70) ||
    (code >= 97 && code <= 102)
  );
}

function redactUnicodeEscapedTokens(input: string): { text: string; count: number } {
  if (!input.includes("\\u00")) return { text: input, count: 0 };
  const chars: string[] = [];
  const origStarts: number[] = [];
  const origEnds: number[] = [];
  let decodedAny = false;
  let i = 0;
  while (i < input.length) {
    if (
      input[i] === "\\" &&
      i + 5 < input.length &&
      input[i + 1] === "u" &&
      input[i + 2] === "0" &&
      input[i + 3] === "0" &&
      isAsciiHexDigit(input.charCodeAt(i + 4)) &&
      isAsciiHexDigit(input.charCodeAt(i + 5))
    ) {
      let backslashes = 0;
      let k = i - 1;
      while (k >= 0 && input[k] === "\\") {
        backslashes += 1;
        k -= 1;
      }
      if (backslashes % 2 === 0) {
        const code = Number.parseInt(input.slice(i + 4, i + 6), 16);
        if (code >= 0x20 && code <= 0x7e) {
          chars.push(String.fromCharCode(code));
          origStarts.push(i);
          origEnds.push(i + 6);
          decodedAny = true;
          i += 6;
          continue;
        }
      }
    }
    chars.push(input[i]!);
    origStarts.push(i);
    origEnds.push(i + 1);
    i += 1;
  }
  if (!decodedAny) return { text: input, count: 0 };

  const decoded = chars.join("");
  const rawSpans: Array<[number, number]> = [];
  for (const pattern of TOKEN_PATTERNS) {
    pattern.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = pattern.exec(decoded)) !== null) {
      if (m[0].length === 0) {
        pattern.lastIndex += 1;
        continue;
      }
      const oStart = origStarts[m.index]!;
      const oEnd = origEnds[m.index + m[0].length - 1]!;
      if (input.slice(oStart, oEnd).includes("\\u00")) {
        rawSpans.push([oStart, oEnd]);
      }
    }
  }
  if (rawSpans.length === 0) return { text: input, count: 0 };
  rawSpans.sort((a, b) => (a[0] !== b[0] ? a[0] - b[0] : b[1] - a[1]));
  const merged: Array<[number, number]> = [];
  for (const [s, e] of rawSpans) {
    const prev = merged[merged.length - 1];
    if (!prev || s >= prev[1]) {
      merged.push([s, e]);
    } else if (e > prev[1]) {
      prev[1] = e;
    }
  }
  let out = "";
  let cursor = 0;
  for (const [s, e] of merged) {
    out += input.slice(cursor, s) + REDACTED_SECRET;
    cursor = e;
  }
  return { text: out + input.slice(cursor), count: merged.length };
}

const INLINE_CRED_PROSE_WORDS: ReadonlySet<string> = new Set([
  "required",
  "missing",
  "invalid",
  "string",
  "number",
  "boolean",
  "optional",
  "example",
  "placeholder",
  "redacted",
  "unchanged",
  "unknown",
  "masked",
  "hidden",
  "changeme",
  "true",
  "false",
  "null",
  "undefined",
  "none",
  "empty",
]);

const INLINE_COOKIE_KEYS: readonly string[] = ["set-cookie", "cookie"];
const INLINE_CRED_KEYS: readonly string[] = [
  "x-api-key",
  "api_key",
  "api-key",
  "password",
  "passwd",
  "pwd",
  "mat_khau",
  "mat-khau",
  "matkhau",
];

function isIdentChar(code: number): boolean {
  return (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    code === 95 ||
    code === 45
  );
}

function isInlineCredValueDelimiter(code: number): boolean {
  return (
    code <= 32 ||
    code === 59 ||
    code === 44 ||
    code === 41 ||
    code === 93 ||
    code === 125 ||
    code === 34 ||
    code === 39 ||
    code === 96 ||
    code === 60 ||
    code === 62
  );
}

function isPlaceholderInlineCred(rawValue: string): boolean {
  const trimmed = rawValue.trim();
  const compact = trimmed.replace(/\s+/g, "");
  if (compact.length < 6) return true;
  if (
    trimmed === REDACTED_SECRET ||
    trimmed === REDACTED_PII ||
    trimmed.startsWith("[REDACTED:")
  ) {
    return true;
  }
  const lower = trimmed.toLowerCase();
  if (
    lower.startsWith("${") ||
    lower.startsWith("process.env.") ||
    lower.startsWith("os.environ")
  ) {
    return true;
  }
  const cleaned = lower.replace(/[.]+$/, "");
  return INLINE_CRED_PROSE_WORDS.has(cleaned);
}

function redactInlineCredentials(input: string): { text: string; count: number } {
  if (!input.includes(":") && !input.includes("=")) {
    return { text: input, count: 0 };
  }
  const lower = input.toLowerCase();
  let out = "";
  let cursor = 0;
  let i = 0;
  let count = 0;

  while (i < input.length) {
    const prevOk = i === 0 || !isIdentChar(input.charCodeAt(i - 1));
    if (!prevOk) {
      i += 1;
      continue;
    }

    let matchedCookie = "";
    for (const key of INLINE_COOKIE_KEYS) {
      if (lower.startsWith(key, i)) {
        matchedCookie = key;
        break;
      }
    }
    if (matchedCookie) {
      let j = i + matchedCookie.length;
      if (input[j] === ":") {
        j += 1;
        while (j < input.length && (input[j] === " " || input[j] === "\t")) {
          j += 1;
        }
        let lineEnd = j;
        while (
          lineEnd < input.length &&
          input[lineEnd] !== "\r" &&
          input[lineEnd] !== "\n"
        ) {
          lineEnd += 1;
        }
        let valEnd = lineEnd;
        while (
          valEnd > j &&
          (input[valEnd - 1] === " " || input[valEnd - 1] === "\t")
        ) {
          valEnd -= 1;
        }
        const val = input.slice(j, valEnd);
        if (
          val.length > 0 &&
          val.includes("=") &&
          val !== REDACTED_SECRET &&
          val !== REDACTED_PII
        ) {
          out += input.slice(cursor, j) + REDACTED_SECRET;
          cursor = valEnd;
          i = valEnd;
          count += 1;
          continue;
        }
      }
      i += matchedCookie.length;
      continue;
    }

    let matchedKey = "";
    for (const key of INLINE_CRED_KEYS) {
      if (lower.startsWith(key, i)) {
        matchedKey = key;
        break;
      }
    }
    if (matchedKey) {
      let j = i + matchedKey.length;
      const afterKeyOk = j >= input.length || !isIdentChar(input.charCodeAt(j));
      if (afterKeyOk) {
        while (j < input.length && (input[j] === " " || input[j] === "\t")) {
          j += 1;
        }
        const sep = input[j];
        if (sep === ":" || sep === "=") {
          j += 1;
          while (j < input.length && (input[j] === " " || input[j] === "\t")) {
            j += 1;
          }
          const ch = input[j];
          if (ch === '"' || ch === "'") {
            const valStart = j + 1;
            let valEnd = valStart;
            while (
              valEnd < input.length &&
              input[valEnd] !== ch &&
              input[valEnd] !== "\r" &&
              input[valEnd] !== "\n"
            ) {
              valEnd += 1;
            }
            if (valEnd < input.length && input[valEnd] === ch) {
              const val = input.slice(valStart, valEnd);
              if (!isPlaceholderInlineCred(val)) {
                out += input.slice(cursor, valStart) + REDACTED_SECRET;
                cursor = valEnd;
                i = valEnd + 1;
                count += 1;
                continue;
              }
            }
          } else if (j < input.length) {
            let valEnd = j;
            while (
              valEnd < input.length &&
              !isInlineCredValueDelimiter(input.charCodeAt(valEnd))
            ) {
              valEnd += 1;
            }
            const val = input.slice(j, valEnd);
            if (!isPlaceholderInlineCred(val)) {
              out += input.slice(cursor, j) + REDACTED_SECRET;
              cursor = valEnd;
              i = valEnd;
              count += 1;
              continue;
            }
          }
        }
      }
      i += matchedKey.length;
      continue;
    }

    i += 1;
  }

  return count === 0 ? { text: input, count: 0 } : { text: out + input.slice(cursor), count };
}

function compileGlobalPattern(pattern: RegExp): RegExp {
  const flags = pattern.flags.includes("g")
    ? pattern.flags
    : `${pattern.flags}g`;
  return new RegExp(pattern.source, flags);
}

function applyCustomScrubRules(
  input: string,
  rules: readonly ScrubRule[]
): ScrubTextDetailedResult {
  let current = input;
  let redactedCount = 0;
  const rulesApplied: string[] = [];

  for (const rule of rules) {
    const replacement = rule.replacement ?? REDACTED_SECRET;
    const regex = compileGlobalPattern(rule.pattern);
    regex.lastIndex = 0;
    let out = "";
    let cursor = 0;
    let matchedCount = 0;
    let match: RegExpExecArray | null;
    while ((match = regex.exec(current)) !== null) {
      if (match[0].length === 0) {
        break;
      }
      if (match[0] === replacement) {
        continue;
      }
      out += current.slice(cursor, match.index) + replacement;
      cursor = match.index + match[0].length;
      matchedCount += 1;
    }
    if (matchedCount > 0) {
      current = out + current.slice(cursor);
      redactedCount += matchedCount;
      recordRule(rulesApplied, rule.id);
    }
  }

  return { text: current, redactedCount, rulesApplied };
}

function scrubTextPass(
  input: string,
  extraRules: readonly ScrubRule[] = []
): ScrubTextDetailedResult {
  let current = input;
  let redactedCount = 0;
  const rulesApplied: string[] = [];

  // Step 2: PEM Private Keys (linear O(n) scan)
  const pemResult = redactPemPrivateKeys(current);
  if (pemResult.count > 0) {
    current = pemResult.text;
    redactedCount += pemResult.count;
    recordRule(rulesApplied, "pem-private-key");
  }

  // Step 3: URL & Database Connection Strings (linear O(n) scan, password only)
  const credResult = redactUrlCredentials(current);
  if (credResult.dbCount > 0 || credResult.urlCount > 0) {
    current = credResult.text;
    redactedCount += credResult.dbCount + credResult.urlCount;
    if (credResult.dbCount > 0) recordRule(rulesApplied, "database-url");
    if (credResult.urlCount > 0) recordRule(rulesApplied, "url-credentials");
  }

  // Step 3b: URL query / fragment secret parameters
  if (current.includes("=") || current.toLowerCase().includes("%3d")) {
    current = current.replace(URL_QUERY_SECRET_RE, (full, prefix: string, val: string, offset: number, source: string) => {
      const trimmed = trimQuerySecretValue(val, source.charCodeAt(offset + full.length) === 34);
      const secret = trimmed || (val && val !== REDACTED_SECRET && val !== REDACTED_PII ? val : "");
      if (!secret || secret === REDACTED_SECRET || secret === REDACTED_PII) {
        return full;
      }
      redactedCount += 1;
      recordRule(rulesApplied, "url-query-secret");
      return `${prefix}${REDACTED_SECRET}${val.slice(secret.length)}`;
    });
  }

  // Step 4: Bearer, Basic, JWT & Provider API Tokens
  for (const pattern of TOKEN_PATTERNS) {
    current = current.replace(pattern, () => {
      redactedCount += 1;
      recordRule(rulesApplied, "bearer-and-api-token");
      return REDACTED_SECRET;
    });
  }

  // Step 4b: JSON \u00xx unicode-escaped API tokens
  const uniTokenResult = redactUnicodeEscapedTokens(current);
  if (uniTokenResult.count > 0) {
    current = uniTokenResult.text;
    redactedCount += uniTokenResult.count;
    recordRule(rulesApplied, "bearer-and-api-token");
  }

  // Step 4c: Inline Cookie / Set-Cookie / keyed credentials (linear O(n) scan)
  const inlineCredResult = redactInlineCredentials(current);
  if (inlineCredResult.count > 0) {
    current = inlineCredResult.text;
    redactedCount += inlineCredResult.count;
    recordRule(rulesApplied, "inline-credential");
  }

  // Step 5: US SSN
  current = current.replace(US_SSN_RE, (match) => {
    const [area, group, serial] = match.split("-");
    const areaNum = Number.parseInt(area ?? "", 10);
    if (
      area === "000" ||
      area === "666" ||
      areaNum >= 900 ||
      group === "00" ||
      serial === "0000"
    ) {
      return match;
    }
    redactedCount += 1;
    recordRule(rulesApplied, "us-ssn");
    return REDACTED_PII;
  });

  // Step 6: Payment Cards (Luhn + IIN validated, with shorter grouped-prefix fallback)
  current = current.replace(CARD_CANDIDATE_RE, (match) => {
    const cardRes = redactCardCandidate(match);
    if (!cardRes.matched) {
      return match;
    }
    redactedCount += 1;
    recordRule(rulesApplied, "payment-card");
    return cardRes.text;
  });

  // Step 7: Email Addresses (linear O(n) scan)
  const emailResult = redactEmails(current);
  if (emailResult.count > 0) {
    current = emailResult.text;
    redactedCount += emailResult.count;
    recordRule(rulesApplied, "email-address");
  }

  // Step 8: Opt-in presets & custom rules
  if (extraRules.length > 0) {
    const customRes = applyCustomScrubRules(current, extraRules);
    if (customRes.redactedCount > 0) {
      current = customRes.text;
      redactedCount += customRes.redactedCount;
      for (const rule of customRes.rulesApplied) recordRule(rulesApplied, rule);
    }
  }

  return { text: current, redactedCount, rulesApplied };
}

export function scrubTextDetailed(
  input: string,
  options?: ScrubOptions
): ScrubTextDetailedResult {
  const extraRules = resolveExtraScrubRules(options);
  let text = input;
  let redactedCount = 0;
  const rulesApplied: string[] = [];
  for (let pass = 0; pass < 4; pass += 1) {
    const result = scrubTextPass(text, extraRules);
    redactedCount += result.redactedCount;
    for (const rule of result.rulesApplied) recordRule(rulesApplied, rule);
    if (result.text === text) break;
    text = result.text;
  }
  return { text, redactedCount, rulesApplied };
}

export function scrubText(input: string, options?: ScrubOptions): string {
  return scrubTextDetailed(input, options).text;
}

function setOwnProp(obj: Record<string, unknown>, key: string, value: unknown): void {
  if (key === "__proto__") {
    Object.defineProperty(obj, key, {
      value,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  } else {
    obj[key] = value;
  }
}

function normalizeSensitiveKey(key: string): string {
  return key.toLowerCase().replace(/[_-]/g, "");
}

export function isSensitiveFieldKey(key: string): boolean {
  return (
    SENSITIVE_HEADER_NAMES.has(key.toLowerCase()) ||
    SENSITIVE_KEY_NAMES.has(normalizeSensitiveKey(key))
  );
}

function hasCustomToJson(node: object): ((this: unknown) => unknown) | undefined {
  const maybe = (node as { toJSON?: unknown }).toJSON;
  if (typeof maybe !== "function") return undefined;
  if (node instanceof Date && maybe === Date.prototype.toJSON) return undefined;
  if (node instanceof URL && maybe === URL.prototype.toJSON) return undefined;
  if (typeof Buffer !== "undefined" && Buffer.isBuffer(node) && maybe === Buffer.prototype.toJSON) {
    return undefined;
  }
  return maybe as (this: unknown) => unknown;
}

function redactSensitiveValue(
  val: unknown,
  ancestors: Set<object>,
  depth: number,
  options?: ScrubOptions
): { value: unknown; changed: boolean } {
  if (typeof val === "string") {
    if (val.length === 0) {
      return { value: val, changed: false };
    }
    return { value: REDACTED_SECRET, changed: val !== REDACTED_SECRET };
  }
  if (typeof val === "number" || typeof val === "bigint") {
    return { value: REDACTED_SECRET, changed: true };
  }
  if (
    val instanceof URL ||
    val instanceof Map ||
    (typeof URLSearchParams !== "undefined" && val instanceof URLSearchParams)
  ) {
    return { value: REDACTED_SECRET, changed: true };
  }
  if (typeof val === "object" && val !== null) {
    const customToJson = hasCustomToJson(val);
    if (customToJson) {
      if (depth >= MAX_WALK_DEPTH || ancestors.has(val)) {
        return { value: REDACTED_SECRET, changed: true };
      }
      ancestors.add(val);
      try {
        const jsonVal = customToJson.call(val);
        if (jsonVal !== val) {
          const res = redactSensitiveValue(jsonVal, ancestors, depth + 1, options);
          return { value: res.value, changed: true };
        }
      } catch {
        return { value: REDACTED_SECRET, changed: true };
      } finally {
        ancestors.delete(val);
      }
    }
  }
  if (val instanceof Set) {
    const arr = Array.from(val);
    const changed = arr.some((item) => item !== REDACTED_SECRET);
    return { value: arr.map(() => REDACTED_SECRET), changed };
  }
  if (Array.isArray(val)) {
    let changed = false;
    const out = val.map((item) => {
      if (item !== REDACTED_SECRET) changed = true;
      return REDACTED_SECRET;
    });
    return { value: out, changed };
  }
  if (typeof val === "object" && val !== null) {
    if (depth >= MAX_WALK_DEPTH || ancestors.has(val)) {
      return { value: REDACTED_SECRET, changed: true };
    }
    ancestors.add(val);
    try {
      let changed = false;
      const out: Record<string, unknown> = {};
      for (const [k, v] of toScrubbableEntries(val)) {
        const keyRes = scrubTextDetailed(k, options);
        const res = redactSensitiveValue(v, ancestors, depth + 1, options);
        if (keyRes.redactedCount > 0 || res.changed) changed = true;
        setOwnProp(out, keyRes.text, res.value);
      }
      return { value: out, changed };
    } finally {
      ancestors.delete(val);
    }
  }
  return { value: val, changed: false };
}

export function scrubHeadersDetailed(
  headers: Record<string, string>,
  fieldPrefix?: string,
  options?: ScrubOptions
): ScrubDetailedResult<Record<string, string>>;
export function scrubHeadersDetailed(
  headers: Record<string, string> | undefined,
  fieldPrefix?: string,
  options?: ScrubOptions
): ScrubDetailedResult<Record<string, string> | undefined>;
export function scrubHeadersDetailed(
  headers: Record<string, string | string[]> | undefined,
  fieldPrefix?: string,
  options?: ScrubOptions
): ScrubDetailedResult<Record<string, string | string[]> | undefined>;
export function scrubHeadersDetailed(
  headers: Record<string, string | string[]> | undefined,
  fieldPrefix = "headers",
  options?: ScrubOptions
): ScrubDetailedResult<Record<string, string | string[]> | undefined> {
  if (!headers) {
    return { value: headers, redactedCount: 0, rulesApplied: [], scrubbedFields: [] };
  }

  const out: Record<string, string | string[]> = {};
  let redactedCount = 0;
  const rulesApplied: string[] = [];
  const scrubbedFields: string[] = [];

  for (const [key, val] of Object.entries(headers)) {
    const fieldPath = `${fieldPrefix}.${key}`;
    if (SENSITIVE_HEADER_NAMES.has(key.toLowerCase())) {
      if (Array.isArray(val)) {
        const changed = val.some((item) => item !== REDACTED_SECRET);
        if (changed) {
          redactedCount += 1;
          recordRule(rulesApplied, "sensitive-header");
          scrubbedFields.push(fieldPath);
        }
        setOwnProp(out, key, val.map(() => REDACTED_SECRET));
      } else {
        if (val !== "" && val !== REDACTED_SECRET) {
          redactedCount += 1;
          recordRule(rulesApplied, "sensitive-header");
          scrubbedFields.push(fieldPath);
        }
        setOwnProp(out, key, REDACTED_SECRET);
      }
      continue;
    }
    if (Array.isArray(val)) {
      const scrubbedArr = val.map((item) => {
        if (typeof item !== "string") return item;
        const res = scrubTextDetailed(item, options);
        if (res.redactedCount > 0) {
          redactedCount += res.redactedCount;
          for (const r of res.rulesApplied) recordRule(rulesApplied, r);
          if (!scrubbedFields.includes(fieldPath)) scrubbedFields.push(fieldPath);
        }
        return res.text;
      });
      setOwnProp(out, key, scrubbedArr);
    } else if (typeof val === "string") {
      const res = scrubTextDetailed(val, options);
      setOwnProp(out, key, res.text);
      if (res.redactedCount > 0) {
        redactedCount += res.redactedCount;
        for (const r of res.rulesApplied) recordRule(rulesApplied, r);
        scrubbedFields.push(fieldPath);
      }
    } else {
      setOwnProp(out, key, val);
    }
  }

  return { value: out, redactedCount, rulesApplied, scrubbedFields };
}

export function scrubHeaders(
  headers: Record<string, string>,
  options?: ScrubOptions
): Record<string, string>;
export function scrubHeaders(
  headers: Record<string, string> | undefined,
  options?: ScrubOptions
): Record<string, string> | undefined;
export function scrubHeaders(
  headers: Record<string, string | string[]> | undefined,
  options?: ScrubOptions
): Record<string, string | string[]> | undefined {
  return scrubHeadersDetailed(headers, "headers", options).value;
}

function toScrubbableEntries(node: object): Array<[string, unknown]> {
  if (typeof Headers !== "undefined" && node instanceof Headers) {
    const pairs: Array<[string, unknown]> = [];
    node.forEach((v, k) => pairs.push([k, v]));
    return pairs;
  }
  if (node instanceof Map) {
    const pairs: Array<[string, unknown]> = [];
    for (const [k, v] of node.entries()) pairs.push([String(k), v]);
    return pairs;
  }
  if (typeof URLSearchParams !== "undefined" && node instanceof URLSearchParams) {
    const pairs: Array<[string, unknown]> = [];
    const seen = new Set<string>();
    for (const key of node.keys()) {
      if (seen.has(key)) continue;
      seen.add(key);
      const vals = node.getAll(key);
      pairs.push([key, vals.length === 1 ? vals[0] : vals]);
    }
    return pairs;
  }
  const maybeToJson = (node as { toJSON?: unknown }).toJSON;
  if (typeof maybeToJson === "function") {
    const jsonVal = maybeToJson.call(node);
    if (jsonVal && typeof jsonVal === "object" && !Array.isArray(jsonVal)) {
      return Object.entries(jsonVal as Record<string, unknown>);
    }
  }
  return Object.entries(node as Record<string, unknown>);
}

function isHeaderTupleArray(val: unknown): val is Array<[string, unknown]> {
  return (
    Array.isArray(val) &&
    val.length > 0 &&
    val.every((entry) => Array.isArray(entry) && entry.length === 2 && typeof entry[0] === "string")
  );
}

export function scrubValueDetailed<T>(
  value: T,
  fieldPrefix = "",
  options?: ScrubOptions
): ScrubDetailedResult<ScrubbedValue<T>> {
  let redactedCount = 0;
  const rulesApplied: string[] = [];
  const scrubbedFields: string[] = [];
  const ancestors = new Set<object>();

  const mergeMeta = (count: number, rules: string[], fields: string[]): void => {
    redactedCount += count;
    for (const r of rules) recordRule(rulesApplied, r);
    for (const f of fields) {
      if (!scrubbedFields.includes(f)) scrubbedFields.push(f);
    }
  };

  const scrubSpecialObject = (
    node: object,
    path: string,
    depth: number
  ): { handled: boolean; value: unknown } => {
    if (node instanceof URL) {
      const res = scrubTextDetailed(node.toString(), options);
      if (res.redactedCount > 0) mergeMeta(res.redactedCount, res.rulesApplied, [path || "<root>"]);
      return { handled: true, value: res.text };
    }
    if (node instanceof Date) return { handled: true, value: node };
    if (ArrayBuffer.isView(node)) {
      const view = node as ArrayBufferView;
      const u8 = new Uint8Array(view.buffer, view.byteOffset, view.byteLength);
      try {
        const asText = new TextDecoder("utf-8", { fatal: true }).decode(u8);
        const res = scrubTextDetailed(asText, options);
        if (res.redactedCount > 0) {
          mergeMeta(res.redactedCount, res.rulesApplied, [path || "<root>"]);
          const encoded =
            typeof Buffer !== "undefined"
              ? Buffer.from(res.text, "utf8")
              : new TextEncoder().encode(res.text);
          return { handled: true, value: encoded };
        }
      } catch {
        // Non-UTF-8 binary payload: leave untouched.
      }
      return { handled: true, value: node };
    }
    if (node instanceof Error) {
      const res = scrubTextDetailed(node.message, options);
      if (res.redactedCount > 0) mergeMeta(res.redactedCount, res.rulesApplied, [path || "<root>"]);
      return { handled: true, value: { name: node.name, message: res.text } };
    }
    if (node instanceof Set) {
      return {
        handled: true,
        value: Array.from(node).map((item, idx) =>
          walk(item, path ? `${path}[${idx}]` : `[${idx}]`, depth + 1)
        ),
      };
    }
    return { handled: false, value: node };
  };

  const scrubHeaderEntries = (
    entries: Array<[string, unknown]>,
    path: string,
    depth: number
  ): Array<[string, unknown]> =>
    entries.map(([k, v]) => {
      const entryPath = `${path}.${k}`;
      if (SENSITIVE_HEADER_NAMES.has(k.toLowerCase())) {
        const red = redactSensitiveValue(v, ancestors, depth + 1, options);
        if (red.changed) mergeMeta(1, ["sensitive-header"], [entryPath]);
        return [k, red.value];
      }
      return [k, walk(v, entryPath, depth + 1)];
    });

  const scrubCrossChunkArray = (items: unknown[], arrayPath: string): void => {
    if (items.length < 2) return;
    interface Segment {
      text: string;
      apply: (next: string) => void;
    }
    const groups = new Map<string, Segment[]>();
    const pushSeg = (key: string, text: string, apply: (next: string) => void): void => {
      let arr = groups.get(key);
      if (!arr) {
        arr = [];
        groups.set(key, arr);
      }
      arr.push({ text, apply });
    };
    const collect = (
      node: unknown,
      leafPath: string,
      assign: (next: string) => void,
      depth: number
    ): void => {
      if (depth >= MAX_WALK_DEPTH) return;
      if (typeof node === "string") {
        pushSeg(leafPath, node, assign);
        return;
      }
      if (Array.isArray(node)) {
        for (let i = 0; i < node.length; i += 1) {
          collect(
            node[i],
            `${leafPath}[${i}]`,
            (next) => {
              node[i] = next;
            },
            depth + 1
          );
        }
        return;
      }
      if (node !== null && typeof node === "object") {
        const rec = node as Record<string, unknown>;
        for (const k of Object.keys(rec)) {
          collect(
            rec[k],
            leafPath ? `${leafPath}.${k}` : k,
            (next) => {
              rec[k] = next;
            },
            depth + 1
          );
        }
      }
    };

    for (let i = 0; i < items.length; i += 1) {
      const item = items[i];
      if (typeof item === "string") {
        pushSeg("<root>", item, (next) => {
          items[i] = next;
        });
      } else {
        collect(item, "", () => {}, 0);
      }
    }

    const MARKERS = [REDACTED_SECRET, REDACTED_PII] as const;
    for (const [leafKey, segs] of groups.entries()) {
      if (segs.length < 2) continue;
      for (let pass = 0; pass < 3; pass += 1) {
        const joined = segs.map((s) => s.text).join("");
        if (!joined) break;
        const res = scrubTextDetailed(joined, options);
        if (res.redactedCount === 0 || res.text === joined) break;

        // Align joined vs res.text to find exact [mStart, mEnd) spans replaced by a marker
        const scrubbed = res.text;
        const spans: Array<{ start: number; end: number; marker: string }> = [];
        let p = 0;
        let q = 0;
        while (p < joined.length && q < scrubbed.length) {
          if (joined.charCodeAt(p) === scrubbed.charCodeAt(q)) {
            p += 1;
            q += 1;
            continue;
          }
          const marker = MARKERS.find((m) => scrubbed.startsWith(m, q));
          if (!marker) break;
          q += marker.length;
          let nextMarkerPos = scrubbed.length;
          for (const m of MARKERS) {
            const idx = scrubbed.indexOf(m, q);
            if (idx !== -1 && idx < nextMarkerPos) nextMarkerPos = idx;
          }
          const nextLit = scrubbed.slice(q, nextMarkerPos);
          let mEnd = -1;
          if (nextMarkerPos === scrubbed.length) {
            mEnd = joined.length - nextLit.length;
          } else if (nextLit.length === 0) {
            mEnd = joined.length;
          } else {
            mEnd = joined.indexOf(nextLit, p);
          }
          if (mEnd < p) break;
          spans.push({ start: p, end: mEnd, marker });
          p = mEnd;
        }
        if (spans.length === 0) break;

        let offset = 0;
        for (const seg of segs) {
          const sStart = offset;
          const sEnd = offset + seg.text.length;
          offset = sEnd;
          let updated = "";
          let cursor = sStart;
          let touched = false;
          for (const sp of spans) {
            if (sp.end <= sStart || sp.start >= sEnd) continue;
            touched = true;
            if (sp.start > cursor) {
              updated += seg.text.slice(cursor - sStart, sp.start - sStart);
            }
            if (sp.start >= sStart && sp.start < sEnd) {
              updated += sp.marker;
            }
            cursor = Math.min(sEnd, sp.end);
          }
            if (touched) {
              if (cursor < sEnd) {
                updated += seg.text.slice(cursor - sStart);
              }
              seg.text = updated;
              seg.apply(updated);
            }
        }
        const fieldPath = leafKey === "<root>" ? arrayPath : `${arrayPath}[*].${leafKey}`;
        mergeMeta(res.redactedCount, res.rulesApplied, [fieldPath]);
      }
    }
  };

  let hitMaxDepth = false;

  const scrubSseString = (raw: string, path: string, depth: number): string => {
    if (!raw.includes("data:") || depth >= MAX_WALK_DEPTH) return raw;
    const lines = raw.split(/\r?\n/);
    const entries: Array<{
      lineIdx: number;
      prefix: string;
      payload: Record<string, unknown>;
      walkChanged: boolean;
    }> = [];
    let changed = false;
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i]!;
      const stripped = line.trimStart();
      if (!stripped.startsWith("data:")) continue;
      const leadLen = line.length - stripped.length;
      const rest = stripped.slice(5);
      const rawJson = rest.trimStart();
      const wsLen = rest.length - rawJson.length;
      const prefix = `${line.slice(0, leadLen)}data:${rest.slice(0, wsLen)}`;
      const trimmedJson = rawJson.trimEnd();
      if (!trimmedJson.startsWith("{")) continue;
      let parsed: unknown;
      try {
        parsed = JSON.parse(trimmedJson) as unknown;
      } catch (err) {
        if (err instanceof RangeError) {
          lines[i] = `${prefix}"[MAX_DEPTH]"`;
          changed = true;
        }
        continue;
      }
      if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
        const prevCount = redactedCount;
        const prevHit = hitMaxDepth;
        hitMaxDepth = false;
        const walked = walk(
          parsed,
          path ? `${path}.sse[${entries.length}]` : `sse[${entries.length}]`,
          depth + 1
        );
        const didHitMax = hitMaxDepth;
        hitMaxDepth = prevHit || didHitMax;
        if (walked !== null && typeof walked === "object" && !Array.isArray(walked)) {
          entries.push({
            lineIdx: i,
            prefix,
            payload: walked as Record<string, unknown>,
            walkChanged: redactedCount > prevCount || didHitMax,
          });
        } else if (didHitMax || redactedCount > prevCount) {
          lines[i] = `${prefix}${JSON.stringify(walked)}`;
          changed = true;
        }
      }
    }
    if (entries.length === 0) {
      return changed ? lines.join(raw.includes("\r\n") ? "\r\n" : "\n") : raw;
    }
    const payloads = entries.map((e) => e.payload);
    const beforeCross = payloads.map((p) => JSON.stringify(p));
    if (payloads.length >= 2) {
      scrubCrossChunkArray(payloads, path || "<root>");
    }
    for (let i = 0; i < entries.length; i += 1) {
      const after = JSON.stringify(payloads[i]);
      if (entries[i]!.walkChanged || after !== beforeCross[i]) {
        lines[entries[i]!.lineIdx] = `${entries[i]!.prefix}${after}`;
        changed = true;
      }
    }
    return changed ? lines.join(raw.includes("\r\n") ? "\r\n" : "\n") : raw;
  };

  const walk = (node: unknown, path: string, depth: number): unknown => {
    if (typeof node === "string") {
      const res = scrubTextDetailed(node, options);
      if (res.redactedCount > 0) mergeMeta(res.redactedCount, res.rulesApplied, [path || "<root>"]);
      return scrubSseString(res.text, path, depth);
    }
    if (node === null || typeof node !== "object") return node;
    if (depth >= MAX_WALK_DEPTH) {
      hitMaxDepth = true;
      return "[MAX_DEPTH]";
    }
    if (ancestors.has(node)) return "[CIRCULAR]";

    ancestors.add(node);
    try {
      if (
        !(node instanceof Map) &&
        !(typeof Headers !== "undefined" && node instanceof Headers) &&
        !(typeof URLSearchParams !== "undefined" && node instanceof URLSearchParams)
      ) {
        const customToJson = hasCustomToJson(node);
        if (customToJson) {
          try {
            const jsonVal = customToJson.call(node);
            if (jsonVal !== node) {
              return walk(jsonVal, path, depth + 1);
            }
          } catch {
            // Fall back to enumerating own properties when toJSON throws
          }
        }
      }

      if (Array.isArray(node)) {
        const mapped = node.map((item, idx) =>
          walk(item, path ? `${path}[${idx}]` : `[${idx}]`, depth + 1)
        );
        if (
          mapped.length >= 2 &&
          (path === "chunks" ||
            path.endsWith(".chunks") ||
            path === "body" ||
            path.endsWith(".body") ||
            path === "content" ||
            path.endsWith(".content") ||
            path === "parts" ||
            path.endsWith(".parts") ||
            path === "messages" ||
            path.endsWith(".messages"))
        ) {
          scrubCrossChunkArray(mapped, path);
        }
        return mapped;
      }

      const special = scrubSpecialObject(node, path, depth);
      if (special.handled) return special.value;

      const out: Record<string, unknown> = {};
      for (const [rawKey, val] of toScrubbableEntries(node)) {
        const keyRes = scrubTextDetailed(rawKey, options);
        const key = keyRes.text;
        const nextPath = path ? `${path}.${key}` : key;
        if (keyRes.redactedCount > 0) {
          mergeMeta(keyRes.redactedCount, keyRes.rulesApplied, [nextPath]);
        }
        const lowerKey = rawKey.toLowerCase();

        if (SENSITIVE_HEADER_NAMES.has(lowerKey)) {
          const red = redactSensitiveValue(val, ancestors, depth + 1, options);
          if (red.changed) mergeMeta(1, ["sensitive-header"], [nextPath]);
          setOwnProp(out, key, red.value);
          continue;
        }
        if (SENSITIVE_KEY_NAMES.has(normalizeSensitiveKey(rawKey))) {
          const red = redactSensitiveValue(val, ancestors, depth + 1, options);
          if (red.changed) mergeMeta(1, ["sensitive-key"], [nextPath]);
          setOwnProp(out, key, red.value);
          continue;
        }
        if (lowerKey === "headers" && isHeaderTupleArray(val)) {
          setOwnProp(out, key, scrubHeaderEntries(val, nextPath, depth));
          continue;
        }
        setOwnProp(out, key, walk(val, nextPath, depth + 1));
      }
      return out;
    } finally {
      ancestors.delete(node);
    }
  };

  const scrubbed = walk(value, fieldPrefix, 0) as ScrubbedValue<T>;
  return { value: scrubbed, redactedCount, rulesApplied, scrubbedFields };
}

export function scrubValue<T>(
  value: T,
  options?: ScrubOptions
): ScrubbedValue<T> {
  return scrubValueDetailed(value, "", options).value;
}
