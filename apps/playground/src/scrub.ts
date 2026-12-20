// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/src/scrub.ts
// language: TypeScript | runtime: Browser SPA (ES2022) | browser-side deterministic secret & PII scrubber

export const REDACTED_SECRET = "[REDACTED:SECRET]";
export const REDACTED_PII = "[REDACTED:PII]";

const HEADER_LIST =
  "authorization proxy-authorization x-api-key api-key apikey anthropic-api-key x-anthropic-api-key openai-api-key x-openai-api-key x-goog-api-key x-gemini-api-key google-api-key gemini-api-key cookie set-cookie x-auth-token x-access-token x-secret-key x-api-secret x-session-token x-csrf-token x-xsrf-token x-amz-security-token ocp-apim-subscription-key private-token x-gitlab-token x-github-token";

const FIELD_KEY_LIST =
  "apikey password passwd passphrase secret clientsecret appsecret webhooksecret signingsecret jwtsecret secretkey secretaccesskey awssecretaccesskey privatekey accesstoken refreshtoken idtoken authtoken sessiontoken awssessiontoken bearertoken apitoken csrftoken oauthtoken connectionstring databaseurl dburl openaiapikey anthropicapikey googleapikey geminiapikey dbpassword databasepassword userpassword stripesecret stripesecretkey githubtoken gitlabtoken";

export const SENSITIVE_HEADER_NAMES: ReadonlySet<string> = new Set(HEADER_LIST.split(" "));
const SENSITIVE_KEY_NAMES: ReadonlySet<string> = new Set(FIELD_KEY_LIST.split(" "));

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
        if (
          input[j + 1] === "r" &&
          j + 3 < limit &&
          input[j + 2] === "\\" &&
          input[j + 3] === "n"
        ) {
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

function redactPemPrivateKeys(input: string): string {
  const lowerInput = input.toLowerCase();
  if (!lowerInput.includes(PEM_BEGIN_PREFIX_LOWER)) return input;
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
  return count === 0 ? input : out + input.slice(cursor);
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

function redactUrlCredentials(input: string): string {
  if (!input.includes("://") || !input.includes("@")) {
    return input;
  }
  let out = "";
  let cursor = 0;
  let searchFrom = 0;
  let count = 0;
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
      else if (userInfo[i] === ":") {
        colonIdx = i;
        break;
      }
    }
    if (colonIdx === -1 || colonIdx === userInfo.length - 1) continue;
    const passStart = sep + 3 + colonIdx + 1;
    const passEnd = sep + 3 + atIdx;
    if ([REDACTED_SECRET, REDACTED_PII].includes(input.slice(passStart, passEnd))) continue;

    out += input.slice(cursor, passStart) + REDACTED_SECRET;
    cursor = passEnd;
    searchFrom = authEnd;
    count += 1;
  }
  return count === 0 ? input : out + input.slice(cursor);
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
  /(?<![0-9])(?:[0-9]{4}[ -][0-9]{4}[ -][0-9]{4}[ -][0-9]{4}[ -][0-9]{3}|[0-9]{4}[ -][0-9]{4}[ -][0-9]{4}[ -][0-9]{4}|[0-9]{4}[ -][0-9]{6}[ -][0-9]{5}|[0-9]{13,19})(?![0-9])/g;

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
  if (len >= 16 && len <= 19 && (p4 === 6011 || p2 === 65 || (p3 >= 644 && p3 <= 649))) {
    return true;
  }
  if (len >= 16 && len <= 19 && p4 >= 3528 && p4 <= 3589) return true;
  if (len >= 14 && len <= 19 && ((p3 >= 300 && p3 <= 305) || p2 === 36 || p2 === 38)) {
    return true;
  }
  return len >= 16 && len <= 19 && p2 === 62;
}

function redactCardCandidate(match: string): string {
  const digits = match.replace(/[ -]/g, "");
  if (isKnownCardIin(digits) && passesLuhn(digits)) {
    return REDACTED_PII;
  }
  for (let i = match.length - 1; i >= 0; i -= 1) {
    const ch = match[i];
    if (ch !== " " && ch !== "-") continue;
    const prefix = match.slice(0, i);
    const prefixDigits = prefix.replace(/[ -]/g, "");
    if (prefixDigits.length < 13) break;
    if (isKnownCardIin(prefixDigits) && passesLuhn(prefixDigits)) {
      return `${REDACTED_PII}${match.slice(i)}`;
    }
  }
  return match;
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

function redactEmails(input: string): string {
  if (!input.includes("@")) return input;
  let out = "";
  let cursor = 0;
  let searchFrom = 0;
  let count = 0;
  while (searchFrom < input.length) {
    const at = input.indexOf("@", searchFrom);
    if (at === -1) break;
    searchFrom = at + 1;

    let localStart = at;
    while (
      localStart > cursor &&
      at - localStart < 64 &&
      isEmailLocalChar(input.charCodeAt(localStart - 1))
    ) {
      localStart -= 1;
    }
    if (localStart === at) continue;
    if (localStart > cursor && isEmailLocalChar(input.charCodeAt(localStart - 1))) continue;
    const local = input.slice(localStart, at);
    if (local.startsWith(".") || local.endsWith(".") || local.includes("..")) continue;

    let domEnd = at + 1;
    while (
      domEnd < input.length &&
      domEnd - (at + 1) < 253 &&
      isEmailDomainChar(input.charCodeAt(domEnd))
    ) {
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
      (tld === "png" ||
        tld === "jpg" ||
        tld === "jpeg" ||
        tld === "webp" ||
        tld === "svg" ||
        tld === "gif" ||
        tld === "avif" ||
        tld === "ico" ||
        tld === "mp4" ||
        tld === "pdf" ||
        tld === "css" ||
        tld === "js" ||
        tld === "ts" ||
        tld === "json") &&
      (local === "2x" || local === "3x" || domain.startsWith("2x.") || domain.startsWith("3x."))
    ) {
      continue;
    }

    out += input.slice(cursor, localStart) + REDACTED_PII;
    cursor = domEnd;
    searchFrom = domEnd;
    count += 1;
  }
  return count === 0 ? input : out + input.slice(cursor);
}

function isAsciiHexDigit(code: number): boolean {
  return (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 70) ||
    (code >= 97 && code <= 102)
  );
}

function redactUnicodeEscapedTokens(input: string): string {
  if (!input.includes("\\u00")) return input;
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
  if (!decodedAny) return input;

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
  if (rawSpans.length === 0) return input;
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
  return out + input.slice(cursor);
}

export function isSensitiveFieldKey(key: string): boolean {
  const lower = key.toLowerCase();
  return (
    SENSITIVE_HEADER_NAMES.has(lower) ||
    SENSITIVE_KEY_NAMES.has(lower.replace(/[_-]/g, ""))
  );
}

function scrubTextPass(input: string): string {
  // Step 2: PEM Private Keys (linear O(n) scan)
  let current = redactPemPrivateKeys(input);

  // Step 3: URL & Database Connection Strings (linear O(n) scan, password only)
  current = redactUrlCredentials(current);

  // Step 3b: URL query / fragment secret parameters
  if (current.includes("=") || current.toLowerCase().includes("%3d")) {
    current = current.replace(
      URL_QUERY_SECRET_RE,
      (full, prefix: string, val: string, offset: number, source: string) => {
        const trimmed = trimQuerySecretValue(val, source.charCodeAt(offset + full.length) === 34);
        const secret =
          trimmed || (val && val !== REDACTED_SECRET && val !== REDACTED_PII ? val : "");
        if (!secret || secret === REDACTED_SECRET || secret === REDACTED_PII) {
          return full;
        }
        return `${prefix}${REDACTED_SECRET}${val.slice(secret.length)}`;
      }
    );
  }

  // Step 4: Bearer, Basic, JWT & Provider API Tokens
  for (const rx of TOKEN_PATTERNS) {
    current = current.replace(rx, REDACTED_SECRET);
  }

  // Step 4b: JSON \u00xx unicode-escaped API tokens
  current = redactUnicodeEscapedTokens(current);

  // Step 5: US SSN
  current = current.replace(US_SSN_RE, (match) => {
    const [area, group, serial] = match.split("-");
    const areaNum = Number.parseInt(area ?? "", 10);
    return area === "000" ||
      area === "666" ||
      areaNum >= 900 ||
      group === "00" ||
      serial === "0000"
      ? match
      : REDACTED_PII;
  });

  // Step 6: Payment Cards (Luhn + IIN validated, with shorter grouped-prefix fallback)
  current = current.replace(CARD_CANDIDATE_RE, redactCardCandidate);

  // Step 7: Email Addresses (linear O(n) scan)
  current = redactEmails(current);

  return current;
}

export function scrubText(input: string): string {
  let text = input;
  for (let pass = 0; pass < 4; pass += 1) {
    const next = scrubTextPass(text);
    if (next === text) break;
    text = next;
  }
  return text;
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
        Object.defineProperty(redacted, scrubText(k), {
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
  if (node instanceof URL) return scrubText(node.toString());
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
        const scrubbedKey = scrubText(k);
        Object.defineProperty(cloned, scrubbedKey, {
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
