// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/src/scrub.ts
// language: TypeScript | runtime: Browser SPA (ES2022) | browser-side deterministic secret & PII scrubber

export const REDACTED_SECRET = "[REDACTED:SECRET]";
export const REDACTED_PII = "[REDACTED:PII]";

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
]);

const URL_CRED_RE =
  /\b([a-z][a-z0-9+.-]{1,15}:\/\/[^:@\s/"'<>]+:)([^@\s/"'<>]+)(@)/gi;

const URL_QUERY_SECRET_RE =
  /((?:^|[?&#;\n])(?:api[_-]?key|access[_-]?key|private[_-]?key|secret[_-]?key|signing[_-]?secret|webhook[_-]?secret|secret|token|password|passwd|pwd|auth|sig|signature|x-amz-security-token|aws[_-]?session[_-]?token|key|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|session[_-]?token|oauth[_-]?token|bot[_-]?token|client[_-]?secret|x-amz-signature)(?:=|%3[Dd]))([^&# \t\r\n"'<>]+)/gi;

const PEM_BLOCK_RE =
  /-----BEGIN [A-Z0-9 -]{0,48}PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z0-9 -]{0,48}PRIVATE KEY(?: BLOCK)?-----/g;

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

function normalizeSensitiveKey(key: string): string {
  return key.toLowerCase().replace(/[_-]/g, "");
}

export function isSensitiveFieldKey(key: string): boolean {
  return (
    SENSITIVE_HEADER_NAMES.has(key.toLowerCase()) ||
    SENSITIVE_KEY_NAMES.has(normalizeSensitiveKey(key))
  );
}

export function scrubText(input: string): string {
  let current = input;
  current = current.replace(PEM_BLOCK_RE, REDACTED_SECRET);
  current = current.replace(URL_CRED_RE, (full, prefix: string, pass: string, at: string) =>
    pass === REDACTED_SECRET || pass === REDACTED_PII
      ? full
      : `${prefix}${REDACTED_SECRET}${at}`
  );
  if (current.includes("=") || current.toLowerCase().includes("%3d")) {
    current = current.replace(URL_QUERY_SECRET_RE, (full, prefix: string, val: string) =>
      val === REDACTED_SECRET || val === REDACTED_PII
        ? full
        : `${prefix}${REDACTED_SECRET}`
    );
  }
  for (const pattern of TOKEN_PATTERNS) {
    current = current.replace(pattern, REDACTED_SECRET);
  }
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
    return REDACTED_PII;
  });
  current = current.replace(EMAIL_RE, REDACTED_PII);
  return current;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function redactSensitiveValue(value: unknown): unknown {
  if (typeof value === "string") {
    return value.length === 0 ? value : REDACTED_SECRET;
  }
  if (typeof value === "number" || typeof value === "bigint") {
    return REDACTED_SECRET;
  }
  if (Array.isArray(value)) {
    return value.map(() => REDACTED_SECRET);
  }
  if (isPlainObject(value)) {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value)) {
      Object.defineProperty(out, key, {
        value: redactSensitiveValue(value[key]),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return out;
  }
  return value;
}

function walkScrub(
  node: unknown,
  ancestors: WeakSet<object>,
  depth: number
): unknown {
  if (depth >= MAX_WALK_DEPTH) return node;
  if (typeof node === "string") {
    return scrubText(node);
  }
  if (typeof node !== "object" || node === null) {
    return node;
  }
  if (ancestors.has(node)) {
    return "[CIRCULAR]";
  }
  ancestors.add(node);
  try {
    if (Array.isArray(node)) {
      return node.map((item) => walkScrub(item, ancestors, depth + 1));
    }
    if (isPlainObject(node)) {
      const out: Record<string, unknown> = {};
      for (const key of Object.keys(node)) {
        const val = node[key];
        const nextVal = isSensitiveFieldKey(key)
          ? redactSensitiveValue(val)
          : walkScrub(val, ancestors, depth + 1);
        Object.defineProperty(out, key, {
          value: nextVal,
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
      return out;
    }
    return node;
  } finally {
    ancestors.delete(node);
  }
}

export function scrubValue<T>(value: T): T {
  return walkScrub(value, new WeakSet<object>(), 0) as T;
}
