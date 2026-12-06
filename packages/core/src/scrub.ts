// packages/core/src/scrub.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | deterministic 7-step ASCII scrubber

import type { CassetteV1 } from "./types.js";

export const REDACTED_SECRET = "[REDACTED:SECRET]";
export const REDACTED_PII = "[REDACTED:PII]";

export const SENSITIVE_HEADER_NAMES: ReadonlySet<string> = new Set([
  "authorization",
  "proxy-authorization",
  "x-api-key",
  "api-key",
  "anthropic-api-key",
  "openai-api-key",
  "cookie",
  "set-cookie",
  "x-auth-token",
]);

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

const PEM_BEGIN_PREFIX = "-----BEGIN ";
const PEM_END_PREFIX = "-----END ";
const PEM_KEY_SUFFIX = "PRIVATE KEY-----";
const MAX_PEM_LABEL_LENGTH = 48;

function isPemLabelSegment(segment: string): boolean {
  if (segment.length > MAX_PEM_LABEL_LENGTH) {
    return false;
  }
  for (let i = 0; i < segment.length; i += 1) {
    const code = segment.charCodeAt(i);
    if (code !== 32 && (code < 65 || code > 90)) {
      return false;
    }
  }
  return true;
}

function findPemMarker(
  input: string,
  prefix: string,
  fromIndex: number
): { start: number; end: number } | null {
  let pos = fromIndex;
  while (pos < input.length) {
    const start = input.indexOf(prefix, pos);
    if (start === -1) {
      return null;
    }
    const labelStart = start + prefix.length;
    const windowEnd = Math.min(
      input.length,
      labelStart + MAX_PEM_LABEL_LENGTH + PEM_KEY_SUFFIX.length
    );
    const suffixOffset = input
      .slice(labelStart, windowEnd)
      .indexOf(PEM_KEY_SUFFIX);
    if (
      suffixOffset !== -1 &&
      isPemLabelSegment(input.slice(labelStart, labelStart + suffixOffset))
    ) {
      return {
        start,
        end: labelStart + suffixOffset + PEM_KEY_SUFFIX.length,
      };
    }
    pos = labelStart;
  }
  return null;
}

function redactPemPrivateKeys(input: string): { text: string; count: number } {
  if (!input.includes(PEM_BEGIN_PREFIX)) {
    return { text: input, count: 0 };
  }
  let out = "";
  let cursor = 0;
  let count = 0;
  while (cursor < input.length) {
    const begin = findPemMarker(input, PEM_BEGIN_PREFIX, cursor);
    if (!begin) {
      break;
    }
    const end = findPemMarker(input, PEM_END_PREFIX, begin.end);
    if (!end) {
      break;
    }
    out += input.slice(cursor, begin.start) + REDACTED_SECRET;
    cursor = end.end;
    count += 1;
  }
  if (count === 0) {
    return { text: input, count: 0 };
  }
  return { text: out + input.slice(cursor), count };
}

const DB_CONNECTION_RE =
  /\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss):\/\/[^:\s/]+:)[^@\s]+(@)/g;

const TOKEN_PATTERNS: ReadonlyArray<RegExp> = [
  /Bearer\s+[A-Za-z0-9._-]{16,}/g,
  /sk-ant-[A-Za-z0-9_-]{16,}/g,
  /sk-[A-Za-z0-9_-]{16,}/g,
  /ghp_[A-Za-z0-9]{20,}/g,
  /github_pat_[A-Za-z0-9_]{20,}/g,
  /AKIA[0-9A-Z]{16}/g,
  /AIza[0-9A-Za-z_-]{35}/g,
];

const US_SSN_RE = /\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b/g;

const CARD_CANDIDATE_RE = /\b[0-9](?:[ -]*[0-9]){12,18}\b/g;

const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;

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
      if (d > 9) {
        d -= 9;
      }
    }
    sum += d;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

function recordRule(rules: string[], ruleId: string): void {
  if (!rules.includes(ruleId)) {
    rules.push(ruleId);
  }
}

export function scrubTextDetailed(input: string): ScrubTextDetailedResult {
  let current = input;
  let redactedCount = 0;
  const rulesApplied: string[] = [];

  // Step 2: PEM Private Keys (linear O(n) scan to prevent ReDoS on uncontrolled input)
  const pemResult = redactPemPrivateKeys(current);
  if (pemResult.count > 0) {
    current = pemResult.text;
    redactedCount += pemResult.count;
    recordRule(rulesApplied, "pem-private-key");
  }

  // Step 3: Database Connection Strings (password only)
  current = current.replace(
    DB_CONNECTION_RE,
    (_full, prefix: string, at: string) => {
      redactedCount += 1;
      recordRule(rulesApplied, "database-url");
      return `${prefix}${REDACTED_SECRET}${at}`;
    }
  );

  // Step 4: Bearer & API Tokens
  for (const pattern of TOKEN_PATTERNS) {
    current = current.replace(pattern, () => {
      redactedCount += 1;
      recordRule(rulesApplied, "bearer-and-api-token");
      return REDACTED_SECRET;
    });
  }

  // Step 5: US SSN
  current = current.replace(US_SSN_RE, () => {
    redactedCount += 1;
    recordRule(rulesApplied, "us-ssn");
    return REDACTED_PII;
  });

  // Step 6: Payment Cards (Luhn-validated)
  current = current.replace(CARD_CANDIDATE_RE, (match) => {
    const digits = match.replace(/[ -]/g, "");
    if (!passesLuhn(digits)) {
      return match;
    }
    redactedCount += 1;
    recordRule(rulesApplied, "payment-card");
    return REDACTED_PII;
  });

  // Step 7: Email Addresses
  current = current.replace(EMAIL_RE, () => {
    redactedCount += 1;
    recordRule(rulesApplied, "email-address");
    return REDACTED_PII;
  });

  return {
    text: current,
    redactedCount,
    rulesApplied,
  };
}

export function scrubText(input: string): string {
  return scrubTextDetailed(input).text;
}

export function scrubHeadersDetailed(
  headers: Record<string, string> | undefined,
  fieldPrefix = "headers"
): ScrubDetailedResult<Record<string, string> | undefined> {
  if (!headers) {
    return {
      value: headers,
      redactedCount: 0,
      rulesApplied: [],
      scrubbedFields: [],
    };
  }

  const out: Record<string, string> = {};
  let redactedCount = 0;
  const rulesApplied: string[] = [];
  const scrubbedFields: string[] = [];

  for (const [key, val] of Object.entries(headers)) {
    const fieldPath = `${fieldPrefix}.${key}`;
    if (SENSITIVE_HEADER_NAMES.has(key.toLowerCase())) {
      if (val !== REDACTED_SECRET) {
        redactedCount += 1;
        recordRule(rulesApplied, "sensitive-header");
        scrubbedFields.push(fieldPath);
      }
      out[key] = REDACTED_SECRET;
    } else if (typeof val === "string") {
      const res = scrubTextDetailed(val);
      out[key] = res.text;
      if (res.redactedCount > 0) {
        redactedCount += res.redactedCount;
        for (const r of res.rulesApplied) {
          recordRule(rulesApplied, r);
        }
        scrubbedFields.push(fieldPath);
      }
    } else {
      out[key] = val;
    }
  }

  return {
    value: out,
    redactedCount,
    rulesApplied,
    scrubbedFields,
  };
}

export function scrubHeaders(
  headers: Record<string, string>
): Record<string, string>;
export function scrubHeaders(
  headers: Record<string, string> | undefined
): Record<string, string> | undefined;
export function scrubHeaders(
  headers: Record<string, string> | undefined
): Record<string, string> | undefined {
  return scrubHeadersDetailed(headers).value;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function scrubValueDetailed<T>(
  value: T,
  fieldPrefix = ""
): ScrubDetailedResult<T> {
  let redactedCount = 0;
  const rulesApplied: string[] = [];
  const scrubbedFields: string[] = [];

  const mergeMeta = (
    count: number,
    rules: string[],
    fields: string[]
  ): void => {
    redactedCount += count;
    for (const r of rules) {
      recordRule(rulesApplied, r);
    }
    for (const f of fields) {
      if (!scrubbedFields.includes(f)) {
        scrubbedFields.push(f);
      }
    }
  };

  const walk = (node: unknown, path: string, insideHeaders: boolean): unknown => {
    if (typeof node === "string") {
      const res = scrubTextDetailed(node);
      if (res.redactedCount > 0) {
        mergeMeta(res.redactedCount, res.rulesApplied, [path || "<root>"]);
      }
      return res.text;
    }

    if (Array.isArray(node)) {
      return node.map((item, idx) =>
        walk(item, path ? `${path}[${idx}]` : `[${idx}]`, false)
      );
    }

    if (isPlainObject(node)) {
      const out: Record<string, unknown> = {};
      for (const [key, val] of Object.entries(node)) {
        const nextPath = path ? `${path}.${key}` : key;
        const lowerKey = key.toLowerCase();

        // Step 1: Sensitive Headers
        if (SENSITIVE_HEADER_NAMES.has(lowerKey)) {
          if (typeof val === "string") {
            if (val !== REDACTED_SECRET) {
              mergeMeta(1, ["sensitive-header"], [nextPath]);
            }
            out[key] = REDACTED_SECRET;
            continue;
          }
          if (Array.isArray(val)) {
            let changed = false;
            const redactedArr = val.map((item) => {
              if (item !== REDACTED_SECRET) {
                changed = true;
              }
              return REDACTED_SECRET;
            });
            if (changed) {
              mergeMeta(1, ["sensitive-header"], [nextPath]);
            }
            out[key] = redactedArr;
            continue;
          }
        }

        if (lowerKey === "headers" && isPlainObject(val)) {
          out[key] = walk(val, nextPath, true);
          continue;
        }

        if (insideHeaders && typeof val === "string") {
          const res = scrubTextDetailed(val);
          if (res.redactedCount > 0) {
            mergeMeta(res.redactedCount, res.rulesApplied, [nextPath]);
          }
          out[key] = res.text;
          continue;
        }

        out[key] = walk(val, nextPath, false);
      }
      return out;
    }

    return node;
  };

  const scrubbed = walk(value, fieldPrefix, false) as T;
  return {
    value: scrubbed,
    redactedCount,
    rulesApplied,
    scrubbedFields,
  };
}

export function scrubValue<T>(value: T): T {
  return scrubValueDetailed(value).value;
}

export function scrubCassette(cassette: CassetteV1): CassetteV1 {
  let totalRedacted = 0;
  const allRules: string[] = [];

  const interactions = cassette.interactions.map((interaction) => {
    const reqRes = scrubValueDetailed(interaction.request, "request");
    const respRes = scrubValueDetailed(interaction.response, "response");
    totalRedacted += reqRes.redactedCount + respRes.redactedCount;
    for (const r of [...reqRes.rulesApplied, ...respRes.rulesApplied]) {
      recordRule(allRules, r);
    }
    const existingFields = interaction.scrubbedFields ?? [];
    const mergedFields = Array.from(
      new Set([
        ...existingFields,
        ...reqRes.scrubbedFields,
        ...respRes.scrubbedFields,
      ])
    );

    return {
      ...interaction,
      request: reqRes.value,
      response: respRes.value,
      ...(mergedFields.length > 0 ? { scrubbedFields: mergedFields } : {}),
    };
  });

  const existingRules = cassette.scrubbing?.rulesApplied ?? [];
  for (const r of existingRules) {
    recordRule(allRules, r);
  }

  return {
    ...cassette,
    scrubbing: {
      enabled: true,
      redactedCount: (cassette.scrubbing?.redactedCount ?? 0) + totalRedacted,
      rulesApplied: allRules,
    },
    interactions,
  };
}
