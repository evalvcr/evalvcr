// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/src/highlight.ts
// language: TypeScript | runtime: Browser SPA (ES2022) | XSS-safe JSON & redaction syntax highlighter

export function escapeHtml(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

const REDACTED_MARKER_RE = /\[REDACTED(?::[A-Z0-9_-]+)?\]/g;

export function highlightRedactedText(text: string): string {
  const escaped = escapeHtml(text);
  return escaped.replace(
    REDACTED_MARKER_RE,
    (match) => `<span class="tok-redacted">${match}</span>`
  );
}

const JSON_TOKEN_RE =
  /("(?:\\u[0-9a-fA-F]{4}|\\[^u]|[^\\"])*"(?:\s*:)?|\b(?:true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/g;

function highlightJsonText(raw: string): string {
  let out = "";
  let lastIndex = 0;

  for (const match of raw.matchAll(JSON_TOKEN_RE)) {
    const idx = match.index ?? 0;
    const token = match[0];
    if (idx > lastIndex) {
      out += `<span class="tok-punc">${escapeHtml(raw.slice(lastIndex, idx))}</span>`;
    }

    if (token.startsWith('"')) {
      if (token.endsWith(":")) {
        const keyPart = token.slice(0, -1);
        out += `<span class="tok-key">${escapeHtml(keyPart)}</span><span class="tok-punc">:</span>`;
      } else {
        const highlightedStr = escapeHtml(token).replace(
          REDACTED_MARKER_RE,
          (m) => `<span class="tok-redacted">${m}</span>`
        );
        out += `<span class="tok-str">${highlightedStr}</span>`;
      }
    } else if (token === "true" || token === "false") {
      out += `<span class="tok-bool">${token}</span>`;
    } else if (token === "null") {
      out += `<span class="tok-null">${token}</span>`;
    } else {
      out += `<span class="tok-num">${token}</span>`;
    }

    lastIndex = idx + token.length;
  }

  if (lastIndex < raw.length) {
    out += `<span class="tok-punc">${escapeHtml(raw.slice(lastIndex))}</span>`;
  }

  return out;
}

export const HIGHLIGHT_PREVIEW_LIMIT = 24 * 1024;

export function highlightJson(value: unknown, options: { full?: boolean } = {}): string {
  let raw: string;
  try {
    raw = JSON.stringify(value, null, 2) ?? "undefined";
  } catch {
    raw = String(value);
  }

  const truncated = !options.full && raw.length > HIGHLIGHT_PREVIEW_LIMIT;
  const source = truncated ? raw.slice(0, HIGHLIGHT_PREVIEW_LIMIT) : raw;
  const body = highlightJsonText(source);
  if (!truncated) {
    return body;
  }
  const omitted = raw.length - HIGHLIGHT_PREVIEW_LIMIT;
  return `${body}<button type="button" class="btn btn-xs json-expand" data-action="expand-json">Show full JSON (${omitted.toLocaleString("en-US")} more characters)</button>`;
}
