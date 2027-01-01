// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/src/export-redact.ts
// language: TypeScript | runtime: Browser SPA (ES2022) | default-safe export redaction helpers

import { scrubText, scrubValue, type ScrubOptions } from "./scrub";

export interface ExportRedactionOptions {
  redact?: boolean;
  scrubOptions?: ScrubOptions;
}

export const DEFAULT_EXPORT_REDACTION_OPTIONS: Readonly<
  Required<Pick<ExportRedactionOptions, "redact">>
> = Object.freeze({
  redact: true,
});

export function shouldRedactExport(options?: ExportRedactionOptions): boolean {
  return options?.redact !== false;
}

export function redactExportValue<T>(
  value: T,
  options?: ExportRedactionOptions
): T {
  return shouldRedactExport(options)
    ? scrubValue(value, options?.scrubOptions)
    : value;
}

export function redactExportText(
  text: string,
  options?: ExportRedactionOptions
): string {
  return shouldRedactExport(options)
    ? scrubText(text, options?.scrubOptions)
    : text;
}

export function redactExportJson(
  value: unknown,
  options?: ExportRedactionOptions,
  space = 2
): string {
  return JSON.stringify(redactExportValue(value, options), null, space);
}
