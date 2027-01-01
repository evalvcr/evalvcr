// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/src/scrub.ts
// language: TypeScript | runtime: Browser SPA (ES2022) | re-exports isomorphic core scrubber

import {
  getScrubPresetRules,
  isSensitiveFieldKey,
  passesLuhn,
  REDACTED_PII,
  REDACTED_SECRET,
  SENSITIVE_HEADER_NAMES,
  scrubText,
  scrubValue as coreScrubValue,
  type ScrubOptions,
  type ScrubPreset,
  type ScrubRule,
} from "../../../packages/core/src/scrub-core.js";

export {
  getScrubPresetRules,
  isSensitiveFieldKey,
  passesLuhn,
  REDACTED_PII,
  REDACTED_SECRET,
  SENSITIVE_HEADER_NAMES,
  scrubText,
};
export type { ScrubOptions, ScrubPreset, ScrubRule };

export function scrubValue<T>(value: T, options?: ScrubOptions): T {
  return coreScrubValue(value, options) as T;
}
