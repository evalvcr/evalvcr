// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/src/scrub.ts
// language: TypeScript | runtime: Browser SPA (ES2022) | re-exports isomorphic core scrubber

import {
  isSensitiveFieldKey,
  passesLuhn,
  REDACTED_PII,
  REDACTED_SECRET,
  SENSITIVE_HEADER_NAMES,
  scrubText,
  scrubValue as coreScrubValue,
} from "../../../packages/core/src/scrub-core.js";

export {
  isSensitiveFieldKey,
  passesLuhn,
  REDACTED_PII,
  REDACTED_SECRET,
  SENSITIVE_HEADER_NAMES,
  scrubText,
};

export function scrubValue<T>(value: T): T {
  return coreScrubValue(value) as T;
}
