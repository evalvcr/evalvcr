// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/scrub.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | deterministic 7-step ASCII scrubber + cassette scrubbing

import { computeFingerprintFromScrubbed } from "./schemas.js";
import { recordRule, scrubTextDetailed, scrubValueDetailed } from "./scrub-core.js";
import type { CassetteV1 } from "./types.js";

export * from "./scrub-core.js";

export function scrubCassetteDetailed(cassette: CassetteV1): {
  cassette: CassetteV1;
  deltaRedacted: number;
} {
  let totalRedacted = 0;
  const allRules: string[] = [];

  const nameRes = scrubTextDetailed(cassette.name);
  totalRedacted += nameRes.redactedCount;
  for (const r of nameRes.rulesApplied) recordRule(allRules, r);

  const metaRes =
    cassette.metadata !== undefined
      ? scrubValueDetailed(cassette.metadata, "metadata")
      : undefined;
  if (metaRes) {
    totalRedacted += metaRes.redactedCount;
    for (const r of metaRes.rulesApplied) recordRule(allRules, r);
  }

  const interactions = cassette.interactions.map((interaction) => {
    const reqRes = scrubValueDetailed(interaction.request, "request");
    const respRes = scrubValueDetailed(interaction.response, "response");
    totalRedacted += reqRes.redactedCount + respRes.redactedCount;
    for (const r of [...reqRes.rulesApplied, ...respRes.rulesApplied]) {
      recordRule(allRules, r);
    }
    const existingFields = interaction.scrubbedFields ?? [];
    const mergedFields = Array.from(
      new Set([...existingFields, ...reqRes.scrubbedFields, ...respRes.scrubbedFields])
    );
    const fingerprint = computeFingerprintFromScrubbed(
      interaction.kind,
      interaction.provider,
      reqRes.value
    );

    return {
      ...interaction,
      fingerprint,
      request: reqRes.value,
      response: respRes.value,
      ...(mergedFields.length > 0 ? { scrubbedFields: mergedFields } : {}),
    };
  });

  const existingRules = cassette.scrubbing?.rulesApplied ?? [];
  for (const r of existingRules) recordRule(allRules, r);

  return {
    deltaRedacted: totalRedacted,
    cassette: {
      ...cassette,
      name: nameRes.text,
      ...(metaRes ? { metadata: metaRes.value } : {}),
      scrubbing: {
        enabled: true,
        redactedCount: (cassette.scrubbing?.redactedCount ?? 0) + totalRedacted,
        rulesApplied: allRules,
      },
      interactions,
    },
  };
}

export function scrubCassette(cassette: CassetteV1): CassetteV1 {
  return scrubCassetteDetailed(cassette).cassette;
}
