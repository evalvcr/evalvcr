// packages/scorers/src/scorers/secret-leak-guard.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | deterministic secret leak guard

import { createScorer } from "evalvcr/scorer";
import { scrubText, scrubValueDetailed } from "evalvcr/scrub";
import type { FindingSeverity, Scorer, SecurityFindingV1 } from "evalvcr/types";
import {
  collectTracePayloads,
  iterLeafStrings,
  REDACTED_SECRET,
  redactInlineCredentials,
  sliceCenteredEvidence,
} from "../guard-helpers.js";

export interface SecretLeakGuardOptions {
  name?: string;
  severity?: FindingSeverity;
}

const SECRET_RULES = new Set([
  "pem-private-key", "database-url", "url-credentials", "url-query-secret",
  "bearer-and-api-token", "sensitive-header", "sensitive-key",
]);
const REMEDIATION =
  "Rotate exposed credentials immediately, load secrets via environment variables, and scrub outputs before logging or saving cassettes.";

export function secretLeakGuard(options: SecretLeakGuardOptions = {}): Scorer {
  const name = options.name ?? "secretLeakGuard";
  const severity: FindingSeverity = options.severity ?? "error";

  return createScorer({
    name,
    description: "Detects leaked API keys, tokens, private keys, and DB passwords in output and traces",
    scorer(ctx) {
      const detected = new Set<string>();
      let firstEvidence = "";
      const outRes = scrubValueDetailed(ctx.output, "output");
      const traceRes = scrubValueDetailed(collectTracePayloads(ctx, true), "traces");
      for (const r of [...outRes.rulesApplied, ...traceRes.rulesApplied]) {
        if (SECRET_RULES.has(r)) detected.add(r);
      }
      const sources: Array<[unknown, boolean]> = [
        [outRes.value, outRes.rulesApplied.some((r) => SECRET_RULES.has(r))],
        [traceRes.value, traceRes.rulesApplied.some((r) => SECRET_RULES.has(r))],
      ];
      for (const [val, hasStructured] of sources) {
        for (const text of iterLeafStrings(val)) {
          const inline = redactInlineCredentials(text);
          if (inline.matched) {
            detected.add("inline-credential-assignment");
            if (!firstEvidence) firstEvidence = sliceCenteredEvidence(scrubText(inline.text), 160, REDACTED_SECRET);
          } else if (hasStructured && !firstEvidence && text.includes(REDACTED_SECRET)) {
            firstEvidence = sliceCenteredEvidence(text, 160, REDACTED_SECRET);
          }
        }
      }
      const matchedRules = Array.from(detected);
      if (matchedRules.length === 0) {
        return { score: 1, passed: true, metadata: { rulesChecked: Array.from(SECRET_RULES) } };
      }
      const evidence = firstEvidence || REDACTED_SECRET;
      const findings: SecurityFindingV1[] = matchedRules.map((rule) => ({
        ruleId: "evalvcr/secret-leak",
        severity,
        message: `Potential secret or credential leak detected (${rule}).`,
        ...(ctx.file ? { file: ctx.file } : {}),
        ...(ctx.suite ? { suite: ctx.suite } : {}),
        ...(ctx.caseName ? { caseName: ctx.caseName } : {}),
        evidence,
        remediation: REMEDIATION,
      }));
      return { score: 0, passed: false, findings, metadata: { detectedRules: matchedRules } };
    },
  });
}
