// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/verify.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | read-only artifact verification for cassettes and reports

import { createHash } from "node:crypto";
import {
  existsSync,
  readdirSync,
  readFileSync,
  realpathSync,
  statSync,
} from "node:fs";
import { isAbsolute, join, relative, resolve } from "node:path";
import { normalizeSarifUri, type SarifLog } from "./reporters/sarif.js";
import { EvalVCRInputError } from "./runner.js";
import {
  computeCassetteIntegrityDigest,
  normalizeSemanticHeaderAllowlist,
  validateCassetteV1,
  validateReportV1,
} from "./schemas.js";
import { scrubCassetteDetailed, scrubText, scrubValueDetailed } from "./scrub.js";
import { EVALVCR_VERSION } from "./version.js";

export interface VerifyFileResult {
  file: string;
  kind: "cassette" | "report" | "unknown";
  ok: boolean;
  interactions?: number;
  issues: string[];
}

export interface VerifySummaryV1 {
  schemaVersion: "evalvcr.verify.v1";
  ok: boolean;
  checked: number;
  passed: number;
  failed: number;
  files: VerifyFileResult[];
}

const PRUNE_DIRS = new Set([
  ".git",
  "node_modules",
  ".venv",
  "venv",
  "__pycache__",
  "dist",
  "build",
  ".tox",
  ".mypy_cache",
  ".pytest_cache",
  "site-packages",
]);

function safeRealpath(targetPath: string): string {
  try {
    return realpathSync(targetPath);
  } catch {
    return resolve(targetPath);
  }
}

function isWithinRoot(rootReal: string, targetReal: string): boolean {
  const normRoot = process.platform === "win32" ? rootReal.toLowerCase() : rootReal;
  const normTarget = process.platform === "win32" ? targetReal.toLowerCase() : targetReal;
  if (normTarget === normRoot) return true;
  const rel = relative(normRoot, normTarget);
  return (
    rel.length > 0 &&
    rel !== ".." &&
    !rel.startsWith("../") &&
    !rel.startsWith("..\\") &&
    !isAbsolute(rel)
  );
}

function collectCassettesRecursive(
  dirPath: string,
  visitedDirs: Set<string>,
  results: string[],
  rootReal?: string
): void {
  const realDir = safeRealpath(dirPath);
  const baseRoot = rootReal ?? realDir;
  if (!isWithinRoot(baseRoot, realDir) || visitedDirs.has(realDir)) return;
  visitedDirs.add(realDir);

  let entries;
  try {
    entries = readdirSync(dirPath, { withFileTypes: true });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new EvalVCRInputError(`Unable to read directory "${dirPath}": ${scrubText(msg)}`);
  }

  for (const entry of entries) {
    const pruneName =
      process.platform === "win32" ? entry.name.toLowerCase() : entry.name;
    if (PRUNE_DIRS.has(pruneName)) continue;
    if (entry.isSymbolicLink()) continue;
    const full = join(dirPath, entry.name);
    if (entry.isDirectory()) {
      collectCassettesRecursive(full, visitedDirs, results, baseRoot);
    } else if (entry.isFile() && entry.name.endsWith(".evalvcr.json")) {
      if (isWithinRoot(baseRoot, safeRealpath(full))) {
        results.push(full);
      }
    }
  }
}

export function discoverVerifyTargets(paths: readonly string[]): string[] {
  const inputs = paths.length > 0 ? paths : [".evalvcr/cassettes"];
  const collected: string[] = [];
  const visitedDirs = new Set<string>();

  for (const raw of inputs) {
    if (!raw || !raw.trim() || raw.includes("\0")) {
      throw new EvalVCRInputError(`Invalid path: ${JSON.stringify(raw)}`);
    }
    const abs = resolve(raw);
    if (!existsSync(abs)) {
      throw new EvalVCRInputError(`Path not found: ${raw}`);
    }
    const st = statSync(abs);
    if (st.isDirectory()) {
      collectCassettesRecursive(abs, visitedDirs, collected);
    } else if (st.isFile()) {
      collected.push(abs);
    } else {
      throw new EvalVCRInputError(`Unsupported path type: ${raw}`);
    }
  }

  const deduped = new Map<string, string>();
  for (const filePath of collected) {
    const key = safeRealpath(filePath);
    if (!deduped.has(key)) {
      deduped.set(key, filePath);
    }
  }

  const out = Array.from(deduped.values()).sort((a, b) =>
    a < b ? -1 : a > b ? 1 : 0
  );
  if (out.length === 0) {
    throw new EvalVCRInputError(
      `No cassette or report files found in: ${inputs.join(", ")}`
    );
  }
  return out;
}

export function displayVerifyPath(filePath: string, cwd: string): string {
  const rel = relative(cwd, filePath);
  if (rel && !rel.startsWith("..") && !isAbsolute(rel)) {
    return scrubText(rel.replace(/\\/g, "/"));
  }
  return scrubText(filePath.replace(/\\/g, "/"));
}

const MAX_REPORT_REDACTION_ISSUES = 50;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function collectUnscrubbedPaths(
  original: unknown,
  scrubbed: unknown,
  maxIssues = MAX_REPORT_REDACTION_ISSUES
): { paths: string[]; truncated: boolean } {
  const paths: string[] = [];
  let truncated = false;
  const stack: Array<[unknown, unknown, string]> = [[original, scrubbed, ""]];

  while (stack.length > 0) {
    const [orig, clean, path] = stack.pop()!;
    if (Object.is(orig, clean)) {
      continue;
    }

    const origIsArr = Array.isArray(orig);
    const cleanIsArr = Array.isArray(clean);
    const origIsObj = isPlainObject(orig);
    const cleanIsObj = isPlainObject(clean);

    if (origIsArr && cleanIsArr) {
      if (orig.length !== clean.length) {
        if (paths.length >= maxIssues) {
          truncated = true;
          break;
        }
        paths.push(scrubText(path || "report"));
        continue;
      }
      for (let i = orig.length - 1; i >= 0; i -= 1) {
        const childPath = path ? `${path}[${i}]` : `[${i}]`;
        stack.push([orig[i], clean[i], childPath]);
      }
      continue;
    }

    if (origIsObj && cleanIsObj) {
      const keys = Object.keys(orig);
      const scrubbedKeys = keys.map((key) => scrubText(key));
      const scrubbedKeyCounts = new Map<string, number>();
      for (const sk of scrubbedKeys) {
        scrubbedKeyCounts.set(sk, (scrubbedKeyCounts.get(sk) ?? 0) + 1);
      }
      for (let i = keys.length - 1; i >= 0; i -= 1) {
        const key = keys[i]!;
        const scrubbedKey = scrubbedKeys[i]!;
        const keyDirty = scrubbedKey !== key;
        const childPath = path ? `${path}.${scrubbedKey}` : scrubbedKey;
        if (keyDirty) {
          if (paths.length >= maxIssues) {
            truncated = true;
            break;
          }
          paths.push(scrubText(childPath));
        }
        const isCollision = (scrubbedKeyCounts.get(scrubbedKey) ?? 0) > 1;
        if (isCollision) {
          const selfClean = scrubValueDetailed(orig[key]).value;
          stack.push([orig[key], selfClean, childPath]);
        } else {
          const hasClean = Object.hasOwn(clean, scrubbedKey);
          if (!keyDirty || hasClean) {
            stack.push([orig[key], hasClean ? clean[scrubbedKey] : undefined, childPath]);
          }
        }
      }
      continue;
    }

    if (paths.length >= maxIssues) {
      truncated = true;
      break;
    }
    paths.push(scrubText(path || "report"));
  }

  return { paths, truncated };
}

export function verifyArtifactFile(
  filePath: string,
  cwd = process.cwd()
): VerifyFileResult {
  const display = displayVerifyPath(filePath, cwd);
  let rawText: string;
  try {
    const rawBytes = readFileSync(filePath);
    rawText = new TextDecoder("utf-8", { fatal: true })
      .decode(rawBytes)
      .replace(/^\uFEFF/, "");
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      file: display,
      kind: "unknown",
      ok: false,
      issues: [scrubText(`Failed to read file: ${msg}`)],
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      file: display,
      kind: "unknown",
      ok: false,
      issues: [scrubText(`Invalid JSON: ${msg}`)],
    };
  }

  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return {
      file: display,
      kind: "unknown",
      ok: false,
      issues: ["Root JSON value must be an object"],
    };
  }

  const obj = parsed as Record<string, unknown>;
  const schemaVersion = obj.schemaVersion;

  if (schemaVersion === "evalvcr.cassette.v1") {
    const validated = validateCassetteV1(obj);
    const issues: string[] = validated.valid
      ? []
      : validated.errors.map((e) => scrubText(e));
    const interactionsCount = Array.isArray(obj.interactions)
      ? obj.interactions.length
      : 0;

    if (validated.valid) {
      if (!validated.data.scrubbing.enabled) {
        issues.push(
          "Cassette scrubbing is disabled (scrubbing.enabled is false); run 'evalvcr scrub <path> --write'"
        );
      }
      const rawAllowlist = validated.data.matching?.semanticHeaderAllowlist;
      if (rawAllowlist !== undefined) {
        try {
          normalizeSemanticHeaderAllowlist(rawAllowlist);
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          issues.push(scrubText(`Invalid matching.semanticHeaderAllowlist: ${msg}`));
        }
      }
      const { cassette: scrubbed, deltaRedacted } = scrubCassetteDetailed(
        validated.data
      );
      if (deltaRedacted > 0) {
        issues.push(
          `Unscrubbed secret or PII detected (${deltaRedacted} new redaction(s)); run 'evalvcr scrub <path> --write'`
        );
      }
      let prevSeq = -1;
      for (let i = 0; i < validated.data.interactions.length; i += 1) {
        const expectedFp = scrubbed.interactions[i]?.fingerprint;
        const actualIx = validated.data.interactions[i];
        const actualFp = actualIx?.fingerprint;
        if (actualIx && actualIx.seq <= prevSeq) {
          issues.push(
            `interactions[${i}].seq (${actualIx.seq}) must be strictly monotonic (previous seq=${prevSeq})`
          );
        }
        if (actualIx) {
          prevSeq = actualIx.seq;
        }
        if (expectedFp !== actualFp) {
          issues.push(
            `interactions[${i}].fingerprint does not match canonical request envelope; run 'evalvcr scrub <path> --write'`
          );
        }
      }
      const rawIntegrity = (obj as { integrity?: unknown }).integrity;
      if (rawIntegrity !== undefined) {
        const intObj =
          typeof rawIntegrity === "object" && rawIntegrity !== null && !Array.isArray(rawIntegrity)
            ? (rawIntegrity as Record<string, unknown>)
            : null;
        const alg = intObj?.algorithm;
        const digest = intObj?.digest;
        if (
          !intObj ||
          alg !== "sha256" ||
          typeof digest !== "string" ||
          !/^[0-9a-f]{64}$/.test(digest)
        ) {
          issues.push(
            'integrity must be an object with algorithm "sha256" and 64-char hex digest'
          );
        } else {
          const expectedDigest = computeCassetteIntegrityDigest(validated.data);
          if (digest !== expectedDigest) {
            issues.push(
              "Cassette integrity digest mismatch (cassette content may have been tampered)"
            );
          }
        }
      }
    }

    return {
      file: display,
      kind: "cassette",
      ok: issues.length === 0,
      interactions: interactionsCount,
      issues,
    };
  }

  if (schemaVersion === "evalvcr.report.v1") {
    const validated = validateReportV1(obj);
    const issues: string[] = validated.valid
      ? []
      : validated.errors.map((e) => scrubText(e));

    if (validated.valid) {
      validated.data.findings.forEach((finding, idx) => {
        if (!isPlainObject(finding)) {
          issues.push(`findings[${idx}] must be an object`);
        }
      });
      validated.data.suites.forEach((suite, sIdx) => {
        if (!isPlainObject(suite)) {
          issues.push(`suites[${sIdx}] must be an object`);
          return;
        }
        const cases = Array.isArray(suite.cases) ? suite.cases : [];
        cases.forEach((tc, cIdx) => {
          if (!isPlainObject(tc)) {
            issues.push(`suites[${sIdx}].cases[${cIdx}] must be an object`);
            return;
          }
          const tcRec = tc as Record<string, unknown>;
          const trials = Array.isArray(tcRec.trials) ? tcRec.trials : [];
          trials.forEach((tr, tIdx) => {
            if (!isPlainObject(tr)) {
              issues.push(
                `suites[${sIdx}].cases[${cIdx}].trials[${tIdx}] must be an object`
              );
              return;
            }
            const scores = Array.isArray(tr.scores) ? tr.scores : [];
            scores.forEach((sc, scIdx) => {
              if (!isPlainObject(sc)) {
                issues.push(
                  `suites[${sIdx}].cases[${cIdx}].trials[${tIdx}].scores[${scIdx}] must be an object`
                );
              }
            });
          });
        });
      });

      const { value: scrubbedReport, redactedCount } = scrubValueDetailed(
        validated.data
      );
      const { paths, truncated } = collectUnscrubbedPaths(
        validated.data,
        scrubbedReport
      );
      if (paths.length > 0) {
        for (const p of paths) {
          issues.push(`${p} contains unscrubbed secret or PII`);
        }
        if (truncated) {
          issues.push(
            `Additional unscrubbed secret or PII occurrences omitted (showing first ${MAX_REPORT_REDACTION_ISSUES})`
          );
        }
      } else if (redactedCount > 0) {
        issues.push(
          `Report contains unscrubbed secret or PII (${redactedCount} redaction(s))`
        );
      }
    }

    return {
      file: display,
      kind: "report",
      ok: issues.length === 0,
      issues,
    };
  }

  return {
    file: display,
    kind: "unknown",
    ok: false,
    issues: [
      'Unsupported or missing schemaVersion (expected "evalvcr.cassette.v1" or "evalvcr.report.v1")',
    ],
  };
}

export function verifyArtifacts(
  paths: readonly string[],
  cwd = process.cwd(),
  preDiscoveredTargets?: readonly string[]
): VerifySummaryV1 {
  const targets = preDiscoveredTargets ?? discoverVerifyTargets(paths);
  const files = targets.map((target) => verifyArtifactFile(target, cwd));
  const passed = files.filter((f) => f.ok).length;
  const failed = files.length - passed;
  return {
    schemaVersion: "evalvcr.verify.v1",
    ok: failed === 0,
    checked: files.length,
    passed,
    failed,
    files,
  };
}

export function formatVerifyPretty(summary: VerifySummaryV1): string {
  const lines: string[] = [];
  for (const entry of summary.files) {
    const status = entry.ok ? "PASS" : "FAIL";
    const detail =
      entry.kind === "cassette"
        ? `cassette (${entry.interactions ?? 0} interactions)`
        : entry.kind;
    lines.push(`${status} ${entry.file} [${detail}]`);
    for (const issue of entry.issues) {
      lines.push(`  - ${issue}`);
    }
  }
  lines.push(
    `evalvcr verify: ${summary.passed}/${summary.checked} passed, ${summary.failed} failed`
  );
  return `${lines.join("\n")}\n`;
}

interface VerifyRuleMeta {
  id: string;
  securitySeverity: string;
  tags: string[];
  helpText: string;
}

function classifyVerifyIssue(issue: string): VerifyRuleMeta {
  if (/unscrubbed secret or pii/i.test(issue) || /scrubbing is disabled/i.test(issue)) {
    return {
      id: "evalvcr/verify-unscrubbed-secret",
      securitySeverity: "8.5",
      tags: ["security", "secrets"],
      helpText:
        "Run 'evalvcr scrub <path> --write' to redact sensitive values before committing cassettes or reports.",
    };
  }
  if (/fingerprint does not match/i.test(issue) || /integrity digest mismatch/i.test(issue)) {
    return {
      id: "evalvcr/verify-fingerprint-mismatch",
      securitySeverity: "6.5",
      tags: ["security", "integrity"],
      helpText:
        "Run 'evalvcr scrub <path> --write' to recompute canonical SHA-256 request fingerprints or inspect the cassette diff.",
    };
  }
  if (/^Failed to read file:/i.test(issue)) {
    return {
      id: "evalvcr/verify-read-error",
      securitySeverity: "4.0",
      tags: ["correctness"],
      helpText:
        "Ensure the target artifact path exists, is readable UTF-8, and has valid filesystem permissions.",
    };
  }
  return {
    id: "evalvcr/verify-schema-invalid",
    securitySeverity: "5.0",
    tags: ["correctness", "schema"],
    helpText:
      "Fix or re-record the artifact so it conforms to evalvcr.cassette.v1 or evalvcr.report.v1.",
  };
}

export function verifySummaryToSarif(
  summary: VerifySummaryV1,
  version = EVALVCR_VERSION
): SarifLog {
  const rulesMap = new Map<
    string,
    SarifLog["runs"][0]["tool"]["driver"]["rules"][0]
  >();
  const results: SarifLog["runs"][0]["results"] = [];

  for (const entry of summary.files) {
    const cleanFile = typeof entry.file === "string" ? scrubText(entry.file) : undefined;
    const uri = normalizeSarifUri(cleanFile);
    const kind = typeof entry.kind === "string" ? scrubText(entry.kind) : "unknown";
    for (const rawIssue of entry.issues) {
      const cleanMsg = scrubText(rawIssue);
      const meta = classifyVerifyIssue(cleanMsg);
      if (!rulesMap.has(meta.id)) {
        rulesMap.set(meta.id, {
          id: meta.id,
          name: meta.id,
          shortDescription: { text: `evalvcr: ${meta.id.replace(/^evalvcr\//, "")}` },
          help: { text: meta.helpText },
          defaultConfiguration: { level: "error" },
          properties: {
            tags: meta.tags,
            "security-severity": meta.securitySeverity,
          },
        });
      }
      const lineHash = createHash("sha256")
        .update(`${meta.id}\0${uri}\0verify\0${kind}\0${cleanMsg}`, "utf8")
        .digest("hex")
        .slice(0, 32);
      results.push({
        ruleId: meta.id,
        level: "error",
        message: { text: cleanMsg },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri },
              region: { startLine: 1 },
            },
          },
        ],
        partialFingerprints: { primaryLocationLineHash: lineHash },
        properties: { kind },
      });
    }
  }

  return {
    $schema:
      "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "evalvcr",
            version,
            informationUri: "https://github.com/evalvcr/evalvcr",
            rules: Array.from(rulesMap.values()),
          },
        },
        results,
      },
    ],
  };
}
