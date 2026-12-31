// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/supply-chain-scripts.test.ts
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "../../..");

describe("OpenSSF Silver supply-chain scripts & workflow invariants", () => {
  it("passes scripts/lint-check.mjs --json cleanly and rejects unknown flags with exit 2", () => {
    const lintScript = resolve(repoRoot, "scripts/lint-check.mjs");
    const res = spawnSync(process.execPath, [lintScript, "--json"], {
      cwd: repoRoot,
      encoding: "utf8",
    });
    expect(res.status, res.stderr).toBe(0);
    const parsed = JSON.parse(res.stdout) as {
      ok: boolean;
      checkedSourceFiles: number;
      checkedJsonFiles: number;
      issuesCount: number;
      issues: unknown[];
    };
    expect(parsed.ok).toBe(true);
    expect(parsed.checkedSourceFiles).toBeGreaterThan(50);
    expect(parsed.checkedJsonFiles).toBeGreaterThan(10);
    expect(parsed.issuesCount).toBe(0);
    expect(parsed.issues).toEqual([]);

    const bad = spawnSync(process.execPath, [lintScript, "--unknown-flag"], {
      cwd: repoRoot,
      encoding: "utf8",
    });
    expect(bad.status).toBe(2);
    expect(bad.stderr).toContain("evalvcr lint:");
  });

  it("enforces CLI help and invalid flag handling in scripts/verify-reproducible-build.mjs", () => {
    const reproScript = resolve(repoRoot, "scripts/verify-reproducible-build.mjs");
    const help = spawnSync(process.execPath, [reproScript, "--help"], {
      cwd: repoRoot,
      encoding: "utf8",
    });
    expect(help.status, help.stderr).toBe(0);
    expect(help.stdout).toContain("SOURCE_DATE_EPOCH");

    const bad = spawnSync(process.execPath, [reproScript, "--bad-flag"], {
      cwd: repoRoot,
      encoding: "utf8",
    });
    expect(bad.status).toBe(2);
    expect(bad.stderr).toContain("evalvcr verify:reproducible:");
  });

  it("keeps architecture, code review, and regression docs present and workflows SHA-pinned with timeouts", () => {
    expect(existsSync(resolve(repoRoot, "ARCHITECTURE.md"))).toBe(true);
    expect(existsSync(resolve(repoRoot, "REGRESSION_TESTS.md"))).toBe(true);

    const arch = readFileSync(resolve(repoRoot, "ARCHITECTURE.md"), "utf8");
    expect(arch).toContain("docs/assets/evalvcr-architecture.svg");
    expect(arch).toContain("RFC 8785");

    const contrib = readFileSync(resolve(repoRoot, "CONTRIBUTING.md"), "utf8");
    expect(contrib).toContain("## Code Review Standards");
    expect(contrib).toContain("REGRESSION_TESTS.md");

    for (const rel of [".github/workflows/ci.yml", ".github/workflows/release.yml"]) {
      const yml = readFileSync(resolve(repoRoot, rel), "utf8");
      const usesMatches = [...yml.matchAll(/^\s*uses:\s*([^\s#]+)/gm)].map((m) => m[1]);
      for (const ref of usesMatches) {
        if (ref.startsWith("./")) continue;
        expect(ref, `${rel} action must be SHA-pinned: ${ref}`).toMatch(/@[a-f0-9]{40}$/);
      }
      expect(yml, `${rel} must define timeout-minutes`).toContain("timeout-minutes: 20");
    }

    const releaseYml = readFileSync(resolve(repoRoot, ".github/workflows/release.yml"), "utf8");
    expect(releaseYml).toContain("actions/attest-build-provenance@");
    expect(releaseYml).toContain("SHA256SUMS.txt");
    expect(releaseYml).toContain("attestations: write");
  });
});
