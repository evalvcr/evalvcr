// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/migrate-evalite.test.ts
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { migrateEvalite } from "../src/migrate-evalite.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-migrate-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("migrate-evalite", () => {
  it("supports dry-run diff preview and --write rewriting evalite imports", () => {
    const dir = makeTempDir();
    const evalPath = join(dir, "sample.eval.ts");
    const original = `import { evalite, createScorer } from "evalite";

evalite.each([{ input: "hello", expected: "HELLO" }])("upper", {
  task: async (inp) => inp.input.toUpperCase(),
  scorers: [createScorer({ name: "exact", scorer: ({ output, expected }) => output === expected ? 1 : 0 })],
});
`;
    writeFileSync(evalPath, original, "utf8");

    const dryRun = migrateEvalite(dir, { write: false });
    expect(dryRun.filesScanned).toBe(1);
    expect(dryRun.filesChanged).toBe(1);
    expect(dryRun.files[0].diff).toContain('evalvcr/evalite-compat');
    expect(readFileSync(evalPath, "utf8")).toBe(original);

    const written = migrateEvalite(dir, { write: true });
    expect(written.filesChanged).toBe(1);
    const updatedDisk = readFileSync(evalPath, "utf8");
    expect(updatedDisk).toContain('from "evalvcr/evalite-compat"');
    expect(updatedDisk).toContain("evalite.each(");
  });

  it("supports native mode rewriting evalite() to defineEval()", () => {
    const dir = makeTempDir();
    const evalPath = join(dir, "native.eval.ts");
    writeFileSync(
      evalPath,
      `import { evalite } from "evalite";\nevalite("demo", { data: [], task: async () => "x" });\n`,
      "utf8"
    );

    migrateEvalite(dir, { write: true, native: true });
    const updated = readFileSync(evalPath, "utf8");
    expect(updated).toContain('import { defineEval } from "evalvcr"');
    expect(updated).toContain('defineEval("demo"');
  });
});
