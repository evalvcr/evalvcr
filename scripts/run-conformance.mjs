#!/usr/bin/env node
// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT

import { spawnSync } from "node:child_process";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseJsonHelpFlags } from "./cli-flags.mjs";

const help = `Compare the TypeScript and Python SDKs on shared offline v1 vectors.
Run pnpm build first. Set PYTHON to override the interpreter.

Usage: node scripts/run-conformance.mjs [--json | --help]
`;
const { jsonOutput } = parseJsonHelpFlags(process.argv.slice(2), help, "evalvcr conformance");
const root = fileURLToPath(new URL("../", import.meta.url));
const fixtures = join(root, "packages/core/test/fixtures/conformance");
const data = join(fixtures, "data");
const categories = ["canonical", "scrub", "normalizers", "artifacts", "reports", "scorers"];

function loadVectors() {
  // Pass the original JSON to Python. Stringifying parsed numbers would lose negative zero.
  const groups = categories.map((key) => {
    const source = readFileSync(join(fixtures, key + ".json"), "utf8");
    const { schemaVersion, vectors } = JSON.parse(source);
    if (schemaVersion !== "evalvcr.conformance.v1" || !Array.isArray(vectors) || !vectors.length) {
      throw new Error("Invalid vector group");
    }
    return JSON.stringify(key) + ":" + source;
  });
  return "{" + groups.join(",") + "}";
}

function runPython(input) {
  const python = [process.env.PYTHON, "python3", "python"].find(
    (bin) => bin && spawnSync(bin, ["--version"]).status === 0
  );
  if (!python) throw new Error("Python not found");
  const result = spawnSync(python, [join(root, "scripts/conformance.py")], {
    input, encoding: "utf8",
    env: { ...process.env, PYTHONPATH: join(root, "python/evalvcr/src"), PYTHONIOENCODING: "utf-8" },
  });
  if (result.status !== 0) throw new Error("Python adapter failed");
  return JSON.parse(result.stdout);
}

function adapter(sdk, scorers) {
  const files = readdirSync(data).filter((name) => name.endsWith(".json")).sort();
  const artifacts = Object.fromEntries(files.map((name) => [
    name.slice(0, -5), JSON.parse(readFileSync(join(data, name), "utf8")),
  ]));
  const normalizers = {
    uuid: sdk.uuidNormalizer,
    iso8601: sdk.iso8601Normalizer,
    unixTimestamp: sdk.unixTimestampNormalizer,
    volatileFieldsPreset: sdk.volatileFieldsPreset,
    pattern: (options) => sdk.patternNormalizer({ ...options, pattern: new RegExp(options.pattern) }),
    field: ({ paths, placeholder }) => sdk.fieldNormalizer(paths, () => placeholder),
  };
  return {
    canonical: ({ input, kind, provider }) =>
      kind ? sdk.computeFingerprint(kind, provider, input) : sdk.canonicalJson(input),
    scrub({ input, headers }) {
      const scrub = headers ? sdk.scrubHeaders : sdk.scrubValue;
      const once = scrub(input);
      if (sdk.canonicalJson(once) !== sdk.canonicalJson(scrub(once))) throw new Error("Not idempotent");
      return once;
    },
    normalizers({ id, input, options }) {
      const fn = normalizers[id](options);
      return sdk.applyRequestNormalizers(input, [fn], { kind: "agent.turn", provider: "demo" });
    },
    artifacts({ id, format }) {
      if (id === "verify") return sdk.verifyArtifacts(files.map((file) => join(data, file)), data);
      if (id === "report-diff") return sdk.diffReports(artifacts["baseline.report"], artifacts["current.report"]);
      const diff = sdk.diffCassettes(artifacts["baseline.evalvcr"], artifacts["current.evalvcr"]);
      return id === "diff" ? diff : sdk.formatCassetteDiff(diff, format, { compact: true });
    },
    reports({ report, format }) {
      const input = artifacts[report + ".report"];
      return format === "junit" ? sdk.toJunit(input) : JSON.stringify(sdk.toSarif(input), null, 2);
    },
    async scorers({ scorer, args, input, expected }) {
      const result = await scorers[scorer](...args).score(input);
      return Object.fromEntries(Object.keys(expected).map((key) => [key, result[key]]));
    },
  };
}

function bytes(value) {
  return Buffer.from(value.replace(/\r\n/g, "\n"), "utf8");
}

async function compare(run, vector, python, canonicalJson) {
  const encode = (value) => bytes(typeof value === "string" ? value : canonicalJson(value));
  let ts;
  try {
    ts = encode(await run(vector));
  } catch {
    return "TypeScript evaluation failed";
  }
  if (typeof python !== "string") return "Python evaluation failed";
  const py = bytes(python);
  if (!ts.equals(py)) {
    let offset = 0;
    while (offset < ts.length && ts[offset] === py[offset]) offset++;
    return `SDKs differ at UTF-8 byte ${offset}`;
  }
  const matches = Object.hasOwn(vector, "expected")
    ? ts.equals(encode(vector.expected))
    : ts.includes(bytes(vector.contains));
  return matches ? null : "Both SDKs differ from the fixture";
}

async function runAll() {
  const sdk = await import("../packages/core/dist/index.js");
  const scorers = await import("../packages/scorers/dist/index.js");
  const run = adapter(sdk, scorers);
  const input = loadVectors();
  const groups = JSON.parse(input);
  const python = runPython(input);
  const results = [];
  for (const category of categories) {
    const { vectors } = groups[category];
    const failures = [];
    for (const [i, vector] of vectors.entries()) {
      const reason = await compare(run[category], vector, python[category][i], sdk.canonicalJson);
      // Report only positions and fixed diagnostics, never raw fixture values or exceptions.
      if (reason) failures.push({ vector: i + 1, reason });
    }
    results.push({ category, total: vectors.length, passed: vectors.length - failures.length, failures });
  }
  return { ok: results.every((row) => !row.failures.length), results };
}

try {
  const summary = await runAll();
  if (jsonOutput) {
    process.stdout.write(JSON.stringify(summary, null, 2) + "\n");
  } else {
    process.stdout.write("Category      Passed  Status\n");
    for (const { category, total, passed, failures } of summary.results) {
      process.stdout.write(`${category.padEnd(14)}${(passed + "/" + total).padEnd(8)}${failures.length ? "FAIL" : "PASS"}\n`);
      for (const { vector, reason } of failures) process.stdout.write(`  Vector ${vector} - ${reason}\n`);
    }
  }
  if (!summary.ok) process.exitCode = 1;
} catch {
  const error = "Could not run conformance. Check the fixtures, pnpm build and Python >= 3.10.";
  if (jsonOutput) process.stdout.write(JSON.stringify({ ok: false, error }) + "\n");
  else process.stderr.write(error + "\n");
  process.exitCode = 1;
}
