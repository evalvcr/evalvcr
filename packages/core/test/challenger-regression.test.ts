// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/challenger-regression.test.ts
// language: TypeScript | runtime: Node >= 20 (Vitest) | Gate 2 Challenger regression tests

import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import {
  clearRegisteredSuites,
  defineEval,
  runEvals,
} from "../src/runner.js";
import { wrapAISDKModel } from "../src/interceptors/ai-sdk.js";
import { toolCallAccuracy } from "../../scorers/src/scorers/tool-call-accuracy.js";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "../../..");
const cliPath = resolve(repoRoot, "packages/core/dist/cli.js");

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-challenger-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  clearRegisteredSuites();
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Gate 2 Challenger regressions", () => {
  it("exits with code 2 on unknown long --flag passed to `evalvcr run`", () => {
    const dir = makeTempDir();
    const evalPath = join(dir, "sample.eval.mjs");
    writeFileSync(
      evalPath,
      `import { defineEval } from ${JSON.stringify(
        new URL("../dist/index.js", import.meta.url).href
      )};
defineEval("ok", {
  mode: "auto",
  data: [{ name: "c1", input: "hi" }],
  async task(inp) { return inp; },
});
`,
      "utf8"
    );

    const res = spawnSync(
      process.execPath,
      [
        cliPath,
        "run",
        evalPath,
        "--unknown-flag",
        "unexpected",
        "--cassette-dir",
        join(dir, "cassettes"),
        "--storage-dir",
        join(dir, "storage"),
      ],
      { cwd: repoRoot, encoding: "utf8" }
    );

    expect(res.status).toBe(2);
    expect(res.stderr).toContain("evalvcr:");
    expect(res.stderr).not.toContain("    at ");
  });

  it("scores README Quick Start AI SDK toolCalls ({ toolName, args }) as matched in toolCallAccuracy", async () => {
    const dir = makeTempDir();
    const mockModel = {
      provider: "mock",
      modelId: "mock-model",
      async doGenerate() {
        return {
          text: "Sunny in Hanoi",
          toolCalls: [
            {
              toolCallId: "tc_1",
              toolName: "get_weather",
              args: { city: "Hanoi" },
            },
          ],
          finishReason: "tool-calls",
        };
      },
    };

    defineEval("readme-aisdk", {
      mode: "auto",
      cassetteDir: dir,
      scoreThreshold: 0.8,
      data: [
        {
          name: "fetches forecast",
          input: "What is the weather in Hanoi?",
          expected: { toolCalls: [{ name: "get_weather" }] },
        },
      ],
      scorers: [toolCallAccuracy()],
      async task(input, ctx) {
        const model = wrapAISDKModel(mockModel, ctx.vcr);
        const res = await model.doGenerate({ prompt: input });
        return {
          text: res.text,
          toolCalls: res.toolCalls ?? [],
        };
      },
    });

    const report = await runEvals({ persist: false });
    expect(report.status).toBe("passed");
    expect(report.summary.averageScore).toBe(1);
  });
});
