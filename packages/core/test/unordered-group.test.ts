// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/test/unordered-group.test.ts
// language: TypeScript | runtime: Node >= 20 (Vitest) | EV-20 strict unordered group replay tests

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { CassetteDriftError, VCREngine, withVCR } from "../src/cassette.js";
import {
  clearRegisteredSuites,
  defineEval,
  runEvals,
} from "../src/runner.js";
import { createScorer } from "../src/scorer-utils.js";
import type { VCRController } from "../src/types.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-unordered-"));
  tempDirs.push(dir);
  return dir;
}

async function callTool(
  vcr: VCRController,
  toolName: string,
  payload = "ok",
  delayMs = 0
): Promise<string> {
  if (delayMs > 0) {
    await new Promise<void>((resolve) => setTimeout(resolve, delayMs));
  }
  const ix = await vcr.interact({
    kind: "http.fetch",
    provider: "tools.local",
    request: {
      method: "POST",
      target: `https://tools.local/${toolName}`,
      body: { tool: toolName },
    },
    execute: () => ({
      response: { status: 200, body: { result: `${toolName}:${payload}` } },
      usage: { inputTokens: 10, outputTokens: 5, totalTokens: 15, costUsd: 0.001 },
    }),
  });
  return (ix.response.body as { result: string }).result;
}

afterEach(() => {
  clearRegisteredSuites();
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe("VCREngine.withUnorderedGroup (EV-20)", () => {
  it("replays Promise.all calls in arbitrary order while preserving strict order before and after", async () => {
    const dir = makeTempDir();

    await withVCR(
      { name: "ordered-unordered-ordered", cassetteDir: dir, mode: "record" },
      async (vcr) => {
        expect(await callTool(vcr, "init")).toBe("init:ok");
        const mid = await vcr.withUnorderedGroup(async () => {
          const a = await callTool(vcr, "tool-a");
          const b = await callTool(vcr, "tool-b");
          const c = await callTool(vcr, "tool-c");
          return [a, b, c];
        });
        expect(mid).toEqual(["tool-a:ok", "tool-b:ok", "tool-c:ok"]);
        expect(await callTool(vcr, "finalize")).toBe("finalize:ok");
      }
    );

    // Replay in strict mode with reversed/interleaved order inside Promise.all
    await withVCR(
      { name: "ordered-unordered-ordered", cassetteDir: dir, mode: "strict" },
      async (vcr) => {
        expect(await callTool(vcr, "init")).toBe("init:ok");
        const results = await vcr.withUnorderedGroup(
          async () =>
            Promise.all([
              callTool(vcr, "tool-c"),
              callTool(vcr, "tool-a", "ok", 5),
              callTool(vcr, "tool-b"),
            ]),
          { size: 3 }
        );
        expect(results).toEqual(["tool-c:ok", "tool-a:ok", "tool-b:ok"]);
        expect(await callTool(vcr, "finalize")).toBe("finalize:ok");
      }
    );

    // Same without explicit size option
    await withVCR(
      { name: "ordered-unordered-ordered", cassetteDir: dir, mode: "strict" },
      async (vcr) => {
        expect(await callTool(vcr, "init")).toBe("init:ok");
        const results = await vcr.withUnorderedGroup(async () =>
          Promise.all([
            callTool(vcr, "tool-b"),
            callTool(vcr, "tool-c"),
            callTool(vcr, "tool-a"),
          ])
        );
        expect(results).toEqual(["tool-b:ok", "tool-c:ok", "tool-a:ok"]);
        expect(await callTool(vcr, "finalize")).toBe("finalize:ok");
      }
    );

    // Strict ordering outside the group still fails if init and finalize are swapped
    await expect(
      withVCR(
        { name: "ordered-unordered-ordered", cassetteDir: dir, mode: "strict" },
        async (vcr) => {
          await callTool(vcr, "tool-a");
        }
      )
    ).rejects.toThrow(CassetteDriftError);
  });

  it("handles duplicate identical concurrent calls without claiming the same slot twice", async () => {
    const dir = makeTempDir();

    await withVCR(
      { name: "dup-concurrent", cassetteDir: dir, mode: "record" },
      async (vcr) => {
        await vcr.interact({
          kind: "http.fetch",
          provider: "tools.local",
          request: { method: "GET", target: "https://tools.local/dup" },
          execute: () => ({ response: { status: 200, body: { n: 1 } } }),
        });
        await vcr.interact({
          kind: "http.fetch",
          provider: "tools.local",
          request: { method: "GET", target: "https://tools.local/dup" },
          execute: () => ({ response: { status: 200, body: { n: 2 } } }),
        });
      }
    );

    await withVCR(
      {
        name: "dup-concurrent",
        cassetteDir: dir,
        mode: "strict",
        faults: [
          {
            id: "slow-first",
            match: { seq: 0 },
            action: { type: "http_status", status: 200, body: { n: 101 } },
            consumeInteraction: true,
          },
        ],
      },
      async (vcr) => {
        const res = await vcr.withUnorderedGroup(
          () =>
            Promise.all([
              vcr.interact({
                kind: "http.fetch",
                provider: "tools.local",
                request: { method: "GET", target: "https://tools.local/dup" },
                execute: () => {
                  throw new Error("should not execute");
                },
              }),
              vcr.interact({
                kind: "http.fetch",
                provider: "tools.local",
                request: { method: "GET", target: "https://tools.local/dup" },
                execute: () => {
                  throw new Error("should not execute");
                },
              }),
            ]),
          { size: 2 }
        );
        const bodies = res.map((ix) => (ix.response.body as { n: number }).n);
        expect(bodies.sort((a, b) => a - b)).toEqual([2, 101]);
      }
    );
  });

  it("rejects missing, extra, drifted, non-contiguous, and out-of-window calls in strict mode", async () => {
    const dir = makeTempDir();

    await withVCR(
      { name: "strict-checks", cassetteDir: dir, mode: "record" },
      async (vcr) => {
        await callTool(vcr, "a");
        await callTool(vcr, "b");
        await callTool(vcr, "c");
        await callTool(vcr, "d");
      }
    );

    // 1. Missing call with explicit size (assert rejection on withUnorderedGroup itself)
    await withVCR(
      { name: "strict-checks", cassetteDir: dir, mode: "strict" },
      async (vcr) => {
        await expect(
          vcr.withUnorderedGroup(
            async () => {
              await callTool(vcr, "b");
              await callTool(vcr, "a");
            },
            { size: 3 }
          )
        ).rejects.toThrow(CassetteDriftError);
      }
    ).catch((err) => {
      expect(err).toBeInstanceOf(CassetteDriftError);
    });

    // 2. Non-contiguous consumption (matched index 1 and 2, skipped index 0)
    await withVCR(
      { name: "strict-checks", cassetteDir: dir, mode: "strict" },
      async (vcr) => {
        await expect(
          vcr.withUnorderedGroup(async () => {
            await callTool(vcr, "b");
            await callTool(vcr, "c");
          })
        ).rejects.toThrow(CassetteDriftError);
      }
    ).catch((err) => {
      expect(err).toBeInstanceOf(CassetteDriftError);
    });

    // 3. Extra call exceeding window size
    await expect(
      withVCR(
        { name: "strict-checks", cassetteDir: dir, mode: "strict" },
        async (vcr) => {
          await vcr.withUnorderedGroup(
            async () => {
              await callTool(vcr, "b");
              await callTool(vcr, "a");
              await callTool(vcr, "c");
            },
            { size: 2 }
          );
        }
      )
    ).rejects.toThrow(CassetteDriftError);

    // 4. Out-of-window call (calling "c" when size=2 restricts window to [0, 2) = {a, b})
    await expect(
      withVCR(
        { name: "strict-checks", cassetteDir: dir, mode: "strict" },
        async (vcr) => {
          await vcr.withUnorderedGroup(
            async () => {
              await callTool(vcr, "c");
            },
            { size: 2 }
          );
        }
      )
    ).rejects.toThrow(CassetteDriftError);

    // 5. Drifted call (unknown tool "z" inside group)
    await expect(
      withVCR(
        { name: "strict-checks", cassetteDir: dir, mode: "strict" },
        async (vcr) => {
          await vcr.withUnorderedGroup(async () => {
            await callTool(vcr, "a");
            await callTool(vcr, "z");
          });
        }
      )
    ).rejects.toThrow(CassetteDriftError);

    // 6. Swallowed drift inside group is still caught by verifyComplete()
    const engine = new VCREngine({
      name: "strict-checks",
      cassetteDir: dir,
      mode: "strict",
    });
    await engine.withUnorderedGroup(
      async () => {
        await callTool(engine, "b");
        try {
          await callTool(engine, "unknown-tool");
        } catch {
          // Swallowed on purpose
        }
        await callTool(engine, "a");
      },
      { size: 2 }
    );
    await callTool(engine, "c");
    await callTool(engine, "d");
    expect(() => engine.verifyComplete()).toThrow(CassetteDriftError);
  });

  it("rejects nested calls and invalid size values across modes and cleans up state after errors", async () => {
    const dir = makeTempDir();

    await withVCR(
      { name: "validation", cassetteDir: dir, mode: "record" },
      async (vcr) => {
        await callTool(vcr, "step-1");
        await callTool(vcr, "step-2");

        await expect(
          vcr.withUnorderedGroup(async () => {
            await vcr.withUnorderedGroup(async () => "inner");
          })
        ).rejects.toThrow("Nested withUnorderedGroup() calls are not supported");

        for (const badSize of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
          await expect(
            vcr.withUnorderedGroup(() => "noop", { size: badSize })
          ).rejects.toThrow(RangeError);
        }
      }
    );

    // Replay mode executes transparently and still enforces nesting/size validation
    await withVCR(
      { name: "validation", cassetteDir: dir, mode: "replay" },
      async (vcr) => {
        const out = await vcr.withUnorderedGroup(async () => {
          const second = await callTool(vcr, "step-2");
          const first = await callTool(vcr, "step-1");
          return [second, first];
        });
        expect(out).toEqual(["step-2:ok", "step-1:ok"]);

        await expect(
          vcr.withUnorderedGroup(async () => {
            await vcr.withUnorderedGroup(() => "nested");
          })
        ).rejects.toThrow("Nested withUnorderedGroup() calls are not supported");
      }
    );

    // Strict mode: active group state is cleared in finally even if fn() throws
    await withVCR(
      { name: "validation", cassetteDir: dir, mode: "strict" },
      async (vcr) => {
        await expect(
          vcr.withUnorderedGroup(async () => {
            throw new Error("boom-inside-group");
          })
        ).rejects.toThrow("boom-inside-group");

        // Subsequent group succeeds because active group was cleaned up
        const res = await vcr.withUnorderedGroup(
          () => Promise.all([callTool(vcr, "step-2"), callTool(vcr, "step-1")]),
          { size: 2 }
        );
        expect(res).toEqual(["step-2:ok", "step-1:ok"]);
      }
    );

    // Zero-size group is valid and advances cursor by 0
    await withVCR(
      { name: "validation", cassetteDir: dir, mode: "strict" },
      async (vcr) => {
        const val = await vcr.withUnorderedGroup(() => "empty", { size: 0 });
        expect(val).toBe("empty");
        await callTool(vcr, "step-1");
        await callTool(vcr, "step-2");
      }
    );
  });

  it("forwards withUnorderedGroup through defineEval { vcr } wrapper and tracks usage/traces", async () => {
    const dir = makeTempDir();
    const cassetteDir = join(dir, "cassettes");
    const storageDir = join(dir, "store");

    const registerSuite = (reverseOrder: boolean) => {
      clearRegisteredSuites();
      defineEval("unordered-runner-suite", {
        data: [{ name: "parallel-case", input: "go", expected: "alpha|beta" }],
        task: async (_input, { vcr }) => {
          const parts = await vcr.withUnorderedGroup(
            async () => {
              if (reverseOrder) {
                const [b, a] = await Promise.all([
                  callTool(vcr, "beta"),
                  callTool(vcr, "alpha"),
                ]);
                return [a, b];
              }
              const a = await callTool(vcr, "alpha");
              const b = await callTool(vcr, "beta");
              return [a, b];
            },
            { size: 2 }
          );
          return parts.map((p) => p.split(":")[0]).join("|");
        },
        scorers: [
          createScorer({
            name: "exact",
            scorer: ({ output, expected }) => (output === expected ? 1 : 0),
          }),
        ],
      });
    };

    registerSuite(false);
    const recReport = await runEvals({
      mode: "record",
      cassetteDir,
      storageDir,
      persist: false,
    });
    expect(recReport.status).toBe("passed");
    expect(recReport.summary.totalTokens).toBe(30);

    registerSuite(true);
    const strictReport = await runEvals({
      mode: "strict",
      cassetteDir,
      storageDir,
      persist: false,
    });
    expect(strictReport.status).toBe("passed");
    expect(strictReport.exitCode).toBe(0);
    expect(strictReport.summary.totalTokens).toBe(30);
    const trial = strictReport.suites[0]!.cases[0]!.trials[0]!;
    expect(trial.traces).toHaveLength(2);
  });
});
