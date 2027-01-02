// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// @vitest-environment happy-dom
// apps/playground/test/complexity-and-fuzz.test.ts
// language: TypeScript | runtime: Vitest + happy-dom | EV-17 iterative complexity budgets & EV-28 DOM XSS/CSP fuzz tests

import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  DEFAULT_MAX_DIFF_ITEMS,
  DEFAULT_MAX_TRAVERSAL_DEPTH,
  DEFAULT_MAX_TRAVERSAL_NODES,
  resolveTraversalBudget,
} from "../src/complexity";
import { doctorCassetteInBrowser } from "../src/doctor";
import { SAMPLE_CASSETTE_MCP_LLM, SAMPLE_REPORT_PASSING } from "../src/samples";
import { canonicalJson, diffValues, validateCassetteV1 } from "../src/schema";
import { REDACTED_PII, scrubValue, scrubValueDetailed } from "../src/scrub";
import { buildTimelineFromReport } from "../src/timeline";
import type { CassetteV1, ReportV1, TraceSpanV1 } from "../src/types";
import { mountPlayground } from "../src/viewer";

const here = dirname(fileURLToPath(import.meta.url));
const playgroundRoot = resolve(here, "..");

function makeDeepObject(depth: number, leaf: unknown = "leaf"): Record<string, unknown> {
  let curr: unknown = leaf;
  for (let i = 0; i < depth; i += 1) {
    curr = { next: curr };
  }
  return curr as Record<string, unknown>;
}

function makeDeepArray(depth: number, leaf: unknown = "leaf"): unknown[] {
  let curr: unknown = leaf;
  for (let i = 0; i < depth; i += 1) {
    curr = [curr];
  }
  return curr as unknown[];
}

function makeCassetteWithBody(body: unknown): CassetteV1 {
  const cas = structuredClone(SAMPLE_CASSETTE_MCP_LLM);
  cas.interactions[0]!.request.body = body;
  return cas;
}

describe("WEB-F01 (EV-17): iterative depth protection across playground analyzers", () => {
  it("resolves and clamps traversal budgets cleanly", () => {
    expect(resolveTraversalBudget()).toEqual({
      maxDepth: DEFAULT_MAX_TRAVERSAL_DEPTH,
      maxNodes: DEFAULT_MAX_TRAVERSAL_NODES,
      maxDiffs: DEFAULT_MAX_DIFF_ITEMS,
    });
    expect(
      resolveTraversalBudget({
        maxDepth: 0,
        maxNodes: -5,
        maxDiffs: Number.NaN,
      })
    ).toEqual({
      maxDepth: 1,
      maxNodes: 1,
      maxDiffs: DEFAULT_MAX_DIFF_ITEMS,
    });
    expect(
      resolveTraversalBudget({
        maxDepth: 999_999,
        maxNodes: 999_999_999,
        maxDiffs: 999_999_999,
      })
    ).toEqual({
      maxDepth: 10_000,
      maxNodes: 10_000_000,
      maxDiffs: 1_000_000,
    });
  });

  it("handles depth-2,000 nested objects and arrays without RangeError across canonicalJson, diffValues, validateCassetteV1, doctor, and scrubValue", () => {
    const deepObjA = makeDeepObject(2_000, "alpha");
    const deepObjB = makeDeepObject(2_000, "beta");
    const deepArr = makeDeepArray(2_000, 1);

    const canonObj = canonicalJson(deepObjA);
    expect(canonObj).toContain('"[MAX_DEPTH]"');
    const canonArr = canonicalJson(deepArr);
    expect(canonArr).toContain('"[MAX_DEPTH]"');

    const deepDiffs = diffValues(deepObjA, deepObjB);
    expect(deepDiffs.length).toBeGreaterThan(0);
    expect(deepDiffs.some((d) => d.expected === "[MAX_DEPTH]")).toBe(true);

    const deepVsScalar = diffValues(deepObjA, "scalar");
    expect(deepVsScalar).toHaveLength(1);
    expect(canonicalJson(deepVsScalar[0]?.expected)).toContain("[MAX_DEPTH]");

    const deepCassette = makeCassetteWithBody(deepObjA);
    const valRes = validateCassetteV1(deepCassette);
    expect(valRes.valid).toBe(true);

    const extremeDeepCassette = makeCassetteWithBody(makeDeepArray(20_000, 1));
    const extremeValRes = validateCassetteV1(extremeDeepCassette);
    expect(extremeValRes.valid).toBe(false);
    if (!extremeValRes.valid) {
      expect(extremeValRes.errors.some((e) => e.includes("maximum nesting depth"))).toBe(true);
    }

    const docRes = doctorCassetteInBrowser(deepCassette, "deep.evalvcr.json");
    expect(docRes.schemaVersion).toBe("evalvcr.doctor.v1");

    const deepWithShallowEmail = {
      contact: "alice@example.com",
      nested: deepObjA,
    };
    const scrubbed = scrubValue(deepWithShallowEmail);
    expect(scrubbed.contact).toBe(REDACTED_PII);
    expect(canonicalJson(scrubbed.nested)).toContain("[MAX_DEPTH]");

    const detailed = scrubValueDetailed(deepWithShallowEmail);
    expect(detailed.redactedCount).toBeGreaterThanOrEqual(1);
    expect(canonicalJson(detailed.value.nested)).toContain("[MAX_DEPTH]");
  });

  it("handles a depth-5,000 linear span chain iteratively in buildTimelineFromReport with depth capped at 8", () => {
    const spans: TraceSpanV1[] = [];
    for (let i = 0; i < 5_000; i += 1) {
      spans.push({
        spanId: `s-${i}`,
        ...(i > 0 ? { parentSpanId: `s-${i - 1}` } : {}),
        name: `span-${i}`,
        kind: "tool",
        startMs: i,
        durationMs: 1,
        status: "ok",
      });
    }
    const report: ReportV1 = structuredClone(SAMPLE_REPORT_PASSING);
    const firstSuite = report.suites[0]!;
    const firstCase = firstSuite.cases[0]!;
    const firstTrial = firstCase.trials[0]!;
    firstTrial.traces = spans;
    firstCase.trials = [firstTrial];
    firstSuite.cases = [firstCase];
    report.suites = [firstSuite];

    const full = buildTimelineFromReport(report);
    expect(full.entries).toHaveLength(5_000);
    expect(full.entries[0]?.label).toBe("span-0");
    expect(full.entries[0]?.depth).toBe(0);
    expect(full.entries[4_999]?.label).toBe("span-4999");
    expect(full.entries[4_999]?.depth).toBe(8);

    const capped = buildTimelineFromReport(report, { maxNodes: 50 });
    expect(capped.entries).toHaveLength(50);
    expect(capped.entries[49]?.label).toBe("span-49");
    expect(capped.entries[49]?.depth).toBe(8);
  });
});

describe("WEB-F02 (EV-17): wide 150,000-node and custom budget bounds", () => {
  it("caps wide 150,000-node arrays/objects and small custom budgets promptly without hanging", () => {
    const wideArr = new Array<number>(150_000);
    for (let i = 0; i < 150_000; i += 1) {
      wideArr[i] = i;
    }
    const wideObj: Record<string, number> = {};
    for (let i = 0; i < 150_000; i += 1) {
      wideObj[`k${i}`] = i;
    }

    const canonWideArr = canonicalJson(wideArr);
    expect(canonWideArr).toContain('"[MAX_NODES]"');
    const canonWideObj = canonicalJson(wideObj);
    expect(canonWideObj).toContain('"[MAX_NODES]"');

    const wideCas = makeCassetteWithBody(wideArr);
    const valWide = validateCassetteV1(wideCas);
    expect(valWide.valid).toBe(false);
    if (!valWide.valid) {
      expect(valWide.errors.some((e) => e.includes("maximum traversal node budget"))).toBe(true);
    }

    const wideDoc = doctorCassetteInBrowser(wideCas, "wide.evalvcr.json");
    expect(wideDoc.schemaVersion).toBe("evalvcr.doctor.v1");

    const wideWithSecret: unknown[] = ["contact alice@example.com", ...wideArr];
    const scrubbedWide = scrubValue(wideWithSecret);
    expect(scrubbedWide[0]).toBe(`contact ${REDACTED_PII}`);
    expect(scrubbedWide.length).toBeLessThanOrEqual(DEFAULT_MAX_TRAVERSAL_NODES + 1);
    expect(scrubbedWide[scrubbedWide.length - 1]).toBe("[MAX_NODES]");

    const scrubbedWideObj = scrubValue(wideObj, undefined, { maxNodes: 50 }) as Record<
      string,
      unknown
    >;
    expect(scrubbedWideObj.__truncated__).toBe("[MAX_NODES]");

    // Small custom budgets on canonicalJson and diffValues
    const sampleA: Record<string, number> = {};
    const sampleB: Record<string, number> = {};
    for (let i = 0; i < 100; i += 1) {
      sampleA[`f${i}`] = i;
      sampleB[`f${i}`] = i + 1;
    }
    expect(canonicalJson(sampleA, { maxNodes: 10 })).toContain('"[MAX_NODES]"');
    expect(canonicalJson(makeDeepObject(10), { maxDepth: 3 })).toContain('"[MAX_DEPTH]"');

    const diffCapped = diffValues(sampleA, sampleB, "", { maxNodes: 50, maxDiffs: 10 });
    expect(diffCapped).toHaveLength(11);
    expect(diffCapped[10]?.expected).toBe("[MAX_DIFFS]");

    const nodeCapped = diffValues(sampleA, sampleB, "", { maxNodes: 15, maxDiffs: 100 });
    expect(nodeCapped.some((d) => d.expected === "[MAX_NODES]")).toBe(true);

    const arrDiffCapped = diffValues(
      new Array<number>(100).fill(1),
      new Array<number>(150).fill(2),
      "arr",
      { maxNodes: 20, maxDiffs: 50 }
    );
    expect(arrDiffCapped.some((d) => d.expected === "[MAX_NODES]")).toBe(true);
  });
});

describe("EV-28: Playground DOM XSS/fuzz hardening and vercel.json CSP audit", () => {
  let trackedListeners: Array<{
    target: EventTarget;
    type: string;
    listener: EventListenerOrEventListenerObject;
    options?: boolean | AddEventListenerOptions;
  }> = [];

  beforeEach(() => {
    localStorage.clear();
    trackedListeners = [];
    for (const target of [window, document]) {
      const origAdd = target.addEventListener.bind(target);
      vi.spyOn(target, "addEventListener").mockImplementation(
        (
          type: string,
          listener: EventListenerOrEventListenerObject,
          options?: boolean | AddEventListenerOptions
        ) => {
          trackedListeners.push({ target, type, listener, options });
          return origAdd(type, listener, options);
        }
      );
    }
  });

  afterEach(() => {
    for (const { target, type, listener, options } of trackedListeners) {
      target.removeEventListener(type, listener, options);
    }
    trackedListeners = [];
    vi.restoreAllMocks();
    document.body.innerHTML = "";
  });

  function assertDomSafe(root: HTMLElement): void {
    expect(root.querySelectorAll("script")).toHaveLength(0);
    for (const el of Array.from(root.querySelectorAll("*"))) {
      for (const attr of Array.from(el.attributes)) {
        const lowerName = attr.name.toLowerCase();
        expect(lowerName.startsWith("on"), `unexpected inline handler ${attr.name}`).toBe(false);
        if (lowerName === "href" || lowerName === "src" || lowerName === "action") {
          const val = attr.value.trim().toLowerCase();
          expect(val.startsWith("javascript:") || val.startsWith("data:") || val.startsWith("vbscript:")).toBe(false);
        }
      }
    }
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  }

  it("neutralizes XSS, javascript: links, prototype keys, and deep span attributes in mounted Playground views", () => {
    const xssScript = '<script>alert(1)</script>';
    const xssImg = '<img src=x onerror=alert(1)>';
    const xssSvg = '<svg onload=alert(1)>';
    const xssHref = "javascript:alert(1)";

    const adversarialReport: ReportV1 = structuredClone(SAMPLE_REPORT_PASSING);
    const suite = adversarialReport.suites[0]!;
    suite.name = `${xssScript} ${xssImg}`;
    suite.file = `evals/${xssImg}.eval.ts`;
    const c = suite.cases[0]!;
    c.name = `${xssSvg} ${xssHref}`;
    c.input = JSON.parse(
      `{"__proto__":{"polluted":"yes"},"constructor":{"prototype":{"polluted":"yes"}},"prompt":${JSON.stringify(xssScript)}}`
    );
    c.expected = xssImg;
    c.output = xssHref;
    const trial = c.trials[0]!;
    trial.output = `${xssScript} ${xssImg}`;
    trial.error = `${xssSvg} ${xssHref}`;
    trial.traces = [
      {
        spanId: "xss-span-1",
        name: `${xssScript}${xssImg}`,
        kind: "tool",
        startMs: 0,
        durationMs: 12,
        status: "error",
        attributes: {
          link: xssHref,
          nested: makeDeepObject(120, xssImg),
        },
      },
    ];
    adversarialReport.findings = [
      {
        ruleId: `evalvcr/${xssScript}`,
        severity: "error",
        message: `${xssImg} ${xssHref}`,
        file: xssHref,
        suite: suite.name,
        caseName: c.name,
        evidence: `${xssScript} ${xssSvg}`,
        remediation: `Check ${xssHref} and ${xssImg}`,
      },
    ];
    adversarialReport.summary.findingsCount = 1;
    adversarialReport.summary.findingsBySeverity.error = 1;

    history.replaceState(null, "", "/");
    document.body.innerHTML = "";
    const root = document.createElement("div");
    root.id = "app";
    document.body.appendChild(root);
    mountPlayground(root);

    const loadJson = (jsonStr: string): void => {
      const toggle = root.querySelector<HTMLElement>('[data-action="toggle-loader"]');
      if (!root.querySelector("#json-paste-input") && toggle) {
        toggle.click();
      }
      const box = root.querySelector<HTMLTextAreaElement>("#json-paste-input")!;
      box.value = jsonStr;
      box.dispatchEvent(new Event("input", { bubbles: true }));
      root.querySelector<HTMLElement>('[data-action="load-pasted"]')!.click();
    };

    loadJson(JSON.stringify(adversarialReport));
    assertDomSafe(root);
    for (const tab of ["timeline", "findings", "pr"] as const) {
      const btn = root.querySelector<HTMLElement>(`[data-tab="${tab}"]`);
      if (btn) {
        btn.click();
        assertDomSafe(root);
      }
    }

    const adversarialCassette: CassetteV1 = structuredClone(SAMPLE_CASSETTE_MCP_LLM);
    adversarialCassette.name = `${xssScript}${xssImg}`;
    adversarialCassette.interactions[0]!.request.target = `${xssHref} ${xssImg}`;
    adversarialCassette.interactions[0]!.request.body = JSON.parse(
      `{"__proto__":{"polluted":"yes"},"msg":${JSON.stringify(`${xssScript}${xssSvg}`)}}`
    );
    loadJson(JSON.stringify(adversarialCassette));
    assertDomSafe(root);
    for (const tab of ["timeline", "findings", "doctor"] as const) {
      const btn = root.querySelector<HTMLElement>(`[data-tab="${tab}"]`);
      if (btn) {
        btn.click();
        assertDomSafe(root);
      }
    }
  });

  it("enforces strict CSP and X-Frame-Options headers in apps/playground/vercel.json", () => {
    const raw = readFileSync(resolve(playgroundRoot, "vercel.json"), "utf8");
    const parsed = JSON.parse(raw) as {
      headers: Array<{ source: string; headers: Array<{ key: string; value: string }> }>;
    };
    const allHeaders = parsed.headers.flatMap((rule) => rule.headers);
    const csp = allHeaders.find((h) => h.key === "Content-Security-Policy")?.value ?? "";
    const xfo = allHeaders.find((h) => h.key === "X-Frame-Options")?.value ?? "";

    expect(csp).toContain("connect-src 'none'");
    expect(csp).toContain("script-src 'self'");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("form-action 'none'");
    expect(csp).toContain("object-src 'none'");
    expect(xfo).toBe("DENY");
  });
});
