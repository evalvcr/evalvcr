// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/test/playground-v3-dom.test.ts
// @vitest-environment happy-dom

import { afterEach, describe, expect, it, vi } from "vitest";
import { SAMPLE_CASSETTE_MCP_LLM, SAMPLE_REPORT_PASSING } from "../src/samples";
import { mountPlayground } from "../src/viewer";

function click(root: HTMLElement, selector: string): void {
  const el = root.querySelector<HTMLElement>(selector);
  if (!el) throw new Error(`Missing element: ${selector}`);
  el.click();
}

function dropFiles(target: EventTarget, files: File[]): void {
  const event = new Event("drop", { bubbles: true, cancelable: true });
  Object.defineProperty(event, "dataTransfer", {
    value: { files, types: ["Files"] },
  });
  target.dispatchEvent(event);
}

describe("Playground v3/v4 DOM workflows", () => {
  afterEach(() => {
    document.body.innerHTML = "";
    window.history.replaceState(null, "", "/");
  });

  it("interactively runs Chaos Fault-Injection Simulator, Doctor Hygiene, quick presets, and OTLP export", () => {
    const copied: string[] = [];
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: {
        writeText: async (txt: string) => {
          copied.push(txt);
        },
      },
    });

    const app = document.createElement("div");
    app.id = "app";
    document.body.appendChild(app);
    mountPlayground(app);

    click(app, '[data-sample-id="chaos-fault-replay"]');
    expect(app.querySelector('[role="tab"][aria-selected="true"]')?.getAttribute("data-tab")).toBe("chaos");
    const firstPanelTitle = app.querySelector("#workbench-panel .diag-panel .section-title")?.textContent ?? "";
    expect(firstPanelTitle).toBe("Chaos Fault-Injection Simulator");

    // Quick Chaos presets
    click(app, '[data-chaos-preset="full-chaos"]');
    expect(app.querySelector<HTMLInputElement>('[data-chaos-toggle="enableMalformedJson"]')?.checked).toBe(true);
    click(app, '[data-chaos-preset="clear-all"]');
    expect(app.querySelector<HTMLInputElement>('[data-chaos-toggle="enableRateLimit429"]')?.checked).toBe(false);
    click(app, '[data-chaos-preset="rate-limit-storm"]');
    expect(app.querySelector<HTMLInputElement>('[data-chaos-toggle="enableServiceUnavailable503"]')?.checked).toBe(true);

    click(app, '[data-action="copy-chaos-ts"]');
    click(app, '[data-action="copy-chaos-py"]');
    expect(copied.some((c) => c.includes("FaultEngine"))).toBe(true);

    // Export & CI tab
    click(app, '[data-tab="export"]');
    expect(app.textContent).toContain("OpenTelemetry OTLP/JSON GenAI Trace");
    const otlpToggle = app.querySelector<HTMLInputElement>('[data-otlp-toggle="includeContent"]');
    expect(otlpToggle?.checked).toBe(false);
    otlpToggle!.checked = true;
    otlpToggle!.dispatchEvent(new Event("change", { bubbles: true }));
    click(app, '[data-action="copy-otlp"]');
    expect(copied.some((c) => c.includes("resourceSpans"))).toBe(true);

    // Doctor Hygiene Audit opens Chaos & Doctor with Doctor panel first and WARN badge (not CLEAN!)
    click(app, '[data-sample-id="doctor-hygiene-audit"]');
    expect(app.querySelector('[role="tab"][aria-selected="true"]')?.getAttribute("data-tab")).toBe("chaos");
    const doctorFirstTitle = app.querySelector("#workbench-panel .diag-panel .section-title")?.textContent ?? "";
    expect(doctorFirstTitle).toBe("Cassette Doctor Hygiene Linter");
    expect(app.textContent).toContain("evalvcr/doctor-volatile-field");
    const doctorBadge = app.querySelector('[aria-label="Cassette Doctor Hygiene Linter"] .status-badge');
    expect(doctorBadge?.textContent).not.toBe("clean");
    expect(doctorBadge?.classList.contains("status-warn")).toBe(true);

    // Sample short tags are accurate
    expect(app.querySelector('[data-sample-id="chaos-fault-replay"] .scenario-tag')?.textContent).toBe("chaos");
    expect(app.querySelector('[data-sample-id="doctor-hygiene-audit"] .scenario-tag')?.textContent).toBe("doctor");
    expect(app.querySelector('[data-sample-id="report-regression-diff"] .scenario-tag')?.textContent).toBe("diff.v1");
  });

  it("evaluates 2-report regression budget gates, updates Drift & Diffs counter, and supports dropping 2 reports", async () => {
    const app = document.createElement("div");
    app.id = "app";
    document.body.appendChild(app);
    mountPlayground(app);

    click(app, '[data-sample-id="report-regression-diff"]');
    expect(app.textContent).toContain("Baseline vs Current Report Diff & Budget Gates");
    expect(app.textContent).toContain("REGRESSION DETECTED");
    expect(app.textContent).toContain("BREACH");
    const diffCount = Number(app.querySelector("#tab-diff .tab-count")?.textContent ?? "0");
    expect(diffCount).toBeGreaterThan(0);

    // Drop two ReportV1 files -> opens report-diff automatically
    const f1 = new File([JSON.stringify(SAMPLE_REPORT_PASSING)], "base-report.json", { type: "application/json" });
    const f2 = new File([JSON.stringify(SAMPLE_REPORT_PASSING)], "cand-report.json", { type: "application/json" });
    dropFiles(window, [f1, f2]);
    await vi.waitFor(
      () => {
        expect(app.querySelector('[role="tab"][aria-selected="true"]')?.getAttribute("data-tab")).toBe("diff");
        expect(app.textContent).toContain("WITHIN BUDGET");
      },
      { timeout: 2000 }
    );

    // Also test pasting a candidate ReportV1 on the default Passing Run
    click(app, '[data-sample-id="report-passing"]');
    click(app, '[data-tab="diff"]');
    const box = app.querySelector<HTMLTextAreaElement>("#compare-report-input");
    expect(box).not.toBeNull();
    box!.value = JSON.stringify(SAMPLE_REPORT_PASSING);
    box!.dispatchEvent(new Event("input", { bubbles: true }));
    click(app, '[data-action="compare-report"]');
    expect(app.textContent).toContain("WITHIN BUDGET");
  });

  it("rejects oversized >10MB payloads cleanly and escapes XSS in cassette names", () => {
    const app = document.createElement("div");
    app.id = "app";
    document.body.appendChild(app);
    mountPlayground(app);

    // >10MB file rejection
    const bigFile = new File(["{}"], "huge.evalvcr.json", { type: "application/json" });
    Object.defineProperty(bigFile, "size", { value: 11 * 1024 * 1024 });
    dropFiles(window, [bigFile]);
    expect(app.textContent).toContain("exceeds the 10 MB browser safety limit");

    // XSS payload in cassette name & badge label is escaped
    const xssCassette = {
      ...SAMPLE_CASSETTE_MCP_LLM,
      name: '<img src=x onerror="alert(1)">',
    };
    if (!app.querySelector("#json-paste-input")) {
      click(app, '[data-action="toggle-loader"]');
    }
    const pasteBox = app.querySelector<HTMLTextAreaElement>("#json-paste-input")!;
    pasteBox.value = JSON.stringify(xssCassette);
    pasteBox.dispatchEvent(new Event("input", { bubbles: true }));
    click(app, '[data-action="load-pasted"]');
    expect(app.querySelector("img[onerror]")).toBeNull();
    expect(app.textContent).toContain('<img src=x onerror="alert(1)">');
  });
});
