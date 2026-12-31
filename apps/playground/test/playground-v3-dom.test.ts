// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/test/playground-v3-dom.test.ts
// @vitest-environment happy-dom

import { afterEach, describe, expect, it } from "vitest";
import { SAMPLE_REPORT_PASSING } from "../src/samples";
import { mountPlayground } from "../src/viewer";

function click(root: HTMLElement, selector: string): void {
  const el = root.querySelector<HTMLElement>(selector);
  if (!el) throw new Error(`Missing element: ${selector}`);
  el.click();
}

describe("Playground v3 DOM workflows", () => {
  afterEach(() => {
    document.body.innerHTML = "";
    window.history.replaceState(null, "", "/");
  });

  it("interactively runs Chaos Fault-Injection Simulator, Doctor Hygiene, and OTLP export", () => {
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
    expect(app.textContent).toContain("Chaos Fault-Injection Simulator (#189)");
    click(app, '[data-chaos-toggle="enableServiceUnavailable503"]');
    click(app, '[data-action="copy-chaos-ts"]');
    click(app, '[data-action="copy-chaos-py"]');
    expect(copied.some((c) => c.includes("FaultEngine"))).toBe(true);

    click(app, '[data-tab="export"]');
    expect(app.textContent).toContain("OpenTelemetry OTLP/JSON GenAI Trace (#179)");
    const otlpToggle = app.querySelector<HTMLInputElement>('[data-otlp-toggle="includeContent"]');
    expect(otlpToggle?.checked).toBe(false);
    otlpToggle!.checked = true;
    otlpToggle!.dispatchEvent(new Event("change", { bubbles: true }));
    click(app, '[data-action="copy-otlp"]');
    expect(copied.some((c) => c.includes("resourceSpans"))).toBe(true);

    click(app, '[data-sample-id="doctor-hygiene-audit"]');
    expect(app.textContent).toContain("Cassette Doctor Hygiene Linter (#201)");
    expect(app.textContent).toContain("evalvcr/doctor-volatile-field");
  });

  it("evaluates 2-report regression budget gates and switches to candidate diff", () => {
    const app = document.createElement("div");
    app.id = "app";
    document.body.appendChild(app);
    mountPlayground(app);

    click(app, '[data-sample-id="report-regression-diff"]');
    expect(app.textContent).toContain("Baseline vs Current Report Diff & Budget Gates (#203)");
    expect(app.textContent).toContain("REGRESSION DETECTED");
    expect(app.textContent).toContain("BREACH");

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
});
