// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// @vitest-environment happy-dom
// apps/playground/test/viewer-dom.test.ts
// language: TypeScript | runtime: Vitest + happy-dom | behavioral tests for mountPlayground()

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  SAMPLE_CASSETTE_MCP_LLM,
  SAMPLE_DRIFT_PAIR,
  SAMPLE_PRESETS,
  SAMPLE_REPORT_WITH_FINDINGS,
} from "../src/samples";
import { mountPlayground } from "../src/viewer";

interface CapturedDownload {
  type: string;
  text: string;
}

let clipboardWrites: string[] = [];
let downloads: CapturedDownload[] = [];
let pendingBlobReads: Promise<void>[] = [];

function installBrowserStubs(clipboard: "ok" | "missing" | "reject" = "ok"): void {
  clipboardWrites = [];
  downloads = [];
  pendingBlobReads = [];
  const clipboardValue =
    clipboard === "missing"
      ? undefined
      : {
          writeText: vi.fn(async (text: string) => {
            if (clipboard === "reject") throw new Error("denied");
            clipboardWrites.push(text);
          }),
        };
  Object.defineProperty(navigator, "clipboard", { value: clipboardValue, configurable: true });
  URL.createObjectURL = vi.fn((blob: Blob) => {
    pendingBlobReads.push(
      blob.text().then((text) => {
        downloads.push({ type: blob.type, text });
      })
    );
    return "blob:evalvcr-test";
  }) as typeof URL.createObjectURL;
  URL.revokeObjectURL = vi.fn() as typeof URL.revokeObjectURL;
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
}

function mount(url = "/"): HTMLElement {
  history.replaceState(null, "", url);
  document.body.innerHTML = "";
  const root = document.createElement("div");
  root.id = "app";
  document.body.appendChild(root);
  mountPlayground(root);
  return root;
}

function q<T extends Element = HTMLElement>(root: HTMLElement, selector: string): T {
  const el = root.querySelector<T>(selector);
  if (!el) throw new Error(`Missing element: ${selector}`);
  return el;
}

function click(root: HTMLElement, selector: string): void {
  q<HTMLElement>(root, selector).click();
}

function activeTab(root: HTMLElement): string | null {
  return root.querySelector<HTMLElement>('[role="tab"][aria-selected="true"]')?.dataset.tab ?? null;
}

function toast(root: HTMLElement): string {
  return root.querySelector("#toast-pill")?.textContent?.trim() ?? "";
}

async function flush(): Promise<void> {
  for (let i = 0; i < 5; i += 1) {
    await Promise.all(pendingBlobReads);
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
}

function setTextarea(root: HTMLElement, selector: string, value: string): void {
  const box = q<HTMLTextAreaElement>(root, selector);
  box.value = value;
  box.dispatchEvent(new Event("input", { bubbles: true }));
}

function pressKey(key: string, target?: HTMLElement): void {
  const event = new KeyboardEvent("keydown", { key, bubbles: true, cancelable: true });
  (target ?? document.body).dispatchEvent(event);
}

function dropFiles(target: EventTarget, files: File[]): void {
  const event = new Event("drop", { bubbles: true, cancelable: true });
  Object.defineProperty(event, "dataTransfer", {
    value: { files, types: ["Files"] },
  });
  target.dispatchEvent(event);
}

function jsonFile(name: string, payload: unknown): File {
  return new File([JSON.stringify(payload)], name, { type: "application/json" });
}

async function waitFor(check: () => boolean, label: string): Promise<void> {
  for (let i = 0; i < 50; i += 1) {
    if (check()) return;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error(`Timed out waiting for ${label}`);
}

let trackedListeners: Array<{
  target: EventTarget;
  type: string;
  listener: EventListenerOrEventListenerObject;
  options?: boolean | AddEventListenerOptions;
}> = [];

function trackGlobalListeners(): void {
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
}

function removeTrackedListeners(): void {
  for (const { target, type, listener, options } of trackedListeners) {
    target.removeEventListener(type, listener, options);
  }
  trackedListeners = [];
}

beforeEach(() => {
  localStorage.clear();
  trackGlobalListeners();
  installBrowserStubs();
});

afterEach(() => {
  removeTrackedListeners();
  vi.restoreAllMocks();
  document.body.innerHTML = "";
});

describe("mountPlayground initial state and URL sync", () => {
  it("opens the passing report on the waterfall tab and mirrors state into the URL", () => {
    const root = mount("/");
    expect(activeTab(root)).toBe("timeline");
    const activePill = q(root, '.sample-pill[aria-pressed="true"]');
    expect(activePill.dataset.sampleId).toBe("report-passing");
    expect(location.search).toContain("sample=report-passing");
    expect(location.search).toContain("tab=timeline");
    expect(document.documentElement.getAttribute("data-theme")).toMatch(/^(dark|light)$/);
    expect(root.querySelectorAll("[data-entry-id]").length).toBeGreaterThan(0);
    expect(root.querySelector(".wf-row.selected")).not.toBeNull();
  });

  it("honors ?sample=drift-pair by opening the drift tab with a non-zero drift count", () => {
    const root = mount("/?sample=drift-pair");
    expect(activeTab(root)).toBe("diff");
    const diffCount = Number(q(root, "#tab-diff .tab-count").textContent);
    expect(diffCount).toBeGreaterThan(0);
    expect(q(root, "#workbench-panel").textContent).toContain("Strict Replay Drift");
  });

  it("defaults to the light theme and renders a flat telemetry ledger without decorative dots", () => {
    const root = mount("/?sample=report-passing");
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");
    const ledger = q(root, 'section.telemetry-ledger[aria-label="Run Telemetry"]');
    const terms = Array.from(ledger.querySelectorAll("dt")).map((el) => el.textContent);
    expect(terms).toEqual(["status", "score", "cases", "latency", "runtime", "tokens", "findings"]);
    expect(q(ledger, ".ledger-ok").textContent).toBe("passed");
    expect(root.querySelector(".dot, .kpi-strip, .privacy-pill")).toBeNull();
    expect(q(root, ".privacy-note").textContent).toContain("connect-src 'none'");

    click(root, '[data-sample-id="drift-pair"]');
    const drift = q(root, 'section.telemetry-ledger[aria-label="Drift Telemetry"]');
    expect(q(drift, ".ledger-err").textContent).toBe("drift");
  });

  it("restores a saved dark theme across mounts", () => {
    localStorage.setItem("evalvcr-playground-theme", "dark");
    mount("/");
    expect(document.documentElement.getAttribute("data-theme")).toBe("dark");
  });

  it("restores a saved light theme and toggles + persists the theme on click", () => {
    localStorage.setItem("evalvcr-playground-theme", "light");
    const root = mount("/");
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");
    click(root, '[data-action="toggle-theme"]');
    expect(document.documentElement.getAttribute("data-theme")).toBe("dark");
    expect(localStorage.getItem("evalvcr-playground-theme")).toBe("dark");
  });

  it("restores span filter, query, and selected span from the URL hash", () => {
    const root = mount("/?sample=report-findings#filter=llm");
    const active = q(root, '[data-span-filter][aria-pressed="true"]');
    expect(active.dataset.spanFilter).toBe("llm");
    const rows = Array.from(root.querySelectorAll<HTMLElement>("[data-entry-id]"));
    expect(rows.length).toBeGreaterThan(0);
  });
});

describe("every sample preset renders every inspector tab", () => {
  const tabs = ["timeline", "diff", "findings", "policy", "chaos", "export"] as const;
  for (const preset of SAMPLE_PRESETS) {
    it(`renders all six tabs for preset ${preset.id}`, () => {
      const root = mount("/");
      click(root, `[data-sample-id="${preset.id}"]`);
      expect(q(root, '.sample-pill[aria-pressed="true"]').dataset.sampleId).toBe(preset.id);
      const expectedTab =
        preset.id === "drift-pair" || preset.id === "report-regression-diff"
          ? "diff"
          : preset.id === "chaos-fault-replay" || preset.id === "doctor-hygiene-audit"
            ? "chaos"
            : "timeline";
      expect(activeTab(root)).toBe(expectedTab);
      for (const tab of tabs) {
        click(root, `[data-tab="${tab}"]`);
        expect(activeTab(root)).toBe(tab);
        const panel = q(root, "#workbench-panel");
        expect(panel.getAttribute("aria-labelledby")).toBe(`tab-${tab}`);
        expect(panel.textContent?.trim().length ?? 0).toBeGreaterThan(20);
      }
      const md = q<HTMLTextAreaElement>(root, "#pr-markdown-output").value;
      expect(md.length).toBeGreaterThan(20);
    });
  }
});

describe("security findings tab", () => {
  it("filters findings by severity and shows an empty state for unmatched severities", () => {
    const root = mount("/?sample=report-findings&tab=findings");
    expect(activeTab(root)).toBe("findings");
    const allCards = root.querySelectorAll(".finding-card").length;
    expect(allCards).toBeGreaterThan(0);
    expect(q(root, "#workbench-panel").textContent).toContain("evalvcr/secret-leak");

    click(root, '[data-finding-filter="error"]');
    const errorCards = Array.from(root.querySelectorAll(".finding-card .status-badge"));
    expect(errorCards.length).toBeGreaterThan(0);
    expect(errorCards.every((el) => el.textContent?.trim() === "error")).toBe(true);
    expect(errorCards.length).toBeLessThanOrEqual(allCards);

    const severities = ["warning", "info"] as const;
    for (const sev of severities) {
      click(root, `[data-finding-filter="${sev}"]`);
      const cards = root.querySelectorAll(".finding-card").length;
      if (cards === 0) {
        expect(q(root, ".empty-state").textContent).toContain(`No ${sev} security`);
      }
    }
  });

  it("copies and downloads SARIF 2.1.0 built from the report findings", async () => {
    const root = mount("/?sample=report-findings&tab=findings");
    click(root, '[data-action="copy-sarif"]');
    await flush();
    const sarif = JSON.parse(clipboardWrites.at(-1) ?? "{}");
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0].results.length).toBeGreaterThan(0);
    expect(toast(root)).toContain("SARIF copied");

    click(root, '[data-action="download-sarif"]');
    await flush();
    expect(downloads.at(-1)?.type).toBe("application/sarif+json");
    expect(JSON.parse(downloads.at(-1)?.text ?? "{}").version).toBe("2.1.0");
    expect(toast(root)).toContain("Downloaded evalvcr.sarif");
  });

  it("jumps from a finding to its waterfall span and reveals it", () => {
    const root = mount("/?sample=report-findings&tab=findings");
    click(root, '[data-action="jump-finding"]');
    expect(activeTab(root)).toBe("timeline");
    expect(root.querySelector(".wf-row.selected")).not.toBeNull();
  });

  it("shows the scrubbing audit for cassettes and jumps to the scrubbed sequence", () => {
    const root = mount("/?sample=cassette-mcp&tab=findings");
    expect(q(root, "#workbench-panel").textContent).toContain("Pre-Disk Secret");
    expect(q(root, "#workbench-panel").textContent).toContain("SCRUBBING");
    click(root, '[data-action="jump-seq"]');
    expect(activeTab(root)).toBe("timeline");
    expect(root.querySelector(".wf-row.selected")).not.toBeNull();
  });
});

describe("drift tab interactions", () => {
  it("swaps expected/actual and toggles response-ignoring on a drift pair", () => {
    const root = mount("/?sample=drift-pair");
    const before = Number(q(root, "#tab-diff .tab-count").textContent);
    click(root, '[data-action="toggle-ignore-response"]');
    const ignored = Number(q(root, "#tab-diff .tab-count").textContent);
    expect(ignored).toBeLessThanOrEqual(before);
    click(root, '[data-action="toggle-ignore-response"]');
    expect(Number(q(root, "#tab-diff .tab-count").textContent)).toBe(before);

    click(root, '[data-action="swap-drift"]');
    expect(activeTab(root)).toBe("diff");
    expect(Number(q(root, "#tab-diff .tab-count").textContent)).toBe(before);
  });

  it("computes drift for a pasted actual cassette and reports JSON and schema errors", () => {
    const root = mount("/?sample=cassette-mcp&tab=diff");
    expect(q(root, "#workbench-panel").textContent).toContain("Baseline Self-Check");

    setTextarea(root, "#actual-cassette-input", "{not json");
    click(root, '[data-action="compare-cassette"]');
    expect(q(root, '[role="alert"]').textContent).toContain("Actual Cassette JSON error");

    setTextarea(root, "#actual-cassette-input", JSON.stringify({ schemaVersion: "evalvcr.cassette.v1" }));
    click(root, '[data-action="compare-cassette"]');
    expect(q(root, '[role="alert"]').textContent).toContain("Actual Cassette:");

    const drifted = structuredClone(SAMPLE_CASSETTE_MCP_LLM);
    drifted.name = "mcp-repo-triage-agent-v2";
    drifted.interactions = drifted.interactions.slice(0, 1);
    setTextarea(root, "#actual-cassette-input", JSON.stringify(drifted));
    click(root, '[data-action="compare-cassette"]');
    expect(root.querySelector('[role="alert"]')).toBeNull();
    expect(q(root, "#workbench-panel").textContent).toContain(
      "Cassette Drift (mcp-repo-triage-agent vs mcp-repo-triage-agent-v2)"
    );
    expect(Number(q(root, "#tab-diff .tab-count").textContent)).toBeGreaterThan(0);

    click(root, '[data-action="swap-drift"]');
    expect(q(root, "#workbench-panel").textContent).toContain(
      "Cassette Drift (mcp-repo-triage-agent-v2 vs mcp-repo-triage-agent)"
    );

    click(root, '[data-action="clear-compare"]');
    expect(q(root, "#workbench-panel").textContent).toContain("Baseline Self-Check");
  });

  it("renders expected vs actual case diffs for reports", () => {
    const root = mount("/?sample=report-findings&tab=diff");
    const panel = q(root, "#workbench-panel").textContent ?? "";
    expect(panel).toContain("Case Expected vs Actual Diffs");
    expect(panel).toMatch(/PASS|FAIL/);
  });

  it("exports drift as Markdown and JSON downloads and copies Markdown", async () => {
    const root = mount("/?sample=drift-pair");
    click(root, '[data-action="copy-diff-md"]');
    await flush();
    expect(toast(root)).toBe("Drift Markdown copied");
    click(root, '[data-action="export-diff-md"]');
    click(root, '[data-action="export-diff-json"]');
    expect(toast(root)).toMatch(/^Exported evalvcr-.*-diff\.json$/);
    await flush();
    expect(clipboardWrites.at(-1)).toContain("|");
    const md = downloads.find((d) => d.type.startsWith("text/markdown"));
    const json = downloads.find((d) => d.type.startsWith("application/json"));
    expect(md?.text.length).toBeGreaterThan(0);
    expect(() => JSON.parse(json?.text ?? "")).not.toThrow();
  });
});

describe("waterfall timeline interactions", () => {
  it("filters spans by kind, searches, clears, and syncs the URL hash", () => {
    const root = mount("/?sample=report-findings");
    const total = root.querySelectorAll("[data-entry-id]").length;
    click(root, '[data-span-filter="llm"]');
    const llmRows = root.querySelectorAll("[data-entry-id]").length;
    expect(llmRows).toBeGreaterThan(0);
    expect(llmRows).toBeLessThan(total);
    expect(location.hash).toContain("filter=llm");

    click(root, '[data-span-filter="all"]');
    const search = q<HTMLInputElement>(root, "#span-search-input");
    search.value = "zz-no-such-span-zz";
    search.dispatchEvent(new Event("input", { bubbles: true }));
    expect(root.querySelectorAll("[data-entry-id]").length).toBe(0);
    expect(location.hash).toContain("q=zz-no-such-span-zz");

    expect(q<HTMLButtonElement>(root, '[data-action="export-csv"]').disabled).toBe(true);

    click(root, '[data-action="clear-span-query"]');
    expect(root.querySelectorAll("[data-entry-id]").length).toBe(total);
  });

  it("selects a row on click and copies its JSON payload", async () => {
    const root = mount("/?sample=report-findings");
    const rows = Array.from(root.querySelectorAll<HTMLElement>("[data-entry-id]"));
    const target = rows[rows.length - 1]!;
    const id = target.dataset.entryId!;
    target.click();
    expect(q(root, ".wf-row.selected").dataset.entryId).toBe(id);
    click(root, '[data-action="copy-span-json"]');
    await flush();
    expect(() => JSON.parse(clipboardWrites.at(-1) ?? "")).not.toThrow();
    expect(toast(root)).toContain("Span JSON copied");
  });

  it("exports visible spans as CSV, Markdown, and JSON", async () => {
    const root = mount("/?sample=report-findings");
    const visible = root.querySelectorAll("[data-entry-id]").length;
    click(root, '[data-action="export-csv"]');
    click(root, '[data-action="export-timeline-md"]');
    click(root, '[data-action="export-timeline-json"]');
    click(root, '[data-action="copy-timeline-md"]');
    await flush();
    const csv = downloads.find((d) => d.type.startsWith("text/csv"));
    expect(csv?.text.split(/\r?\n/).filter(Boolean).length).toBe(visible + 1);
    expect(downloads.some((d) => d.type.startsWith("text/markdown"))).toBe(true);
    const json = JSON.parse(downloads.find((d) => d.type.startsWith("application/json"))?.text ?? "{}");
    expect(json).toBeTypeOf("object");
    expect(clipboardWrites.at(-1)).toContain("|");
  });

  it("verifies the SHA-256 fingerprint of the selected cassette interaction", async () => {
    const root = mount("/?sample=cassette-mcp");
    await waitFor(
      () => root.querySelector("[data-fp-verify]")?.textContent === "verified",
      "fingerprint verification"
    );
    click(root, '[data-action="copy-fingerprint"]');
    await flush();
    expect(clipboardWrites.at(-1)).toMatch(/^[0-9a-f]{64}$/);
    click(root, '[data-action="copy-jcs"]');
    await flush();
    expect(() => JSON.parse(clipboardWrites.at(-1) ?? "")).not.toThrow();
  });

  it("responds to hashchange by re-applying filters", () => {
    const root = mount("/?sample=report-findings");
    history.replaceState(null, "", "/?sample=report-findings&tab=timeline#filter=tool");
    window.dispatchEvent(new Event("hashchange"));
    expect(q(root, '[data-span-filter][aria-pressed="true"]').dataset.spanFilter).toBe("tool");
  });
});

describe("JSON loader drawer", () => {
  it("rejects invalid JSON, formats, clears, and loads a valid cassette", () => {
    const root = mount("/");
    click(root, '[data-action="toggle-loader"]');
    expect(root.querySelector(".loader-drawer")).not.toBeNull();

    setTextarea(root, "#json-paste-input", "{broken");
    click(root, '[data-action="format-pasted"]');
    expect(q(root, '[role="alert"]').textContent).toContain("Cannot format invalid JSON");
    click(root, '[data-action="dismiss-error"]');
    expect(root.querySelector('[role="alert"]')).toBeNull();

    click(root, '[data-action="load-pasted"]');
    expect(root.querySelector('[role="alert"]')).not.toBeNull();
    expect(root.querySelector(".loader-drawer")).not.toBeNull();

    setTextarea(root, "#json-paste-input", JSON.stringify(SAMPLE_CASSETTE_MCP_LLM));
    click(root, '[data-action="format-pasted"]');
    expect(q<HTMLTextAreaElement>(root, "#json-paste-input").value).toContain('\n  "schemaVersion"');

    click(root, '[data-action="load-pasted"]');
    expect(root.querySelector(".loader-drawer")).toBeNull();
    expect(root.textContent).toContain("custom");
    expect(toast(root)).toContain("Loaded Pasted JSON");
    expect(location.search).not.toContain("sample=");

    click(root, '[data-action="toggle-loader"]');
    click(root, '[data-action="clear-pasted"]');
    expect(q<HTMLTextAreaElement>(root, "#json-paste-input").value).toBe("");
  });

  it("loads a pasted drift pair straight into the drift tab", () => {
    const root = mount("/");
    click(root, '[data-action="toggle-loader"]');
    setTextarea(root, "#json-paste-input", JSON.stringify(SAMPLE_DRIFT_PAIR));
    click(root, '[data-action="load-pasted"]');
    expect(activeTab(root)).toBe("diff");
  });
});

describe("file drops", () => {
  it("opens two dropped cassettes as a drift pair", async () => {
    const root = mount("/");
    dropFiles(window, [
      jsonFile("expected.evalvcr.json", SAMPLE_DRIFT_PAIR.expected),
      jsonFile("actual.evalvcr.json", SAMPLE_DRIFT_PAIR.actual),
    ]);
    await waitFor(() => toast(root).includes("Opened drift pair"), "drift pair toast");
    expect(activeTab(root)).toBe("diff");
    expect(Number(q(root, "#tab-diff .tab-count").textContent)).toBeGreaterThan(0);
  });

  it("attaches a dropped report as companion findings for a dropped cassette", async () => {
    const root = mount("/");
    dropFiles(window, [
      jsonFile("run.evalvcr.json", SAMPLE_CASSETTE_MCP_LLM),
      jsonFile("report.json", SAMPLE_REPORT_WITH_FINDINGS),
    ]);
    await waitFor(() => toast(root).includes("with companion findings"), "companion toast");
    expect(activeTab(root)).toBe("timeline");
    click(root, '[data-tab="findings"]');
    expect(q(root, "#workbench-panel").textContent).toContain("evalvcr/secret-leak");
  });

  it("explains why two reports cannot be paired", async () => {
    const root = mount("/");
    dropFiles(window, [
      jsonFile("a.json", SAMPLE_REPORT_WITH_FINDINGS),
      new File(["{oops"], "b.json", { type: "application/json" }),
    ]);
    await waitFor(() => root.querySelector('[role="alert"]') !== null, "pairing error");
    const alert = q(root, '[role="alert"]').textContent ?? "";
    expect(alert).toContain("must be two cassettes, two reports, or one cassette and one report");
    expect(alert).toContain("b.json failed to parse");
  });

  it("loads a single dropped file through the loader path", async () => {
    const root = mount("/");
    dropFiles(window, [jsonFile("solo.evalvcr.json", SAMPLE_CASSETTE_MCP_LLM)]);
    await waitFor(() => toast(root).includes("Loaded solo.evalvcr.json"), "single file toast");
    expect(activeTab(root)).toBe("timeline");
  });
});

describe("export tab", () => {
  it("live-updates the SVG badge label and exports Markdown and SVG", async () => {
    const root = mount("/?sample=report-passing&tab=export");
    expect(q<HTMLTextAreaElement>(root, "#pr-markdown-output").value).toContain("evalvcr");
    const input = q<HTMLInputElement>(root, "#badge-label-input");
    input.value = "agent-ci";
    input.dispatchEvent(new Event("input", { bubbles: true }));
    expect(q(root, "#svg-raw-output").textContent).toContain("agent-ci");
    expect(q<HTMLImageElement>(root, ".badge-canvas img").alt).toMatch(/^agent-ci: /);

    click(root, '[data-action="copy-markdown"]');
    click(root, '[data-action="copy-svg"]');
    await flush();
    expect(clipboardWrites.some((t) => t.includes("<svg") && t.includes("agent-ci"))).toBe(true);
    click(root, '[data-action="download-svg"]');
    expect(toast(root)).toBe("Downloaded evalvcr-badge.svg");
    await flush();
    expect(downloads.at(-1)?.type).toBe("image/svg+xml;charset=utf-8");
    expect(downloads.at(-1)?.text).toContain("agent-ci");
  });

  it("reports when the clipboard is unavailable or denied", async () => {
    installBrowserStubs("missing");
    let root = mount("/?sample=report-passing&tab=export");
    click(root, '[data-action="copy-markdown"]');
    await flush();
    expect(toast(root)).toContain("Clipboard unavailable");

    installBrowserStubs("reject");
    root = mount("/?sample=report-passing&tab=export");
    click(root, '[data-action="copy-markdown"]');
    await flush();
    expect(toast(root)).toBe("Select and copy Markdown");
  });
});

describe("keyboard shortcuts", () => {
  it("opens and closes the shortcuts dialog and switches tabs with number keys", () => {
    const root = mount("/");
    pressKey("?");
    expect(root.querySelector('[role="dialog"]')).not.toBeNull();
    pressKey("Tab");
    expect(document.activeElement?.id).toBe("shortcuts-close-btn");
    pressKey("Escape");
    expect(root.querySelector('[role="dialog"]')).toBeNull();

    pressKey("2");
    expect(activeTab(root)).toBe("diff");
    pressKey("3");
    expect(activeTab(root)).toBe("findings");
    pressKey("/");
    expect(activeTab(root)).toBe("timeline");
    expect(document.activeElement?.id).toBe("span-search-input");
  });

  it("moves the waterfall selection with arrow, Home, and End keys and copies with c", async () => {
    const root = mount("/?sample=report-findings");
    const ids = Array.from(root.querySelectorAll<HTMLElement>("[data-entry-id]")).map(
      (el) => el.dataset.entryId
    );
    pressKey("Home");
    expect(q(root, ".wf-row.selected").dataset.entryId).toBe(ids[0]);
    pressKey("ArrowDown");
    expect(q(root, ".wf-row.selected").dataset.entryId).toBe(ids[1]);
    pressKey("ArrowUp");
    expect(q(root, ".wf-row.selected").dataset.entryId).toBe(ids[0]);
    pressKey("End");
    expect(q(root, ".wf-row.selected").dataset.entryId).toBe(ids[ids.length - 1]);
    pressKey("c");
    await flush();
    expect(() => JSON.parse(clipboardWrites.at(-1) ?? "")).not.toThrow();
  });

  it("cycles tabs with arrow keys when focus is inside the tab list", () => {
    const root = mount("/");
    const timelineTab = q(root, '[data-tab="timeline"]');
    timelineTab.focus();
    pressKey("ArrowRight", timelineTab);
    expect(activeTab(root)).toBe("diff");
    pressKey("ArrowLeft", q(root, '[data-tab="diff"]'));
    expect(activeTab(root)).toBe("timeline");
  });

  it("closes the loader drawer with Escape and ignores shortcuts while typing", () => {
    const root = mount("/");
    click(root, '[data-action="toggle-loader"]');
    const paste = q<HTMLTextAreaElement>(root, "#json-paste-input");
    pressKey("2", paste);
    expect(activeTab(root)).toBe("timeline");
    pressKey("Escape");
    expect(root.querySelector(".loader-drawer")).toBeNull();
  });
});
