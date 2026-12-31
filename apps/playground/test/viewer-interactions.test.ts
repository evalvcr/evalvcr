// @vitest-environment happy-dom
// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/test/viewer-interactions.test.ts
// language: TypeScript | runtime: Vitest + happy-dom | extended DOM interactions, drag/drop, diff v1, streaming & main.ts

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { HIGHLIGHT_PREVIEW_LIMIT } from "../src/highlight";
import {
  SAMPLE_CASSETTE_MCP_LLM,
  SAMPLE_REPORT_PASSING,
  SAMPLE_REPORT_WITH_FINDINGS,
  SAMPLE_STREAMING_CASSETTE,
} from "../src/samples";
import type { CassetteV1, EvalVcrDiffV1, ReportV1 } from "../src/types";
import { mountPlayground } from "../src/viewer";

interface CapturedDownload {
  type: string;
  text: string;
}

let clipboardWrites: string[] = [];
let downloads: CapturedDownload[] = [];
let pendingBlobReads: Promise<void>[] = [];
let trackedListeners: Array<{
  target: EventTarget;
  type: string;
  listener: EventListenerOrEventListenerObject;
  options?: boolean | AddEventListenerOptions;
}> = [];

function installBrowserStubs(): void {
  clipboardWrites = [];
  downloads = [];
  pendingBlobReads = [];
  Object.defineProperty(navigator, "clipboard", {
    value: {
      writeText: vi.fn(async (text: string) => {
        clipboardWrites.push(text);
      }),
    },
    configurable: true,
  });
  URL.createObjectURL = vi.fn((blob: Blob) => {
    pendingBlobReads.push(
      blob.text().then((text) => {
        downloads.push({ type: blob.type, text });
      })
    );
    return "blob:evalvcr-ext-test";
  }) as typeof URL.createObjectURL;
  URL.revokeObjectURL = vi.fn() as typeof URL.revokeObjectURL;
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
}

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

function pasteAndLoad(root: HTMLElement, payload: unknown): void {
  if (!root.querySelector(".loader-drawer")) {
    click(root, '[data-action="toggle-loader"]');
  }
  const box = q<HTMLTextAreaElement>(root, "#json-paste-input");
  box.value = typeof payload === "string" ? payload : JSON.stringify(payload);
  box.dispatchEvent(new Event("input", { bubbles: true }));
  click(root, '[data-action="load-pasted"]');
}

async function flush(): Promise<void> {
  for (let i = 0; i < 4; i += 1) {
    await Promise.all(pendingBlobReads);
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
}

async function waitFor(check: () => boolean, label: string): Promise<void> {
  for (let i = 0; i < 60; i += 1) {
    if (check()) return;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error(`Timed out waiting for ${label}`);
}

function jsonFile(name: string, payload: unknown): File {
  return new File([JSON.stringify(payload)], name, { type: "application/json" });
}

function dispatchDrag(target: EventTarget, type: string, files: File[] = [], withFilesType = true): Event {
  const event = new Event(type, { bubbles: true, cancelable: true });
  Object.defineProperty(event, "dataTransfer", {
    value: {
      files,
      types: withFilesType ? ["Files"] : ["text/plain"],
    },
  });
  target.dispatchEvent(event);
  return event;
}

function makeRichDiff(hasDrift: boolean): EvalVcrDiffV1 {
  return {
    schemaVersion: "evalvcr.diff.v1",
    hasDrift,
    ignoreResponse: hasDrift,
    baseline: {
      name: "baseline-run",
      language: "typescript",
      sdkVersion: "0.4.1",
      interactions: 4,
    },
    actual: {
      name: "actual-run",
      language: "python",
      sdkVersion: "0.4.1",
      interactions: 4,
    },
    summary: {
      baselineInteractions: 4,
      actualInteractions: 4,
      matchedCount: hasDrift ? 1 : 4,
      driftedCount: hasDrift ? 2 : 0,
      missingCount: hasDrift ? 1 : 0,
      extraCount: hasDrift ? 1 : 0,
      totalDiffs: hasDrift ? 2 : 0,
    },
    entries: hasDrift
      ? [
          {
            seq: 0,
            status: "match",
            expectedKind: "mcp.stdio",
            actualKind: "mcp.stdio",
            expectedTarget: "tools/list",
            actualTarget: "tools/list",
            expectedFingerprint: "1".repeat(64),
            actualFingerprint: "1".repeat(64),
            diffs: [],
          },
          {
            seq: 1,
            status: "drifted",
            expectedKind: "llm.chat",
            actualKind: "llm.chat",
            expectedTarget: "https://api.openai.com/v1/chat/completions",
            actualTarget: "https://api.openai.com/v1/chat/completions",
            expectedFingerprint: "2".repeat(64),
            actualFingerprint: "3".repeat(64),
            diffs: [
              { path: "sdk.model", expected: "gpt-4o", actual: "gpt-4.1-mini" },
            ],
          },
          {
            seq: 2,
            status: "drifted",
            expectedKind: "http.fetch",
            expectedTarget: "https://example.invalid/hook",
            expectedFingerprint: "4".repeat(64),
            actualFingerprint: "5".repeat(64),
            diffs: [],
          },
          {
            seq: 3,
            status: "missing",
            diffs: [],
          },
          {
            seq: 4,
            status: "extra",
            actualKind: "llm.responses",
            actualTarget: "https://api.openai.com/v1/responses",
            diffs: [{ path: "interactions[4]", expected: undefined, actual: { seq: 4 } }],
          },
        ]
      : [
          {
            seq: 0,
            status: "match",
            expectedKind: "llm.chat",
            actualKind: "llm.chat",
            expectedTarget: "https://api.openai.com/v1/chat/completions",
            actualTarget: "https://api.openai.com/v1/chat/completions",
            expectedFingerprint: "a".repeat(64),
            actualFingerprint: "a".repeat(64),
            diffs: [],
          },
        ],
  };
}

beforeEach(() => {
  localStorage.clear();
  trackGlobalListeners();
  installBrowserStubs();
});

afterEach(() => {
  removeTrackedListeners();
  vi.useRealTimers();
  vi.restoreAllMocks();
  document.body.innerHTML = "";
});

describe("main.ts entry point", () => {
  it("mounts the playground into #app and throws when #app is absent", async () => {
    vi.resetModules();
    document.body.innerHTML = '<div id="app"></div>';
    await import("../src/main");
    expect(document.querySelector("#app .topbar")).not.toBeNull();

    vi.resetModules();
    document.body.innerHTML = "";
    await expect(import("../src/main")).rejects.toThrow("Mount target #app not found in index.html");
  });
});

describe("imported evalvcr.diff.v1 artifact flows", () => {
  it("renders drifted & clean diff artifacts across all tabs and copies fingerprint chips", async () => {
    const root = mount("/");
    pasteAndLoad(root, makeRichDiff(true));

    expect(activeTab(root)).toBe("diff");
    expect(q(root, 'section.telemetry-ledger[aria-label="Imported Diff Telemetry"]').textContent).toContain("drift");
    expect(q(root, "#workbench-panel").textContent).toContain("Cassette Diff: baseline-run vs actual-run");
    expect(q(root, "#workbench-panel").textContent).toContain("response diffs ignored");
    expect(q(root, "#workbench-panel").textContent).toContain("DRIFT DETECTED");

    // Copy a SHA-256 fingerprint chip from the diff cards
    const fpChip = q<HTMLButtonElement>(root, '[data-action="copy-fp-chip"]');
    fpChip.click();
    await flush();
    expect(clipboardWrites.at(-1)).toBe("1".repeat(64));
    expect(toast(root)).toBe("Fingerprint copied");

    // Export diff markdown & JSON from an imported diff
    click(root, '[data-action="copy-diff-md"]');
    click(root, '[data-action="export-diff-md"]');
    click(root, '[data-action="export-diff-json"]');
    await flush();
    expect(downloads.some((d) => d.type.startsWith("application/json"))).toBe(true);

    // Switch to timeline tab -> empty state for diff artifact
    click(root, '[data-tab="timeline"]');
    expect(q(root, ".empty-state").textContent).toContain("No trace spans or interactions");

    // Switch to findings tab -> renders SARIF drift diagnostics
    click(root, '[data-tab="findings"]');
    expect(q(root, ".empty-state").textContent).toContain("drift/miss entry(ies) ready for SARIF export");

    // Switch to export tab -> renders diff badge and markdown
    click(root, '[data-tab="export"]');
    expect(q<HTMLTextAreaElement>(root, "#pr-markdown-output").value).toContain("DRIFT DETECTED");

    // Load a clean diff artifact (hasDrift: false)
    pasteAndLoad(root, makeRichDiff(false));
    expect(q(root, "#workbench-panel").textContent).toContain("STRICT MATCH");
    expect(q(root, 'section.telemetry-ledger[aria-label="Imported Diff Telemetry"]').textContent).toContain("match");
  });
});

describe("streaming chunks, large JSON expansion, and fingerprint verification edge cases", () => {
  it("renders streaming chunk list for Streaming + Gemini and reconstructs text from heterogeneous chunks", () => {
    const root = mount("/?sample=streaming-gemini-guard");
    // Select the streaming row (seq 1 has OpenAI stream chunks)
    const rows = Array.from(root.querySelectorAll<HTMLElement>("[data-entry-id]"));
    rows[1]!.click();
    expect(root.querySelector(".stream-panel")).not.toBeNull();
    expect(root.querySelectorAll(".stream-chunk-row")).toHaveLength(3);

    // Custom cassette with chunks array and omitted sdk.text -> tests reconstruction across string/object/other chunks
    const customStream: CassetteV1 = structuredClone(SAMPLE_STREAMING_CASSETTE);
    customStream.interactions = [
      {
        ...structuredClone(customStream.interactions[0]!),
        seq: 0,
        response: {
          status: 200,
          sdk: {
            chunks: ["Hello ", { text: "world" }, { text: 42 }, { ignored: true }],
          },
        },
      },
    ];
    pasteAndLoad(root, customStream);
    expect(q(root, ".stream-preview").textContent).toBe("Hello world");
    expect(root.querySelectorAll(".stream-chunk-row")).toHaveLength(4);
  });

  it("expands truncated large JSON payloads in the inspector on click", () => {
    const root = mount("/");
    const hugeCassette: CassetteV1 = structuredClone(SAMPLE_CASSETTE_MCP_LLM);
    hugeCassette.interactions = [
      {
        ...structuredClone(hugeCassette.interactions[0]!),
        seq: 0,
        request: {
          ...structuredClone(hugeCassette.interactions[0]!.request),
          body: { blob: "z".repeat(HIGHLIGHT_PREVIEW_LIMIT + 200) },
        },
      },
    ];
    pasteAndLoad(root, hugeCassette);
    expect(root.querySelector('[data-action="expand-json"]')).not.toBeNull();
    click(root, '[data-action="expand-json"]');
    expect(root.querySelector('[data-action="expand-json"]')).toBeNull();
  });

  it("shows mismatch on tampered cassette fingerprint and hash unavailable when subtle crypto is missing", async () => {
    const root = mount("/");
    const tampered: CassetteV1 = structuredClone(SAMPLE_CASSETTE_MCP_LLM);
    tampered.interactions[0]!.fingerprint = "0".repeat(64);
    pasteAndLoad(root, tampered);
    await waitFor(
      () => root.querySelector("[data-fp-verify]")?.textContent === "mismatch",
      "fingerprint mismatch"
    );
    expect(q(root, "[data-fp-verify]").classList.contains("is-err")).toBe(true);

    const originalCrypto = globalThis.crypto;
    Object.defineProperty(globalThis, "crypto", {
      value: {},
      configurable: true,
    });
    try {
      const root2 = mount("/?sample=cassette-mcp");
      await waitFor(
        () => root2.querySelector("[data-fp-verify]")?.textContent === "hash unavailable",
        "hash unavailable"
      );
    } finally {
      Object.defineProperty(globalThis, "crypto", {
        value: originalCrypto,
        configurable: true,
      });
    }
  });
});

describe("drag-and-drop overlays, file pickers, compare dropzone, and FileReader errors", () => {
  it("toggles window drag overlay on dragenter/dragover/dragleave and handles drawer dropzone/picker", async () => {
    const root = mount("/");
    const overlay = q(root, "#window-drag-overlay");

    // Non-Files drag should not show overlay
    dispatchDrag(window, "dragenter", [], false);
    expect(overlay.classList.contains("visible")).toBe(false);

    // Files drag enters, drags over, and leaves cleanly
    dispatchDrag(window, "dragenter", [], true);
    expect(overlay.classList.contains("visible")).toBe(true);
    dispatchDrag(window, "dragover", [], true);
    window.dispatchEvent(new Event("dragleave"));
    expect(overlay.classList.contains("visible")).toBe(false);

    // Open loader drawer and test dropzone keyboard trigger, dragover/dragleave, drop, and file picker change
    click(root, '[data-action="toggle-loader"]');
    const dropzone = q(root, "#file-dropzone");
    const filePicker = q<HTMLInputElement>(root, "#file-picker");
    const pickerClickSpy = vi.spyOn(filePicker, "click").mockImplementation(() => undefined);

    dropzone.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true }));
    dropzone.dispatchEvent(new KeyboardEvent("keydown", { key: " ", bubbles: true, cancelable: true }));
    expect(pickerClickSpy).toHaveBeenCalledTimes(2);

    dispatchDrag(dropzone, "dragover", [], true);
    expect(dropzone.classList.contains("dragover")).toBe(true);
    dropzone.dispatchEvent(new Event("dragleave"));
    expect(dropzone.classList.contains("dragover")).toBe(false);

    dispatchDrag(dropzone, "drop", [jsonFile("dropped.evalvcr.json", SAMPLE_CASSETTE_MCP_LLM)], true);
    await waitFor(() => toast(root).includes("Loaded dropped.evalvcr.json"), "drawer drop");

    // Test filePicker change event
    click(root, '[data-action="toggle-loader"]');
    const picker2 = q<HTMLInputElement>(root, "#file-picker");
    Object.defineProperty(picker2, "files", {
      value: [jsonFile("picked.json", SAMPLE_REPORT_PASSING)],
      configurable: true,
    });
    picker2.dispatchEvent(new Event("change"));
    await waitFor(() => toast(root).includes("Loaded picked.json"), "picker change");
  });

  it("handles compare dropzone and file picker on the cassette Drift tab", async () => {
    const root = mount("/?sample=cassette-mcp&tab=diff");
    const compareDrop = q(root, "#compare-dropzone");
    const comparePicker = q<HTMLInputElement>(root, "#compare-file-picker");
    const pickerClickSpy = vi.spyOn(comparePicker, "click").mockImplementation(() => undefined);

    compareDrop.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true }));
    compareDrop.dispatchEvent(new KeyboardEvent("keydown", { key: " ", bubbles: true, cancelable: true }));
    expect(pickerClickSpy).toHaveBeenCalledTimes(2);

    dispatchDrag(compareDrop, "dragover", [], true);
    expect(compareDrop.classList.contains("dragover")).toBe(true);
    compareDrop.dispatchEvent(new Event("dragleave"));
    expect(compareDrop.classList.contains("dragover")).toBe(false);

    dispatchDrag(compareDrop, "drop", [jsonFile("actual-v2.evalvcr.json", SAMPLE_CASSETTE_MCP_LLM)], true);
    await waitFor(
      () => toast(root).includes("Loaded actual-v2.evalvcr.json as actual cassette"),
      "compare drop"
    );
    expect(q<HTMLTextAreaElement>(root, "#actual-cassette-input").value).toContain("mcp-repo-triage-agent");

    Object.defineProperty(comparePicker, "files", {
      value: [jsonFile("actual-v3.evalvcr.json", SAMPLE_CASSETTE_MCP_LLM)],
      configurable: true,
    });
    comparePicker.dispatchEvent(new Event("change"));
    await waitFor(
      () => toast(root).includes("Loaded actual-v3.evalvcr.json as actual cassette"),
      "compare picker"
    );
  });

  it("attaches companion report when report is first of two dropped files and handles left-side parse errors", async () => {
    const root = mount("/");
    dispatchDrag(
      window,
      "drop",
      [
        jsonFile("report-first.json", SAMPLE_REPORT_WITH_FINDINGS),
        jsonFile("cassette-second.evalvcr.json", SAMPLE_CASSETTE_MCP_LLM),
      ],
      true
    );
    await waitFor(
      () => toast(root).includes("Loaded cassette-second.evalvcr.json with companion findings"),
      "report-first companion pair"
    );

    // Left file fails to parse while right file is a valid report
    dispatchDrag(
      window,
      "drop",
      [
        new File(["{bad"], "broken-left.json", { type: "application/json" }),
        jsonFile("right.json", SAMPLE_REPORT_PASSING),
      ],
      true
    );
    await waitFor(() => root.querySelector('[role="alert"]') !== null, "left parse error");
    expect(q(root, '[role="alert"]').textContent).toContain("broken-left.json failed to parse");
  });

  it("surfaces FileReader errors gracefully across single drop, two-file drop, and compare drop", async () => {
    const OrigFileReader = globalThis.FileReader;
    class FailingFileReader {
      result: string | ArrayBuffer | null = null;
      error: DOMException | null = new DOMException("disk unreadable", "NotReadableError");
      onload: (() => void) | null = null;
      onerror: (() => void) | null = null;
      readAsText(): void {
        setTimeout(() => {
          this.onerror?.();
        }, 0);
      }
    }
    vi.stubGlobal("FileReader", FailingFileReader);
    try {
      const root = mount("/?sample=cassette-mcp&tab=diff");
      // 1. Compare dropzone FileReader error
      dispatchDrag(q(root, "#compare-dropzone"), "drop", [jsonFile("fail-compare.json", {})], true);
      await waitFor(() => root.querySelector('[role="alert"]') !== null, "compare reader error");
      expect(q(root, '[role="alert"]').textContent).toContain("Could not read fail-compare.json");

      // 2. Single window drop FileReader error
      dispatchDrag(window, "drop", [jsonFile("fail-single.json", {})], true);
      await waitFor(
        () => (root.querySelector('[role="alert"]')?.textContent ?? "").includes("disk unreadable"),
        "single reader error"
      );

      // 3. Two-file window drop FileReader error
      dispatchDrag(
        window,
        "drop",
        [jsonFile("a.json", {}), jsonFile("b.json", {})],
        true
      );
      await waitFor(
        () => (root.querySelector('[role="alert"]')?.textContent ?? "").includes("Could not read dropped files"),
        "pair reader error"
      );
    } finally {
      vi.stubGlobal("FileReader", OrigFileReader);
    }
  });
});

describe("IME search, modal backdrop, timers, URL hash span restoration, and edge-case UI states", () => {
  it("defers search commit during IME composition and clears search on Escape", () => {
    const root = mount("/?sample=report-findings");
    const input = q<HTMLInputElement>(root, "#span-search-input");
    const initialCount = root.querySelectorAll("[data-entry-id]").length;

    input.dispatchEvent(new Event("compositionstart"));
    input.value = "zz-composing-zz";
    input.dispatchEvent(new Event("input", { bubbles: true }));
    // Should not filter while IME composition is active
    expect(root.querySelectorAll("[data-entry-id]").length).toBe(initialCount);

    input.dispatchEvent(new Event("compositionend"));
    expect(root.querySelectorAll("[data-entry-id]").length).toBe(0);

    // Pressing Escape on search input clears the search query
    const afterInput = q<HTMLInputElement>(root, "#span-search-input");
    afterInput.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true }));
    expect(root.querySelectorAll("[data-entry-id]").length).toBe(initialCount);
  });

  it("toggles shortcuts via button, ignores clicks inside dialog, closes on backdrop click, and toggles dark->light", () => {
    localStorage.setItem("evalvcr-playground-theme", "dark");
    const root = mount("/");
    expect(document.documentElement.getAttribute("data-theme")).toBe("dark");
    click(root, '[data-action="toggle-theme"]');
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");

    click(root, "#shortcuts-trigger-btn");
    expect(root.querySelector('[role="dialog"]')).not.toBeNull();

    // Clicking inside dialog must not close it
    click(root, ".shortcuts-dialog");
    expect(root.querySelector('[role="dialog"]')).not.toBeNull();

    // Clicking backdrop itself closes it and restores opener focus
    click(root, ".shortcuts-backdrop");
    expect(root.querySelector('[role="dialog"]')).toBeNull();
    expect(document.activeElement?.id).toBe("shortcuts-trigger-btn");
  });

  it("clears toast pill and revokes object URLs when timers elapse", () => {
    vi.useFakeTimers();
    const root = mount("/?sample=report-passing&tab=export");
    click(root, '[data-action="download-svg"]');
    expect(toast(root)).toBe("Downloaded evalvcr-badge.svg");

    vi.advanceTimersByTime(1100);
    expect(URL.revokeObjectURL).toHaveBeenCalledWith("blob:evalvcr-ext-test");

    vi.advanceTimersByTime(2000);
    expect(toast(root)).toBe("");
  });

  it("restores an explicit #span= entry on initial mount and on hashchange", () => {
    const firstMount = mount("/?sample=report-findings");
    const rows = Array.from(firstMount.querySelectorAll<HTMLElement>("[data-entry-id]"));
    const lastId = rows[rows.length - 1]!.dataset.entryId!;
    const secondId = rows[1]!.dataset.entryId!;

    const mountedWithSpan = mount(`/?sample=report-findings#span=${encodeURIComponent(lastId)}`);
    expect(q(mountedWithSpan, ".wf-row.selected").dataset.entryId).toBe(lastId);

    history.replaceState(null, "", `/?sample=report-findings&tab=timeline#span=${encodeURIComponent(secondId)}`);
    window.dispatchEvent(new Event("hashchange"));
    expect(q(mountedWithSpan, ".wf-row.selected").dataset.entryId).toBe(secondId);
  });

  it("handles warning-only reports, empty reports, unredacted disabled-scrubbing cassettes, unmatched finding jump, and singular/empty exports", async () => {
    // 1. Report with warning-only findings, no cases with expected, and a finding pointing to a nonexistent span
    const warnReport: ReportV1 = structuredClone(SAMPLE_REPORT_PASSING);
    warnReport.summary.findingsCount = 1;
    warnReport.summary.findingsBySeverity = { error: 0, warning: 1, info: 0 };
    warnReport.findings = [
      {
        ruleId: "evalvcr/orphan-warning",
        severity: "warning",
        message: "Warning with no matching span",
        suite: "Ghost Suite",
        caseName: "Ghost Case",
        remediation: "Investigate ghost suite",
      },
    ];
    warnReport.suites[0]!.cases[0]!.expected = undefined;

    const root = mount("/");
    pasteAndLoad(root, warnReport);
    expect(q(root, 'section.telemetry-ledger .ledger-warn').textContent).toBe("1");

    // Diff tab shows "No expected baseline attached"
    click(root, '[data-tab="diff"]');
    expect(q(root, "#workbench-panel").textContent).toContain("No expected baseline attached");

    // Findings tab: click jump-finding when no span matches -> shows "No matching span" toast
    click(root, '[data-tab="findings"]');
    click(root, '[data-action="jump-finding"]');
    expect(toast(root)).toBe("No matching span");

    // 2. Empty suites report -> "No cases in report." on diff tab
    const emptySuitesReport: ReportV1 = structuredClone(SAMPLE_REPORT_PASSING);
    emptySuitesReport.suites = [];
    pasteAndLoad(root, emptySuitesReport);
    click(root, '[data-tab="diff"]');
    expect(q(root, ".empty-state").textContent).toContain("No cases in report.");

    // 3. Cassette with scrubbing disabled, 0 redactions, empty rules, 1 interaction, and punctuation-only label
    const singleCassette: CassetteV1 = structuredClone(SAMPLE_CASSETTE_MCP_LLM);
    singleCassette.scrubbing = { enabled: false, redactedCount: 0, rulesApplied: [] };
    singleCassette.interactions = [
      {
        ...structuredClone(singleCassette.interactions[0]!),
        scrubbedFields: [],
      },
    ];
    pasteAndLoad(root, singleCassette);

    // Export 1 visible span -> exercises singular "1 span" toast
    click(root, '[data-action="export-csv"]');
    expect(toast(root)).toContain("Exported 1 span to");

    // Filter to 0 visible spans and test keyboard nav + programmatic export guard
    const search = q<HTMLInputElement>(root, "#span-search-input");
    search.value = "zz-empty-zz";
    search.dispatchEvent(new Event("input", { bubbles: true }));
    document.body.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowDown", bubbles: true, cancelable: true }));
    const exportBtn = q<HTMLButtonElement>(root, '[data-action="export-csv"]');
    exportBtn.disabled = false;
    exportBtn.click();
    expect(toast(root)).toBe("No spans to export");

    // Findings tab on unredacted cassette shows SCRUBBING DISABLED & "No fields required redaction"
    click(root, '[data-tab="findings"]');
    expect(q(root, "#workbench-panel").textContent).toContain("SCRUBBING DISABLED");
    expect(q(root, "#workbench-panel").textContent).toContain("No fields required redaction");

    // 4. Streaming + Gemini preset SARIF copy uses companion report
    click(root, '[data-sample-id="streaming-gemini-guard"]');
    click(root, '[data-tab="findings"]');
    click(root, '[data-action="copy-sarif"]');
    await flush();
    expect(toast(root)).toBe("SARIF copied");
    expect(JSON.parse(clipboardWrites.at(-1) ?? "{}").version).toBe("2.1.0");
  });

  it("stays resilient when localStorage throws SecurityError", () => {
    vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
      throw new Error("blocked");
    });
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new Error("blocked");
    });
    const root = mount("/");
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");
    click(root, '[data-action="toggle-theme"]');
    expect(document.documentElement.getAttribute("data-theme")).toBe("dark");
  });
});
