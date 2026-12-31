// @vitest-environment happy-dom
// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/test/playground-v2-dom.test.ts
// language: TypeScript | runtime: Vitest + happy-dom | DOM interaction tests for Playground v2 diagnostics

import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { SAMPLE_CASSETTE_MCP_LLM } from "../src/samples";
import { mountPlayground } from "../src/viewer";

const testDir = dirname(fileURLToPath(import.meta.url));
const stylesPath = resolve(testDir, "../src/styles.css");

let clipboardWrites: string[] = [];
let trackedListeners: Array<{
  target: EventTarget;
  type: string;
  listener: EventListenerOrEventListenerObject;
  options?: boolean | AddEventListenerOptions;
}> = [];

function installStubs(): void {
  clipboardWrites = [];
  Object.defineProperty(navigator, "clipboard", {
    value: {
      writeText: vi.fn(async (text: string) => {
        clipboardWrites.push(text);
      }),
    },
    configurable: true,
  });
}

function trackListeners(): void {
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

function removeListeners(): void {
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

function toggleCheckbox(root: HTMLElement, selector: string, checked: boolean): void {
  const cb = q<HTMLInputElement>(root, selector);
  cb.checked = checked;
  cb.dispatchEvent(new Event("change", { bubbles: true }));
}

function setInput(root: HTMLElement, selector: string, value: string): void {
  const input = q<HTMLInputElement | HTMLTextAreaElement>(root, selector);
  input.value = value;
  input.dispatchEvent(new Event("input", { bubbles: true }));
}

function typeCharByChar(root: HTMLElement, selector: string, targetText: string): void {
  let typed = "";
  setInput(root, selector, "");
  expect(q<HTMLInputElement>(root, selector).value).toBe("");
  for (const ch of targetText) {
    typed += ch;
    const el = q<HTMLInputElement>(root, selector);
    el.value = typed;
    if (el.type === "text") {
      el.setSelectionRange(typed.length, typed.length);
    }
    el.dispatchEvent(new Event("input", { bubbles: true }));
    const after = q<HTMLInputElement>(root, selector);
    expect(after.value).toBe(typed);
    if (after.type === "text") {
      expect(after.selectionStart).toBe(typed.length);
    }
  }
}

function pressKey(key: string): void {
  document.body.dispatchEvent(
    new KeyboardEvent("keydown", { key, bubbles: true, cancelable: true })
  );
}

beforeEach(() => {
  localStorage.clear();
  trackListeners();
  installStubs();
});

afterEach(() => {
  removeListeners();
  vi.restoreAllMocks();
  document.body.innerHTML = "";
});

describe("Playground v2 Volatile-Field Normalizer Sandbox & Closest-Candidate Miss Diff", () => {
  it("live-recomputes volatile diffs on Replay Drift Demo and copies TS config", async () => {
    const root = mount("/?sample=drift-pair");
    expect(activeTab(root)).toBe("diff");
    expect(root.querySelector(".normalizer-sandbox")).not.toBeNull();
    expect(root.querySelector('[data-closest-candidate="1"]')).not.toBeNull();
    expect(q(root, "[data-norm-impact]").textContent).toContain("Strict raw mode");

    // Flip UUID normalizer -> resolves body.request_id live
    toggleCheckbox(root, '[data-norm-toggle="uuid"]', true);
    expect(q(root, "[data-norm-impact]").textContent).toContain("1 volatile field(s) normalized");
    expect(root.querySelectorAll(".diff-row-resolved").length).toBeGreaterThanOrEqual(1);

    // Enable all -> resolves request_id, timestamp, created (3 volatile fields)
    click(root, '[data-action="norm-enable-all"]');
    expect(q(root, "[data-norm-impact]").textContent).toContain("3 volatile field(s) normalized");

    // Edit extraKeys input
    setInput(root, "#norm-extra-keys-input", "traceId, nonce");
    expect(q<HTMLInputElement>(root, "#norm-extra-keys-input").value).toBe("traceId, nonce");

    // Copy normalizer TS snippet (must include VCREngine import)
    click(root, '[data-action="copy-normalizer-config"]');
    await new Promise((r) => setTimeout(r, 0));
    expect(clipboardWrites.at(-1)).toContain("import { VCREngine,");
    expect(clipboardWrites.at(-1)).toContain("uuidNormalizer()");
    expect(clipboardWrites.at(-1)).toContain("volatileFieldsPreset(");

    // Reset normalizers -> back to strict raw mode
    click(root, '[data-action="norm-reset"]');
    expect(q(root, "[data-norm-impact]").textContent).toContain("Strict raw mode");
    expect(q<HTMLInputElement>(root, "#norm-extra-keys-input").value).toBe("");
  });

  it("preserves character-by-character typing in normalizer extraKeys and policy text/number inputs", () => {
    const root = mount("/?sample=drift-pair");
    typeCharByChar(root, "#norm-extra-keys-input", "traceId, nonce");
    expect(q<HTMLInputElement>(root, "#norm-extra-keys-input").value).toBe("traceId, nonce");

    // Trailing comma must stay intact while typing
    setInput(root, "#norm-extra-keys-input", "traceId,");
    expect(q<HTMLInputElement>(root, "#norm-extra-keys-input").value).toBe("traceId,");

    // Switch to Policy tab on Forbidden Tools sample
    const policyRoot = mount("/?sample=policy-forbidden-tools&tab=policy");
    typeCharByChar(policyRoot, "#policy-per-tool-input", "read_invoice:2");
    expect(q<HTMLInputElement>(policyRoot, "#policy-per-tool-input").value).toBe("read_invoice:2");

    typeCharByChar(policyRoot, "#policy-forbidden-input", "delete_db, shell_exec");
    expect(q<HTMLInputElement>(policyRoot, "#policy-forbidden-input").value).toBe(
      "delete_db, shell_exec"
    );
    expect(q(policyRoot, '[data-policy-scorer="forbiddenTools"]').textContent).toContain("fail 0%");

    // Clearing minCalls to "" must stay empty instead of snapping back to "0"
    setInput(policyRoot, "#policy-min-calls-input", "");
    expect(q<HTMLInputElement>(policyRoot, "#policy-min-calls-input").value).toBe("");
    setInput(policyRoot, "#policy-min-calls-input", "2");
    expect(q<HTMLInputElement>(policyRoot, "#policy-min-calls-input").value).toBe("2");

    // Preset button re-syncs drafts cleanly
    click(policyRoot, '[data-action="policy-defaults"]');
    expect(q<HTMLInputElement>(policyRoot, "#policy-min-calls-input").value).toBe("1");
    expect(q<HTMLInputElement>(policyRoot, "#policy-per-tool-input").value).toBe("read_invoice:2");
  });

  it("resolves simulated volatile drift on cassettes without volatile fields and syncs exports & badges", async () => {
    for (const sampleId of ["cassette-mcp", "streaming-gemini-guard"]) {
      const root = mount(`/?sample=${sampleId}&tab=diff`);
      click(root, '[data-action="simulate-volatile-probe"]');
      expect(Number(q(root, "#tab-diff .tab-count").textContent)).toBe(1);
      expect(q(root, "[data-norm-impact]").textContent).toContain("3 diff(s)");

      click(root, '[data-action="norm-enable-all"]');
      expect(Number(q(root, "#tab-diff .tab-count").textContent)).toBe(0);
      expect(q(root, "[data-norm-impact]").textContent).toContain("All volatile drift resolved");
      expect(q(root, "#workbench-panel").textContent).toContain("MATCHED (NORMALIZED)");

      // Drift Copy MD reflects normalized match
      click(root, '[data-action="copy-diff-md"]');
      await new Promise((r) => setTimeout(r, 0));
      expect(clipboardWrites.at(-1)).toContain("✅");
      expect(clipboardWrites.at(-1)).toContain("normalized fingerprint match");

      // PR & Badge tab reflects normalized match in Markdown and SVG badge
      click(root, '[data-tab="export"]');
      expect(q<HTMLTextAreaElement>(root, "#pr-markdown-output").value).toContain("✅");
      expect(q(root, "#svg-raw-output").textContent).toContain("normalized match");
    }
  });

  it("handles UTF-8 BOM in Format and Compare Cassette JSON parsing, WAI-ARIA tabs/listbox, and WCAG AA contrast", () => {
    const root = mount("/?sample=cassette-mcp");
    // WAI-ARIA tablist & roving tabindex on tabs and waterfall options
    const tablist = q(root, '[role="tablist"]');
    expect(tablist.hasAttribute("aria-controls")).toBe(false);
    const tabs = Array.from(root.querySelectorAll<HTMLElement>('[role="tab"]'));
    expect(tabs.length).toBe(6);
    for (const tab of tabs) {
      expect(tab.getAttribute("aria-controls")).toBe("workbench-panel");
      expect(tab.getAttribute("tabindex")).toBe(
        tab.getAttribute("aria-selected") === "true" ? "0" : "-1"
      );
    }
    const options = Array.from(root.querySelectorAll<HTMLElement>('[role="option"]'));
    expect(options.length).toBeGreaterThan(1);
    for (const opt of options) {
      expect(opt.getAttribute("tabindex")).toBe(
        opt.getAttribute("aria-selected") === "true" ? "0" : "-1"
      );
    }

    // UTF-8 BOM in loader Format action
    click(root, '[data-action="toggle-loader"]');
    setInput(root, "#json-paste-input", `\uFEFF${JSON.stringify(SAMPLE_CASSETTE_MCP_LLM)}`);
    click(root, '[data-action="format-pasted"]');
    expect(root.querySelector('[role="alert"]')).toBeNull();
    expect(q<HTMLTextAreaElement>(root, "#json-paste-input").value).toContain('"schemaVersion"');

    // UTF-8 BOM in Drift tab Compare Cassette action
    click(root, '[data-tab="diff"]');
    setInput(root, "#actual-cassette-input", `\uFEFF${JSON.stringify(SAMPLE_CASSETTE_MCP_LLM)}`);
    click(root, '[data-action="compare-cassette"]');
    expect(root.querySelector('[role="alert"]')).toBeNull();
    expect(q(root, "#workbench-panel").textContent).toContain("Cassette Drift");

    // WCAG AA contrast tokens verified in styles.css
    const css = readFileSync(stylesPath, "utf8");
    expect(css).toContain("--text-muted: #62626b;");
    expect(css).toContain("--tok-null: #6b6b74;");
    expect(css).toContain("--tok-punc: #6b6b74;");
    expect(css).toContain("--tok-null: #8a8a94;");
    expect(css).toContain("--tok-punc: #8a8a94;");
  });

  it("simulates volatile replay drift on MCP Session Resume and resolves it to MATCHED (NORMALIZED)", () => {
    const root = mount("/?sample=mcp-session-resumption");
    expect(activeTab(root)).toBe("timeline");
    // Select tools/list row (seq 1) and verify MCP tools/list schema view renders
    const rows = Array.from(root.querySelectorAll<HTMLElement>("[data-entry-id]"));
    rows[1]!.click();
    expect(q(root, ".mcp-session-panel").textContent).toContain("tools/list Schema View");
    expect(q(root, ".mcp-session-panel").textContent).toContain("search_docs");

    // Switch to Drift & Diffs and simulate volatile replay drift probe
    click(root, '[data-tab="diff"]');
    click(root, '[data-action="simulate-volatile-probe"]');
    expect(Number(q(root, "#tab-diff .tab-count").textContent)).toBeGreaterThan(0);
    expect(root.querySelector("[data-closest-candidate]")).not.toBeNull();

    // Flip uuidNormalizer -> _meta.traceId drift resolves completely to 0 diffs!
    toggleCheckbox(root, '[data-norm-toggle="uuid"]', true);
    expect(Number(q(root, "#tab-diff .tab-count").textContent)).toBe(0);
    expect(q(root, "[data-norm-impact]").textContent).toContain("All volatile drift resolved");
    expect(q(root, "#workbench-panel").textContent).toContain("MATCHED (NORMALIZED)");
  });
});

describe("Playground v2 New Presets, Schema & Policy Tab", () => {
  it("renders Multi-Agent Handoff panels and passes its default policy suite", () => {
    const root = mount("/?sample=multi-agent-handoff");
    expect(q(root, ".handoff-panel").textContent).toContain("planner");

    // Keyboard shortcut '4' opens Schema & Policy, '5' opens Chaos & Doctor, '6' opens Export & CI
    pressKey("4");
    expect(activeTab(root)).toBe("policy");
    expect(q(root, '[data-schema-report="evalvcr.cassette.v1"]').textContent).toContain(
      "Runtime (#): PASS"
    );
    expect(q(root, '[data-schema-report="evalvcr.cassette.v1"]').textContent).toContain(
      "Typed (#/$defs/CassetteV1): PASS"
    );
    expect(q(root, '[data-policy-scorer="toolCallOrder"]').textContent).toContain("pass 100%");

    pressKey("5");
    expect(activeTab(root)).toBe("chaos");

    pressKey("6");
    expect(activeTab(root)).toBe("export");
  });

  it("interactively scores Forbidden Tools Policy, edits live controls, copies TS, and validates Draft 2020-12 sandbox", async () => {
    const root = mount("/?sample=policy-forbidden-tools&tab=policy");
    expect(activeTab(root)).toBe("policy");

    // Default policy fails forbiddenTools, allowedToolsOnly, toolCallCountBudget
    expect(q(root, '[data-policy-scorer="forbiddenTools"]').textContent).toContain("fail 0%");
    expect(q(root, '[data-policy-scorer="allowedToolsOnly"]').textContent).toContain("fail 0%");
    expect(root.querySelectorAll(".policy-finding-card").length).toBeGreaterThanOrEqual(2);

    // Edit policy controls live -> removing forbidden tools & raising maxCalls resolves violations
    setInput(root, "#policy-forbidden-input", "drop_table");
    expect(q(root, '[data-policy-scorer="forbiddenTools"]').textContent).toContain("pass 100%");

    setInput(root, "#policy-allowed-input", "read_invoice, delete_db, shell_exec");
    expect(q(root, '[data-policy-scorer="allowedToolsOnly"]').textContent).toContain("pass 100%");

    setInput(root, "#policy-max-calls-input", "5");
    setInput(root, "#policy-min-calls-input", "1");
    setInput(root, "#policy-per-tool-input", "read_invoice:3");
    expect(q(root, '[data-policy-scorer="toolCallCountBudget"]').textContent).toContain("pass 100%");

    setInput(root, "#policy-order-input", "read_invoice, delete_db");
    toggleCheckbox(root, '[data-policy-toggle="strictOrder"]', true);
    expect(q(root, '[data-policy-scorer="toolCallOrder"]').textContent).toContain("fail");

    toggleCheckbox(root, '[data-policy-toggle="caseInsensitive"]', true);
    toggleCheckbox(root, '[data-policy-toggle="requireAtLeastOne"]', false);

    // Preset buttons & copy TS
    click(root, '[data-action="policy-readonly"]');
    expect(q(root, '[data-policy-scorer="forbiddenTools"]').textContent).toContain("fail 0%");

    click(root, '[data-action="policy-defaults"]');
    click(root, '[data-action="copy-policy-code"]');
    await new Promise((r) => setTimeout(r, 0));
    expect(clipboardWrites.at(-1)).toContain("@evalvcr/scorers");

    click(root, '[data-action="policy-clear"]');
    expect(q(root, '[data-policy-scorer="forbiddenTools"]').textContent).toContain("inactive");

    // Draft 2020-12 Schema Sandbox: Fill active -> valid, then invalid JSON, then runtime-ok/typed-fail
    click(root, '[data-action="fill-schema-probe-active"]');
    expect(q(root, "#workbench-panel").textContent).toContain("Sandbox JSON Validation Result");

    setInput(root, "#schema-probe-input", "{bad json");
    click(root, '[data-action="validate-schema-probe"]');
    expect(q(root, '[role="alert"]').textContent).toContain("JSON Syntax Error");

    const badTyped = structuredClone(SAMPLE_CASSETTE_MCP_LLM) as unknown as Record<string, unknown>;
    ((badTyped.interactions as Array<Record<string, unknown>>)[1]!.request as Record<string, unknown>).sdk = {
      adapter: "invalid-sdk",
    };
    setInput(root, "#schema-probe-input", JSON.stringify(badTyped));
    click(root, '[data-action="validate-schema-probe"]');
    expect(q(root, "#workbench-panel").textContent).toContain("Runtime (#): PASS");
    expect(q(root, "#workbench-panel").textContent).toContain("Typed (#/$defs/CassetteV1): FAIL");
    expect(q(root, "#workbench-panel").textContent).toContain("/interactions/1/request/sdk/adapter");

    click(root, '[data-action="clear-schema-probe"]');
    expect(q<HTMLTextAreaElement>(root, "#schema-probe-input").value).toBe("");
  });
});
