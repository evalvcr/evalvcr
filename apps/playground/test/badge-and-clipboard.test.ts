// @vitest-environment happy-dom
// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/test/badge-and-clipboard.test.ts
// language: TypeScript | runtime: Vitest + happy-dom | EV-03, EV-23, WEB-F04/F05/F08 badge and clipboard redaction tests

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { buildBadgeSpecFromArtifact, generateSvgBadge } from "../src/badge";
import {
  SAMPLE_CASSETTE_MCP_LLM,
  SAMPLE_REPORT_WITH_FINDINGS,
} from "../src/samples";
import { REDACTED_PII, REDACTED_SECRET } from "../src/scrub";
import type {
  CassetteV1,
  ReportV1,
  TimelineEntry,
  VerifySummaryV1,
} from "../src/types";
import { mountPlayground, serializeTimelineCsv } from "../src/viewer";

// Dynamically assembled synthetic fixtures so secret scanners never flag tests.
const SYNTH_API_KEY = ["sk", "proj", "live1234567890abcdef1234"].join("-");
const SYNTH_EMAIL = "alice.secret@example.com";
const SYNTH_PASSWORD = ["hunter2", "secret"].join("");
const SYNTH_COOKIE_VAL = ["session", "abc123xyz"].join("=");
const SYNTH_COOKIE = `Cookie: ${SYNTH_COOKIE_VAL}`;

const ALL_SYNTH_SECRETS = [
  SYNTH_API_KEY,
  SYNTH_EMAIL,
  SYNTH_PASSWORD,
  SYNTH_COOKIE_VAL,
];

interface CapturedDownload {
  type: string;
  text: string;
  filename: string;
}

let clipboardWrites: string[] = [];
let downloads: CapturedDownload[] = [];
let downloadFilenames: string[] = [];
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
  downloadFilenames = [];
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
    const idx = downloads.length;
    downloads.push({ type: blob.type, text: "", filename: "" });
    pendingBlobReads.push(
      blob.text().then((text) => {
        downloads[idx]!.text = text;
      })
    );
    return "blob:evalvcr-redaction-test";
  }) as typeof URL.createObjectURL;
  URL.revokeObjectURL = vi.fn() as typeof URL.revokeObjectURL;
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
    downloadFilenames.push(this.download);
    if (downloads.length > 0) {
      downloads[downloads.length - 1]!.filename = this.download;
    }
  });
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
    await Promise.resolve();
  }
  await Promise.all(pendingBlobReads.splice(0));
}

function assertNoRawSecrets(text: string, context: string): void {
  for (const secret of ALL_SYNTH_SECRETS) {
    expect(text, `${context} leaked ${secret}`).not.toContain(secret);
  }
}

function makeUnredactedCassette(): CassetteV1 {
  const cassette = structuredClone(SAMPLE_CASSETTE_MCP_LLM);
  cassette.name = `cassette-${SYNTH_EMAIL}-${SYNTH_API_KEY}`;
  cassette.scrubbing = {
    enabled: false,
    redactedCount: 0,
    rulesApplied: [],
  };
  const first = cassette.interactions[0]!;
  first.request.target = `https://api.example.test/v1?api_key=${SYNTH_API_KEY}`;
  first.request.headers = {
    authorization: `Bearer ${SYNTH_API_KEY}`,
    cookie: SYNTH_COOKIE_VAL,
  };
  first.request.body = {
    email: SYNTH_EMAIL,
    password: SYNTH_PASSWORD,
    note: `${SYNTH_COOKIE} token=${SYNTH_API_KEY}`,
  };
  first.response.body = {
    reply: `Contact ${SYNTH_EMAIL} ${SYNTH_COOKIE}`,
    password: SYNTH_PASSWORD,
    apiKey: SYNTH_API_KEY,
  };
  return cassette;
}

function makeUnredactedReport(): ReportV1 {
  const report = structuredClone(SAMPLE_REPORT_WITH_FINDINGS);
  report.runId = `run-${SYNTH_API_KEY}`;
  report.suites[0]!.name = `suite-${SYNTH_EMAIL}`;
  report.suites[0]!.cases[0]!.name = `case-${SYNTH_EMAIL}`;
  report.suites[0]!.cases[0]!.input = {
    prompt: `${SYNTH_EMAIL} ${SYNTH_COOKIE}`,
    password: SYNTH_PASSWORD,
  };
  report.suites[0]!.cases[0]!.expected = {
    text: `expected ${SYNTH_API_KEY}`,
    password: SYNTH_PASSWORD,
  };
  report.suites[0]!.cases[0]!.output = {
    text: `actual ${SYNTH_EMAIL} ${SYNTH_COOKIE}`,
    password: SYNTH_PASSWORD,
    apiKey: SYNTH_API_KEY,
  };
  const firstTrial = report.suites[0]!.cases[0]!.trials[0]!;
  firstTrial.output = {
    text: `trial ${SYNTH_EMAIL} ${SYNTH_COOKIE}`,
    password: SYNTH_PASSWORD,
    apiKey: SYNTH_API_KEY,
  };
  if (firstTrial.traces && firstTrial.traces[0]) {
    firstTrial.traces[0].name = `span-${SYNTH_EMAIL}`;
    firstTrial.traces[0].attributes = {
      ...firstTrial.traces[0].attributes,
      password: SYNTH_PASSWORD,
      apiKey: SYNTH_API_KEY,
      email: SYNTH_EMAIL,
      note: SYNTH_COOKIE,
    };
  }
  report.findings = [
    {
      ruleId: "evalvcr/secret-leak",
      severity: "error",
      file: `evals/${SYNTH_EMAIL}.eval.ts`,
      suite: `suite-${SYNTH_EMAIL}`,
      caseName: `case-${SYNTH_EMAIL}`,
      message: `Leak ${SYNTH_API_KEY} ${SYNTH_EMAIL} ${SYNTH_COOKIE}`,
      evidence: `password=${SYNTH_PASSWORD} ${SYNTH_API_KEY}`,
      remediation: `Rotate ${SYNTH_API_KEY} for ${SYNTH_EMAIL}`,
    },
  ];
  return report;
}

describe("EV-23 (WEB-F08): SVG badge truthfulness and label redaction", () => {
  it("never claims verified on an unverified cassette and honors verified: true opt-in", () => {
    const cleanCassette = structuredClone(SAMPLE_CASSETTE_MCP_LLM);
    cleanCassette.scrubbing.redactedCount = 0;

    const unverifiedSpec = buildBadgeSpecFromArtifact({
      kind: "cassette",
      cassette: cleanCassette,
      label: "Unverified",
    });
    expect(unverifiedSpec.message).toBe("4 interactions · 0 scrubbed");
    expect(unverifiedSpec.message).not.toContain("verified");

    const verifiedSpec = buildBadgeSpecFromArtifact(
      {
        kind: "cassette",
        cassette: cleanCassette,
        label: "Verified",
      },
      "evalvcr",
      { verified: true }
    );
    expect(verifiedSpec.message).toBe("4 interactions · verified");

    const redactedCassette = structuredClone(SAMPLE_CASSETTE_MCP_LLM);
    redactedCassette.scrubbing.redactedCount = 3;
    expect(
      buildBadgeSpecFromArtifact({
        kind: "cassette",
        cassette: redactedCassette,
        label: "Scrubbed",
      }).message
    ).toBe("4 interactions · 3 scrubbed");
    expect(
      buildBadgeSpecFromArtifact(
        {
          kind: "cassette",
          cassette: redactedCassette,
          label: "Scrubbed Verified",
        },
        "evalvcr",
        { verified: true }
      ).message
    ).toBe("4 interactions · 3 scrubbed · verified");
  });

  it("keeps verified N/M for verify.v1 ok: true artifacts", () => {
    const verifySummary: VerifySummaryV1 = {
      schemaVersion: "evalvcr.verify.v1",
      ok: true,
      checked: 3,
      passed: 3,
      failed: 0,
      files: [],
    };
    const spec = buildBadgeSpecFromArtifact({
      kind: "verify",
      verify: verifySummary,
      label: "Verify",
    });
    expect(spec.message).toBe("verified 3/3");
    expect(spec.color).toBe("#047857");
  });

  it("redacts secrets in custom badge labels and SVG output by default and allows opt-out", () => {
    const labelWithSecret = `build-${SYNTH_API_KEY}`;
    const spec = buildBadgeSpecFromArtifact(
      {
        kind: "cassette",
        cassette: SAMPLE_CASSETTE_MCP_LLM,
        label: "Sample",
      },
      labelWithSecret
    );
    expect(spec.label).not.toContain(SYNTH_API_KEY);
    expect(spec.label).toContain(REDACTED_SECRET);

    const svg = generateSvgBadge({
      label: labelWithSecret,
      message: `owner ${SYNTH_EMAIL}`,
      color: "#047857",
      ariaLabel: `${labelWithSecret}: ${SYNTH_EMAIL}`,
    });
    expect(svg).not.toContain(SYNTH_API_KEY);
    expect(svg).not.toContain(SYNTH_EMAIL);
    expect(svg).toContain(REDACTED_SECRET);
    expect(svg).toContain(REDACTED_PII);

    const rawSvg = generateSvgBadge(
      {
        label: labelWithSecret,
        message: `owner ${SYNTH_EMAIL}`,
        color: "#047857",
      },
      { redact: false }
    );
    expect(rawSvg).toContain(SYNTH_API_KEY);
    expect(rawSvg).toContain(SYNTH_EMAIL);
  });
});

describe("WEB-F05: serializeTimelineCsv redaction and CWE-1236 formula neutralization", () => {
  it("redacts secrets and PII while still neutralizing spreadsheet formulas", () => {
    const entries: TimelineEntry[] = [
      {
        id: `=CMD|' /C calc'!A0 ${SYNTH_API_KEY}`,
        kind: "tool",
        label: `+1 ${SYNTH_EMAIL}`,
        sublabel: `@SUM(1+1) ${SYNTH_COOKIE}`,
        depth: 0,
        startMs: 0,
        durationMs: 12,
        status: "ok",
        detail: { password: SYNTH_PASSWORD },
      },
      {
        id: "-2+3",
        kind: "http",
        label: `|cmd ${SYNTH_API_KEY}`,
        sublabel: "safe",
        depth: 0,
        startMs: 12,
        durationMs: 8,
        status: "error",
        detail: {},
      },
    ];

    const csv = serializeTimelineCsv(entries);
    expect(csv).not.toContain(SYNTH_API_KEY);
    expect(csv).not.toContain(SYNTH_EMAIL);
    expect(csv).not.toContain(SYNTH_COOKIE_VAL);
    expect(csv).toContain(REDACTED_SECRET);
    expect(csv).toContain(REDACTED_PII);
    expect(csv).toContain(`'=CMD|' /C calc'!A0 ${REDACTED_SECRET},tool`);
    expect(csv).toContain(`'+1 ${REDACTED_PII}`);
    expect(csv).toContain(`'@SUM(1+1) Cookie: ${REDACTED_SECRET}`);
    expect(csv).toContain("'-2+3,http");
    expect(csv).toContain(`'|cmd ${REDACTED_SECRET}`);

    const rawCsv = serializeTimelineCsv(entries, { redact: false });
    expect(rawCsv).toContain(SYNTH_API_KEY);
    expect(rawCsv).toContain(SYNTH_EMAIL);
    expect(rawCsv).toContain(`'=CMD|' /C calc'!A0 ${SYNTH_API_KEY},tool`);
  });
});

describe("EV-03 & WEB-F04: DOM clipboard, download, and opt-in raw unredacted export", () => {
  beforeEach(() => {
    installBrowserStubs();
    trackGlobalListeners();
  });

  afterEach(() => {
    removeTrackedListeners();
    vi.restoreAllMocks();
    document.body.innerHTML = "";
  });

  it("scrubs every clipboard and download sink by default for unredacted cassettes and reports", async () => {
    const root = mount("/");

    // 1. Load an unredacted cassette and test cassette-backed sinks
    const unredactedCassette = makeUnredactedCassette();
    pasteAndLoad(root, unredactedCassette);

    // Waterfall sinks: copy-span-json, keyboard 'c' copy-selected-span, copy-jcs,
    // copy-timeline-md, export-timeline-md, export-timeline-json, export-csv
    click(root, '[data-action="copy-span-json"]');
    window.dispatchEvent(new KeyboardEvent("keydown", { key: "c", bubbles: true }));
    click(root, '[data-action="copy-jcs"]');
    click(root, '[data-action="copy-timeline-md"]');
    click(root, '[data-action="export-timeline-md"]');
    click(root, '[data-action="export-timeline-json"]');
    click(root, '[data-action="export-csv"]');

    // Diff sinks: copy-diff-md, export-diff-md, export-diff-json
    click(root, '[data-tab="diff"]');
    click(root, '[data-action="copy-diff-md"]');
    click(root, '[data-action="export-diff-md"]');
    click(root, '[data-action="export-diff-json"]');

    // Export tab sinks: #pr-markdown-output, copy-markdown, copy-svg, download-svg,
    // copy-otlp, download-otlp (with includeContent toggled on)
    click(root, '[data-tab="export"]');
    const badgeInput = q<HTMLInputElement>(root, "#badge-label-input");
    badgeInput.value = `ci-${SYNTH_API_KEY}`;
    badgeInput.dispatchEvent(new Event("input", { bubbles: true }));
    const mdPreview = q<HTMLTextAreaElement>(root, "#pr-markdown-output").value;
    assertNoRawSecrets(mdPreview, "cassette #pr-markdown-output");

    click(root, '[data-action="copy-markdown"]');
    click(root, '[data-action="copy-svg"]');
    click(root, '[data-action="download-svg"]');

    const otlpToggle = q<HTMLInputElement>(root, '[data-otlp-toggle="includeContent"]');
    otlpToggle.checked = true;
    otlpToggle.dispatchEvent(new Event("change", { bubbles: true }));
    click(root, '[data-action="copy-otlp"]');
    click(root, '[data-action="download-otlp"]');

    await flush();

    // 2. Load an unredacted report and test report SARIF + Markdown + OTLP + span sinks
    const unredactedReport = makeUnredactedReport();
    pasteAndLoad(root, unredactedReport);

    click(root, '[data-action="copy-span-json"]');
    click(root, '[data-tab="findings"]');
    click(root, '[data-action="copy-sarif"]');
    click(root, '[data-action="download-sarif"]');

    click(root, '[data-tab="export"]');
    const reportMdPreview = q<HTMLTextAreaElement>(root, "#pr-markdown-output").value;
    assertNoRawSecrets(reportMdPreview, "report #pr-markdown-output");
    click(root, '[data-action="copy-markdown"]');
    click(root, '[data-action="copy-otlp"]');
    click(root, '[data-action="download-otlp"]');

    await flush();

    expect(clipboardWrites.length).toBeGreaterThanOrEqual(11);
    expect(downloads.length).toBeGreaterThanOrEqual(9);

    clipboardWrites.forEach((text, i) => {
      assertNoRawSecrets(text, `clipboardWrites[${i}]`);
    });
    downloads.forEach((dl, i) => {
      assertNoRawSecrets(dl.text, `downloads[${i}] (${dl.type})`);
    });

    // Ensure redaction markers actually appeared in scrubbed exports
    expect(clipboardWrites.some((t) => t.includes(REDACTED_SECRET))).toBe(true);
    expect(clipboardWrites.some((t) => t.includes(REDACTED_PII))).toBe(true);
    expect(downloads.some((d) => d.text.includes(REDACTED_SECRET))).toBe(true);
  });

  it("supports explicit rawUnredacted opt-in, appends (unredacted) toast, and resets on sample/artifact switch", async () => {
    const root = mount("/");
    const unredactedCassette = makeUnredactedCassette();
    pasteAndLoad(root, unredactedCassette);

    click(root, '[data-tab="export"]');
    const toggle = q<HTMLInputElement>(root, '[data-export-toggle="rawUnredacted"]');
    expect(toggle.checked).toBe(false);

    // Enable raw unredacted opt-in
    toggle.checked = true;
    toggle.dispatchEvent(new Event("change", { bubbles: true }));

    // Markdown preview and copy-markdown emit raw values + (unredacted) toast
    expect(q<HTMLTextAreaElement>(root, "#pr-markdown-output").value).toContain(SYNTH_API_KEY);
    click(root, '[data-action="copy-markdown"]');
    await flush();
    expect(clipboardWrites.at(-1)).toContain(SYNTH_API_KEY);
    expect(toast(root)).toContain("(unredacted)");

    // Waterfall copy-span-json and export-timeline-json emit raw values + (unredacted) toast
    click(root, '[data-tab="timeline"]');
    click(root, '[data-action="copy-span-json"]');
    await flush();
    expect(clipboardWrites.at(-1)).toContain(SYNTH_PASSWORD);
    expect(clipboardWrites.at(-1)).toContain(SYNTH_API_KEY);
    expect(toast(root)).toContain("(unredacted)");

    click(root, '[data-action="export-timeline-json"]');
    await flush();
    expect(downloads.at(-1)?.text).toContain(SYNTH_PASSWORD);
    expect(downloads.at(-1)?.text).toContain(SYNTH_API_KEY);
    expect(toast(root)).toContain("(unredacted)");

    // Switching to another sample resets exportRawUnredacted to false
    click(root, '[data-sample-id="report-passing"]');
    click(root, '[data-tab="export"]');
    expect(q<HTMLInputElement>(root, '[data-export-toggle="rawUnredacted"]').checked).toBe(false);

    // Enable again and verify loading a new JSON artifact also resets it to false
    const toggle2 = q<HTMLInputElement>(root, '[data-export-toggle="rawUnredacted"]');
    toggle2.checked = true;
    toggle2.dispatchEvent(new Event("change", { bubbles: true }));
    pasteAndLoad(root, unredactedCassette);
    click(root, '[data-tab="export"]');
    expect(q<HTMLInputElement>(root, '[data-export-toggle="rawUnredacted"]').checked).toBe(false);

    // Enable again and verify compare-cassette resets exportRawUnredacted to false
    const toggle3 = q<HTMLInputElement>(root, '[data-export-toggle="rawUnredacted"]');
    toggle3.checked = true;
    toggle3.dispatchEvent(new Event("change", { bubbles: true }));
    click(root, '[data-tab="diff"]');
    const actualBox = q<HTMLTextAreaElement>(root, "#actual-cassette-input");
    actualBox.value = JSON.stringify(unredactedCassette);
    actualBox.dispatchEvent(new Event("input", { bubbles: true }));
    click(root, '[data-action="compare-cassette"]');
    click(root, '[data-tab="export"]');
    expect(q<HTMLInputElement>(root, '[data-export-toggle="rawUnredacted"]').checked).toBe(false);

    // Load a report, enable rawUnredacted, and verify compare-report resets it to false
    const unredactedReport = makeUnredactedReport();
    pasteAndLoad(root, unredactedReport);
    click(root, '[data-tab="export"]');
    const toggle4 = q<HTMLInputElement>(root, '[data-export-toggle="rawUnredacted"]');
    toggle4.checked = true;
    toggle4.dispatchEvent(new Event("change", { bubbles: true }));
    click(root, '[data-tab="diff"]');
    const compareReportBox = q<HTMLTextAreaElement>(root, "#compare-report-input");
    compareReportBox.value = JSON.stringify(unredactedReport);
    compareReportBox.dispatchEvent(new Event("input", { bubbles: true }));
    click(root, '[data-action="compare-report"]');
    click(root, '[data-tab="export"]');
    expect(q<HTMLInputElement>(root, '[data-export-toggle="rawUnredacted"]').checked).toBe(false);
  });

  it("redacts secrets in artifact.label before building download filenames and toasts", async () => {
    const root = mount("/");
    const unredactedCassette = makeUnredactedCassette();
    pasteAndLoad(root, unredactedCassette);

    // Trigger swap-drift via compare-cassette so state.artifact.label takes cassette.name (containing email + API key)
    click(root, '[data-tab="diff"]');
    const actualBox = q<HTMLTextAreaElement>(root, "#actual-cassette-input");
    actualBox.value = JSON.stringify(unredactedCassette);
    actualBox.dispatchEvent(new Event("input", { bubbles: true }));
    click(root, '[data-action="compare-cassette"]');
    click(root, '[data-action="swap-drift"]');

    // Diff download filename & toast must not contain raw email or API key
    click(root, '[data-action="export-diff-json"]');
    await flush();
    const diffFilename = downloadFilenames.at(-1) ?? "";
    const diffToast = toast(root);
    expect(diffFilename).not.toContain("alice");
    expect(diffFilename).not.toContain("live1234567890abcdef1234");
    expect(diffFilename).toContain("redacted");
    expect(diffToast).not.toContain("alice");
    expect(diffToast).not.toContain("live1234567890abcdef1234");

    // Timeline download filename & toast must not contain raw email or API key
    click(root, '[data-tab="timeline"]');
    click(root, '[data-action="export-timeline-json"]');
    await flush();
    const timelineFilename = downloadFilenames.at(-1) ?? "";
    const timelineToast = toast(root);
    expect(timelineFilename).not.toContain("alice");
    expect(timelineFilename).not.toContain("live1234567890abcdef1234");
    expect(timelineFilename).toContain("redacted");
    expect(timelineToast).not.toContain("alice");
    expect(timelineToast).not.toContain("live1234567890abcdef1234");
  });

  it("keeps copy-jcs valid JSON when body contains informational Cookie text and query target, while redacting secrets", async () => {
    const root = mount("/");
    const cassette = structuredClone(SAMPLE_CASSETTE_MCP_LLM);
    cassette.scrubbing = { enabled: false, redactedCount: 0, rulesApplied: [] };
    const first = cassette.interactions[0]!;
    first.request.target = "https://example.test/?q=safe";
    first.request.headers = {
      authorization: `Bearer ${SYNTH_API_KEY}`,
    };
    first.request.body = {
      note: "Cookie: informational",
      password: SYNTH_PASSWORD,
      contact: SYNTH_EMAIL,
    };

    pasteAndLoad(root, cassette);
    click(root, '[data-action="copy-jcs"]');
    await flush();

    const jcsText = clipboardWrites.at(-1) ?? "";
    expect(() => JSON.parse(jcsText)).not.toThrow();
    const parsed = JSON.parse(jcsText) as {
      target: string;
      body: { note: string; password: string; contact: string };
    };
    expect(parsed.target).toBe("https://example.test/?q=safe");
    expect(parsed.body.note).toBe("Cookie: informational");
    expect(parsed.body.password).toBe(REDACTED_SECRET);
    expect(parsed.body.contact).toBe(REDACTED_PII);
    assertNoRawSecrets(jcsText, "copy-jcs valid JSON");
  });
});
