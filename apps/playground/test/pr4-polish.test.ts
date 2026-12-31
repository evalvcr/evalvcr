// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
import { describe, expect, it } from "vitest";
import { escapeXml } from "../src/badge";
import { SAMPLE_CASSETTE_MCP_LLM, SAMPLE_PRESETS } from "../src/samples";
import { validateCassetteV1 } from "../src/schema";
import { escapeCsvField } from "../src/viewer";

describe("PR 4 Playground polish & security", () => {
  it("neutralizes CWE-1236 CSV formula payloads with leading whitespace/control chars", () => {
    expect(escapeCsvField(" =1+1")).toBe("' =1+1");
    expect(escapeCsvField("\n@SUM(A1:A2)")).toBe("\"'\\n@SUM(A1:A2)\"".replace("\\n", "\n"));
    expect(escapeCsvField("+cmd|' /C calc'!A0")).toBe("'+cmd|' /C calc'!A0");
    expect(escapeCsvField(42)).toBe("42");
  });

  it("strips XML 1.0 control chars and lone UTF-16 surrogates in escapeXml", () => {
    const dirty = "ok\x00\x0b\x1f\uD800bad\uDC00<tag>";
    const clean = escapeXml(dirty);
    expect(clean).toBe("okbad&lt;tag&gt;");
    expect(() => encodeURIComponent(clean)).not.toThrow();
  });

  it("rejects unsafe redactedCount and missing interaction.response in validateCassetteV1", () => {
    const sample = structuredClone(SAMPLE_CASSETTE_MCP_LLM) as unknown as Record<string, unknown>;
    expect(validateCassetteV1(sample).valid).toBe(true);
    (sample.scrubbing as Record<string, unknown>).redactedCount = 1e20;
    expect(validateCassetteV1(sample).valid).toBe(false);
    (sample.scrubbing as Record<string, unknown>).redactedCount = 0;
    ((sample.interactions as Array<Record<string, unknown>>)[0]!).response = "not-obj";
    expect(validateCassetteV1(sample).valid).toBe(false);
  });

  it("keeps sample versions aligned with 0.7.0", () => {
    for (const preset of SAMPLE_PRESETS) {
      const data = preset.payload as { runtime?: { sdkVersion?: string; version?: string } };
      const ver = data.runtime?.sdkVersion ?? data.runtime?.version;
      if (ver !== undefined) {
        expect(ver).toBe("0.7.0");
      }
    }
  });
});
