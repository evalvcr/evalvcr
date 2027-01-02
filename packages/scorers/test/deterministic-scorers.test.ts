// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/scorers/test/deterministic-scorers.test.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | comprehensive behavioral tests for deterministic & cached scorers

import { describe, expect, it, vi } from "vitest";
import {
  contains,
  exactMatch,
  jsonPathEquals,
  jsonSchema,
  latencyBudget,
  levenshteinSimilarity,
  llmJudge,
  noDuplicateToolCalls,
  regexMatch,
  tokenCostBudget,
  toolCallAccuracy,
  toolCallCountBudget,
  toolCallOrder,
  type JsonSchemaNode,
  type LlmJudgeCache,
} from "../src/index.js";

describe("exactMatch behavioral matrix", () => {
  it("folds case recursively across nested objects, arrays, and primitives when caseSensitive=false", async () => {
    const scorer = exactMatch({ name: "ciExact", caseSensitive: false });
    expect(scorer.name).toBe("ciExact");

    const nestedMatch = await scorer.score({
      input: "q",
      output: {
        greeting: "HELLO",
        tags: ["Alpha", "BETA", 42, true, null],
        meta: { role: "Admin", active: false },
      },
      expected: {
        meta: { active: false, role: "admin" },
        greeting: "hello",
        tags: ["alpha", "beta", 42, true, null],
      },
    });
    expect(nestedMatch).toEqual({
      name: "ciExact",
      score: 1,
      passed: true,
      metadata: { matched: true, caseSensitive: false, trim: false },
    });

    const keyCaseMismatch = await scorer.score({
      input: "q",
      output: { Greeting: "hello" },
      expected: { greeting: "hello" },
    });
    expect(keyCaseMismatch.score).toBe(0);
    expect(keyCaseMismatch.passed).toBe(false);

    const mixedTypes = await scorer.score({
      input: "q",
      output: "HELLO",
      expected: { text: "hello" },
    });
    expect(mixedTypes.score).toBe(0);
    expect(mixedTypes.passed).toBe(false);
  });

  it("handles null, numbers, booleans, trim, and undefined expected explicitly", async () => {
    const strict = exactMatch();
    expect((await strict.score({ input: "q", output: null, expected: null })).passed).toBe(true);
    expect((await strict.score({ input: "q", output: 42, expected: 42 })).passed).toBe(true);
    expect((await strict.score({ input: "q", output: 42, expected: "42" })).passed).toBe(false);

    const missing = await strict.score({ input: "q", output: "anything" });
    expect(missing).toEqual({
      name: "exactMatch",
      score: 0,
      passed: false,
      metadata: { reason: "expected is undefined" },
    });

    const trimmed = exactMatch({ trim: true });
    expect((await trimmed.score({ input: "q", output: "  ok\n", expected: "ok" })).passed).toBe(true);
    expect((await trimmed.score({ input: "q", output: "  OK ", expected: "ok" })).passed).toBe(false);
  });
});

describe("contains behavioral matrix", () => {
  it("handles non-string outputs (null, undefined, object, number, boolean) and option substrings", async () => {
    const fromOpt = contains({ name: "optContains", substrings: ["ok", "42"] });
    expect(fromOpt.name).toBe("optContains");

    const objRes = await fromOpt.score({ input: "q", output: { status: "ok", count: 42 } });
    expect(objRes.score).toBe(1);
    expect(objRes.passed).toBe(true);
    expect(objRes.metadata).toEqual({ matched: ["ok", "42"], missing: [] });

    const numRes = await contains({ substrings: ["420"] }).score({ input: "q", output: 4200 });
    expect(numRes.score).toBe(1);
    expect(numRes.passed).toBe(true);

    const boolRes = await contains({ substrings: ["true"] }).score({ input: "q", output: true });
    expect(boolRes.passed).toBe(true);

    const nullRes = await fromOpt.score({ input: "q", output: null });
    expect(nullRes.score).toBe(0);
    expect(nullRes.passed).toBe(false);
    expect(nullRes.metadata).toEqual({ matched: [], missing: ["ok", "42"] });

    const undefRes = await fromOpt.score({ input: "q", output: undefined });
    expect(undefRes.score).toBe(0);
    expect(undefRes.passed).toBe(false);
  });

  it("returns reason when no substrings are configured or expected is undefined, and supports all=false", async () => {
    const noExpected = await contains().score({ input: "q", output: "hello" });
    expect(noExpected).toEqual({
      name: "contains",
      score: 0,
      passed: false,
      metadata: { reason: "no expected substrings" },
    });

    const emptyOpt = await contains({ substrings: [] }).score({ input: "q", output: "hello" });
    expect(emptyOpt.passed).toBe(false);
    expect(emptyOpt.metadata).toEqual({ reason: "no expected substrings" });

    const anyMode = contains({ all: false, caseSensitive: false });
    const noneMatched = await anyMode.score({ input: "q", output: "delta", expected: ["alpha", "beta"] });
    expect(noneMatched.score).toBe(0);
    expect(noneMatched.passed).toBe(false);
    expect(noneMatched.metadata).toEqual({ matched: [], missing: ["alpha", "beta"] });

    const oneMatched = await anyMode.score({ input: "q", output: "BETA", expected: ["alpha", "beta"] });
    expect(oneMatched.score).toBe(0.5);
    expect(oneMatched.passed).toBe(true);
  });
});

describe("regexMatch behavioral matrix", () => {
  it("extracts text from content property, objects, primitives, and undefined without flag drift", async () => {
    const bareString = regexMatch("ORD-\\d{4}", { name: "orderRegex" });
    expect(bareString.name).toBe("orderRegex");
    expect(
      (await bareString.score({ input: "q", output: { content: "Shipped ORD-2048" } })).passed
    ).toBe(true);
    expect(
      (await bareString.score({ input: "q", output: { id: "ORD-3099" } })).passed
    ).toBe(true);
    expect((await bareString.score({ input: "q", output: undefined })).passed).toBe(false);
    expect((await bareString.score({ input: "q", output: null })).passed).toBe(false);
    expect((await bareString.score({ input: "q", output: 12345 })).passed).toBe(false);

    const sticky = regexMatch(/item-\d+/gyi);
    const first = await sticky.score({ input: "q", output: "prefix ITEM-99 suffix" });
    const second = await sticky.score({ input: "q", output: "prefix ITEM-99 suffix" });
    expect(first.passed).toBe(true);
    expect(second.passed).toBe(true);
    expect(first.metadata).toMatchObject({
      pattern: "item-\\d+",
      flags: "i",
      invert: false,
      matched: true,
      match: "ITEM-99",
    });
  });

  it("truncates very long matches to 120 chars and throws SyntaxError for invalid regex", async () => {
    const longPattern = regexMatch("a+");
    const res = await longPattern.score({ input: "q", output: "a".repeat(200) });
    expect(res.passed).toBe(true);
    expect((res.metadata?.match as string).length).toBe(120);

    expect(() => regexMatch("[unclosed")).toThrow(SyntaxError);
  });
});

describe("jsonPathEquals behavioral matrix", () => {
  it("supports root paths, bracketed string keys, malformed paths, and missing/non-matching segments", async () => {
    const rootEq = jsonPathEquals("$", { a: 1, b: 2 }, { name: "rootPath" });
    expect(rootEq.name).toBe("rootPath");
    expect((await rootEq.score({ input: "q", output: { b: 2, a: 1 } })).passed).toBe(true);
    expect((await jsonPathEquals("", 42).score({ input: "q", output: "42" })).passed).toBe(true);
    expect((await jsonPathEquals("$.", [1, 2]).score({ input: "q", output: [1, 2] })).passed).toBe(true);

    const quotedKey = jsonPathEquals("$['meta.info'][\"x-role\"]", "admin");
    expect(
      (await quotedKey.score({ input: "q", output: { "meta.info": { "x-role": "admin" } } })).passed
    ).toBe(true);

    const unclosed = await jsonPathEquals("$.items[0", "a").score({ input: "q", output: { items: ["a"] } });
    expect(unclosed).toEqual({
      name: "jsonPathEquals",
      score: 0,
      passed: false,
      metadata: { path: "$.items[0", found: false, reason: "malformed JSON path" },
    });

    const emptyBracket = await jsonPathEquals("$.items[  ]", "a").score({ input: "q", output: { items: ["a"] } });
    expect(emptyBracket.passed).toBe(false);
    expect(emptyBracket.metadata?.reason).toBe("malformed JSON path");

    const outOfBounds = await jsonPathEquals("$.items[5]", "a").score({ input: "q", output: { items: ["a"] } });
    expect(outOfBounds).toEqual({
      name: "jsonPathEquals",
      score: 0,
      passed: false,
      metadata: { path: "$.items[5]", found: false },
    });

    const indexOnObject = await jsonPathEquals("$.items[0]", "a").score({ input: "q", output: { items: { a: 1 } } });
    expect(indexOnObject.passed).toBe(false);
    expect(indexOnObject.metadata?.found).toBe(false);

    const propOnArray = await jsonPathEquals("$.items.length", 1).score({ input: "q", output: { items: ["a"] } });
    expect(propOnArray.passed).toBe(false);
    expect(propOnArray.metadata?.found).toBe(false);

    const propOnNull = await jsonPathEquals("$.user.name", "x").score({ input: "q", output: { user: null } });
    expect(propOnNull.passed).toBe(false);
    expect(propOnNull.metadata?.found).toBe(false);

    const wrongVal = await jsonPathEquals("$.status", "ok").score({ input: "q", output: { status: "err" } });
    expect(wrongVal).toEqual({
      name: "jsonPathEquals",
      score: 0,
      passed: false,
      metadata: { path: "$.status", found: true, actual: "err" },
    });
  });
});

describe("jsonSchema comprehensive keyword & edge-case coverage", () => {
  it("validates combinators (allOf, anyOf, oneOf, not) and reports metadata.schemaType", async () => {
    const allOfScorer = jsonSchema({
      allOf: [
        { type: "object", required: ["id"] },
        { type: "object", properties: { id: { type: "integer", minimum: 1 } } },
      ],
    });
    const allOk = await allOfScorer.score({ input: "q", output: { id: 5 } });
    expect(allOk.passed).toBe(true);
    expect(allOk.metadata?.schemaType).toBe("allOf");
    expect((await allOfScorer.score({ input: "q", output: { id: 0 } })).passed).toBe(false);

    const anyOfScorer = jsonSchema(
      { anyOf: [{ type: "string", minLength: 3 }, { type: "integer" }] },
      { parseJson: false }
    );
    const anyOk = await anyOfScorer.score({ input: "q", output: 7 });
    expect(anyOk.passed).toBe(true);
    expect(anyOk.metadata?.schemaType).toBe("anyOf");
    const anyFail = await anyOfScorer.score({ input: "q", output: "ab" });
    expect(anyFail.passed).toBe(false);
    expect(anyFail.metadata?.errors).toContain("$: anyOf");

    const oneOfScorer = jsonSchema({
      oneOf: [
        { type: "number", minimum: 0, maximum: 10 },
        { type: "number", minimum: 5, maximum: 15 },
      ],
    });
    const oneOk = await oneOfScorer.score({ input: "q", output: 2 });
    expect(oneOk.passed).toBe(true);
    expect(oneOk.metadata?.schemaType).toBe("oneOf");
    // Matches both branches -> oneOf must fail
    const oneBoth = await oneOfScorer.score({ input: "q", output: 7 });
    expect(oneBoth.passed).toBe(false);
    expect(oneBoth.metadata?.errors).toContain("$: oneOf");
    // Matches zero branches -> oneOf must fail
    expect((await oneOfScorer.score({ input: "q", output: 99 })).passed).toBe(false);

    const notScorer = jsonSchema({ not: { type: "string", const: "forbidden" } }, { parseJson: false });
    const notOk = await notScorer.score({ input: "q", output: "allowed" });
    expect(notOk.passed).toBe(true);
    expect(notOk.metadata?.schemaType).toBe("unspecified");
    const notFail = await notScorer.score({ input: "q", output: "forbidden" });
    expect(notFail.passed).toBe(false);
    expect(notFail.metadata?.errors).toContain("$: not");
  });

  it("validates string, number, array, object, const, enum, parseJson=false, and deep equality edge cases", async () => {
    const strScorer = jsonSchema(
      {
        type: "string",
        minLength: 2,
        maxLength: 4,
        pattern: "^[a-z😀]+$",
      },
      { parseJson: false }
    );
    expect((await strScorer.score({ input: "q", output: "a😀" })).passed).toBe(true);
    const tooLong = await strScorer.score({ input: "q", output: "abcde" });
    expect(tooLong.passed).toBe(false);
    expect(tooLong.metadata?.errors).toContain("$: maxLength");
    const badPat = await strScorer.score({ input: "q", output: "AB" });
    expect(badPat.passed).toBe(false);
    expect(badPat.metadata?.errors).toContain("$: pattern");

    const invalidRegexSchema = jsonSchema({ type: "string", pattern: "[invalid" }, { parseJson: false });
    const invalidRegexRes = await invalidRegexSchema.score({ input: "q", output: "abc" });
    expect(invalidRegexRes.passed).toBe(false);
    expect(invalidRegexRes.metadata?.errors).toContain("$: pattern");

    const rawStringScorer = jsonSchema({ type: "string" }, { parseJson: false });
    expect((await rawStringScorer.score({ input: "q", output: '{"a":1}' })).passed).toBe(true);

    const numScorer = jsonSchema({
      minimum: 1,
      maximum: 10,
      exclusiveMinimum: 1,
      exclusiveMaximum: 10,
    });
    expect((await numScorer.score({ input: "q", output: 5 })).passed).toBe(true);
    const eqBounds = await numScorer.score({ input: "q", output: 1 });
    expect(eqBounds.metadata?.errors).toContain("$: exclusiveMinimum");
    const eqMax = await numScorer.score({ input: "q", output: 10 });
    expect(eqMax.metadata?.errors).toContain("$: exclusiveMaximum");
    const overMax = await numScorer.score({ input: "q", output: 12 });
    expect(overMax.metadata?.errors).toContain("$: maximum");
    const nonFinite = await numScorer.score({ input: "q", output: Number.POSITIVE_INFINITY });
    expect(nonFinite.passed).toBe(false);
    expect(nonFinite.metadata?.errors).toContain("$: non-finite number");

    expect((await jsonSchema({ type: "integer" }).score({ input: "q", output: 1.5 })).passed).toBe(false);
    expect((await jsonSchema({ type: "number" }).score({ input: "q", output: Number.NaN })).passed).toBe(false);
    expect((await jsonSchema({ type: ["string", "number"] }).score({ input: "q", output: true })).passed).toBe(false);

    const arrScorer = jsonSchema({
      type: "array",
      minItems: 2,
      maxItems: 3,
      uniqueItems: true,
    });
    expect((await arrScorer.score({ input: "q", output: [[1, 2], [1, 3]] })).passed).toBe(true);
    expect((await arrScorer.score({ input: "q", output: [1] })).metadata?.errors).toContain("$: minItems");
    expect((await arrScorer.score({ input: "q", output: [1, 2, 3, 4] })).metadata?.errors).toContain("$: maxItems");
    expect((await arrScorer.score({ input: "q", output: [[1, 2], [1, 2]] })).metadata?.errors).toContain("$: uniqueItems");
    expect((await arrScorer.score({ input: "q", output: [Number.NaN, Number.NaN] })).metadata?.errors).toContain("$: uniqueItems");

    const cycA: Record<string, unknown> = { k: 1 };
    cycA.self = cycA;
    const cycB: Record<string, unknown> = { k: 1 };
    cycB.self = cycB;
    expect((await jsonSchema({ const: cycA }).score({ input: "q", output: cycB })).passed).toBe(true);
    expect((await jsonSchema({ const: [1, 2] }).score({ input: "q", output: { 0: 1, 1: 2 } })).passed).toBe(false);
    expect((await jsonSchema({ const: "exact" }, { parseJson: false }).score({ input: "q", output: "other" })).metadata?.errors).toContain("$: expected constant");

    const strictObj = jsonSchema({
      type: "object",
      minProperties: 1,
      maxProperties: 2,
      required: ["a"],
      properties: { a: { type: "string" } },
      additionalProperties: false,
    });
    expect((await strictObj.score({ input: "q", output: { a: "ok" } })).passed).toBe(true);
    const emptyObj = await strictObj.score({ input: "q", output: {} });
    expect(emptyObj.metadata?.errors).toEqual(expect.arrayContaining(["$: minProperties", "$.a: required"]));
    const undefReq = await strictObj.score({ input: "q", output: { a: undefined, b: 1, c: 2 } });
    expect(undefReq.metadata?.errors).toEqual(
      expect.arrayContaining(["$: maxProperties", "$.a: required", "$.b: additionalProperties", "$.c: additionalProperties"])
    );

    const noPropsStrict = jsonSchema({ type: "object", additionalProperties: false });
    expect((await noPropsStrict.score({ input: "q", output: { extra: 1 } })).metadata?.errors).toContain(
      "$.extra: additionalProperties"
    );

    const typedAdditional = jsonSchema({
      type: "object",
      properties: { known: { type: "string" } },
      additionalProperties: { type: "integer" },
    });
    expect((await typedAdditional.score({ input: "q", output: { known: "hi", extra: 3 } })).passed).toBe(true);
    const badAdditional = await typedAdditional.score({ input: "q", output: { known: "hi", extra: "bad" } });
    expect(badAdditional.passed).toBe(false);
    expect(badAdditional.metadata?.errors).toContain("$.extra: expected integer");

    const mapOnly = jsonSchema({ type: "object", additionalProperties: { type: "boolean" } });
    expect((await mapOnly.score({ input: "q", output: { flag: true } })).passed).toBe(true);
    expect((await mapOnly.score({ input: "q", output: { flag: "nope" } })).passed).toBe(false);
  });

  it("handles $ref resolution failures and enforces max recursion depth > 64", async () => {
    const missingRef = jsonSchema({ $ref: "#/defs/missing", defs: {} } as JsonSchemaNode & { defs: Record<string, unknown> });
    expect((await missingRef.score({ input: "q", output: 1 })).metadata?.errors).toContain("$: $ref");

    const throughPrim = jsonSchema({ $ref: "#/defs/x/y", defs: { x: 42 } } as JsonSchemaNode & { defs: Record<string, unknown> });
    expect((await throughPrim.score({ input: "q", output: 1 })).metadata?.errors).toContain("$: $ref");

    const nonObjTarget = jsonSchema({ $ref: "#/defs/bad", defs: { bad: "not-a-schema" } } as JsonSchemaNode & { defs: Record<string, unknown> });
    expect((await nonObjTarget.score({ input: "q", output: 1 })).metadata?.errors).toContain("$: $ref");

    const externalRef = jsonSchema({ $ref: "https://example.com/schema.json" });
    expect((await externalRef.score({ input: "q", output: 1 })).metadata?.errors).toContain("$: $ref");

    const chainedRef = jsonSchema(
      {
        $ref: "#/defs/alias",
        defs: { alias: { $ref: "#/defs/leaf" }, leaf: { type: "string" } },
      } as JsonSchemaNode & { defs: Record<string, unknown> },
      { parseJson: false }
    );
    expect((await chainedRef.score({ input: "q", output: "hello" })).passed).toBe(true);

    const recursiveSchema = jsonSchema({
      $ref: "#/defs/node",
      defs: {
        node: {
          type: "object",
          properties: { next: { $ref: "#/defs/node" } },
        },
      },
    } as JsonSchemaNode & { defs: Record<string, unknown> });
    let deep: Record<string, unknown> = {};
    for (let i = 0; i < 70; i += 1) deep = { next: deep };
    const depthRes = await recursiveSchema.score({ input: "q", output: deep });
    expect(depthRes.passed).toBe(false);
    expect((depthRes.metadata?.errors as string[]).some((e) => e.endsWith(": depth"))).toBe(true);
  });
});

describe("toolCallAccuracy, toolCallOrder, noDuplicateToolCalls, toolCallCountBudget edge cases", () => {
  it("toolCallAccuracy handles empty sets, priority sorting, duplicate calls, provider formats, and trace fallbacks", async () => {
    const acc = toolCallAccuracy({ name: "customAcc" });
    expect(acc.name).toBe("customAcc");

    expect(await acc.score({ input: "q", output: [], expected: [] })).toEqual({
      name: "customAcc",
      score: 1,
      passed: true,
      metadata: { matched: 0 },
    });
    expect(await acc.score({ input: "q", output: ["a"], expected: [] })).toEqual({
      name: "customAcc",
      score: 0,
      passed: false,
      metadata: { matched: 0 },
    });
    expect(await acc.score({ input: "q", output: [], expected: ["a"] })).toEqual({
      name: "customAcc",
      score: 0,
      passed: false,
      metadata: { matched: 0 },
    });

    // Specific expected call must match before wildcard expected call of the same tool name
    const sortedMatch = await acc.score({
      input: "q",
      output: [
        { name: "search", args: { q: "specific" } },
        { name: "search", args: { q: "other" } },
      ],
      expected: [
        { name: "search" },
        { name: "search", args: { q: "specific" } },
      ],
    });
    expect(sortedMatch.score).toBe(1);
    expect(sortedMatch.passed).toBe(true);

    // Zero overlap -> F1 = 0
    const zeroOverlap = await acc.score({
      input: "q",
      output: [{ name: "write", args: { path: "a" } }],
      expected: [{ name: "read", args: { path: "a" } }],
    });
    expect(zeroOverlap.score).toBe(0);
    expect(zeroOverlap.passed).toBe(false);

    // OpenAI function arguments: JSON array, plain non-JSON string, malformed JSON string, and empty-name ignored
    const providerFormats = await acc.score({
      input: "q",
      output: {
        tool_calls: [
          { function: { name: "" } },
          { function: { name: "arrTool", arguments: "[1,2]" } },
          { function: { name: "plainTool", arguments: "plain-arg" } },
          { function: { name: "brokenTool", arguments: "{not-json" } },
          { name: "rawArgsTool", arguments: '{"k":"v"}' },
        ],
      },
      expected: [
        { name: "arrTool", args: [1, 2] },
        { name: "plainTool", args: "plain-arg" },
        { name: "brokenTool", args: "{not-json" },
        { name: "rawArgsTool", args: { k: "v" } },
      ],
    });
    expect(providerFormats.score).toBe(1);
    expect(providerFormats.passed).toBe(true);

    // Anthropic content blocks with null, non-tool_use, and empty-name tool_use skipped
    const anthropic = await acc.score({
      input: "q",
      output: {
        content: [
          null,
          { type: "text", text: "Thinking..." },
          { type: "tool_use", name: "", input: {} },
          { type: "tool_use", name: "lookup", input: { id: 7 } },
        ],
      },
      expected: [{ name: "lookup", args: { id: 7 } }],
    });
    expect(anthropic.score).toBe(1);
    expect(anthropic.passed).toBe(true);

    // Trace fallback skipping llm spans, handling missing attributes, and falling back to span.name when attrs.name is ""
    const traceFallback = await acc.score({
      input: "q",
      output: "final answer",
      expected: [{ name: "ping" }, { name: "fallbackTool", args: { x: 1 } }],
      traces: [
        { spanId: "0", name: "gen", kind: "llm", startMs: 0, durationMs: 10, status: "ok" },
        { spanId: "1", name: "ping", kind: "tool", startMs: 10, durationMs: 2, status: "ok" },
        {
          spanId: "2",
          name: "fallbackTool",
          kind: "mcp",
          startMs: 12,
          durationMs: 3,
          status: "ok",
          attributes: { name: "", args: { x: 1 } },
        },
      ],
    });
    expect(traceFallback.score).toBe(1);
    expect(traceFallback.passed).toBe(true);
  });

  it("toolCallOrder handles empty expected/actual, partial subsequence, and strict length mismatches", async () => {
    const order = toolCallOrder({ name: "customOrder" });
    expect(order.name).toBe("customOrder");

    expect((await order.score({ input: "q", output: "plain text", expected: [] })).passed).toBe(true);
    const unexpectedCalls = await order.score({ input: "q", output: ["a"], expected: [] });
    expect(unexpectedCalls.score).toBe(0);
    expect(unexpectedCalls.passed).toBe(false);

    const partial = await order.score({
      input: "q",
      output: ["init", "parse", "extra"],
      expected: ["init", "parse", "save", "notify"],
    });
    expect(partial.score).toBe(0.5);
    expect(partial.passed).toBe(false);
    expect(partial.metadata).toMatchObject({ strict: false, matchedInOrder: 2 });

    const strict = toolCallOrder({ strict: true });
    const strictPartial = await strict.score({
      input: "q",
      output: ["init", "save"],
      expected: ["init", "parse"],
    });
    expect(strictPartial.score).toBe(0.5);
    expect(strictPartial.passed).toBe(false);
  });

  it("noDuplicateToolCalls handles empty calls, undefined args, maxRepeats > 1, and repeatedTools deduplication", async () => {
    const dedupe = noDuplicateToolCalls({ name: "customNoDup" });
    expect(dedupe.name).toBe("customNoDup");

    const empty = await dedupe.score({ input: "q", output: "no tools" });
    expect(empty).toEqual({
      name: "customNoDup",
      score: 1,
      passed: true,
      metadata: { totalCalls: 0, duplicates: 0 },
    });

    const triple = await dedupe.score({
      input: "q",
      output: [{ name: "ping" }, { name: "ping" }, { name: "ping" }],
    });
    expect(triple.passed).toBe(false);
    expect(triple.score).toBeCloseTo(1 / 3, 4);
    expect(triple.metadata).toEqual({
      totalCalls: 3,
      maxRepeats: 1,
      duplicateCalls: 2,
      repeatedTools: ["ping"],
    });

    const allowTwo = noDuplicateToolCalls({ maxRepeats: 2 });
    expect((await allowTwo.score({ input: "q", output: ["ping", "ping"] })).passed).toBe(true);
    const thirdFails = await allowTwo.score({ input: "q", output: ["ping", "ping", "ping"] });
    expect(thirdFails.passed).toBe(false);
    expect(thirdFails.metadata?.duplicateCalls).toBe(1);
  });

  it("toolCallCountBudget handles omitted options, non-finite limits, and zero maxCalls", async () => {
    const simple = toolCallCountBudget(2);
    expect((await simple.score({ input: "q", output: ["a", "b"] })).passed).toBe(true);

    const nanLimit = toolCallCountBudget(Number.NaN, { name: "nanBudget" });
    expect(nanLimit.name).toBe("nanBudget");
    const overZero = await nanLimit.score({ input: "q", output: ["a"] });
    expect(overZero.score).toBe(0);
    expect(overZero.passed).toBe(false);
    expect(overZero.metadata?.maxCalls).toBe(0);

    const zeroOk = await nanLimit.score({ input: "q", output: [] });
    expect(zeroOk.score).toBe(1);
    expect(zeroOk.passed).toBe(true);
  });
});

describe("latencyBudget, tokenCostBudget, levenshteinSimilarity, and llmJudge edge cases", () => {
  it("latencyBudget aggregates trace durations and handles missing/invalid telemetry and non-finite maxMs", async () => {
    const budget = latencyBudget(100, { name: "customLatency" });
    expect(budget.name).toBe("customLatency");

    const fromTraces = await budget.score({
      input: "q",
      output: "ok",
      traces: [
        { spanId: "1", name: "a", kind: "tool", startMs: 0, durationMs: 30, status: "ok" },
        { spanId: "2", name: "b", kind: "llm", startMs: 30, durationMs: 70, status: "ok" },
      ],
    });
    expect(fromTraces).toEqual({
      name: "customLatency",
      score: 1,
      passed: true,
      metadata: { actualMs: 100, maxMs: 100 },
    });

    const badTraceDuration = await budget.score({
      input: "q",
      output: "ok",
      traces: [
        { spanId: "1", name: "a", kind: "tool", startMs: 0, durationMs: -5, status: "ok" },
      ],
    });
    expect(badTraceDuration.passed).toBe(false);
    expect(badTraceDuration.metadata).toEqual({ maxMs: 100, reason: "durationMs unavailable" });

    const missingTelemetry = await budget.score({ input: "q", output: "ok" });
    expect(missingTelemetry.passed).toBe(false);
    expect(missingTelemetry.metadata).toEqual({ maxMs: 100, reason: "durationMs unavailable" });

    const extremeOver = await budget.score({ input: "q", output: "ok", durationMs: 500 });
    expect(extremeOver.score).toBe(0);
    expect(extremeOver.passed).toBe(false);
    expect(extremeOver.metadata?.overByMs).toBe(400);

    const nanMax = latencyBudget(Number.NaN);
    expect((await nanMax.score({ input: "q", output: "ok", durationMs: 1 })).passed).toBe(true);
    expect((await nanMax.score({ input: "q", output: "ok", durationMs: 2 })).passed).toBe(false);
  });

  it("tokenCostBudget handles unconfigured budget, partial token fields, zero cost limit, and invalid values", async () => {
    const unconfigured = await tokenCostBudget({}).score({ input: "q", output: "ok" });
    expect(unconfigured).toEqual({
      name: "tokenCostBudget",
      score: 0,
      passed: false,
      metadata: { reason: "no budget configured" },
    });

    const inputOnly = await tokenCostBudget({ maxTokens: 100 }).score({
      input: "q",
      output: "ok",
      usage: { inputTokens: 80 },
    });
    expect(inputOnly.passed).toBe(true);
    expect(inputOnly.metadata?.totalTokens).toBe(80);

    const outputOnly = await tokenCostBudget({ maxTokens: 100 }).score({
      input: "q",
      output: "ok",
      usage: { outputTokens: 150 },
    });
    expect(outputOnly.passed).toBe(false);
    expect(outputOnly.score).toBe(0.5);

    const missingUsage = await tokenCostBudget({ maxTokens: 100 }).score({ input: "q", output: "ok" });
    expect(missingUsage.passed).toBe(false);
    expect(missingUsage.score).toBe(0);

    const zeroCost = tokenCostBudget({ maxCostUsd: 0 });
    expect((await zeroCost.score({ input: "q", output: "ok", usage: { costUsd: 0 } })).passed).toBe(true);
    expect((await zeroCost.score({ input: "q", output: "ok", usage: { costUsd: 0.01 } })).passed).toBe(false);

    const negCostLimit = tokenCostBudget({ maxCostUsd: -0.5 });
    expect((await negCostLimit.score({ input: "q", output: "ok", usage: { costUsd: 0 } })).passed).toBe(false);
  });

  it("levenshteinSimilarity handles defaults, empty strings, case insensitivity, non-strings, and undefined expected", async () => {
    const def = levenshteinSimilarity();
    expect(def.name).toBe("levenshteinSimilarity");

    const missing = await def.score({ input: "q", output: "abc" });
    expect(missing).toEqual({
      name: "levenshteinSimilarity",
      score: 0,
      passed: false,
      metadata: { reason: "expected is undefined" },
    });

    expect((await def.score({ input: "q", output: "", expected: "" })).score).toBe(1);
    expect((await def.score({ input: "q", output: "", expected: "abc" })).score).toBe(0);
    expect((await def.score({ input: "q", output: "abc", expected: "" })).score).toBe(0);

    const ci = levenshteinSimilarity({ name: "ciLev", caseSensitive: false, threshold: 0.8 });
    expect(ci.name).toBe("ciLev");
    expect((await ci.score({ input: "q", output: "Hello", expected: "hello" })).score).toBe(1);

    const nonString = await ci.score({ input: "q", output: { k: "V" }, expected: { k: "v" } });
    expect(nonString.score).toBe(1);
    expect(nonString.passed).toBe(true);

    const nullOut = await def.score({ input: "q", output: undefined, expected: "" });
    expect(nullOut.score).toBe(0);
    expect(nullOut.passed).toBe(false);
  });

  it("llmJudge supports custom buildPrompt, shared cache, out-of-range fail-closed rejection, and undefined input/output", async () => {
    const sharedCache: LlmJudgeCache = new Map();
    const judgeFn = vi.fn(async () => 0.9);
    const scorer = llmJudge({
      name: "customJudge",
      threshold: 0.8,
      cache: sharedCache,
      buildPrompt: (ctx) => `CUSTOM:${String(ctx.output ?? "none")}`,
      judgeFn,
    });
    expect(scorer.name).toBe("customJudge");

    const res = await scorer.score({ input: undefined, output: undefined });
    expect(res.score).toBe(0.9);
    expect(res.passed).toBe(true);
    expect(res.metadata?.cached).toBe(false);
    expect(judgeFn).toHaveBeenCalledWith("CUSTOM:none", { input: undefined, output: undefined });

    const cached = await scorer.score({ input: undefined, output: undefined });
    expect(cached.metadata?.cached).toBe(true);
    expect(judgeFn).toHaveBeenCalledTimes(1);

    const highCache: LlmJudgeCache = new Map();
    const highJudge = vi.fn(() => 1.5);
    const highScorer = llmJudge({ cache: highCache, judgeFn: highJudge });
    const highRes = await highScorer.score({ input: "q", output: "high" });
    expect(highRes.score).toBe(0);
    expect(highRes.passed).toBe(false);
    expect(highRes.metadata?.error).toBe("invalid-score-range");
    expect(highRes.metadata?.rawScore).toBe(1.5);
    expect(highRes.metadata?.cached).toBe(false);
    expect(highCache.size).toBe(0);

    const lowCache: LlmJudgeCache = new Map();
    const lowJudge = vi.fn(() => -0.4);
    const lowScorer = llmJudge({ cache: lowCache, judgeFn: lowJudge });
    const lowRes = await lowScorer.score({ input: "q", output: "bad" });
    expect(lowRes.score).toBe(0);
    expect(lowRes.passed).toBe(false);
    expect(lowRes.metadata?.error).toBe("invalid-score-range");
    expect(lowRes.metadata?.rawScore).toBe(-0.4);
    expect(lowRes.metadata?.cached).toBe(false);
    expect(lowCache.size).toBe(0);
  });
});
