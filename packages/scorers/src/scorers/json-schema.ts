// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/scorers/src/scorers/json-schema.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | zero-dep JSON Schema scorer

import { createScorer } from "evalvcr/scorer";
import type { Scorer } from "evalvcr/types";
import { validateJsonSchemaNode, type JsonSchemaNode } from "../guard-helpers.js";

export type { JsonSchemaNode };

export interface JsonSchemaOptions { name?: string; parseJson?: boolean; }

export function jsonSchema(schema: JsonSchemaNode, options: JsonSchemaOptions = {}): Scorer {
  const name = options.name ?? "jsonSchema";
  const parseJson = options.parseJson ?? true;
  return createScorer({
    name,
    description: "Validates JSON output structure against a deterministic JSON Schema subset",
    scorer(ctx) {
      let target: unknown = ctx.output;
      if (typeof target === "string" && parseJson) {
        try {
          target = JSON.parse(target);
        } catch (err) {
          return { score: 0, passed: false, metadata: { errors: [`$: invalid JSON (${(err as Error).message})`] } };
        }
      }
      const errors: string[] = [];
      validateJsonSchemaNode(target, schema, "$", errors);
      const passed = errors.length === 0;
      return {
        score: passed ? 1 : 0,
        passed,
        metadata: {
          errors,
          checked: true,
          parseJson,
          errorCount: errors.length,
          schemaType: schema.type ?? (schema.allOf ? "allOf" : schema.anyOf ? "anyOf" : schema.oneOf ? "oneOf" : "unspecified"),
          requiredCount: schema.required?.length ?? 0,
        },
      };
    },
  });
}
