// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/resolve-hook.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | zero-install specifier resolve hook
// At runtime this file ships from dist/ and resolves against its own directory.

import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));

interface ResolveContext {
  conditions?: readonly string[];
  importAttributes?: Record<string, string>;
  parentURL?: string;
}

interface ResolveResult {
  url: string;
  shortCircuit?: boolean;
}

type NextResolve = (specifier: string, context: ResolveContext) => Promise<ResolveResult>;

function firstExisting(candidates: string[]): string | undefined {
  return candidates.find((candidate) => existsSync(candidate));
}

function subpath(specifier: string, prefix: string): string | undefined {
  const rest = specifier.slice(prefix.length);
  if (!rest || rest.split("/").some((part) => part === "" || part === "." || part === "..")) {
    return undefined;
  }
  if (rest.startsWith("/") || rest.includes("\\")) {
    return undefined;
  }
  return rest;
}

function localCandidate(specifier: string): string | undefined {
  if (specifier === "evalvcr") return join(here, "index.js");
  if (specifier === "evalvcr/scorer") return join(here, "scorer-utils.js");
  if (specifier === "evalvcr/storage") return join(here, "storage", "index.js");
  if (specifier === "evalvcr/interceptors") return join(here, "interceptors", "index.js");
  if (specifier.startsWith("evalvcr/")) {
    const rest = subpath(specifier, "evalvcr/");
    if (!rest) return undefined;
    return firstExisting([join(here, `${rest}.js`), join(here, rest, "index.js")]);
  }
  if (specifier === "@evalvcr/scorers") {
    return firstExisting([
      join(here, "..", "..", "@evalvcr", "scorers", "dist", "index.js"),
      join(here, "..", "..", "scorers", "dist", "index.js"),
    ]);
  }
  if (specifier.startsWith("@evalvcr/scorers/")) {
    const rest = subpath(specifier, "@evalvcr/scorers/");
    if (!rest) return undefined;
    const bases = [
      join(here, "..", "..", "@evalvcr", "scorers", "dist"),
      join(here, "..", "..", "scorers", "dist"),
    ];
    return firstExisting(bases.flatMap((base) => [join(base, `${rest}.js`), join(base, rest, "index.js")]));
  }
  return undefined;
}

export async function resolve(
  specifier: string,
  context: ResolveContext,
  nextResolve: NextResolve
): Promise<ResolveResult> {
  try {
    return await nextResolve(specifier, context);
  } catch (err) {
    const code = typeof err === "object" && err !== null && "code" in err ? String(err.code) : "";
    if (code !== "ERR_MODULE_NOT_FOUND") throw err;
    const candidate = localCandidate(specifier);
    if (!candidate || !existsSync(candidate)) throw err;
    return { url: pathToFileURL(candidate).href, shortCircuit: true };
  }
}
