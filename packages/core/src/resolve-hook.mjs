// packages/core/src/resolve-hook.mjs
// language: JavaScript | runtime: Node >= 20 (ESM) | zero-install specifier resolve hook
// At runtime this file ships from dist/ and resolves against its own directory.

import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));

function localCandidate(specifier) {
  if (specifier === "evalvcr") {
    return join(here, "index.js");
  }
  if (specifier.startsWith("evalvcr/")) {
    return join(here, `${specifier.slice("evalvcr/".length)}.js`);
  }
  if (specifier === "@evalvcr/scorers") {
    return join(here, "..", "..", "scorers", "dist", "index.js");
  }
  if (specifier.startsWith("@evalvcr/scorers/")) {
    return join(
      here,
      "..",
      "..",
      "scorers",
      "dist",
      `${specifier.slice("@evalvcr/scorers/".length)}.js`
    );
  }
  return undefined;
}

export async function resolve(specifier, context, nextResolve) {
  try {
    return await nextResolve(specifier, context);
  } catch (err) {
    const code =
      typeof err === "object" && err !== null && "code" in err
        ? String(err.code)
        : "";
    if (code !== "ERR_MODULE_NOT_FOUND") {
      throw err;
    }
    const candidate = localCandidate(specifier);
    if (!candidate || !existsSync(candidate)) {
      throw err;
    }
    return {
      url: pathToFileURL(candidate).href,
      shortCircuit: true,
    };
  }
}
