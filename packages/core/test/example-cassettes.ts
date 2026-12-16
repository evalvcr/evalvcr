// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
import { readdirSync } from "node:fs";
import { resolve } from "node:path";

// Count fixtures independently of the CLI and MCP discovery code under test.
export function countExampleCassettes(repoRoot: string): number {
  return readdirSync(resolve(repoRoot, "examples"), { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name.endsWith(".evalvcr.json")).length;
}
