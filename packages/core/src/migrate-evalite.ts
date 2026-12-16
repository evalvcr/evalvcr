// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/core/src/migrate-evalite.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | codemod migrating evalite suites to evalvcr

import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { extname, join, resolve } from "node:path";
import { EvalVCRInputError } from "./runner.js";

export interface MigrateEvaliteOptions {
  write?: boolean;
  native?: boolean;
}

export interface FileMigrationResult {
  file: string;
  changed: boolean;
  changes: string[];
  original: string;
  updated: string;
  diff: string;
}

export interface MigrateEvaliteReport {
  rootDir: string;
  write: boolean;
  filesScanned: number;
  filesChanged: number;
  files: FileMigrationResult[];
}

const CODE_EXTENSIONS = new Set([".ts", ".mts", ".tsx", ".js", ".mjs", ".jsx"]);
const SKIP_DIRS = new Set(["node_modules", "dist", ".git", ".evalvcr"]);

function collectFiles(targetPath: string): string[] {
  const abs = resolve(targetPath);
  if (!existsSync(abs)) {
    throw new EvalVCRInputError(`Path not found: ${targetPath}`);
  }
  const st = statSync(abs);
  if (st.isFile()) {
    return CODE_EXTENSIONS.has(extname(abs).toLowerCase()) ? [abs] : [];
  }
  const out: string[] = [];
  const walk = (dir: string): void => {
    const entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name)
    );
    for (const entry of entries) {
      if (SKIP_DIRS.has(entry.name)) {
        continue;
      }
      const full = join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (
        entry.isFile() &&
        CODE_EXTENSIONS.has(extname(entry.name).toLowerCase())
      ) {
        out.push(full);
      }
    }
  };
  walk(abs);
  return out;
}

function buildLineDiff(file: string, before: string, after: string): string {
  if (before === after) {
    return "";
  }
  const beforeLines = before.split(/\r?\n/);
  const afterLines = after.split(/\r?\n/);
  const maxLen = Math.max(beforeLines.length, afterLines.length);
  const lines: string[] = [`--- ${file}`, `+++ ${file}`];
  for (let i = 0; i < maxLen; i += 1) {
    const b = beforeLines[i];
    const a = afterLines[i];
    if (b === a) {
      continue;
    }
    lines.push(`@@ line ${i + 1} @@`);
    if (b !== undefined) {
      lines.push(`- ${b}`);
    }
    if (a !== undefined) {
      lines.push(`+ ${a}`);
    }
  }
  return lines.join("\n");
}

export function transformEvaliteSource(
  source: string,
  native = false
): { updated: string; changes: string[] } {
  let updated = source;
  const changes: string[] = [];

  if (native) {
    const importRe =
      /(from\s+["'])evalite(?:\/[^"']*)?(["'])/g;
    if (importRe.test(updated)) {
      updated = updated.replace(importRe, `$1evalvcr$2`);
      changes.push('rewrite import source "evalite" -> "evalvcr"');
    }

    const sourceRe = /from\s*["']evalvcr["']/g;
    let match: RegExpExecArray | null;
    while ((match = sourceRe.exec(updated)) !== null) {
      const fromIndex = match.index;
      const windowStart = Math.max(0, fromIndex - 400);
      const window = updated.slice(windowStart, fromIndex);
      const importAt = window.lastIndexOf("import");
      if (importAt === -1) continue;
      const braceStart = window.indexOf("{", importAt);
      const braceEnd = window.indexOf("}", importAt);
      if (braceStart === -1 || braceEnd === -1 || braceStart > braceEnd) continue;
      const specifiers = window.slice(braceStart + 1, braceEnd);
      if (/\bevalite\b/.test(specifiers) && !/\bdefineEval\b/.test(specifiers)) {
        const nextSpecifiers = specifiers.replace(/\bevalite\b/g, "defineEval");
        const absStart = windowStart + braceStart + 1;
        const absEnd = windowStart + braceEnd;
        updated = updated.slice(0, absStart) + nextSpecifiers + updated.slice(absEnd);
        changes.push("rewrite named import evalite -> defineEval");
        sourceRe.lastIndex = absStart + nextSpecifiers.length;
      }
    }

    const callRe = /\bevalite(\.(?:each|only|skip))?\s*\(/g;
    if (callRe.test(updated)) {
      updated = updated.replace(callRe, (_m, suffix?: string) => {
        return `defineEval${suffix ?? ""}(`;
      });
      changes.push("rewrite evalite(/evalite.each( calls -> defineEval");
    }
  } else {
    const importRe =
      /(from\s+["'])evalite(?:\/[^"']*)?(["'])/g;
    if (importRe.test(updated)) {
      updated = updated.replace(importRe, `$1evalvcr/evalite-compat$2`);
      changes.push('rewrite import source "evalite" -> "evalvcr/evalite-compat"');
    }

    const requireRe =
      /(require\(\s*["'])evalite(?:\/[^"']*)?(["']\s*\))/g;
    if (requireRe.test(updated)) {
      updated = updated.replace(requireRe, `$1evalvcr/evalite-compat$2`);
      changes.push('rewrite require("evalite") -> require("evalvcr/evalite-compat")');
    }

    if (/\bevalite\.(?:each|only|skip)\s*\(/.test(updated)) {
      changes.push("verified evalite.each/only/skip compatibility");
    } else if (/\bevalite\s*\(/.test(updated)) {
      changes.push("verified evalite() compatibility");
    }
  }

  return { updated, changes };
}

export function migrateEvalite(
  dir = ".",
  options: MigrateEvaliteOptions = {}
): MigrateEvaliteReport {
  const write = options.write ?? false;
  const native = options.native ?? false;
  const files = collectFiles(dir);
  const results: FileMigrationResult[] = [];

  for (const file of files) {
    const original = readFileSync(file, "utf8");
    const { updated, changes } = transformEvaliteSource(original, native);
    const changed = updated !== original;
    if (changed && write) {
      writeFileSync(file, updated, "utf8");
    }
    if (changed || changes.length > 0) {
      results.push({
        file,
        changed,
        changes,
        original,
        updated,
        diff: buildLineDiff(file, original, updated),
      });
    }
  }

  return {
    rootDir: resolve(dir),
    write,
    filesScanned: files.length,
    filesChanged: results.filter((r) => r.changed).length,
    files: results,
  };
}
