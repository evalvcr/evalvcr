// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
export function parseJsonHelpFlags(argv, helpText, commandName) {
  let jsonOutput = false;
  for (const arg of argv) {
    if (arg === "--help" || arg === "-h") {
      process.stdout.write(helpText);
      process.exit(0);
    }
    if (arg === "--json") {
      jsonOutput = true;
      continue;
    }
    process.stderr.write(`${commandName}: unknown flag "${arg}"\n`);
    process.exit(2);
  }
  return { jsonOutput };
}
