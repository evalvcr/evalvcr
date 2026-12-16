// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// apps/playground/src/main.ts
// language: TypeScript | runtime: Browser SPA (ES2022) | playground entry point

import "./styles.css";
import { mountPlayground } from "./viewer";

const root = document.getElementById("app");
if (!root) {
  throw new Error("Mount target #app not found in index.html");
}

mountPlayground(root);
