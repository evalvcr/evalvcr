// apps/playground/vite.config.ts
// language: TypeScript | runtime: Vite 7 static SPA + Vitest
import { defineConfig } from "vite";

export default defineConfig({
  base: "/",
  build: {
    outDir: "dist",
    sourcemap: false,
    target: "es2022",
  },
});
