# @evalvcr/storage-neon

First-party [Neon](https://neon.com) Serverless Postgres PR-branch evaluation run history storage adapter for `evalvcr` — zero third-party runtime dependencies, compatible with Neon's HTTPS SQL endpoint or any injected `SqlExecutor`.

Local `evalvcr` runs require **no** database server (they default to `node:sqlite` on Node `22.5+` with automatic JSON fallback on Node 20, alongside Git-committed JSON cassettes). Add `@evalvcr/storage-neon` when you want self-hosted branch-per-PR run history and score regression tracking in [Neon](https://neon.com) Postgres.

## Install

```bash
npm install -D evalvcr @evalvcr/storage-neon
```

## Usage

```ts
import { NeonStorageAdapter, resolveBranchContext } from "@evalvcr/storage-neon";

// Automatically derives Neon's HTTPS /sql endpoint from DATABASE_URL
// (or pass `executor: createHttpSqlExecutor({ connectionString, endpoint })` / a custom SqlExecutor)
const storage = new NeonStorageAdapter({
  connectionString: process.env.DATABASE_URL!,
  branch: resolveBranchContext().branch,
  scopeToBranch: true,
});

await storage.init();
await storage.saveRun(report);
const recentRuns = await storage.listRuns({ limit: 20 });
```

## Branch Scoping vs. Security Isolation

`scopeToBranch` defaults to `false` and acts as a **convenience query filter** for PR-branch run history, **not** a multi-tenant authorization or data-isolation boundary:

- When `scopeToBranch` is `false` (default), `getRun()` and `listRuns()` query across all branches in `evalvcr_runs` unless `listRuns({ branch })` specifies a branch filter.
- When `scopeToBranch` is `true`, `getRun()` scopes queries to `branchContext.branch` (`WHERE run_id = $1 AND branch = $2`) and `listRuns()` defaults to `branchContext.branch`. Passing `listRuns({ branch: "other" })` still intentionally queries `"other"`, and `saveRun()` persists into the shared `evalvcr_runs` table (using scrubbed `report.runtime.branch` when set, falling back to `branchContext.branch`).
- For strict tenant or environment isolation, use separate Neon branches or databases, dedicated Postgres roles, or Postgres Row-Level Security (RLS) policies on `evalvcr_runs`.

## Links

- [Neon Postgres Self-Hosting Guide](https://evalvcr.mintlify.site/ci-and-action#optional-neon-pr-branch-storage)
- [Neon Serverless Postgres](https://neon.com)
- [Interactive Playground](https://evalvcr.vercel.app)
- [GitHub Repository](https://github.com/evalvcr/evalvcr)
