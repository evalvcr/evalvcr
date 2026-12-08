# @evalvcr/storage-neon

Optional Neon Postgres PR-branch evaluation history storage adapter for `evalvcr` — zero third-party runtime dependencies, compatible with Neon's SQL-over-HTTP endpoint or any injected SQL executor.

Local `evalvcr` runs require **no** database server (they default to `node:sqlite` on Node `22.5+` with automatic JSON fallback on Node 20). Add `@evalvcr/storage-neon` only when you want branch-per-PR run history in Neon Postgres.

## Install

```bash
npm install -D evalvcr @evalvcr/storage-neon
```

## Usage

```ts
import {
  NeonStorageAdapter,
  createHttpSqlExecutor,
  resolveBranchContext,
} from "@evalvcr/storage-neon";

const sql = createHttpSqlExecutor({
  endpoint: process.env.NEON_HTTP_ENDPOINT!,
  connectionString: process.env.DATABASE_URL!,
});

const storage = new NeonStorageAdapter({
  executor: sql,
  branch: resolveBranchContext().branch,
});

await storage.init();
```

## Links

- [CI & Neon Storage Documentation](https://evalvcr.mintlify.site/ci-and-action)
- [Interactive Playground](https://evalvcr.vercel.app)
- [GitHub Repository](https://github.com/evalvcr/evalvcr)
