# Contributing to `evalvcr`

Thank you for contributing to `evalvcr`! We welcome bug fixes, deterministic
scorers, SDK/MCP interceptors, Python parity improvements, Playground UI
enhancements, and documentation updates.

## Development Setup

```bash
git clone https://github.com/evalvcr/evalvcr.git
cd evalvcr
pnpm install
pnpm run ci
pnpm demo
```

For Python (`>= 3.10`, zero required runtime dependencies):

```bash
PYTHONPATH=python/evalvcr/src python -m unittest discover -s python/evalvcr/tests -t python/evalvcr/tests -v
PYTHONPATH=python/evalvcr/src pytest -p evalvcr.pytest_plugin python/evalvcr/tests examples/python-pytest/test_support_agent.py -v
```

For the GitHub Action helper scripts:

```bash
node --test action/test/action.test.mjs
```

---

## Guide: Contribute a New Atomic Scorer

Scorers in `@evalvcr/scorers` are small, focused, single-file modules with zero
external runtime dependencies.

### Step 1: Create `packages/scorers/src/scorers/<your-scorer>.ts`

Import only from `"evalvcr/scorer"`, `"evalvcr/types"`, and `"evalvcr/scrub"`:

```ts
// packages/scorers/src/scorers/regex-match.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | deterministic regular expression scorer

import { createScorer } from "evalvcr/scorer";
import type { Scorer } from "evalvcr/types";

export interface RegexMatchOptions {
  name?: string;
  flags?: string;
  invert?: boolean;
}

function toText(value: unknown): string {
  if (typeof value === "string") {
    return value;
  }
  if (value && typeof value === "object") {
    const rec = value as Record<string, unknown>;
    if (typeof rec.text === "string") {
      return rec.text;
    }
    if (typeof rec.content === "string") {
      return rec.content;
    }
  }
  return value === undefined ? "" : JSON.stringify(value);
}

export function regexMatch(
  pattern: RegExp | string,
  options: RegexMatchOptions = {}
): Scorer {
  const name = options.name ?? "regexMatch";
  const invert = options.invert === true;
  const rawFlags =
    options.flags ?? (pattern instanceof RegExp ? pattern.flags : "");
  const cleanFlags = rawFlags.replace(/[gy]/g, "");
  const compiled =
    pattern instanceof RegExp
      ? new RegExp(pattern.source, cleanFlags)
      : new RegExp(pattern, cleanFlags);

  return createScorer({
    name,
    description: "Validates output text against a regular expression",
    scorer(ctx) {
      const text = toText(ctx.output);
      const match = compiled.exec(text);
      const matched = match !== null;
      const passed = invert ? !matched : matched;
      return {
        score: passed ? 1 : 0,
        passed,
        metadata: {
          pattern: compiled.source,
          flags: compiled.flags,
          invert,
          matched,
          ...(match ? { match: match[0].slice(0, 120) } : {}),
        },
      };
    },
  });
}
```

If your scorer detects a security or integrity issue, include a `findings`
array (`SecurityFindingV1`) with `ruleId`, `severity` (`"error" | "warning" | "info"`),
`message`, `remediation`, and scrub `evidence` via `scrubText()`.

### Step 2: Export it in `packages/scorers/src/index.ts`

```ts
export { regexMatch, type RegexMatchOptions } from "./scorers/regex-match.js";
```

### Step 3: Add unit tests in `packages/scorers/test/`

Test passing, failing, and edge-case inputs (`null`, empty string, options)
using Vitest.

### Step 4: Verify & Open a PR

```bash
pnpm --filter @evalvcr/scorers test
pnpm run ci
```

Check out [`.github/ISSUE_TEMPLATE/good_first_issue_scorer.yml`](.github/ISSUE_TEMPLATE/good_first_issue_scorer.yml)
or browse open `good first issue` issues for ideas.

---

## Ground Rules

- Keep all `packages/*`, `apps/playground`, and `python/evalvcr` runtime
  dependencies at **zero** third-party packages.
- Preserve strict TypeScript + Python Cassette v1 and Report v1 schema parity.
- Never commit real API keys, tokens, or unscrubbed PII in cassettes or tests.
- Keep `README.md` and `docs/` strictly accurate to implemented behavior.

## Code Review Standards

Every pull request is reviewed against the following checklists before merge:

1. **Schema & Cross-Language Parity:** Changes touching `evalvcr.cassette.v1`, `evalvcr.report.v1`, `evalvcr.diff.v1`, `evalvcr.verify.v1`, JUnit XML, or SARIF 2.1.0 must keep TypeScript (`packages/core`) and Python (`python/evalvcr`) byte-identical (camelCase keys, RFC 8785 JCS sorting, SHA-256 fingerprints) and pass `packages/core/test/interop.test.ts` and `python/evalvcr/tests/test_interop.py`.
2. **Scrubber & Secret-Safety Invariants:** Any new interceptor, reporter, diff formatter, or security guard must pass emitted strings and finding `evidence` through `scrubText()` / `scrubValueDetailed()`. Pattern scanners must run in linear `O(N)` time without catastrophic regex backtracking, and every security finding must include actionable `remediation`.
3. **Automated Style, Build & Reproducibility Checks:** PRs must pass `pnpm build`, `pnpm typecheck`, `pnpm run lint`, `pnpm run verify:reproducible`, `pnpm test`, `node --test action/test/action.test.mjs`, and the Python `unittest` suite without warnings or unguarded TLS bypasses.
4. **Regression Tests for Fixes:** Every bug fix or security fix (`fix(...)`) must include at least one automated regression test that fails before the fix and passes after it, indexed in [`REGRESSION_TESTS.md`](REGRESSION_TESTS.md).
5. **Security-Sensitive Paths:** Modifications to `packages/core/src/scrub.ts`, `python/evalvcr/src/evalvcr/scrub.py`, `verify.ts`/`verify.py`, `server.ts`, security guard scorers, `action/`, `Dockerfile`, or `.github/workflows/*` require explicit review for path traversal, SSRF, injection, least-privilege workflow permissions, and full commit-SHA pinning on third-party GitHub Actions.

See [`ARCHITECTURE.md`](ARCHITECTURE.md) for component boundaries and trust invariants.
## Coding Standards & Automated Enforcement

- **TypeScript (`packages/*`, `apps/playground`):** Strict ESM (`moduleResolution: "NodeNext"`), Node `>= 20`, no implicit `any`. Enforced on every pull request by `pnpm typecheck` (`tsc --noEmit`) and static analysis (CodeQL + SonarCloud).
- **Python (`python/evalvcr`):** Python `>= 3.10` standard library only, PEP 8 formatting, explicit type annotations on public APIs, enforced on every PR by `unittest`, `pytest`, CodeQL, and SonarCloud.
- **GitHub Action scripts (`action/*.mjs`):** Validated on every PR with `node --check` and `node --test action/test/action.test.mjs`.

## Testing Policy

As a mandatory project policy, **all major new functionality MUST include automated unit and/or integration tests**, and **bug fixes SHOULD include regression tests** covering the failure mode. Pull requests cannot merge until CI checks pass.

To measure statement coverage locally:

```bash
pnpm run test:coverage
```

To measure Python statement and branch coverage locally (requires `pytest-cov`):

```bash
PYTHONPATH=python/evalvcr/src pytest --cov=evalvcr --cov-branch --cov-report=term-missing python/evalvcr/tests
```

## Contribution Licensing & Developer Certificate of Origin (DCO)

By submitting a pull request, you agree that your contributions are licensed under the project's [MIT License](LICENSE) (inbound = outbound per GitHub Terms of Service) and that you have the right to submit them. We encourage signing commits with `git commit -s` (`Signed-off-by:`) per the [Developer Certificate of Origin (DCO 1.1)](https://developercertificate.org/).

## Code of Conduct

All contributors agree to follow our [Code of Conduct](CODE_OF_CONDUCT.md).
