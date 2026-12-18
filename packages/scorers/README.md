# @evalvcr/scorers

24 atomic scorers for `evalvcr` (23 deterministic + cached `llmJudge`) with zero third-party runtime dependencies:

- **Quality, Tooling & Budgets:** `exactMatch`, `contains`, `regexMatch`, `jsonSchema`, `jsonPathEquals`, `toolCallAccuracy`, `toolCallOrder`, `noDuplicateToolCalls`, `toolCallCountBudget`, `allowedToolsOnly`, `forbiddenTools`, `latencyBudget`, `tokenCostBudget`, `levenshteinSimilarity`
- **Security & Integrity Guards (SARIF 2.1.0 ready):** `piiLeakGuard`, `promptInjectionGuard`, `sqlDestructiveGuard`, `secretLeakGuard`, `shellInjectionGuard`, `pathTraversalGuard`, `mcpToolPoisoningGuard`, `ssrfUrlGuard`, `testIntegrityGuard`
- **Cached LLM Judge:** `llmJudge` (SHA-256 content-keyed cache around your judge function)

## Install

```bash
npm install -D evalvcr @evalvcr/scorers
```

## Usage

```ts
import { defineEval } from "evalvcr";
import {
  toolCallAccuracy,
  forbiddenTools,
  secretLeakGuard,
  piiLeakGuard,
  latencyBudget,
} from "@evalvcr/scorers";

defineEval("support-agent", {
  scoreThreshold: 0.85,
  data: [
    {
      name: "refund-lookup",
      input: "Check order ORD-94821",
      expected: { toolCalls: [{ name: "lookup_order" }] },
    },
  ],
  task: async () => ({
    text: "Order ORD-94821 is eligible for a refund.",
    toolCalls: [{ name: "lookup_order" }],
  }),
  scorers: [
    toolCallAccuracy(),
    forbiddenTools(["delete_order", "shell_exec"]),
    secretLeakGuard(),
    piiLeakGuard(),
    latencyBudget({ maxMs: 2500 }),
  ],
});
```

The `forbiddenTools` scorer fails if the agent calls `delete_order` or `shell_exec`.
The Python equivalent is `forbidden_tools(["delete_order", "shell_exec"])` from `evalvcr`.
Names match exactly by default. Set `caseInsensitive: true` in TypeScript or
`case_insensitive=True` in Python to ignore case.

## Links

- [Scorers Documentation](https://evalvcr.mintlify.site/scorers)
- [Interactive Playground](https://evalvcr.vercel.app)
- [GitHub Repository](https://github.com/evalvcr/evalvcr)
