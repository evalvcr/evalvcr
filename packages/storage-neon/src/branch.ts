// Copyright (c) 2026 evalvcr contributors
// SPDX-License-Identifier: MIT
// packages/storage-neon/src/branch.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | PR-branch context resolution for Neon

export interface BranchContextOptions {
  branch?: string;
  gitSha?: string;
}

export interface BranchContext {
  branch: string;
  gitSha?: string;
  isPullRequest: boolean;
  source: "explicit" | "neon" | "ci" | "default";
}

export function normalizeBranchName(raw: string): string {
  return raw
    .trim()
    .replace(/^refs\/heads\//, "")
    .replace(/^refs\/remotes\/origin\//, "");
}

export function resolveBranchContext(
  options: BranchContextOptions = {},
  env: Record<string, string | undefined> = process.env
): BranchContext {
  const explicitBranch = options.branch ? normalizeBranchName(options.branch) : "";
  const explicitSha = options.gitSha?.trim() || undefined;
  const ciSha =
    explicitSha ??
    (env.GITHUB_SHA?.trim() ||
      env.VERCEL_GIT_COMMIT_SHA?.trim() ||
      env.GIT_SHA?.trim() ||
      undefined);

  if (explicitBranch) {
    return {
      branch: explicitBranch,
      ...(ciSha ? { gitSha: ciSha } : {}),
      isPullRequest: Boolean(env.GITHUB_HEAD_REF?.trim()),
      source: "explicit",
    };
  }

  if (env.NEON_BRANCH?.trim()) {
    return {
      branch: normalizeBranchName(env.NEON_BRANCH),
      ...(ciSha ? { gitSha: ciSha } : {}),
      isPullRequest: Boolean(env.GITHUB_HEAD_REF?.trim()),
      source: "neon",
    };
  }

  const prHead = env.GITHUB_HEAD_REF?.trim();
  if (prHead) {
    return {
      branch: normalizeBranchName(prHead),
      ...(ciSha ? { gitSha: ciSha } : {}),
      isPullRequest: true,
      source: "ci",
    };
  }

  const ciBranch =
    env.VERCEL_GIT_COMMIT_REF?.trim() ||
    env.GITHUB_REF_NAME?.trim() ||
    env.GIT_BRANCH?.trim();

  if (ciBranch) {
    return {
      branch: normalizeBranchName(ciBranch),
      ...(ciSha ? { gitSha: ciSha } : {}),
      isPullRequest: false,
      source: "ci",
    };
  }

  return {
    branch: "main",
    ...(ciSha ? { gitSha: ciSha } : {}),
    isPullRequest: false,
    source: "default",
  };
}
