import { spawnSync } from 'node:child_process';
import { expect } from 'vitest';

import { REPO_ROOT, repoPath } from './repo';

/** Generous timeout for qc runs (typecheck, gitleaks over history). */
export const QC_TIMEOUT = 120_000;

/** Output of one qc.sh run. */
export interface QcRun {
  status: number | null;
  stdout: string;
  stderr: string;
}

/**
 * Runs scripts/qc.sh in the repository with every scope-related variable
 * (LEFTHOOK*, GIT_INDEX_FILE, QC_*) removed, plus `env` and optional stdin.
 */
export function qc(args: string[], env: Record<string, string> = {}, input?: string): QcRun {
  const base: NodeJS.ProcessEnv = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (/^(LEFTHOOK|QC_)/.test(key) || key === 'GIT_INDEX_FILE') continue;
    base[key] = value;
  }
  const result = spawnSync('bash', [repoPath('scripts/qc.sh'), ...args], {
    cwd: REPO_ROOT,
    env: { ...base, ...env },
    encoding: 'utf8',
    timeout: QC_TIMEOUT,
    input: input ?? '',
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

/** Runs git in the repository with `env` added; fails the test on error. Returns trimmed stdout. */
export function repoGit(args: string[], env: Record<string, string> = {}, input?: string): string {
  const result = spawnSync('git', args, {
    cwd: REPO_ROOT,
    env: { ...process.env, ...env },
    encoding: 'utf8',
    ...(input === undefined ? {} : { input }),
  });
  expect(result.status, result.stderr).toBe(0);
  return result.stdout.trim();
}

/**
 * Builds a temporary index from HEAD with `files` staged on top (blobs are
 * written to the object store but never committed). Returns its env.
 */
export function stagedIndex(
  indexFile: string,
  files: Record<string, string>,
): { GIT_INDEX_FILE: string } {
  const env = { GIT_INDEX_FILE: indexFile };
  repoGit(['read-tree', 'HEAD'], env);
  for (const [path, content] of Object.entries(files)) {
    const blob = repoGit(['hash-object', '-w', '--stdin'], {}, content);
    repoGit(['update-index', '--add', '--cacheinfo', `100644,${blob},${path}`], env);
  }
  return env;
}
