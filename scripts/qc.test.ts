import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';

import { REPO_ROOT, repoPath } from '../test/helpers/repo';

const DEFAULT_FLAGS = [
  '--format',
  '--lint',
  '--typecheck',
  '--lines',
  '--secrets',
  '--audit',
  '--test',
  '--build',
  '--pack',
];
const OPT_IN_FLAGS = ['--actions', '--e2e'];

/** Flags that later tasks implement; until then they must fail, never pass silently. */
const NOT_IMPLEMENTED: Record<string, string> = {
  '--secrets': 'T02',
  '--pack': 'T02',
  '--actions': 'T03',
  '--e2e': 'T12',
};

const SLOW = 120_000;

interface QcRun {
  status: number | null;
  stdout: string;
  stderr: string;
}

/** Runs scripts/qc.sh with a clean scope environment plus `env`. */
function qc(args: string[], env: Record<string, string> = {}): QcRun {
  const base: NodeJS.ProcessEnv = { ...process.env };
  delete base['LEFTHOOK'];
  delete base['GIT_INDEX_FILE'];
  delete base['QC_SCOPE'];
  const result = spawnSync('bash', [repoPath('scripts/qc.sh'), ...args], {
    cwd: REPO_ROOT,
    env: { ...base, ...env },
    encoding: 'utf8',
    timeout: SLOW,
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

/** Runs git in the repository with `env` added and returns trimmed stdout. */
function git(args: string[], env: Record<string, string>, input?: string): string {
  const result = spawnSync('git', args, {
    cwd: REPO_ROOT,
    env: { ...process.env, ...env },
    encoding: 'utf8',
    ...(input === undefined ? {} : { input }),
  });
  expect(result.status, result.stderr).toBe(0);
  return result.stdout.trim();
}

describe('qc.sh command line', () => {
  it('lists all eleven flags and the scope variable in --help', () => {
    const run = qc(['--help']);
    expect(run.status).toBe(0);
    for (const flag of [...DEFAULT_FLAGS, ...OPT_IN_FLAGS]) {
      expect(run.stdout).toMatch(new RegExp(`^\\s+${flag}\\s`, 'm'));
    }
    expect(run.stdout).toContain('QC_SCOPE=staged|all');
  });

  it('rejects an unknown flag with usage and exit code 2', () => {
    const run = qc(['--format', '--bogus']);
    expect(run.status).toBe(2);
    expect(run.stderr).toContain('unknown flag: --bogus');
    expect(run.stderr).toContain('--typecheck');
    expect(run.stdout).not.toContain('==> format');
  });

  it('rejects an invalid QC_SCOPE with exit code 2', () => {
    const run = qc(['--typecheck'], { QC_SCOPE: 'everything' });
    expect(run.status).toBe(2);
    expect(run.stderr).toContain('QC_SCOPE');
  });

  it.each(Object.entries(NOT_IMPLEMENTED))('fails %s as not implemented yet (%s)', (flag, task) => {
    const run = qc([flag], { QC_SCOPE: 'all' });
    expect(run.status).not.toBe(0);
    expect(run.stdout).toContain(`==> ${flag.slice(2)}`);
    expect(run.stderr).toContain(`not implemented yet (${task})`);
  });
});

describe('qc.sh checks', () => {
  const scratch = mkdtempSync(join(tmpdir(), 'qc-test-'));
  afterAll(() => {
    rmSync(scratch, { recursive: true, force: true });
  });

  it(
    'passes --typecheck on the tree',
    () => {
      const run = qc(['--typecheck'], { QC_SCOPE: 'all' });
      expect(run.stdout).toContain('==> typecheck');
      expect(run.status, run.stdout + run.stderr).toBe(0);
    },
    SLOW,
  );

  it(
    'auto-detects staged scope from GIT_INDEX_FILE and skips when nothing is staged',
    () => {
      const index = join(scratch, 'empty-index');
      git(['read-tree', 'HEAD'], { GIT_INDEX_FILE: index });
      const run = qc(['--format', '--lint'], { GIT_INDEX_FILE: index });
      expect(run.status, run.stdout + run.stderr).toBe(0);
      expect(run.stdout).toContain('scope: staged');
      expect(run.stdout).toMatch(/==> format\n.*no staged files/);
      expect(run.stdout).toMatch(/==> lint\n.*no staged files/);
    },
    SLOW,
  );

  it(
    'passes --lines on the tree',
    () => {
      const run = qc(['--lines'], { QC_SCOPE: 'all' });
      expect(run.status, run.stdout + run.stderr).toBe(0);
      expect(run.stdout).toMatch(/==> lines\nlines: checked \d+ file\(s\)/);
    },
    SLOW,
  );

  it(
    'fails --lines on a staged blob over 300 lines',
    () => {
      const index = join(scratch, 'long-file-index');
      git(['read-tree', 'HEAD'], { GIT_INDEX_FILE: index });
      const blob = git(['hash-object', '-w', '--stdin'], {}, 'x\n'.repeat(301));
      git(['update-index', '--cacheinfo', `100644,${blob},test/helpers/repo.ts`], {
        GIT_INDEX_FILE: index,
      });
      const run = qc(['--lines'], { GIT_INDEX_FILE: index });
      expect(run.status).not.toBe(0);
      expect(run.stderr).toContain('lines: test/helpers/repo.ts: 301 lines (max 300)');
      expect(run.stderr).toContain('qc: FAILED: lines');
    },
    SLOW,
  );

  it(
    'checks only the staged files in staged scope',
    () => {
      const index = join(scratch, 'one-file-index');
      git(['read-tree', 'HEAD'], { GIT_INDEX_FILE: index });
      // Stage a different blob for one committed path so it shows up as staged;
      // the checks then read that path from the working tree.
      const blob = git(['hash-object', '-w', '--stdin'], {}, 'staged change\n');
      const cacheinfo = `100644,${blob},test/helpers/repo.ts`;
      git(['update-index', '--cacheinfo', cacheinfo], { GIT_INDEX_FILE: index });
      const run = qc(['--format', '--lint'], { GIT_INDEX_FILE: index, QC_SCOPE: 'staged' });
      expect(run.status, run.stdout + run.stderr).toBe(0);
      expect(run.stdout).toContain('1 staged file(s)');
    },
    SLOW,
  );
});
