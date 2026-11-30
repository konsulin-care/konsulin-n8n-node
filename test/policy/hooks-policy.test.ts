import { copyFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { repoFileExists, repoPath } from '../helpers/repo';
import { createTempRepo, run } from '../helpers/temp-repo';
import type { TempRepo } from '../helpers/temp-repo';

interface Job {
  name?: unknown;
  run?: unknown;
  env?: unknown;
  use_stdin?: unknown;
}

/** One `mise run qc -- --<flag>` call; `--` keeps mise from parsing the flag. */
function qcCall(flag: string): string {
  return `mise run qc -- --${flag}`;
}

function jobsOf(hook: unknown): Job[] {
  expect(hook).toBeTypeOf('object');
  const jobs = (hook as { jobs?: unknown }).jobs;
  expect(Array.isArray(jobs)).toBe(true);
  return jobs as Job[];
}

describe('lefthook.yml', () => {
  let repo: TempRepo | undefined;
  let config: Record<string, unknown> = {};

  // lefthook itself parses the committed file, in a scratch repository so a
  // developer's lefthook-local.yml cannot change what is asserted.
  beforeAll(() => {
    expect(repoFileExists('lefthook.yml')).toBe(true);
    repo = createTempRepo('hooks-policy');
    copyFileSync(repoPath('lefthook.yml'), join(repo.root, 'lefthook.yml'));
    const dumped = run('lefthook', ['dump', '--format', 'json'], { cwd: repo.root });
    expect(dumped.status, dumped.stderr).toBe(0);
    config = JSON.parse(dumped.stdout) as Record<string, unknown>;
  });
  afterAll(() => {
    repo?.remove();
  });

  it('is valid for the pinned lefthook and defines only the two hooks', () => {
    const validated = run('lefthook', ['validate'], { cwd: repo?.root ?? '.' });
    expect(validated.status, validated.stdout + validated.stderr).toBe(0);
    expect(Object.keys(config).sort()).toEqual(['min_version', 'pre-commit', 'pre-push']);
    expect(config['min_version']).toBe('2.2.4');
  });

  it('runs format, lint, typecheck, lines and secrets in parallel before each commit', () => {
    const hook = config['pre-commit'] as Record<string, unknown>;
    expect(Object.keys(hook).sort()).toEqual(['jobs', 'parallel']);
    expect(hook['parallel']).toBe(true);
    const flags = ['format', 'lint', 'typecheck', 'lines', 'secrets'];
    expect(jobsOf(hook)).toEqual(flags.map((flag) => ({ name: flag, run: qcCall(flag) })));
  });

  it('runs test, secrets over the pushed range, audit, build and pack in order before a push', () => {
    const hook = config['pre-push'] as Record<string, unknown>;
    expect(Object.keys(hook).sort()).toEqual(['jobs', 'piped']);
    expect(hook['piped']).toBe(true);
    const jobs = jobsOf(hook);
    expect(jobs.map((job) => job.run)).toEqual(
      ['test', 'secrets', 'audit', 'build', 'pack'].map((flag) => qcCall(flag)),
    );
    const secrets = jobs[1];
    expect(secrets).toEqual({
      name: 'secrets',
      run: qcCall('secrets'),
      use_stdin: true,
      env: { QC_PUSH_STDIN: '1' },
    });
    for (const job of jobs.filter((entry) => entry !== secrets)) {
      expect(Object.keys(job).sort()).toEqual(['name', 'run']);
    }
  });
});

describe('lefthook install', () => {
  it('writes the pre-commit and pre-push hooks (what `mise run hooks` runs)', () => {
    const repo = createTempRepo('hooks-install');
    try {
      copyFileSync(repoPath('lefthook.yml'), join(repo.root, 'lefthook.yml'));
      const installed = run('lefthook', ['install'], { cwd: repo.root });
      expect(installed.status, installed.stderr).toBe(0);
      for (const hook of ['pre-commit', 'pre-push']) {
        expect(existsSync(join(repo.root, '.git', 'hooks', hook)), hook).toBe(true);
      }
    } finally {
      repo.remove();
    }
  });
});
