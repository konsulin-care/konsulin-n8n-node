import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { QC_TIMEOUT, qc, repoGit as git, stagedIndex } from '../test/helpers/qc';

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

const SLOW = QC_TIMEOUT;
/** A qc run that stops at the e2e preflight: a few process spawns, even on a loaded runner. */
const FAST = 15_000;

/** Absolute path of `tool` on the current PATH; fails the test when it is missing. */
function whichOnPath(tool: string): string {
  const result = spawnSync('bash', ['-c', `command -v ${tool}`], { encoding: 'utf8' });
  expect(result.status, `${tool} not found on PATH`).toBe(0);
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
    expect(run.stdout).toContain('QC_PUSH_RANGE=');
    expect(run.stdout).toContain('QC_PUSH_STDIN=1');
    expect(run.stdout).toContain('mise run qc -- [flags]');
    expect(run.stdout).not.toContain('arrives in T02');
    expect(run.stdout).not.toContain('arrives in T03');
    expect(run.stdout).not.toContain('arrives in T12');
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

  describe('--e2e preflight', () => {
    // Hermetic: the run never touches the host's Docker. A stub `docker`
    // first on PATH stands in for a CLI whose daemon is unreachable, and
    // DOCKER_HOST names a socket that cannot exist, so the result is the
    // same with or without a real daemon (or docker CLI) on the machine.
    let dir = '';
    beforeAll(() => {
      dir = mkdtempSync(join(tmpdir(), 'qc-e2e-'));
      mkdirSync(join(dir, 'stub'));
      writeFileSync(
        join(dir, 'stub', 'docker'),
        '#!/bin/sh\necho "Cannot connect to the Docker daemon at $DOCKER_HOST" >&2\nexit 1\n',
        { mode: 0o755 },
      );
      // A PATH with only what qc.sh and e2e/run.sh need before the preflight.
      mkdirSync(join(dir, 'nodocker'));
      for (const tool of ['bash', 'dirname']) {
        symlinkSync(whichOnPath(tool), join(dir, 'nodocker', tool));
      }
    });
    afterAll(() => {
      rmSync(dir, { recursive: true, force: true });
    });

    const env = (path: string): Record<string, string> => ({
      QC_SCOPE: 'all',
      PATH: path,
      DOCKER_HOST: `unix://${join(dir, 'missing', 'docker.sock')}`,
    });

    it(
      'fails fast and clearly when the Docker daemon is unreachable',
      () => {
        const run = qc(
          ['--e2e'],
          env(`${join(dir, 'stub')}${delimiter}${process.env['PATH'] ?? ''}`),
        );
        expect(run.status).not.toBe(0);
        expect(run.stdout).toContain('==> e2e');
        expect(run.stderr).toContain('e2e: the Docker daemon is not reachable');
        expect(run.stderr).not.toContain('not implemented yet');
        expect(run.stderr).toContain('qc: FAILED: e2e');
      },
      FAST,
    );

    it(
      'fails fast and clearly when the docker CLI is not installed',
      () => {
        const run = qc(['--e2e'], env(join(dir, 'nodocker')));
        expect(run.status).not.toBe(0);
        expect(run.stdout).toContain('==> e2e');
        expect(run.stderr).toContain('e2e: docker is not installed');
        expect(run.stderr).toContain('qc: FAILED: e2e');
      },
      FAST,
    );
  });
});

describe('qc.sh checks', () => {
  // Created in a hook, not at collection, so a filtered run leaves nothing behind.
  let scratch = '';
  beforeAll(() => {
    scratch = mkdtempSync(join(tmpdir(), 'qc-test-'));
  });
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
    'passes --actions on the tree, linting every workflow whatever the scope',
    () => {
      const run = qc(['--actions'], { QC_SCOPE: 'staged' });
      expect(run.status, run.stdout + run.stderr).toBe(0);
      expect(run.stdout).toMatch(/==> actions\n(?:.*\n)*actions-lint: \d+ workflow file\(s\)/);
      expect(run.stdout).toContain('qc: passed: actions');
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
      const env = stagedIndex(join(scratch, 'long-file-index'), {
        'test/helpers/repo.ts': 'x\n'.repeat(301),
      });
      const run = qc(['--lines'], env);
      expect(run.status).not.toBe(0);
      expect(run.stderr).toContain('lines: test/helpers/repo.ts: 301 lines (max 300)');
      expect(run.stderr).toContain('qc: FAILED: lines');
    },
    SLOW,
  );

  it(
    'checks only the staged files in staged scope',
    () => {
      // Stage a different blob for one committed path so it shows up as staged;
      // the checks then read that path from the working tree.
      const env = stagedIndex(join(scratch, 'one-file-index'), {
        'test/helpers/repo.ts': 'staged change\n',
      });
      const run = qc(['--format', '--lint'], { ...env, QC_SCOPE: 'staged' });
      expect(run.status, run.stdout + run.stderr).toBe(0);
      expect(run.stdout).toContain('1 staged file(s)');
    },
    SLOW,
  );
});
