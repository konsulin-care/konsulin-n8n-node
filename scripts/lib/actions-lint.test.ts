import { existsSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { repoPath } from '../../test/helpers/repo';
import { run } from '../../test/helpers/temp-repo';
import type { RunResult } from '../../test/helpers/temp-repo';

const SLOW = 60_000;

const VALID = `on: pull_request
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - run: mise run qc
`;

/** actionlint reports a job without runs-on. */
const MISSING_RUNS_ON = `on: pull_request
jobs:
  build:
    steps:
      - run: mise run qc
`;

/** Absolute path of a command on the test's PATH. */
function which(command: string): string {
  const found = run('bash', ['-c', `command -v ${command}`], { cwd: tmpdir() });
  expect(found.status, `${command} must be on PATH`).toBe(0);
  return found.stdout.trim();
}

describe('actions-lint.sh (qc --actions)', () => {
  let root: string;

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'actions-lint-'));
  });
  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  function put(relativePath: string, content: string): void {
    const file = join(root, relativePath);
    run('mkdir', ['-p', join(file, '..')], { cwd: root });
    writeFileSync(file, content);
  }

  function lint(env: Record<string, string> = {}, bash = 'bash'): RunResult {
    return run(bash, [repoPath('scripts/lib/actions-lint.sh'), root], { cwd: root, env });
  }

  it(
    'passes valid workflows, counting .yml and .yaml files',
    () => {
      put('.github/workflows/a.yml', VALID);
      put('.github/workflows/b.yaml', VALID);
      put('.github/workflows/notes.txt', 'not a workflow\n');
      const result = lint();
      expect(result.status, result.stdout + result.stderr).toBe(0);
      expect(result.stdout).toContain('actions-lint: 2 workflow file(s)');
      expect(result.stdout).toContain('actions-lint: ok');
    },
    SLOW,
  );

  it(
    'fails on an actionlint finding and names the file',
    () => {
      put('.github/workflows/ok.yml', VALID);
      put('.github/workflows/broken.yml', MISSING_RUNS_ON);
      const result = lint();
      expect(result.status).not.toBe(0);
      expect(result.stdout + result.stderr).toContain('broken.yml');
      expect(result.stdout + result.stderr).toContain('runs-on');
      expect(result.stdout).not.toContain('actions-lint: ok');
    },
    SLOW,
  );

  it(
    'fails when there is no workflow file to lint',
    () => {
      put('.github/workflows/README.md', '# none\n');
      const result = lint();
      expect(result.status).not.toBe(0);
      expect(result.stderr).toContain('actions-lint: no workflow files under .github/workflows');
    },
    SLOW,
  );

  it(
    'shell-checks run: scripts with a shellcheck found on PATH',
    () => {
      const bin = join(root, 'bin');
      const marker = join(root, 'shellcheck-called');
      // A stand-in shellcheck that records the call and reports no findings.
      put('bin/shellcheck', `#!/usr/bin/env bash\ntouch '${marker}'\necho '[]'\n`);
      run('chmod', ['+x', join(bin, 'shellcheck')], { cwd: root });
      put('.github/workflows/a.yml', VALID);
      const result = lint({ PATH: `${bin}:${process.env['PATH'] ?? ''}` });
      expect(result.status, result.stdout + result.stderr).toBe(0);
      expect(result.stdout).toContain(`actions-lint: shellcheck: ${join(bin, 'shellcheck')}`);
      expect(existsSync(marker)).toBe(true);
    },
    SLOW,
  );

  it(
    'does not require shellcheck',
    () => {
      // PATH holds actionlint only, so no shellcheck can be found.
      const bin = join(root, 'bin');
      put('bin/.keep', '');
      symlinkSync(which('actionlint'), join(bin, 'actionlint'));
      put('.github/workflows/a.yml', VALID);
      const result = lint({ PATH: bin }, which('bash'));
      expect(result.status, result.stdout + result.stderr).toBe(0);
      expect(result.stdout).toContain(
        'actions-lint: shellcheck not found: run: scripts are not shell-checked',
      );
      expect(result.stdout).toContain('actions-lint: ok');
    },
    SLOW,
  );

  it(
    'fails when actionlint is not on PATH',
    () => {
      const bin = join(root, 'bin');
      put('bin/.keep', '');
      put('.github/workflows/a.yml', VALID);
      const result = lint({ PATH: bin }, which('bash'));
      expect(result.status).not.toBe(0);
      expect(result.stderr).toContain('actions-lint: actionlint not found');
    },
    SLOW,
  );
});
