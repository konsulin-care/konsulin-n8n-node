import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { repoPath } from '../../test/helpers/repo';
import { createTempRepo, run } from '../../test/helpers/temp-repo';
import type { RunResult, TempRepo } from '../../test/helpers/temp-repo';

const SLOW = 60_000;
const ZERO = '0'.repeat(40);

describe('push-range.sh (pre-push stdin to gitleaks revisions)', () => {
  let repo: TempRepo;
  let first: string;
  let second: string;
  let third: string;

  beforeAll(() => {
    repo = createTempRepo('push-range');
    const shas: string[] = [];
    for (const name of ['a', 'b', 'c']) {
      repo.write(`${name}.txt`, `${name}\n`);
      repo.commitAll(name);
      shas.push(repo.git('rev-parse', 'HEAD'));
    }
    [first = '', second = '', third = ''] = shas;
  });
  afterAll(() => {
    repo.remove();
  });

  function range(input: string): RunResult {
    return run('bash', [repoPath('scripts/lib/push-range.sh')], { cwd: repo.root, input });
  }

  function line(localSha: string, remoteSha: string, ref = 'refs/heads/main'): string {
    return `${ref} ${localSha} ${ref} ${remoteSha}\n`;
  }

  it(
    'scans remote..local for an update of a known remote commit',
    () => {
      const result = range(line(third, first));
      expect(result.status, result.stderr).toBe(0);
      expect(result.stdout).toBe(`${first}..${third}\n`);
    },
    SLOW,
  );

  it(
    'scans the full history of a new branch or an unknown remote commit',
    () => {
      expect(range(line(second, ZERO)).stdout).toBe(`${second}\n`);
      const unknown = 'f'.repeat(40);
      expect(range(line(third, unknown)).stdout).toBe(`${third}\n`);
    },
    SLOW,
  );

  it(
    'joins several updates and drops exclusions once any ref needs full history',
    () => {
      const updates = line(third, second) + line(second, first, 'refs/heads/other');
      expect(range(updates).stdout).toBe(`${second}..${third} ${first}..${second}\n`);
      const mixed = line(third, second) + line(second, ZERO, 'refs/heads/new');
      expect(range(mixed).stdout).toBe(`${third} ${second}\n`);
    },
    SLOW,
  );

  it(
    'prints nothing (full history) for no input or deletions only',
    () => {
      for (const input of ['', '\n', line(ZERO, third)]) {
        const result = range(input);
        expect(result.status, result.stderr).toBe(0);
        expect(result.stdout).toBe('');
      }
    },
    SLOW,
  );

  it(
    'rejects a malformed ref line with exit code 2',
    () => {
      for (const input of [
        line('HEAD', first),
        line(third, '--output=x'),
        'refs/heads/main only-two\n',
      ]) {
        const result = range(input);
        expect(result.status, input).toBe(2);
        expect(result.stderr, input).toContain('push-range: malformed pre-push line');
      }
    },
    SLOW,
  );
});
