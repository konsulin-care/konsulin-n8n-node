import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { createTempRepo, runCheck } from '../../test/helpers/temp-repo';
import type { TempRepo } from '../../test/helpers/temp-repo';
import { MAX_LINES, countLines, findLineOffenders, isLinesExempt } from './lines.mts';

const SLOW = 60_000;

/** `count` lines of text, newline-terminated. */
function linesOf(count: number): string {
  return 'x\n'.repeat(count);
}

describe('countLines', () => {
  it('counts newline-terminated lines and a final unterminated line', () => {
    expect(countLines(Buffer.from(''))).toBe(0);
    expect(countLines(Buffer.from('a'))).toBe(1);
    expect(countLines(Buffer.from('a\n'))).toBe(1);
    expect(countLines(Buffer.from('a\nb'))).toBe(2);
    expect(countLines(Buffer.from('a\n\n'))).toBe(2);
    expect(countLines(Buffer.from('a\r\nb\r\n'))).toBe(2);
  });
});

describe('isLinesExempt', () => {
  it('exempts only the root lockfile, the mirrored vectors and root-anchored pi state', () => {
    expect(isLinesExempt('package-lock.json')).toBe(true);
    expect(isLinesExempt('test/vectors/golden/ks-party.json')).toBe(true);
    expect(isLinesExempt('.pi/extensions/test.ts')).toBe(true);
    expect(isLinesExempt('.pi/workflow.json')).toBe(true);
    expect(isLinesExempt('sub/package-lock.json')).toBe(false);
    expect(isLinesExempt('test/vectors-extra/a.json')).toBe(false);
    expect(isLinesExempt('docs/test/vectors/a.json')).toBe(false);
    expect(isLinesExempt('docs/.pi/a.ts')).toBe(false);
    expect(isLinesExempt('.pix/a.ts')).toBe(false);
  });
});

describe('findLineOffenders', () => {
  it('reports text files over the limit with their counts', () => {
    expect(MAX_LINES).toBe(300);
    const offenders = findLineOffenders([
      { path: 'a.ts', content: Buffer.from(linesOf(300)) },
      { path: 'b.ts', content: Buffer.from(linesOf(301)) },
      { path: 'package-lock.json', content: Buffer.from(linesOf(5000)) },
      { path: 'test/vectors/v.json', content: Buffer.from(linesOf(900)) },
      { path: 'icon.png', content: Buffer.concat([Buffer.from([0]), Buffer.from(linesOf(900))]) },
    ]);
    expect(offenders).toEqual([{ path: 'b.ts', lines: 301 }]);
  });
});

describe('lines check program', () => {
  let repo: TempRepo;

  beforeEach(() => {
    repo = createTempRepo('lines-check');
  });
  afterEach(() => {
    repo.remove();
  });

  it(
    'passes a tracked tree within the limit and ignores untracked files',
    () => {
      repo.write('src/ok.ts', linesOf(300));
      repo.write('package-lock.json', linesOf(400));
      repo.write('test/vectors/v.json', linesOf(400));
      repo.commitAll('fixture');
      repo.write('untracked.ts', linesOf(400));

      const result = runCheck(['lines', '--scope', 'all'], repo.root);

      expect(result.status, result.stdout + result.stderr).toBe(0);
      expect(result.stdout).toContain('lines: checked 3 file(s)');
    },
    SLOW,
  );

  it(
    'exempts the generated pi test tool no matter how long it grows',
    () => {
      repo.write('src/ok.ts', linesOf(10));
      repo.write('.pi/extensions/test.ts', linesOf(400));
      repo.commitAll('fixture');

      const result = runCheck(['lines', '--scope', 'all'], repo.root);

      expect(result.status, result.stdout + result.stderr).toBe(0);
      expect(result.stderr).not.toContain('.pi/extensions/test.ts');
    },
    SLOW,
  );

  it(
    'fails a tracked 301-line file and names it with its count',
    () => {
      repo.write('src/ok.ts', linesOf(10));
      repo.write('src/long.ts', linesOf(301));
      repo.commitAll('fixture');

      const result = runCheck(['lines', '--scope', 'all'], repo.root);

      expect(result.status).toBe(1);
      expect(result.stderr).toContain('lines: src/long.ts: 301 lines (max 300)');
      expect(result.stderr).toContain('lines: 1 file(s) over 300 lines');
      expect(result.stderr).not.toContain('src/ok.ts');
    },
    SLOW,
  );

  it(
    'checks the staged content, not the work tree, in staged scope',
    () => {
      repo.write('src/committed-long.ts', linesOf(400));
      repo.commitAll('fixture');
      repo.write('src/new.ts', linesOf(301));
      repo.git('add', 'src/new.ts');
      repo.write('src/new.ts', linesOf(3));

      const result = runCheck(['lines', '--scope', 'staged'], repo.root);

      expect(result.status).toBe(1);
      expect(result.stderr).toContain('lines: src/new.ts: 301 lines (max 300)');
      expect(result.stderr).not.toContain('committed-long');
    },
    SLOW,
  );

  it(
    'passes in staged scope when nothing is staged',
    () => {
      repo.write('src/committed-long.ts', linesOf(400));
      repo.commitAll('fixture');

      const result = runCheck(['lines', '--scope', 'staged'], repo.root);

      expect(result.status, result.stderr).toBe(0);
      expect(result.stdout).toContain('lines: checked 0 file(s)');
    },
    SLOW,
  );

  it(
    'rejects a missing or unknown scope and an unknown check with exit code 2',
    () => {
      expect(runCheck(['lines'], repo.root).status).toBe(2);
      expect(runCheck(['lines', '--scope', 'everything'], repo.root).status).toBe(2);
      const unknown = runCheck(['no-such-check'], repo.root);
      expect(unknown.status).toBe(2);
      expect(unknown.stderr).toContain('usage: run.mts <check>');
    },
    SLOW,
  );
});
