import { randomInt } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { repoPath } from '../../test/helpers/repo';
import { createTempRepo, run } from '../../test/helpers/temp-repo';
import type { RunResult, TempRepo } from '../../test/helpers/temp-repo';

const SLOW = 60_000;
const ALPHANUMERIC = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

/** A random token in GitHub PAT shape, made at runtime so none is ever committed. */
function fakeToken(): string {
  let body = '';
  for (let i = 0; i < 36; i += 1) body += ALPHANUMERIC[randomInt(ALPHANUMERIC.length)] ?? 'x';
  return `ghp_${body}`;
}

describe('secrets-scan.sh (gitleaks wiring)', () => {
  let repo: TempRepo;
  let token: string;

  function scan(...args: string[]): RunResult {
    return run(
      'bash',
      [repoPath('scripts/lib/secrets-scan.sh'), repoPath('.gitleaks.toml'), ...args],
      {
        cwd: repo.root,
      },
    );
  }

  function expectLeak(result: RunResult): void {
    expect(result.status, result.stdout + result.stderr).toBe(1);
    expect(result.stdout + result.stderr).toContain('github-pat');
    expect(result.stdout + result.stderr).not.toContain(token);
  }

  beforeEach(() => {
    repo = createTempRepo('secrets-scan');
    token = fakeToken();
    repo.write('.gitignore', 'dist/\n');
    repo.write('README.md', '# fixture\n');
    repo.commitAll('base');
  });
  afterEach(() => {
    repo.remove();
  });

  it(
    'passes a clean repository in all mode, scanning history and the work tree',
    () => {
      const result = scan('all');
      expect(result.status, result.stdout + result.stderr).toBe(0);
      expect(result.stdout).toContain('gitleaks: full history');
      expect(result.stdout).toContain('gitleaks: working tree');
    },
    SLOW,
  );

  it(
    'finds a token that only survives in history, redacted',
    () => {
      repo.write('src/a.ts', `const t = '${token}';\n`);
      repo.commitAll('add');
      repo.write('src/a.ts', 'export {};\n');
      repo.commitAll('remove');
      expectLeak(scan('all'));
    },
    SLOW,
  );

  it(
    'finds a token in an untracked work-tree file but not in a git-ignored one',
    () => {
      repo.write('dist/a.js', `const t = '${token}';\n`);
      expect(scan('all').status).toBe(0);
      repo.write('notes.txt', `token ${token}\n`);
      expectLeak(scan('all'));
    },
    SLOW,
  );

  it(
    'allowlists only test/vectors and disregards inline allow comments',
    () => {
      repo.write('test/vectors/golden/v.json', `{"t": "${token}"}\n`);
      repo.commitAll('vectors');
      expect(scan('all').status).toBe(0);

      repo.write('src/a.ts', `const t = '${token}'; // gitleaks:allow\n`);
      repo.commitAll('inline allow');
      expectLeak(scan('all'));
    },
    SLOW,
  );

  it(
    'refuses to run while a .gitleaksignore file could suppress findings',
    () => {
      // gitleaks always reads <source>/.gitleaksignore, whatever -i says.
      repo.write('.gitleaksignore', 'src/a.ts:github-pat:1\n');
      for (const mode of ['staged', 'all']) {
        const result = scan(mode);
        expect(result.status, mode).toBe(1);
        expect(result.stderr, mode).toContain('.gitleaksignore is not allowed');
      }
    },
    SLOW,
  );

  it(
    'scans only the staged changes in staged mode',
    () => {
      repo.write('src/old.ts', `const t = '${token}';\n`);
      repo.commitAll('old');
      const clean = scan('staged');
      expect(clean.status, clean.stdout + clean.stderr).toBe(0);
      expect(clean.stdout).toContain('gitleaks: staged changes');

      repo.write('src/new.ts', `const t = '${token}';\n`);
      repo.git('add', 'src/new.ts');
      expectLeak(scan('staged'));
    },
    SLOW,
  );

  it(
    'scans only the given revisions in range mode',
    () => {
      const before = repo.git('rev-parse', 'HEAD');
      repo.write('src/a.ts', `const t = '${token}';\n`);
      repo.commitAll('leak');
      const leak = repo.git('rev-parse', 'HEAD');
      repo.write('src/b.ts', 'export {};\n');
      repo.commitAll('clean');
      const after = repo.git('rev-parse', 'HEAD');

      expectLeak(scan('range', `${before}..${leak}`));
      const clean = scan('range', `${leak}..${after}`);
      expect(clean.status, clean.stdout + clean.stderr).toBe(0);
      expect(clean.stdout).toContain(`gitleaks: commits ${leak}..${after}`);
    },
    SLOW,
  );

  it(
    'refuses revisions that look like options or carry unexpected characters',
    () => {
      for (const revisions of ['--output=/tmp/x', 'HEAD --all', 'HEAD;true', '']) {
        const result = scan('range', revisions);
        expect(result.status, revisions).toBe(2);
        expect(result.stderr, revisions).toContain('secrets-scan: invalid revisions');
      }
    },
    SLOW,
  );

  it(
    'rejects bad usage and a missing config with exit code 2',
    () => {
      expect(scan().status).toBe(2);
      expect(scan('bogus').status).toBe(2);
      expect(scan('staged', 'extra').status).toBe(2);
      const missing = run('bash', [repoPath('scripts/lib/secrets-scan.sh'), 'nope.toml', 'all'], {
        cwd: repo.root,
      });
      expect(missing.status).toBe(2);
      expect(missing.stderr).toContain('config not found');
    },
    SLOW,
  );
});
