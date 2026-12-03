import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import type { QcRun } from '../test/helpers/qc';
import { QC_TIMEOUT, qc, repoGit, stagedIndex } from '../test/helpers/qc';
import { REPO_ROOT } from '../test/helpers/repo';

const SLOW = QC_TIMEOUT;

// Run qc under the Node pinned in .mise.toml, exactly like `mise run qc`.
const PINNED_PATH = `${dirname(
  execFileSync('mise', ['which', 'node'], { cwd: REPO_ROOT, encoding: 'utf8' }).trim(),
)}:${process.env['PATH'] ?? ''}`;

/** Runs qc with the pinned toolchain first on PATH. */
function runQc(args: string[], env: Record<string, string> = {}, input?: string): QcRun {
  return qc(args, { PATH: PINNED_PATH, ...env }, input);
}

describe('qc.sh --secrets', () => {
  // Created in a hook, not at collection, so a filtered run leaves nothing behind.
  let scratch = '';
  beforeAll(() => {
    scratch = mkdtempSync(join(tmpdir(), 'qc-guards-'));
  });
  afterAll(() => {
    rmSync(scratch, { recursive: true, force: true });
  });

  it(
    'scans full history, the work tree and every tracked file in all scope',
    () => {
      const run = runQc(['--secrets'], { QC_SCOPE: 'all' });
      expect(run.status, run.stdout + run.stderr).toBe(0);
      expect(run.stdout).toContain('gitleaks: full history');
      expect(run.stdout).toContain('gitleaks: working tree');
      expect(run.stdout).toMatch(/forbidden-content: checked \d+ file\(s\)/);
    },
    SLOW,
  );

  it(
    'checks only the staged changes in staged scope and fails a staged env file',
    () => {
      const env = stagedIndex(join(scratch, 'env-index'), { '.env': 'PLACEHOLDER=1\n' });
      const run = runQc(['--secrets'], env);
      expect(run.status).not.toBe(0);
      expect(run.stdout).toContain('scope: staged');
      expect(run.stdout).toContain('gitleaks: staged changes');
      expect(run.stderr).toContain('forbidden-content: .env: forbidden-file');
      expect(run.stderr).toContain('qc: FAILED: secrets');
    },
    SLOW,
  );

  it(
    'scans only QC_PUSH_RANGE when it is set, and checks every tracked file',
    () => {
      const run = runQc(['--secrets'], { QC_PUSH_RANGE: 'HEAD~1..HEAD' });
      expect(run.status, run.stdout + run.stderr).toBe(0);
      expect(run.stdout).toContain('gitleaks: commits HEAD~1..HEAD');
      expect(run.stdout).not.toContain('gitleaks: full history');
      expect(run.stdout).toMatch(/forbidden-content: checked \d+ file\(s\)/);
    },
    SLOW,
  );

  it(
    'refuses a QC_PUSH_RANGE that carries options',
    () => {
      const run = runQc(['--secrets'], { QC_PUSH_RANGE: 'HEAD --output=x' });
      expect(run.status).not.toBe(0);
      expect(run.stderr).toContain('invalid revisions');
    },
    SLOW,
  );

  it(
    'computes the range from the pre-push ref list when QC_PUSH_STDIN=1',
    () => {
      const local = repoGit(['rev-parse', 'HEAD']);
      const remote = repoGit(['rev-parse', 'HEAD~1']);
      const refs = `refs/heads/x ${local} refs/heads/x ${remote}\n`;
      const run = runQc(['--secrets'], { QC_PUSH_STDIN: '1' }, refs);
      expect(run.status, run.stdout + run.stderr).toBe(0);
      expect(run.stdout).toContain(`gitleaks: commits ${remote}..${local}`);
    },
    SLOW,
  );

  it(
    'falls back to the full history when the pre-push ref list is empty',
    () => {
      const run = runQc(['--secrets'], { QC_PUSH_STDIN: '1' }, '');
      expect(run.status, run.stdout + run.stderr).toBe(0);
      expect(run.stdout).toContain('gitleaks: full history');
    },
    SLOW,
  );
});

describe('qc.sh --pack', () => {
  it(
    'packs the freshly built tree within the allowlist',
    () => {
      const run = runQc(['--build', '--pack'], { QC_SCOPE: 'all' });
      expect(run.status, run.stdout + run.stderr).toBe(0);
      expect(run.stdout).toMatch(
        /==> pack\npack: \d+ file\(s\) in konsulin-n8n-nodes-konsulin-[\d.]+\.tgz/,
      );
      expect(run.stdout).toMatch(/^ {2}package\.json$/m);
      expect(run.stdout).toMatch(/^ {2}LICENSE$/m);
    },
    SLOW,
  );
});

describe('qc.sh --audit', () => {
  it(
    'passes npm audit with the reviewed allowlist and reports the exception (needs the registry)',
    () => {
      const run = runQc(['--audit'], { QC_SCOPE: 'all' });
      expect(run.status, run.stdout + run.stderr).toBe(0);
      expect(run.stdout).toContain(
        'audit: allowlisted: GHSA-mrhx-c7xc-m3w5 in zod (high, dev only',
      );
      expect(run.stdout).toMatch(/audit: no unreviewed high or critical advisories/);
    },
    SLOW,
  );
});
