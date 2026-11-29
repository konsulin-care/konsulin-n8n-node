import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { repoPath } from '../../test/helpers/repo';

const SVG = '<svg xmlns="http://www.w3.org/2000/svg"/>\n';

describe('copy-assets.sh', () => {
  let root: string;

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'copy-assets-'));
  });
  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  function put(relativePath: string, content = SVG): void {
    const file = join(root, 'src', relativePath);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, content);
  }

  function copy(...args: string[]) {
    return spawnSync('bash', [repoPath('scripts/lib/copy-assets.sh'), ...args], {
      encoding: 'utf8',
    });
  }

  it('copies node and credential icons into the output, keeping their paths', () => {
    put('nodes/KonsulinTrigger/konsulin.svg');
    put('nodes/KonsulinGateway/icons/konsulin.dark.svg');
    put('credentials/konsulin.svg');
    put('nodes/KonsulinTrigger/KonsulinTrigger.node.ts', 'export {};\n');
    put('lib/stray.svg');

    const run = copy(join(root, 'src'), join(root, 'dist'));

    expect(run.status, run.stderr).toBe(0);
    expect(run.stdout).toContain('copied 3 icon(s)');
    const out = (path: string) => existsSync(join(root, 'dist', path));
    expect(out('nodes/KonsulinTrigger/konsulin.svg')).toBe(true);
    expect(out('nodes/KonsulinGateway/icons/konsulin.dark.svg')).toBe(true);
    expect(out('credentials/konsulin.svg')).toBe(true);
    expect(out('nodes/KonsulinTrigger/KonsulinTrigger.node.ts')).toBe(false);
    expect(out('lib/stray.svg')).toBe(false);
  });

  it('succeeds with nothing to copy when the source dirs are absent', () => {
    mkdirSync(join(root, 'src'));
    const run = copy(join(root, 'src'), join(root, 'dist'));
    expect(run.status, run.stderr).toBe(0);
    expect(run.stdout).toContain('copied 0 icon(s)');
  });

  it('never follows symlinked icons', () => {
    put('outside/secret.svg');
    mkdirSync(join(root, 'src', 'nodes'), { recursive: true });
    symlinkSync(join(root, 'src', 'outside', 'secret.svg'), join(root, 'src', 'nodes', 'link.svg'));
    const run = copy(join(root, 'src'), join(root, 'dist'));
    expect(run.status, run.stderr).toBe(0);
    expect(existsSync(join(root, 'dist', 'nodes', 'link.svg'))).toBe(false);
  });

  it('rejects a wrong argument count with exit code 2', () => {
    const run = copy(join(root, 'src'));
    expect(run.status).toBe(2);
    expect(run.stderr).toContain('usage: copy-assets.sh <source-root> <out-dir>');
  });
});
