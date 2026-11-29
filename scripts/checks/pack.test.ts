import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { runCheck } from '../../test/helpers/temp-repo';
import { CheckError } from './io.mts';
import { checkPackFiles, checkPackedManifest, parsePackJson } from './pack.mts';

const SLOW = 60_000;

describe('checkPackFiles', () => {
  it('accepts dist JavaScript and icons plus package.json, README.md and LICENSE', () => {
    expect(
      checkPackFiles([
        'LICENSE',
        'README.md',
        'package.json',
        'dist/credentials/KonsulinGatewayApi.credentials.js',
        'dist/nodes/KonsulinTrigger/KonsulinTrigger.node.js',
        'dist/nodes/KonsulinTrigger/konsulin.svg',
        'dist/lib/jwe/open.js',
      ]),
    ).toEqual([]);
  });

  it('names every file outside the allowlist with the reason', () => {
    expect(
      checkPackFiles([
        'package.json',
        'dist/lib/a.test.js',
        'dist/lib/a.js.map',
        'dist/test/vectors/golden/ks-party.js',
        'dist/lib/a.ts',
        'dist/lib/a.json',
        'dist/../secret.js',
        'src/a.ts',
        'test/vectors/x.json',
        '.npmrc',
        'CHANGELOG.md',
      ]),
    ).toEqual([
      'dist/lib/a.test.js: test file',
      'dist/lib/a.js.map: source map',
      'dist/test/vectors/golden/ks-party.js: test data',
      'dist/lib/a.ts: unexpected file type',
      'dist/lib/a.json: unexpected file type',
      'dist/../secret.js: unexpected path',
      'src/a.ts: outside the allowlist',
      'test/vectors/x.json: outside the allowlist',
      '.npmrc: outside the allowlist',
      'CHANGELOG.md: outside the allowlist',
    ]);
  });

  it('requires package.json', () => {
    expect(checkPackFiles(['dist/index.js'])).toEqual(['package.json: missing from the tarball']);
  });
});

describe('checkPackedManifest', () => {
  it('accepts a manifest without dependencies or lifecycle scripts', () => {
    expect(
      checkPackedManifest({ name: 'x', version: '1.0.0', scripts: { lint: 'eslint' } }),
    ).toEqual([]);
    expect(checkPackedManifest({ name: 'x', version: '1.0.0' })).toEqual([]);
  });

  it('rejects any dependency field, even an empty one, and lifecycle scripts', () => {
    expect(
      checkPackedManifest({
        dependencies: {},
        optionalDependencies: { a: '1.0.0' },
        bundleDependencies: ['a'],
        bundledDependencies: ['a'],
        scripts: { postinstall: 'node x.js', prepare: 'tsc', test: 'vitest' },
      }),
    ).toEqual([
      'package.json: has dependencies',
      'package.json: has optionalDependencies',
      'package.json: has bundleDependencies',
      'package.json: has bundledDependencies',
      'package.json: lifecycle script postinstall',
      'package.json: lifecycle script prepare',
    ]);
  });

  it('rejects a manifest that is not an object', () => {
    expect(checkPackedManifest([])).toEqual(['package.json: not a JSON object']);
  });
});

describe('parsePackJson', () => {
  const entry = { filename: 'x-1.0.0.tgz', files: [{ path: 'package.json' }], bundled: [] };

  it('returns the tarball name and file paths of the single packed entry', () => {
    expect(parsePackJson(JSON.stringify([entry]))).toEqual({
      filename: 'x-1.0.0.tgz',
      files: ['package.json'],
    });
  });

  it('fails closed on anything unexpected', () => {
    for (const output of [
      'not json',
      '{}',
      '[]',
      JSON.stringify([entry, entry]),
      JSON.stringify([{ ...entry, filename: '../x.tgz' }]),
      JSON.stringify([{ ...entry, files: [{ size: 1 }] }]),
      JSON.stringify([{ ...entry, bundled: ['a'] }]),
    ]) {
      expect(() => parsePackJson(output), output).toThrow(CheckError);
    }
  });
});

describe('pack check program', () => {
  let root: string;

  function put(path: string, content: string): void {
    const file = join(root, path);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, content);
  }

  function manifest(extra: Record<string, unknown> = {}): string {
    return JSON.stringify({ name: 'pack-fixture', version: '1.0.0', files: ['dist'], ...extra });
  }

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'pack-check-'));
    put('LICENSE', 'MIT\n');
    put('src/index.ts', 'export {};\n');
  });
  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  it(
    'passes a package that ships only dist and the root files',
    () => {
      put('package.json', manifest());
      put('dist/index.js', 'module.exports = {};\n');
      const result = runCheck(['pack'], root);
      expect(result.status, result.stdout + result.stderr).toBe(0);
      expect(result.stdout).toContain('pack: 3 file(s) in pack-fixture-1.0.0.tgz');
    },
    SLOW,
  );

  it(
    'fails a test file in dist and a lifecycle script in the packed manifest',
    () => {
      put('package.json', manifest({ scripts: { postinstall: 'node dist/index.js' } }));
      put('dist/index.js', 'module.exports = {};\n');
      put('dist/index.test.js', 'test();\n');
      const result = runCheck(['pack'], root);
      expect(result.status).toBe(1);
      expect(result.stderr).toContain('pack: dist/index.test.js: test file');
      expect(result.stderr).toContain('pack: package.json: lifecycle script postinstall');
    },
    SLOW,
  );

  it(
    'fails with a clear message when dist/ has not been built',
    () => {
      put('package.json', manifest());
      const result = runCheck(['pack'], root);
      expect(result.status).toBe(1);
      expect(result.stderr).toContain('dist/ is missing: run `mise run qc -- --build` first');
      expect(runCheck(['pack', '--extra'], root).status).toBe(2);
    },
    SLOW,
  );
});
