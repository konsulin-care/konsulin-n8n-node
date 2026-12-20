import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';

import { describe, expect, it } from 'vitest';

import { readRepoFile, readRepoJson, repoPath } from '../helpers/repo';

// Every vector under test/vectors/ is pinned by test/vectors/MANIFEST.json and
// documented in test/vectors/README.md; nothing else may sit next to them.

const VECTORS = 'test/vectors';
const ROOT_FILES = new Set(['README.md', 'MANIFEST.json']);

/** The only SDK files mirrored (never settlement, access or approval vectors). */
const SDK_FILES = [
  'sdk-v0.1.1/bound-v1-decrypt.json',
  'sdk-v0.1.1/gateway-jwks.json',
  'sdk-v0.1.1/ks-delivery.json',
  'sdk-v0.1.1/ks-event-service-result.json',
  'sdk-v0.1.1/ks-party.json',
  'sdk-v0.1.1/ks-result.json',
  'sdk-v0.1.1/testonly-party-private.key',
  'sdk-v0.2.0/ks-delivery.json',
];

interface Entry {
  path: string;
  kind: 'file' | 'dir' | 'other';
}

function entries(): Entry[] {
  const root = repoPath(VECTORS);
  return readdirSync(root, { recursive: true, withFileTypes: true }).map((dirent) => ({
    path: relative(root, join(dirent.parentPath, dirent.name)).split(sep).join('/'),
    kind: dirent.isFile() ? 'file' : dirent.isDirectory() ? 'dir' : 'other',
  }));
}

/** Vector files on disk: everything but the README, the manifest and root-level tests. */
function vectorFiles(): string[] {
  return entries()
    .filter(({ path, kind }) => kind === 'file' && !ROOT_FILES.has(path))
    .filter(({ path }) => path.includes('/') || !path.endsWith('.test.ts'))
    .map(({ path }) => path)
    .sort();
}

function manifestFiles(): Record<string, unknown> {
  const manifest = readRepoJson(`${VECTORS}/MANIFEST.json`);
  expect(Object.keys(manifest)).toEqual(['files']);
  const files = manifest['files'];
  if (typeof files !== 'object' || files === null || Array.isArray(files)) {
    throw new Error('MANIFEST.json "files" is not an object');
  }
  return files as Record<string, unknown>;
}

function sha256(path: string): string {
  return createHash('sha256')
    .update(readFileSync(repoPath(`${VECTORS}/${path}`)))
    .digest('hex');
}

describe('test/vectors/MANIFEST.json', () => {
  it('lists exactly the vector files on disk', () => {
    expect(Object.keys(manifestFiles())).toEqual(vectorFiles());
  });

  it('keeps entries sorted and hashes as lowercase SHA-256 hex', () => {
    const files = manifestFiles();
    const paths = Object.keys(files);
    expect(paths).toEqual([...paths].sort());
    for (const [path, hash] of Object.entries(files)) {
      expect(hash, path).toMatch(/^[0-9a-f]{64}$/);
    }
  });

  it('pins every vector file by its SHA-256', () => {
    for (const [path, hash] of Object.entries(manifestFiles())) {
      expect(sha256(path), path).toBe(hash);
    }
  });

  it('holds only regular files and directories', () => {
    expect(entries().filter(({ kind }) => kind === 'other')).toEqual([]);
  });

  it('mirrors only the allowed SDK files', () => {
    expect(vectorFiles().filter((path) => path.startsWith('sdk-'))).toEqual(SDK_FILES);
  });
});

describe('test/vectors/README.md', () => {
  const readme = (): string => readRepoFile(`${VECTORS}/README.md`);

  it('documents the provenance of every vector file', () => {
    const text = readme();
    for (const path of vectorFiles()) expect(text, path).toContain(`\`${path}\``);
  });

  it('labels the material vector-only and forbids hand edits', () => {
    const text = readme();
    for (const phrase of [
      'vector-only: published test material, never used in any environment',
      'never edit by hand',
      'github.com/konsulin-care/gateway-sdk-go',
      'v0.1.1',
      'e6a8e9549b5392831854082ad5d3435c85512efa',
      'h1:aduDWB7aTChFEbNugwhfsBhEK7/yGnyEsjdmnC7dzIM=',
      '1b50ae04594a6f5ab2e897cc1084e621d85e34c3',
      '2026-11-29',
      'sum.golang.org',
    ]) {
      expect(text, phrase).toContain(phrase);
    }
  });
});
