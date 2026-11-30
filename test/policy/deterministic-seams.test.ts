import { readdirSync } from 'node:fs';

import { describe, expect, it } from 'vitest';

import { readRepoFile, repoFileExists, repoPath } from '../helpers/repo';

// Test-only seams. The seal seams take a pinned ephemeral key, IV and nonce
// so tests can reproduce published vectors; shipped code must always seal
// with fresh randomness. The replay-registry reset wipes every party's
// dedupe state; shipped code must never call it. So only the modules that
// define a seam (or wrap it with fresh randomness) may name it; tests may
// use them freely.

/** Every shipped TypeScript source (lib/, nodes/, credentials/; no tests). */
function shippedSources(): string[] {
  return ['lib', 'nodes', 'credentials']
    .filter((dir) => repoFileExists(dir))
    .flatMap((dir) =>
      readdirSync(repoPath(dir), { recursive: true, encoding: 'utf8' }).map(
        (name) => `${dir}/${name}`,
      ),
    )
    .filter((path) => path.endsWith('.ts') && !path.endsWith('.test.ts'))
    .sort();
}

/** Shipped sources that mention `identifier` as a whole word. */
function sourcesNaming(identifier: string): string[] {
  const word = new RegExp(`\\b${identifier}\\b`);
  return shippedSources().filter((path) => word.test(readRepoFile(path)));
}

const SEAMS: Readonly<Record<string, readonly string[]>> = {
  sealJweWith: ['lib/jwe/seal.ts', 'lib/envelope/seal-bound.ts'],
  sealBoundWith: ['lib/envelope/seal-bound.ts'],
  resetReplayRegistryForTests: ['lib/replay/registry.ts'],
};

describe('test-only seams', () => {
  it.each(Object.entries(SEAMS))(
    '%s is named only by the modules that define or wrap it',
    (seam, allowed) => {
      expect(sourcesNaming(seam)).toEqual([...allowed].sort());
    },
  );

  it('finds the shipped sources it scans', () => {
    expect(shippedSources()).toContain('lib/jwe/open.ts');
  });
});
