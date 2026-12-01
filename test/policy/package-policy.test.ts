import { describe, expect, it } from 'vitest';

import { parseAllowlist } from '../../scripts/checks/audit-allowlist.mts';
import { LIFECYCLE_SCRIPTS } from '../../scripts/checks/pack.mts';
import { ZOD_GHSA, ZOD_PATHS } from '../helpers/audit-fixtures';
import { readConfigLines, readRepoFile, readRepoJson, repoFileExists } from '../helpers/repo';

const REPO_URL = 'https://github.com/konsulin-care/konsulin-n8n-node';

/** devDependencies the toolchain is allowed to have; anything else needs review. */
const ALLOWED_DEV_DEPENDENCIES = [
  '@eslint/js',
  '@n8n/eslint-plugin-community-nodes',
  '@types/node',
  '@vitest/coverage-v8',
  'eslint',
  'n8n-workflow',
  'prettier',
  'typescript',
  'typescript-eslint',
  'vitest',
  // YAML 1.2 parser for the workflow policy test (zero dependencies, own types).
  'yaml',
];

const EXACT_SEMVER = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;

const pkg = readRepoJson('package.json');

function objectField(record: Record<string, unknown>, key: string): Record<string, unknown> {
  const value = record[key];
  expect(value, `${key} must be an object`).toBeTypeOf('object');
  expect(Array.isArray(value), `${key} must not be an array`).toBe(false);
  return value as Record<string, unknown>;
}

describe('package.json identity', () => {
  it('names the package and carries a semver version and description', () => {
    expect(pkg['name']).toBe('@konsulin/n8n-nodes-konsulin');
    expect(pkg['version']).toMatch(EXACT_SEMVER);
    expect(pkg['description']).toBeTypeOf('string');
    expect(String(pkg['description']).length).toBeGreaterThan(20);
  });

  it('is MIT licensed and points at the public repository', () => {
    expect(pkg['license']).toBe('MIT');
    expect(objectField(pkg, 'repository')).toEqual({ type: 'git', url: `git+${REPO_URL}.git` });
    expect(pkg['homepage']).toBe(`${REPO_URL}#readme`);
    expect(objectField(pkg, 'bugs')).toEqual({ url: `${REPO_URL}/issues` });
    expect(objectField(pkg, 'publishConfig')).toEqual({ access: 'public' });
  });

  it('declares the n8n community keyword, node engine and dist-only files', () => {
    expect(pkg['keywords']).toContain('n8n-community-node-package');
    expect(objectField(pkg, 'engines')).toEqual({ node: '>=22.16' });
    expect(pkg['files']).toEqual(['dist']);
  });

  it('has a strict n8n block whose entries live under dist', () => {
    const n8n = objectField(pkg, 'n8n');
    expect(Object.keys(n8n).sort()).toEqual([
      'credentials',
      'n8nNodesApiVersion',
      'nodes',
      'strict',
    ]);
    expect(n8n['n8nNodesApiVersion']).toBe(1);
    expect(n8n['strict']).toBe(true);
    const credentials = n8n['credentials'];
    const nodes = n8n['nodes'];
    expect(Array.isArray(credentials)).toBe(true);
    expect(Array.isArray(nodes)).toBe(true);
    for (const entry of credentials as unknown[]) {
      expect(entry).toMatch(/^dist\/credentials\/[A-Za-z0-9]+\.credentials\.js$/);
    }
    for (const entry of nodes as unknown[]) {
      expect(entry).toMatch(/^dist\/nodes\/[A-Za-z0-9]+\/[A-Za-z0-9]+\.node\.js$/);
    }
  });

  it('registers the credential and every node, each built from a committed source', () => {
    const n8n = objectField(pkg, 'n8n');
    expect(n8n['credentials']).toEqual(['dist/credentials/KonsulinGatewayApi.credentials.js']);
    expect(n8n['nodes']).toEqual([
      'dist/nodes/KonsulinGateway/KonsulinGateway.node.js',
      'dist/nodes/KonsulinTrigger/KonsulinTrigger.node.js',
    ]);
    for (const entry of [...(n8n['credentials'] as string[]), ...(n8n['nodes'] as string[])]) {
      const source = entry.replace(/^dist\//, '').replace(/\.js$/, '.ts');
      expect(repoFileExists(source), source).toBe(true);
    }
  });
});

describe('package.json supply chain', () => {
  it('has no runtime, optional or bundled dependencies', () => {
    for (const field of [
      'dependencies',
      'optionalDependencies',
      'bundleDependencies',
      'bundledDependencies',
    ]) {
      expect(Object.hasOwn(pkg, field), `${field} must be absent`).toBe(false);
    }
  });

  it('only peers on n8n-workflow', () => {
    expect(objectField(pkg, 'peerDependencies')).toEqual({ 'n8n-workflow': '*' });
  });

  it('pins every devDependency exactly and allows no unreviewed ones', () => {
    const devDependencies = objectField(pkg, 'devDependencies');
    expect(Object.keys(devDependencies).sort()).toEqual([...ALLOWED_DEV_DEPENDENCIES].sort());
    for (const [name, version] of Object.entries(devDependencies)) {
      expect(version, `${name} must be an exact version`).toMatch(EXACT_SEMVER);
    }
  });

  it('defines no lifecycle scripts', () => {
    const scripts = Object.hasOwn(pkg, 'scripts') ? objectField(pkg, 'scripts') : {};
    for (const name of LIFECYCLE_SCRIPTS) {
      expect(Object.hasOwn(scripts, name), `script ${name} must be absent`).toBe(false);
    }
  });
});

describe('lockfile', () => {
  const lock = repoFileExists('package-lock.json') ? readRepoJson('package-lock.json') : {};

  it('is committed as lockfileVersion 3 for this package', () => {
    expect(repoFileExists('package-lock.json')).toBe(true);
    expect(lock['lockfileVersion']).toBe(3);
    expect(lock['name']).toBe('@konsulin/n8n-nodes-konsulin');
  });

  it('matches package.json devDependencies and resolves only from the npm registry', () => {
    const packages = objectField(lock, 'packages');
    const root = packages[''] as Record<string, unknown>;
    expect(root['devDependencies']).toEqual(pkg['devDependencies']);
    expect(Object.hasOwn(root, 'dependencies')).toBe(false);
    for (const [path, entry] of Object.entries(packages)) {
      if (path === '') continue;
      const record = entry as Record<string, unknown>;
      expect(record['resolved'], path).toMatch(/^https:\/\/registry\.npmjs\.org\//);
      expect(record['integrity'], path).toMatch(/^sha512-/);
    }
  });
});

describe('.npmrc', () => {
  it('disables lifecycle scripts, saves exact versions and holds no credentials', () => {
    expect(repoFileExists('.npmrc')).toBe(true);
    const lines = readConfigLines('.npmrc');
    expect(lines).toEqual(
      expect.arrayContaining([
        'ignore-scripts=true',
        'save-exact=true',
        'fund=false',
        'audit-level=high',
      ]),
    );
    expect(readRepoFile('.npmrc')).not.toMatch(/_auth|_authToken|_password|username|email|:_/i);
  });
});

describe('repository hygiene', () => {
  it('ignores build output, packs, env files and the local denylist', () => {
    expect(repoFileExists('.gitignore')).toBe(true);
    const lines = readConfigLines('.gitignore');
    expect(lines).toEqual(
      expect.arrayContaining([
        'node_modules/',
        'dist/',
        'coverage/',
        '*.tgz',
        '.env*',
        '.forbidden-local.txt',
      ]),
    );
  });

  it('ships the MIT license text with the copyright holder', () => {
    expect(repoFileExists('LICENSE')).toBe(true);
    const license = readRepoFile('LICENSE');
    expect(license.startsWith('MIT License\n')).toBe(true);
    expect(license).toContain('Copyright (c) 2026 PT TEMAN KONSULIN SEJAWAT');
    expect(license).toContain(
      'Permission is hereby granted, free of charge, to any person obtaining a copy',
    );
    expect(license).toContain('THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND');
  });
});

describe('audit-allowlist.json', () => {
  it('holds only the reviewed, dev-only zod exception with the paths npm reports', () => {
    expect(repoFileExists('audit-allowlist.json')).toBe(true);
    const text = readRepoFile('audit-allowlist.json');
    const entries = JSON.parse(text) as Record<string, unknown>[];
    // Structure is validated as of the review date; expiry is the audit gate's job.
    expect(parseAllowlist(text, String(entries[0]?.['reviewed'])).problems).toEqual([]);
    expect(entries).toHaveLength(1);
    expect(entries[0]).toMatchObject({
      id: ZOD_GHSA,
      package: 'zod',
      paths: ZOD_PATHS,
      scope: 'dev',
      reviewed: '2026-11-29',
      expires: '2027-01-31',
    });
  });
});
