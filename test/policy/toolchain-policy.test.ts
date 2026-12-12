import { ESLint } from 'eslint';
import { describe, expect, it } from 'vitest';

import {
  REPO_ROOT,
  readConfigLines,
  readRepoFile,
  readRepoJson,
  repoFileExists,
  repoPath,
} from '../helpers/repo';

/** Parses the flat `[section]` / `key = "value"` subset of TOML used by .mise.toml. */
function parseSimpleToml(text: string): Map<string, Map<string, string>> {
  const sections = new Map<string, Map<string, string>>();
  let current = new Map<string, string>();
  sections.set('', current);
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (line === '' || line.startsWith('#')) continue;
    const header = /^\[([^\]]+)\]$/.exec(line);
    if (header?.[1] !== undefined) {
      current = new Map<string, string>();
      sections.set(header[1], current);
      continue;
    }
    const pair = /^"?([^"=]+?)"?\s*=\s*"(.*)"$/.exec(line);
    if (pair?.[1] !== undefined && pair[2] !== undefined) current.set(pair[1], pair[2]);
  }
  return sections;
}

/** Reads `key` of an object-like value, or undefined for anything else. */
function field(value: unknown, key: string): unknown {
  if (typeof value !== 'object' || value === null) return undefined;
  return (value as Record<string, unknown>)[key];
}

function compilerOptions(file: string): Record<string, unknown> {
  const options = readRepoJson(file)['compilerOptions'];
  expect(options, `${file} compilerOptions`).toBeTypeOf('object');
  return options as Record<string, unknown>;
}

describe('.mise.toml', () => {
  it('pins the toolchain to exact versions', () => {
    expect(repoFileExists('.mise.toml')).toBe(true);
    // Versions move with Renovate; the tool set and exact pinning do not.
    const tools = Object.fromEntries(
      parseSimpleToml(readRepoFile('.mise.toml')).get('tools') ?? [],
    );
    expect(Object.keys(tools).sort()).toEqual(['actionlint', 'gitleaks', 'lefthook', 'node']);
    for (const [tool, version] of Object.entries(tools)) {
      expect(version, tool).toMatch(/^\d+\.\d+\.\d+$/);
    }
  });

  it('pins a node at or above the engines floor', () => {
    const tools = parseSimpleToml(readRepoFile('.mise.toml')).get('tools');
    const engines = readRepoJson('package.json')['engines'] as Record<string, string>;
    const floor = Number(/^>=(\d+)/.exec(engines['node'] ?? '')?.[1]);
    const pinned = Number(String(tools?.get('node')).split('.')[0]);
    expect(Number.isInteger(floor)).toBe(true);
    expect(pinned).toBeGreaterThanOrEqual(floor);
  });

  it('defines the qc, deps and hooks tasks', () => {
    const toml = parseSimpleToml(readRepoFile('.mise.toml'));
    expect(toml.get('tasks.qc')?.get('run')).toBe('bash scripts/qc.sh');
    expect(toml.get('tasks.deps')?.get('run')).toBe('npm ci --ignore-scripts');
    expect(toml.get('tasks.hooks')?.get('run')).toBe('lefthook install');
  });
});

describe('TypeScript config', () => {
  it('type-checks the whole project strictly as NodeNext/CommonJS ES2023', () => {
    expect(repoFileExists('tsconfig.json')).toBe(true);
    const options = compilerOptions('tsconfig.json');
    expect(options).toMatchObject({
      strict: true,
      noUncheckedIndexedAccess: true,
      exactOptionalPropertyTypes: true,
      target: 'es2023',
      lib: ['es2023'],
      types: ['node'],
      outDir: 'dist',
    });
    expect(String(options['module']).toLowerCase()).toBe('nodenext');
    expect(String(options['moduleResolution']).toLowerCase()).toBe('nodenext');
    expect(readRepoJson('package.json')['type']).toBeUndefined();
    const include = readRepoJson('tsconfig.json')['include'];
    expect(include).toEqual(
      expect.arrayContaining(['lib/**/*.ts', 'nodes/**/*.ts', 'credentials/**/*.ts']),
    );
    expect(include).toEqual(expect.arrayContaining(['test/**/*.ts', 'scripts/**/*.ts']));
  });

  it('type-checks the .mts check programs that Node runs with type stripping', () => {
    // scripts/checks/*.mts import each other with explicit .mts extensions, as
    // Node requires; tsc only accepts that with rewriteRelativeImportExtensions.
    expect(compilerOptions('tsconfig.json')['rewriteRelativeImportExtensions']).toBe(true);
    expect(readRepoJson('tsconfig.json')['include']).toEqual(
      expect.arrayContaining(['scripts/**/*.mts']),
    );
  });

  it('builds only shipped sources, never tests', () => {
    expect(repoFileExists('tsconfig.build.json')).toBe(true);
    const build = readRepoJson('tsconfig.build.json');
    expect(build['extends']).toBe('./tsconfig.json');
    expect(build['include']).toEqual(['lib/**/*.ts', 'nodes/**/*.ts', 'credentials/**/*.ts']);
    expect(build['exclude']).toEqual(expect.arrayContaining(['**/*.test.ts', 'test/**']));
  });
});

describe('ESLint config', () => {
  const eslint = new ESLint({ cwd: REPO_ROOT });

  async function rulesFor(file: string): Promise<Record<string, unknown>> {
    const config = (await eslint.calculateConfigForFile(file)) as {
      rules?: Record<string, unknown>;
    };
    return config.rules ?? {};
  }

  function severity(rules: Record<string, unknown>, name: string): unknown {
    const entry = rules[name];
    return Array.isArray(entry) ? entry[0] : entry;
  }

  it(
    'applies strict type-checked rules to every TypeScript file',
    async () => {
      expect(repoFileExists('eslint.config.mjs')).toBe(true);
      for (const file of [
        'lib/x/y.ts',
        'nodes/A/A.node.ts',
        'test/x.test.ts',
        'scripts/x.test.ts',
      ]) {
        const rules = await rulesFor(file);
        expect(severity(rules, '@typescript-eslint/no-explicit-any'), file).toBe(2);
        expect(severity(rules, '@typescript-eslint/consistent-type-imports'), file).toBe(2);
        expect(severity(rules, '@typescript-eslint/no-unsafe-assignment'), file).toBe(2);
        expect(severity(rules, 'prefer-const'), file).toBe(2);
      }
    },
    // The project service builds the full type-checked program on first use,
    // which exceeds vitest's 5s default on a cold cache.
    30_000,
  );

  it('applies the n8n community (cloud) rules to shipped sources but not tests', async () => {
    expect(repoFileExists('eslint.config.mjs')).toBe(true);
    for (const file of ['nodes/A/A.node.ts', 'credentials/B.credentials.ts', 'lib/x/y.ts']) {
      const rules = await rulesFor(file);
      expect(severity(rules, '@n8n/community-nodes/no-restricted-globals'), file).toBe(2);
      expect(severity(rules, '@n8n/community-nodes/no-restricted-imports'), file).toBe(2);
    }
    for (const file of ['nodes/A/A.node.test.ts', 'test/x.test.ts']) {
      const rules = await rulesFor(file);
      expect(rules['@n8n/community-nodes/no-restricted-globals'], file).toBeUndefined();
    }
  });

  it('ignores build output, coverage, dependencies and local pi state', async () => {
    expect(repoFileExists('eslint.config.mjs')).toBe(true);
    for (const file of [
      'dist/a.js',
      'coverage/a.js',
      'node_modules/a/index.js',
      '.pi/extensions/test.ts',
    ]) {
      expect(await eslint.isPathIgnored(file), file).toBe(true);
    }
  });
});

describe('Prettier config', () => {
  it('has a config and ignores generated files and vectors', () => {
    expect(repoFileExists('.prettierrc.json')).toBe(true);
    expect(readRepoJson('.prettierrc.json')).toMatchObject({ singleQuote: true });
    expect(readConfigLines('.prettierignore')).toEqual(
      expect.arrayContaining([
        'dist/',
        'coverage/',
        'package-lock.json',
        'test/vectors/**',
        '.pi/',
      ]),
    );
  });
});

describe('Vitest config', () => {
  it('collects *.test.ts and gates v8 coverage per directory', async () => {
    expect(repoFileExists('vitest.config.mts')).toBe(true);
    const loaded: unknown = await import(repoPath('vitest.config.mts'));
    const test = field(field(loaded, 'default'), 'test');
    expect(field(test, 'include')).toEqual(['**/*.test.ts']);
    expect(field(test, 'exclude')).toEqual(expect.arrayContaining(['dist/**', 'node_modules/**']));
    const coverage = field(test, 'coverage');
    expect(field(coverage, 'provider')).toBe('v8');
    expect(field(coverage, 'include')).toEqual([
      'lib/**/*.ts',
      'nodes/**/*.ts',
      'credentials/**/*.ts',
    ]);
    expect(field(coverage, 'exclude')).toEqual(expect.arrayContaining(['**/*.test.ts']));
    const all = (n: number) => ({ lines: n, branches: n, functions: n, statements: n });
    expect(field(coverage, 'thresholds')).toMatchObject({
      'lib/**': all(95),
      'nodes/**': all(90),
      'credentials/**': all(90),
    });
  });
});
