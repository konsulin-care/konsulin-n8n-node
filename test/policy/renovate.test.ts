import { describe, expect, it } from 'vitest';

import { readRepoFile, readRepoJson, repoFileExists } from '../helpers/repo';
import { asRecord, isRecord, jobOf, loadWorkflow, matrixInclude } from '../helpers/workflows';

const PR_CHECK = '.github/workflows/pr-check.yml';
const N8N_IMAGE = 'e2e/n8n-image.txt';

function config(): Record<string, unknown> {
  expect(repoFileExists('renovate.json'), 'renovate.json is missing').toBe(true);
  return readRepoJson('renovate.json');
}

function packageRules(): Record<string, unknown>[] {
  const rules = config()['packageRules'];
  expect(Array.isArray(rules), 'packageRules must be an array').toBe(true);
  return (rules as unknown[]).map((rule, index) =>
    asRecord(rule, `packageRules[${String(index)}]`),
  );
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((entry) => typeof entry === 'string') : [];
}

/** Every [key, value] pair at any depth of a JSON value. */
function entriesDeep(value: unknown): [string, unknown][] {
  if (Array.isArray(value)) return value.flatMap((entry) => entriesDeep(entry));
  if (!isRecord(value)) return [];
  return Object.entries(value).flatMap(([key, entry]) => [
    [key, entry] as [string, unknown],
    ...entriesDeep(entry),
  ]);
}

/**
 * What the custom manager must find in pr-check.yml, read from the parsed
 * workflow so Renovate's own bumps keep this test green: every non-floor
 * Node of the compatibility matrix (mise-action's `version` input is
 * tracked by Renovate's github-actions manager itself).
 */
function expectedWorkflowDeps(): { deps: string[]; floor: string } {
  const legs = matrixInclude(jobOf(loadWorkflow(PR_CHECK), 'node-compat'));
  const floor = String(legs.find((leg) => leg['leg'] === 'floor')?.['node']);
  const deps = legs
    .filter((leg) => leg['leg'] !== 'floor')
    .map((leg) => `node-version node ${String(leg['node'])}`);
  return { deps: deps.sort(), floor };
}

/** A Renovate file pattern: `/regex/` or a plain glob (globs are not used here). */
function filePatternMatches(pattern: string, path: string): boolean {
  const regex = /^\/(.*)\/([a-z]*)$/.exec(pattern);
  return regex !== null && new RegExp(regex[1] ?? '', regex[2]).test(path);
}

/** The regex custom managers of renovate.json. */
function regexManagers(): Record<string, unknown>[] {
  const managers = config()['customManagers'];
  expect(Array.isArray(managers)).toBe(true);
  return (managers as unknown[])
    .map((entry, index) => asRecord(entry, `customManagers[${String(index)}]`))
    .filter((entry) => entry['customType'] === 'regex');
}

/** The one regex manager whose file patterns match `path`. */
function regexManagerFor(path: string): Record<string, unknown> {
  const matching = regexManagers().filter((manager) =>
    strings(manager['managerFilePatterns']).some((pattern) => filePatternMatches(pattern, path)),
  );
  expect(matching, `exactly one regex manager for ${path}`).toHaveLength(1);
  return matching[0] ?? {};
}

describe('renovate.json', () => {
  it('extends config:recommended with the schema, pinned ranges and the dashboard', () => {
    const renovate = config();
    expect(renovate['$schema']).toBe('https://docs.renovatebot.com/renovate-schema.json');
    expect(strings(renovate['extends'])).toContain('config:recommended');
    expect(renovate['rangeStrategy']).toBe('pin');
    expect(renovate['dependencyDashboard']).toEqual({ enabled: true });
    expect(renovate['semanticCommits']).toBe('enabled');
  });

  it('waits at least 7 days after a release and holds PRs until then', () => {
    const renovate = config();
    const age = /^(\d+) days?$/.exec(String(renovate['minimumReleaseAge']));
    expect(age, 'minimumReleaseAge must be "<n> days"').not.toBeNull();
    expect(Number(age?.[1])).toBeGreaterThanOrEqual(7);
    expect(renovate['internalChecksFilter']).toBe('strict');
  });

  it('never automerges', () => {
    const renovate = config();
    expect(renovate['automerge']).toBe(false);
    for (const [key, value] of entriesDeep(renovate)) {
      if (/automerge/i.test(key)) expect([key, value]).toEqual([key, false]);
    }
    for (const preset of strings(renovate['extends'])) expect(preset).not.toMatch(/automerge/i);
  });

  it('groups every non-major update under one chore(deps) group', () => {
    const groups = packageRules().filter((rule) => typeof rule['groupName'] === 'string');
    expect(groups).toHaveLength(1);
    const group = groups[0] ?? {};
    expect(strings(group['matchUpdateTypes'])).toEqual(
      expect.arrayContaining(['minor', 'patch', 'digest', 'pin', 'pinDigest']),
    );
    expect(strings(group['matchUpdateTypes'])).not.toContain('major');
    expect(group['commitMessagePrefix']).toBe('chore(deps):');
  });

  it('pins GitHub Actions to commit digests', () => {
    const rule = packageRules().find((entry) =>
      strings(entry['matchManagers']).includes('github-actions'),
    );
    expect(rule?.['pinDigests']).toBe(true);
  });

  it('tracks the mise tools', () => {
    const renovate = config();
    expect(asRecord(renovate['mise'], 'mise')['enabled']).toBe(true);
    expect(Object.hasOwn(renovate, 'enabledManagers')).toBe(false);
  });

  it('leaves the n8n-workflow peer range and the engines floor alone', () => {
    // rangeStrategy pin would otherwise pin engines.node to the latest Node.
    for (const depType of ['peerDependencies', 'engines']) {
      const rule = packageRules().find((entry) =>
        strings(entry['matchDepTypes']).includes(depType),
      );
      expect(rule, depType).toBeDefined();
      expect(rule?.['enabled'], depType).toBe(false);
      expect(Object.keys(rule ?? {}).sort(), depType).toEqual([
        'description',
        'enabled',
        'matchDepTypes',
      ]);
    }
  });

  it('holds eslint at the exact peer of the n8n community-nodes plugin', () => {
    const rule = packageRules().find((entry) =>
      strings(entry['matchPackageNames']).includes('eslint'),
    );
    expect(strings(rule?.['matchPackageNames']).sort()).toEqual(['@eslint/js', 'eslint']);
    expect(rule?.['enabled']).toBe(false);
    const lock = readRepoJson('package-lock.json');
    const packages = asRecord(lock['packages'], 'packages');
    const plugin = asRecord(packages['node_modules/@n8n/eslint-plugin-community-nodes'], 'plugin');
    const peer = asRecord(plugin['peerDependencies'], 'peerDependencies')['eslint'];
    const devDependencies = asRecord(readRepoJson('package.json')['devDependencies'], 'dev');
    expect(devDependencies['eslint']).toBe(peer);
    expect(devDependencies['@eslint/js']).toBe(peer);
  });

  it('tracks the annotated Node LTS leg of the workflow but not the engines floor', () => {
    const manager = regexManagerFor(PR_CHECK);

    const text = readRepoFile(PR_CHECK);
    const found = strings(manager['matchStrings']).flatMap((source) =>
      [...text.matchAll(new RegExp(source, 'g'))].map((match) => match.groups ?? {}),
    );
    const deps = found.map(({ datasource, depName, currentValue }) =>
      [datasource, depName, currentValue].join(' '),
    );
    const expected = expectedWorkflowDeps();
    expect(expected.deps.length).toBeGreaterThanOrEqual(1);
    expect(deps.sort()).toEqual(expected.deps);
    expect(expected.floor).toMatch(/^\d+\.\d+\.\d+$/);
    expect(deps.join('\n')).not.toContain(` ${expected.floor}`);
  });

  it('tracks the e2e n8n image by version and digest, and nothing else with regex managers', () => {
    expect(regexManagers()).toHaveLength(2);
    const manager = regexManagerFor(N8N_IMAGE);
    expect(manager['datasourceTemplate']).toBe('docker');
    const text = readRepoFile(N8N_IMAGE);
    const found = strings(manager['matchStrings']).flatMap((source) =>
      [...text.matchAll(new RegExp(source, 'g'))].map((match) => match.groups ?? {}),
    );
    const [, depName, currentValue, currentDigest] =
      /^([^:@]+):([^:@]+)@(sha256:[0-9a-f]{64})$/.exec(text.trim()) ?? [];
    expect(depName).toBe('n8nio/n8n');
    expect(found).toEqual([{ depName, currentValue, currentDigest }]);
  });
});
