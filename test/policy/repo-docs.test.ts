import { describe, expect, it } from 'vitest';

import { readRepoFile, repoFileExists } from '../helpers/repo';
import { checkNamesOf, jobsOf, loadWorkflow } from '../helpers/workflows';

const OWNERS = '@konsulin-care/maintainers';

function doc(path: string): string {
  expect(repoFileExists(path), `${path} is missing`).toBe(true);
  return readRepoFile(path);
}

/** The body under a markdown heading (exact text), up to the next heading of the same or higher level. */
function section(text: string, heading: string): string {
  const lines = text.split('\n');
  const start = lines.findIndex((line) => line.replace(/^#+\s*/, '') === heading);
  expect(start, `missing heading: ${heading}`).toBeGreaterThanOrEqual(0);
  const level = /^#+/.exec(lines[start] ?? '')?.[0].length ?? 1;
  const rest = lines.slice(start + 1);
  const end = rest.findIndex((line) => {
    const hashes = /^(#+)\s/.exec(line);
    return hashes !== null && (hashes[1]?.length ?? 0) <= level;
  });
  return (end === -1 ? rest : rest.slice(0, end)).join('\n');
}

/** Case-insensitive "contains every phrase" with a readable failure. */
function expectPhrases(text: string, label: string, phrases: string[]): void {
  const lower = text.toLowerCase().replace(/\s+/g, ' ');
  for (const phrase of phrases) {
    expect(lower.includes(phrase.toLowerCase()), `${label} must mention: ${phrase}`).toBe(true);
  }
}

describe('SECURITY.md', () => {
  it('routes reports to private GitHub Security Advisories, never public issues', () => {
    const text = section(doc('SECURITY.md'), 'Reporting a vulnerability');
    expectPhrases(text, 'reporting', [
      'Security tab',
      'Report a vulnerability',
      'private vulnerability reporting',
      'public issue',
    ]);
  });

  it('forbids attaching keys, tickets or payloads to a report', () => {
    const text = section(doc('SECURITY.md'), 'Reporting a vulnerability');
    expectPhrases(text, 'reporting', ['do not attach', 'private keys', 'tickets', 'payloads']);
  });

  it('states scope, supported versions and the security invariants', () => {
    const text = doc('SECURITY.md');
    expectPhrases(section(text, 'Scope'), 'scope', ['gateway']);
    expectPhrases(section(text, 'Supported versions'), 'supported versions', ['0.x']);
    expectPhrases(section(text, 'Security invariants'), 'invariants', [
      'fail closed',
      'kid',
      'plaintext',
      'zero runtime dependencies',
    ]);
  });
});

describe('.github/CODEOWNERS', () => {
  const rules = (): string[][] =>
    doc('.github/CODEOWNERS')
      .split('\n')
      .map((line) => line.trim())
      .filter((line) => line !== '' && !line.startsWith('#'))
      .map((line) => line.split(/\s+/));

  it('makes the maintainers team the default and only owner', () => {
    const all = rules();
    expect(all[0]).toEqual(['*', OWNERS]);
    for (const rule of all) expect(rule.slice(1), rule[0]).toEqual([OWNERS]);
  });

  it('owns the security-relevant paths explicitly', () => {
    const paths = rules().map((rule) => rule[0]);
    for (const path of [
      '/lib/',
      '/nodes/',
      '/credentials/',
      '/.github/',
      '/scripts/',
      '/lefthook.yml',
      '/.mise.toml',
      '/package.json',
      '/package-lock.json',
      '/test/vectors/',
    ]) {
      expect(paths, path).toContain(path);
    }
  });
});

describe('CONTRIBUTING.md', () => {
  it('states the contract-only rule', () => {
    expectPhrases(doc('CONTRIBUTING.md'), 'CONTRIBUTING', [
      'published wire contract',
      'copy',
      'vendor',
      'submodule',
      'clone',
      'gateway credentials',
    ]);
  });

  it('states the TDD, hook, gate and commit rules', () => {
    expectPhrases(doc('CONTRIBUTING.md'), 'CONTRIBUTING', [
      'red',
      'green',
      'refactor',
      'same commit',
      'mise run hooks',
      '--no-verify',
      'mise run qc',
      'conventional commits',
      'signed',
    ]);
  });

  it('states the dependency, vector and Renovate review policies', () => {
    expectPhrases(doc('CONTRIBUTING.md'), 'CONTRIBUTING', [
      'no runtime dependencies',
      'exact',
      'test/vectors/',
      'provenance',
      'manifest',
      'Renovate',
      'review',
    ]);
  });
});

describe('docs/branch-protection.md', () => {
  it('requires exactly the status checks pr-check.yml reports', () => {
    const workflow = loadWorkflow('.github/workflows/pr-check.yml');
    const checks = jobsOf(workflow).flatMap(([id, job]) => checkNamesOf(id, job));
    const listed = [
      ...section(doc('docs/branch-protection.md'), 'Required status checks').matchAll(
        /^- `([^`]+)`/gm,
      ),
    ].map((match) => match[1]);
    expect(listed.sort()).toEqual(checks.sort());
  });

  it('protects the default branch', () => {
    expectPhrases(doc('docs/branch-protection.md'), 'branch protection', [
      'require a pull request',
      'required approvals: 1',
      'code owners',
      'dismiss stale',
      'signed commits',
      'linear history',
      'force pushes',
      'deletions',
      'administrators',
    ]);
  });

  it('locks down Actions and turns on the security features', () => {
    expectPhrases(doc('docs/branch-protection.md'), 'branch protection', [
      'all outside collaborators',
      'read repository contents',
      'create and approve pull requests',
      'private vulnerability reporting',
      'secret scanning',
      'push protection',
      'dependabot alerts',
    ]);
  });
});

describe('README.md', () => {
  it('names the package, its pre-release status and the security model', () => {
    expectPhrases(doc('README.md'), 'README', ['n8n-nodes-konsulin', 'pre-release', 'fail closed']);
  });

  it('links the policy documents', () => {
    const text = doc('README.md');
    for (const target of [
      'SECURITY.md',
      'CONTRIBUTING.md',
      'docs/decision-record.md',
      'docs/branch-protection.md',
    ]) {
      expect(text, target).toContain(`](${target})`);
      expect(repoFileExists(target), target).toBe(true);
    }
  });
});
