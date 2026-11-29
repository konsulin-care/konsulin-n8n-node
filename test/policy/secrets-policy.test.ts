import { describe, expect, it } from 'vitest';

import { readConfigLines, repoFileExists } from '../helpers/repo';

describe('.gitleaks.toml', () => {
  it('extends the default ruleset and allowlists only the vectors path', () => {
    expect(repoFileExists('.gitleaks.toml')).toBe(true);
    const lines = readConfigLines('.gitleaks.toml');
    expect(lines).toContain('[extend]');
    expect(lines).toContain('useDefault = true');
    // Exactly one allowlist, holding exactly one path and nothing else that
    // could hide a finding (regexes, stopwords, commits, disabled rules).
    expect(lines.filter((line) => line === '[[allowlists]]')).toHaveLength(1);
    expect(lines.filter((line) => line.startsWith('[allowlist]'))).toEqual([]);
    expect(lines.filter((line) => line.startsWith('paths'))).toEqual([
      "paths = ['''^test/vectors/''']",
    ]);
    for (const key of ['regexes', 'stopwords', 'commits', 'disabledRules', 'regexTarget']) {
      expect(
        lines.filter((line) => line.startsWith(key)),
        key,
      ).toEqual([]);
    }
    expect(lines.filter((line) => line.startsWith('[[rules]]'))).toEqual([]);
  });

  it('has no ignore file that could suppress findings', () => {
    expect(repoFileExists('.gitleaksignore')).toBe(false);
  });
});
