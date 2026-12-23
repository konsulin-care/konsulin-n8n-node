import { describe, expect, it } from 'vitest';

import { ZOD_GHSA, zodEntry } from '../../test/helpers/audit-fixtures';
import { MAX_ALLOWLIST_DAYS, parseAllowlist } from './audit-allowlist.mts';

const TODAY = '2026-12-01';

function problemsOf(entries: unknown, today = TODAY): string[] {
  return parseAllowlist(JSON.stringify(entries), today).problems;
}

describe('parseAllowlist', () => {
  it('accepts a well-formed, unexpired entry and returns it typed', () => {
    const parsed = parseAllowlist(JSON.stringify([zodEntry()]), TODAY);
    expect(parsed.problems).toEqual([]);
    expect(parsed.entries).toEqual([zodEntry()]);
    expect(MAX_ALLOWLIST_DAYS).toBe(90);
  });

  it('accepts the committed zod entry with its versions and justification', () => {
    const parsed = parseAllowlist(JSON.stringify([zodEntry()]), TODAY);
    expect(parsed.problems).toEqual([]);
    expect(parsed.entries[0]).toMatchObject({
      package: 'zod',
      versions: ['3.25.76'],
      justification: 'component_not_present',
    });
  });

  it('accepts an empty allowlist and an entry on its expiry day', () => {
    expect(problemsOf([])).toEqual([]);
    expect(problemsOf([zodEntry()], '2027-01-31')).toEqual([]);
  });

  it('fails an expired entry', () => {
    expect(problemsOf([zodEntry()], '2027-02-01')).toEqual([
      `entry 1 (${ZOD_GHSA}): expired on 2027-01-31; review it again or remove it`,
    ]);
  });

  it('rejects a file that is not a JSON array of objects', () => {
    expect(parseAllowlist('{', TODAY).problems).toEqual(['audit-allowlist.json is not JSON']);
    expect(problemsOf({ entries: [] })).toEqual(['audit-allowlist.json must be a JSON array']);
    expect(problemsOf(['x'])).toEqual(['entry 1: not an object']);
  });

  it.each([
    ['an unknown key', { note: 'x' }, 'unexpected key note'],
    ['a missing key', { scope: undefined }, 'missing key scope'],
    ['a malformed id', { id: 'CVE-2026-1' }, 'id must be a GHSA id'],
    ['a malformed package name', { package: 'Zod Pkg' }, 'package must be an npm package name'],
    ['empty paths', { paths: [] }, 'paths must be a non-empty array of unique strings'],
    [
      'duplicate paths',
      { paths: ['n8n-workflow>zod', 'n8n-workflow>zod'] },
      'paths must be a non-empty array of unique strings',
    ],
    [
      'a path ending elsewhere',
      { paths: ['n8n-workflow>other'] },
      'path n8n-workflow>other must end at zod',
    ],
    [
      'a path with an empty segment',
      { paths: ['n8n-workflow>>zod'] },
      'path n8n-workflow>>zod has an invalid segment',
    ],
    [
      'empty versions',
      { versions: [] },
      'versions must be a non-empty array of unique exact versions',
    ],
    [
      'duplicate versions',
      { versions: ['3.25.76', '3.25.76'] },
      'versions must be a non-empty array of unique exact versions',
    ],
    [
      'a version range instead of an exact version',
      { versions: ['^3.25.76'] },
      'version ^3.25.76 is not an exact version',
    ],
    ['a runtime scope', { scope: 'runtime' }, 'scope must be "dev"'],
    [
      'an unknown justification',
      { justification: 'because-we-said-so' },
      'justification must be one of component_not_present, vulnerable_code_not_present, vulnerable_code_not_in_execute_path, vulnerable_code_cannot_be_controlled_by_adversary, inline_mitigations_already_exist',
    ],
    [
      'a short reason',
      { reason: 'dev only' },
      'reason must explain the exception (20+ characters)',
    ],
    ['an impossible date', { expires: '2027-02-30' }, 'expires must be a YYYY-MM-DD date'],
    [
      'a reviewed date in the future',
      { reviewed: '2026-12-02', expires: '2027-01-02' },
      'reviewed is in the future',
    ],
    ['an expiry before review', { expires: '2026-11-28' }, 'expires must not be before reviewed'],
    [
      'an expiry over 90 days out',
      { expires: '2027-02-28' },
      'expires must be at most 90 days after reviewed',
    ],
  ])('rejects %s', (_name, overrides, problem) => {
    const entry = zodEntry(overrides);
    for (const [key, value] of Object.entries(entry)) {
      if (value === undefined) Reflect.deleteProperty(entry, key);
    }
    expect(problemsOf([entry])).toContain(`entry 1 (${String(entry['id'])}): ${problem}`);
  });

  it('rejects two entries for the same advisory and package', () => {
    expect(problemsOf([zodEntry(), zodEntry()])).toEqual([
      `entry 2 (${ZOD_GHSA}): duplicates entry 1`,
    ]);
  });

  it('returns no entries when any problem is found', () => {
    expect(parseAllowlist(JSON.stringify([zodEntry(), { id: 'x' }]), TODAY).entries).toEqual([]);
  });
});
