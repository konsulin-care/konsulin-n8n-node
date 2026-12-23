import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  ZOD_GHSA,
  ZOD_PATHS,
  advisory,
  moderateEntry,
  report,
  vulnerability,
  zodEntries,
  zodEntry,
} from '../../test/helpers/audit-fixtures';
import type { AllowlistEntry } from './audit-allowlist.mts';
import type { Advisory } from './audit-report.mts';
import { evaluateAudit, main } from './audit.mts';
import type { CheckIo, ExecResult } from './io.mts';

const zodAdvisory: Advisory = { id: ZOD_GHSA, package: 'zod', severity: 'high', paths: ZOD_PATHS };
const allowed = zodEntry() as unknown as AllowlistEntry;

/** Installed versions by package, matching the zod fixture by default. */
function installed(
  versions: Record<string, string[]> = { zod: ['3.25.76'] },
): Map<string, Set<string>> {
  return new Map(Object.entries(versions).map(([name, list]) => [name, new Set(list)]));
}

describe('evaluateAudit', () => {
  it('passes a high advisory covered on every path by an entry', () => {
    const result = evaluateAudit([zodAdvisory], [allowed], new Set(), installed());
    expect(result.errors).toEqual([]);
    expect(result.covered).toEqual([`${ZOD_GHSA} in zod (high, dev only, versions 3.25.76)`]);
  });

  it('fails when the versions installed differ from the entry versions', () => {
    const result = evaluateAudit(
      [zodAdvisory],
      [allowed],
      new Set(),
      installed({ zod: ['3.25.77'] }),
    );
    expect(result.covered).toEqual([]);
    expect(result.errors).toEqual([
      `${ZOD_GHSA} in zod: installed version 3.25.77 is not allowlisted`,
      `${ZOD_GHSA} in zod: stale allowlisted version 3.25.76`,
    ]);
  });

  it('fails uncovered high and critical advisories', () => {
    const critical: Advisory = {
      id: 'GHSA-cccc-dddd-eeee',
      package: 'x',
      severity: 'critical',
      paths: ['x'],
    };
    const noId: Advisory = { package: 'y', severity: 'high', paths: ['y'] };
    expect(evaluateAudit([zodAdvisory, critical, noId], [], new Set(), installed()).errors).toEqual(
      [
        `uncovered high advisory ${ZOD_GHSA} in zod`,
        'uncovered critical advisory GHSA-cccc-dddd-eeee in x',
        'high advisory in y has no GHSA id and cannot be allowlisted',
      ],
    );
  });

  it('fails a reported path the entry does not list, and a listed path no longer reported', () => {
    const moved: Advisory = { ...zodAdvisory, paths: [...ZOD_PATHS.slice(1), 'vitest>zod'] };
    expect(evaluateAudit([moved], [allowed], new Set(), installed()).errors).toEqual([
      `${ZOD_GHSA} in zod: path not allowlisted: vitest>zod`,
      `${ZOD_GHSA} in zod: stale allowlisted path: ${ZOD_PATHS[0] ?? ''}`,
    ]);
  });

  it('fails an entry with no current high or critical advisory', () => {
    const downgraded: Advisory = { ...zodAdvisory, severity: 'moderate' };
    for (const advisories of [[], [downgraded]]) {
      expect(evaluateAudit(advisories, [allowed], new Set(), installed()).errors).toEqual([
        `stale entry ${ZOD_GHSA} for zod: no current high or critical advisory (remove it)`,
      ]);
    }
  });

  it('fails an entry whose package is in the runtime tree', () => {
    expect(evaluateAudit([zodAdvisory], [allowed], new Set(['zod']), installed()).errors).toEqual([
      `${ZOD_GHSA}: zod is in the runtime dependency tree`,
    ]);
  });

  it('only warns about moderate and low advisories', () => {
    const moderate: Advisory = {
      id: 'GHSA-aaaa-bbbb-cccc',
      package: 'minimatch',
      severity: 'moderate',
      paths: ['minimatch'],
    };
    const result = evaluateAudit([moderate], [], new Set(), installed());
    expect(result.errors).toEqual([]);
    expect(result.warnings).toEqual([
      'moderate advisory GHSA-aaaa-bbbb-cccc in minimatch (not gated)',
    ]);
  });
});

describe('audit check program', () => {
  let root: string;
  let lines: { out: string[]; err: string[] };
  let calls: string[];

  function io(outputs: Record<string, ExecResult>): CheckIo {
    return {
      cwd: root,
      out: (line) => lines.out.push(line),
      err: (line) => lines.err.push(line),
      exec: (command, args) => {
        const call = [command, ...args].join(' ');
        calls.push(call);
        const result = outputs[call];
        if (result === undefined) throw new Error(`unexpected command: ${call}`);
        return result;
      },
      now: () => new Date('2026-12-01T10:00:00Z'),
    };
  }

  function ok(value: unknown, status = 0): ExecResult {
    return { status, stdout: Buffer.from(JSON.stringify(value)), stderr: '' };
  }

  const AUDIT = 'npm audit --json --include=dev --include=optional --include=peer';
  const RUNTIME_LS = 'npm ls --omit=dev --all --json';
  const FULL_LS = 'npm ls --all --json';
  const cleanRuntime = ok({ name: 'n8n-nodes-konsulin', version: '0.2.0' });

  function installedTree(zodVersion = '3.25.76'): ExecResult {
    return ok({
      name: 'n8n-nodes-konsulin',
      version: '0.2.0',
      dependencies: {
        'n8n-workflow': {
          version: '3.5.1',
          dependencies: {
            '@n8n/expression-runtime': {
              version: '1.5.1',
              dependencies: { zod: { version: zodVersion } },
            },
            zod: { version: zodVersion },
          },
        },
      },
    });
  }

  function outputs(
    audit: ExecResult,
    runtime: ExecResult = cleanRuntime,
    all: ExecResult = installedTree(),
  ): Record<string, ExecResult> {
    return { [AUDIT]: audit, [RUNTIME_LS]: runtime, [FULL_LS]: all };
  }

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'audit-check-'));
    lines = { out: [], err: [] };
    calls = [];
    writeFileSync(join(root, 'audit-allowlist.json'), JSON.stringify([zodEntry()]));
  });
  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  it('passes the covered zod chain, warns about moderates and audits the whole tree', () => {
    const run = io(outputs(ok(report(...zodEntries(), moderateEntry()), 1)));
    expect(main([], run), lines.err.join('\n')).toBe(0);
    expect(calls).toEqual([AUDIT, RUNTIME_LS, FULL_LS]);
    expect(lines.out).toContain(
      'audit: warning: moderate advisory GHSA-aaaa-bbbb-cccc in minimatch (not gated)',
    );
    expect(lines.out).toContain(
      `audit: allowlisted: ${ZOD_GHSA} in zod (high, dev only, versions 3.25.76)`,
    );
    expect(lines.out.at(-1)).toBe(
      'audit: no unreviewed high or critical advisories (2 advisories)',
    );
  });

  it('fails when the tree installs a version the entry does not cover', () => {
    const run = io(outputs(ok(report(...zodEntries()), 1), cleanRuntime, installedTree('3.25.82')));
    expect(main([], run)).toBe(1);
    expect(lines.err).toContain(
      `audit: ${ZOD_GHSA} in zod: installed version 3.25.82 is not allowlisted`,
    );
    expect(lines.err).toContain(`audit: ${ZOD_GHSA} in zod: stale allowlisted version 3.25.76`);
  });

  it('fails a new uncovered high advisory next to the covered one', () => {
    const extra = report(
      ...zodEntries(),
      vulnerability('zod2', 'high', true, [advisory('zod2', 'GHSA-zzzz-yyyy-xxxx', 'high')], []),
    );
    expect(main([], io(outputs(ok(extra, 1))))).toBe(1);
    expect(lines.err).toContain('audit: uncovered high advisory GHSA-zzzz-yyyy-xxxx in zod2');
    expect(lines.err.at(-1)).toBe('audit: 1 problem(s); see audit-allowlist.json');
  });

  it('fails closed when npm audit, npm ls or the allowlist cannot be read', () => {
    const report1 = ok(report(...zodEntries()), 1);
    const failed = { status: 2, stdout: Buffer.alloc(0), stderr: '' };
    expect(main([], io(outputs(ok({ error: { code: 'ENOTFOUND' } }, 1))))).toBe(1);
    expect(main([], io(outputs(failed)))).toBe(1);
    expect(main([], io(outputs(report1, ok({}, 1))))).toBe(1);
    expect(main([], io(outputs(report1, cleanRuntime, ok({}, 1))))).toBe(1);
    expect(main([], io(outputs(report1, cleanRuntime, ok([], 0))))).toBe(1);
    rmSync(join(root, 'audit-allowlist.json'));
    expect(main([], io(outputs(report1)))).toBe(1);
    expect(lines.err.at(-1)).toBe('audit: error: audit-allowlist.json is missing');
    expect(main(['--extra'], io({}))).toBe(2);
  });
});
