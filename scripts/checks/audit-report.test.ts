import { describe, expect, it } from 'vitest';

import {
  ZOD_GHSA,
  ZOD_PATHS,
  advisory,
  moderateEntry,
  report,
  vulnerability,
  zodEntries,
} from '../../test/helpers/audit-fixtures';
import { installedVersions, readAuditReport, runtimePackages } from './audit-report.mts';
import { CheckError } from './io.mts';

describe('readAuditReport', () => {
  it('extracts each advisory with its id, package, severity and dependency paths', () => {
    const { advisories, problems } = readAuditReport(report(...zodEntries(), moderateEntry()));
    expect(problems).toEqual([]);
    expect(advisories).toEqual([
      { id: ZOD_GHSA, package: 'zod', severity: 'high', paths: ZOD_PATHS },
      {
        id: 'GHSA-aaaa-bbbb-cccc',
        package: 'minimatch',
        severity: 'moderate',
        paths: ['minimatch'],
      },
    ]);
  });

  it('reports an empty list for a clean tree', () => {
    expect(readAuditReport(report())).toEqual({ advisories: [], problems: [] });
  });

  it('keeps an advisory without a GHSA id, with no id', () => {
    const entry = advisory('left-pad', 'not-a-ghsa', 'critical');
    const { advisories } = readAuditReport(
      report(vulnerability('left-pad', 'critical', true, [entry], [])),
    );
    expect(advisories).toEqual([
      { package: 'left-pad', severity: 'critical', paths: ['left-pad'] },
    ]);
  });

  it('flags a high or critical entry that no advisory explains', () => {
    const { problems } = readAuditReport(
      report(vulnerability('ghost', 'high', true, ['missing'], [])),
    );
    expect(problems).toEqual([
      'ghost is reported high but no high or critical advisory explains it',
    ]);
  });

  it('fails closed on a report it does not understand', () => {
    for (const output of [
      [],
      { error: { code: 'ENOTFOUND', summary: 'request failed' } },
      { auditReportVersion: 1, vulnerabilities: {} },
      { auditReportVersion: 2 },
      report({ name: 'x', severity: 'severe', isDirect: true, via: [], effects: [] }),
      report({ name: 'x', severity: 'high', isDirect: 'yes', via: [], effects: [] }),
      report({ name: 'x', severity: 'high', isDirect: true, via: [{ name: 'x' }], effects: [] }),
    ]) {
      expect(() => readAuditReport(output), JSON.stringify(output)).toThrow(CheckError);
    }
  });
});

describe('installedVersions', () => {
  it('collects every installed version per package across the tree', () => {
    const tree = {
      name: 'n8n-nodes-konsulin',
      dependencies: {
        a: {
          version: '1.0.0',
          dependencies: { zod: { version: '3.0.0' } },
        },
        b: { version: '2.0.0', dependencies: { zod: { version: '4.6.7' } } },
      },
    };
    const versions = installedVersions(tree);
    expect([...(versions.get('zod') ?? [])].sort()).toEqual(['3.0.0', '4.6.7']);
    expect(versions.get('a')).toEqual(new Set(['1.0.0']));
  });

  it('skips uninstalled optional peers and fails closed on garbage', () => {
    expect(installedVersions({ name: 'n8n-nodes-konsulin', version: '0.1.0' }).size).toBe(0);
    expect(installedVersions({ dependencies: { a: {} } }).size).toBe(0);
    expect(() => installedVersions([])).toThrow(CheckError);
    expect(() => installedVersions({ dependencies: { a: 'x' } })).toThrow(CheckError);
    expect(() => installedVersions({ dependencies: { a: { dev: true } } })).toThrow(CheckError);
  });
});

describe('runtimePackages', () => {
  it('collects every package name in the runtime tree', () => {
    const tree = {
      name: 'n8n-nodes-konsulin',
      dependencies: { a: { version: '1.0.0', dependencies: { zod: { version: '3.0.0' } } } },
    };
    expect([...runtimePackages(tree)].sort()).toEqual(['a', 'zod']);
  });

  it('is empty for a root-only tree and fails closed on garbage', () => {
    expect(runtimePackages({ name: 'n8n-nodes-konsulin', version: '0.1.0' }).size).toBe(0);
    expect(() => runtimePackages([])).toThrow(CheckError);
    expect(() => runtimePackages({ dependencies: { a: 'x' } })).toThrow(CheckError);
  });
});
