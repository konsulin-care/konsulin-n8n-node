/**
 * Builders for constructed `npm audit --json` (report version 2) and
 * `npm ls --json` outputs, shaped like npm 11's. Tests never run npm audit.
 */

/** GHSA id of the real zod advisory the committed allowlist covers. */
export const ZOD_GHSA = 'GHSA-mrhx-c7xc-m3w5';

/** The paths npm's effects graph yields for zod in this repository. */
export const ZOD_PATHS = [
  '@n8n/eslint-plugin-community-nodes>n8n-workflow>@n8n/expression-runtime>zod',
  '@n8n/eslint-plugin-community-nodes>n8n-workflow>zod',
  'n8n-workflow>@n8n/expression-runtime>zod',
  'n8n-workflow>zod',
];

/** An advisory object as it appears in a vulnerability's `via` list. */
export function advisory(name: string, ghsa: string, severity: string): Record<string, unknown> {
  return {
    source: 1000001,
    name,
    dependency: name,
    title: `fixture advisory for ${name}`,
    url: `https://github.com/advisories/${ghsa}`,
    severity,
    cwe: [],
    cvss: { score: 0, vectorString: null },
    range: '<99.0.0',
  };
}

/** A vulnerability entry keyed by package name. */
export function vulnerability(
  name: string,
  severity: string,
  isDirect: boolean,
  via: unknown[],
  effects: string[],
): Record<string, unknown> {
  return {
    name,
    severity,
    isDirect,
    via,
    effects,
    range: '*',
    nodes: [`node_modules/${name}`],
    fixAvailable: false,
  };
}

/** Wraps vulnerability entries into a report. */
export function report(...entries: Record<string, unknown>[]): Record<string, unknown> {
  const vulnerabilities: Record<string, unknown> = {};
  for (const entry of entries) vulnerabilities[String(entry['name'])] = entry;
  return { auditReportVersion: 2, vulnerabilities, metadata: {} };
}

/** The zod chain as npm reports it today: one high advisory, propagated upward. */
export function zodEntries(severity = 'high'): Record<string, unknown>[] {
  return [
    vulnerability(
      'zod',
      severity,
      false,
      [advisory('zod', ZOD_GHSA, severity)],
      ['@n8n/expression-runtime', 'n8n-workflow'],
    ),
    vulnerability('@n8n/expression-runtime', severity, false, ['zod'], ['n8n-workflow']),
    vulnerability(
      'n8n-workflow',
      severity,
      true,
      ['@n8n/expression-runtime', 'zod'],
      ['@n8n/eslint-plugin-community-nodes'],
    ),
    vulnerability('@n8n/eslint-plugin-community-nodes', severity, true, ['n8n-workflow'], []),
  ];
}

/** A moderate advisory on a direct dev dependency. */
export function moderateEntry(): Record<string, unknown> {
  return vulnerability(
    'minimatch',
    'moderate',
    true,
    [advisory('minimatch', 'GHSA-aaaa-bbbb-cccc', 'moderate')],
    [],
  );
}

/** A committed-style allowlist entry for the zod advisory. */
export function zodEntry(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: ZOD_GHSA,
    package: 'zod',
    paths: [...ZOD_PATHS],
    scope: 'dev',
    reason: 'Reachable only through the dev/peer dependency n8n-workflow; never shipped.',
    expires: '2027-01-31',
    reviewed: '2026-11-29',
    ...overrides,
  };
}
