/**
 * Reads `npm audit --json` (report version 2) and `npm ls --json` output for
 * the `qc --audit` gate. Anything unexpected fails closed with a CheckError.
 *
 * Paths follow npm's own `effects` graph: from each direct dependency down to
 * the vulnerable package, written `direct>...>package`.
 */
import { CheckError } from './io.mts';

/** One advisory affecting one package. `id` is absent when npm gives no GHSA id. */
export interface Advisory {
  id?: string;
  package: string;
  severity: string;
  paths: string[];
}

interface Vulnerability {
  name: string;
  severity: string;
  isDirect: boolean;
  via: (string | Record<string, unknown>)[];
  effects: string[];
}

const SEVERITIES = ['info', 'low', 'moderate', 'high', 'critical'];
const GHSA_IN_URL = /\/(GHSA(?:-[0-9a-z]{4}){3})$/;

/** True for the severities the gate blocks on. */
export function isGated(severity: string): boolean {
  return severity === 'high' || severity === 'critical';
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === 'string');
}

function readVulnerability(key: string, value: unknown): Vulnerability {
  const bad = (what: string): CheckError =>
    new CheckError(`unexpected npm audit report: ${key} ${what}`);
  if (!isRecord(value)) throw bad('is not an object');
  const { name, severity, isDirect, via, effects } = value;
  if (name !== key) throw bad('has a mismatched name');
  if (typeof severity !== 'string' || !SEVERITIES.includes(severity)) throw bad('severity');
  if (typeof isDirect !== 'boolean') throw bad('isDirect');
  if (!isStringArray(effects)) throw bad('effects');
  if (!Array.isArray(via)) throw bad('via');
  for (const item of via) {
    if (typeof item === 'string') continue;
    if (!isRecord(item) || typeof item['name'] !== 'string' || typeof item['url'] !== 'string') {
      throw bad('advisory');
    }
    if (typeof item['severity'] !== 'string' || !SEVERITIES.includes(item['severity'])) {
      throw bad('advisory severity');
    }
  }
  return { name, severity, isDirect, via: via as Vulnerability['via'], effects };
}

function pathsTo(vulnerabilities: ReadonlyMap<string, Vulnerability>, pkg: string): string[] {
  const paths = new Set<string>();
  const walk = (name: string, below: string[]): void => {
    const chain = [name, ...below];
    const entry = vulnerabilities.get(name);
    const parents = (entry?.effects ?? []).filter((parent) => !chain.includes(parent));
    if (entry === undefined || entry.isDirect || parents.length === 0) paths.add(chain.join('>'));
    for (const parent of parents) walk(parent, chain);
  };
  walk(pkg, []);
  return [...paths].sort();
}

/** Severities of the advisories reachable through `via` from one entry. */
function explainingSeverities(
  vulnerabilities: ReadonlyMap<string, Vulnerability>,
  name: string,
  seen = new Set<string>(),
): string[] {
  seen.add(name);
  const severities: string[] = [];
  for (const item of vulnerabilities.get(name)?.via ?? []) {
    if (typeof item !== 'string') severities.push(String(item['severity']));
    else if (!seen.has(item)) severities.push(...explainingSeverities(vulnerabilities, item, seen));
  }
  return severities;
}

/**
 * Extracts the advisories (deduplicated by id and package) with their paths,
 * plus problems: high or critical entries that no such advisory explains.
 */
export function readAuditReport(report: unknown): { advisories: Advisory[]; problems: string[] } {
  if (!isRecord(report) || Object.hasOwn(report, 'error')) {
    throw new CheckError('npm audit did not return a report');
  }
  const raw = report['vulnerabilities'];
  if (report['auditReportVersion'] !== 2 || !isRecord(raw)) {
    throw new CheckError('unexpected npm audit report version or shape');
  }
  const vulnerabilities = new Map(
    Object.entries(raw).map(([key, value]) => [key, readVulnerability(key, value)] as const),
  );
  const advisories = new Map<string, Advisory>();
  const problems: string[] = [];
  for (const entry of vulnerabilities.values()) {
    for (const item of entry.via) {
      if (typeof item === 'string') continue;
      const pkg = String(item['name']);
      const id = GHSA_IN_URL.exec(String(item['url']))?.[1];
      const key = `${id ?? String(item['url'])} ${pkg}`;
      if (advisories.has(key)) continue;
      const paths = pathsTo(vulnerabilities, pkg);
      const severity = String(item['severity']);
      advisories.set(
        key,
        id === undefined
          ? { package: pkg, severity, paths }
          : { id, package: pkg, severity, paths },
      );
    }
    if (
      isGated(entry.severity) &&
      !explainingSeverities(vulnerabilities, entry.name).some(isGated)
    ) {
      problems.push(
        `${entry.name} is reported ${entry.severity} but no high or critical advisory explains it`,
      );
    }
  }
  return { advisories: [...advisories.values()], problems };
}

/**
 * Every package name in an `npm ls --json` tree mapped to the versions
 * installed for it (the root itself excluded). Fails closed on garbage.
 */
export function installedVersions(tree: unknown): Map<string, Set<string>> {
  const versions = new Map<string, Set<string>>();
  const walk = (node: unknown): void => {
    if (!isRecord(node)) throw new CheckError('unexpected npm ls output');
    const dependencies = node['dependencies'] ?? {};
    if (!isRecord(dependencies)) throw new CheckError('unexpected npm ls output');
    for (const [name, child] of Object.entries(dependencies)) {
      if (!isRecord(child)) throw new CheckError('unexpected npm ls output');
      const version = child['version'];
      if (typeof version === 'string') {
        const seen = versions.get(name) ?? new Set<string>();
        seen.add(version);
        versions.set(name, seen);
      } else if (Object.keys(child).length > 0) {
        // npm ls prints `{}` for an optional peer that is not installed.
        throw new CheckError('unexpected npm ls output');
      }
      walk(child);
    }
  };
  walk(tree);
  return versions;
}

/** Every package name in an `npm ls --json` tree (the root itself excluded). */
export function runtimePackages(tree: unknown): Set<string> {
  const names = new Set<string>();
  const walk = (node: unknown): void => {
    if (!isRecord(node)) throw new CheckError('unexpected npm ls output');
    const dependencies = node['dependencies'] ?? {};
    if (!isRecord(dependencies)) throw new CheckError('unexpected npm ls output');
    for (const [name, child] of Object.entries(dependencies)) {
      names.add(name);
      walk(child);
    }
  };
  walk(tree);
  return names;
}
