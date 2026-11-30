/**
 * The reviewed, expiring exceptions to the `qc --audit` gate, kept in
 * audit-allowlist.json at the repository root: a JSON array of entries
 *
 *   { "id": "GHSA-....", "package": "name", "paths": ["a>b>name"],
 *     "scope": "dev", "reason": "...", "expires": "YYYY-MM-DD",
 *     "reviewed": "YYYY-MM-DD" }
 *
 * Every field is required and checked strictly; an entry expires at most
 * MAX_ALLOWLIST_DAYS after its review, and an expired entry fails the gate.
 */

/** A validated allowlist entry. */
export interface AllowlistEntry {
  id: string;
  package: string;
  paths: string[];
  scope: 'dev';
  reason: string;
  expires: string;
  reviewed: string;
}

/** Longest an exception may live between reviews. */
export const MAX_ALLOWLIST_DAYS = 90;

const KEYS = ['id', 'package', 'paths', 'scope', 'reason', 'expires', 'reviewed'];
const GHSA_ID = /^GHSA(?:-[0-9a-z]{4}){3}$/;
const PACKAGE_NAME = /^(?:@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/;
const DATE = /^\d{4}-\d{2}-\d{2}$/;
const DAY_MS = 86_400_000;
const MIN_REASON_LENGTH = 20;

function isDate(value: unknown): value is string {
  if (typeof value !== 'string' || !DATE.test(value)) return false;
  const parsed = new Date(`${value}T00:00:00Z`);
  return !Number.isNaN(parsed.getTime()) && parsed.toISOString().slice(0, 10) === value;
}

function daysBetween(from: string, to: string): number {
  return (Date.parse(`${to}T00:00:00Z`) - Date.parse(`${from}T00:00:00Z`)) / DAY_MS;
}

function pathProblems(paths: unknown, pkg: unknown): string[] {
  if (
    !Array.isArray(paths) ||
    paths.length === 0 ||
    !paths.every((path) => typeof path === 'string') ||
    new Set(paths).size !== paths.length
  ) {
    return ['paths must be a non-empty array of unique strings'];
  }
  const problems: string[] = [];
  for (const path of paths) {
    const segments = path.split('>');
    if (!segments.every((segment) => PACKAGE_NAME.test(segment))) {
      problems.push(`path ${path} has an invalid segment`);
    } else if (segments.at(-1) !== pkg) {
      problems.push(`path ${path} must end at ${String(pkg)}`);
    }
  }
  return problems;
}

function dateProblems(entry: Record<string, unknown>, today: string): string[] {
  const { expires, reviewed } = entry;
  const problems: string[] = [];
  if (!isDate(expires)) problems.push('expires must be a YYYY-MM-DD date');
  if (!isDate(reviewed)) problems.push('reviewed must be a YYYY-MM-DD date');
  if (!isDate(expires) || !isDate(reviewed)) return problems;
  if (reviewed > today) problems.push('reviewed is in the future');
  if (expires < reviewed) problems.push('expires must not be before reviewed');
  if (daysBetween(reviewed, expires) > MAX_ALLOWLIST_DAYS) {
    problems.push(`expires must be at most ${String(MAX_ALLOWLIST_DAYS)} days after reviewed`);
  }
  if (today > expires) problems.push(`expired on ${expires}; review it again or remove it`);
  return problems;
}

function entryProblems(entry: Record<string, unknown>, today: string): string[] {
  const problems: string[] = [];
  for (const key of Object.keys(entry)) {
    if (!KEYS.includes(key)) problems.push(`unexpected key ${key}`);
  }
  for (const key of KEYS) {
    if (!Object.hasOwn(entry, key)) problems.push(`missing key ${key}`);
  }
  if (typeof entry['id'] !== 'string' || !GHSA_ID.test(entry['id'])) {
    problems.push('id must be a GHSA id');
  }
  if (typeof entry['package'] !== 'string' || !PACKAGE_NAME.test(entry['package'])) {
    problems.push('package must be an npm package name');
  }
  problems.push(...pathProblems(entry['paths'], entry['package']));
  if (entry['scope'] !== 'dev') problems.push('scope must be "dev"');
  if (typeof entry['reason'] !== 'string' || entry['reason'].trim().length < MIN_REASON_LENGTH) {
    problems.push(`reason must explain the exception (${String(MIN_REASON_LENGTH)}+ characters)`);
  }
  problems.push(...dateProblems(entry, today));
  return problems;
}

/**
 * Parses and validates the allowlist as of `today` (YYYY-MM-DD, UTC).
 * Returns the entries only when there is no problem at all.
 */
export function parseAllowlist(
  text: string,
  today: string,
): { entries: AllowlistEntry[]; problems: string[] } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { entries: [], problems: ['audit-allowlist.json is not JSON'] };
  }
  if (!Array.isArray(parsed)) {
    return { entries: [], problems: ['audit-allowlist.json must be a JSON array'] };
  }
  const problems: string[] = [];
  const seen = new Map<string, number>();
  parsed.forEach((entry: unknown, index) => {
    const label = `entry ${String(index + 1)}`;
    if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) {
      problems.push(`${label}: not an object`);
      return;
    }
    const record = entry as Record<string, unknown>;
    const named = `${label} (${String(record['id'])})`;
    problems.push(...entryProblems(record, today).map((problem) => `${named}: ${problem}`));
    const key = `${String(record['id'])} ${String(record['package'])}`;
    const first = seen.get(key);
    if (first === undefined) seen.set(key, index + 1);
    else problems.push(`${named}: duplicates entry ${String(first)}`);
  });
  return problems.length > 0
    ? { entries: [], problems }
    : { entries: parsed as AllowlistEntry[], problems };
}
