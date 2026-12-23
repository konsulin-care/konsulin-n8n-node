/**
 * `qc --audit`: npm audit over the whole dependency tree, gated at high.
 *
 * A high or critical advisory passes only when audit-allowlist.json has an
 * entry for the same GHSA id and package that lists exactly the dependency
 * paths npm reports and the exact versions installed, and the package is
 * absent from the runtime tree. Stale entries, stale paths and version
 * mismatches fail too, so the allowlist cannot rot. Moderate and lower
 * advisories are printed as warnings only.
 */
import { lstatSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { parseAllowlist } from './audit-allowlist.mts';
import type { AllowlistEntry } from './audit-allowlist.mts';
import { installedVersions, isGated, readAuditReport, runtimePackages } from './audit-report.mts';
import type { Advisory } from './audit-report.mts';
import { CheckError, reportErrors } from './io.mts';
import type { CheckIo, ExecResult } from './io.mts';

/** The committed allowlist, at the repository root. */
export const ALLOWLIST_FILE = 'audit-allowlist.json';

/** Outcome of comparing advisories with the allowlist. */
export interface AuditEvaluation {
  errors: string[];
  warnings: string[];
  covered: string[];
}

/** Compares the current advisories with the allowlist and the installed tree. */
export function evaluateAudit(
  advisories: readonly Advisory[],
  entries: readonly AllowlistEntry[],
  runtime: ReadonlySet<string>,
  installed: ReadonlyMap<string, ReadonlySet<string>>,
): AuditEvaluation {
  const result: AuditEvaluation = { errors: [], warnings: [], covered: [] };
  const gated = advisories.filter((advisory) => isGated(advisory.severity));
  for (const advisory of advisories.filter((item) => !isGated(item.severity))) {
    const name = advisory.id ?? 'without a GHSA id';
    result.warnings.push(
      `${advisory.severity} advisory ${name} in ${advisory.package} (not gated)`,
    );
  }
  for (const { id, package: pkg, severity, paths } of gated) {
    if (id === undefined) {
      result.errors.push(`${severity} advisory in ${pkg} has no GHSA id and cannot be allowlisted`);
      continue;
    }
    const entry = entries.find((item) => item.id === id && item.package === pkg);
    if (entry === undefined) {
      result.errors.push(`uncovered ${severity} advisory ${id} in ${pkg}`);
      continue;
    }
    const missing = paths.filter((path) => !entry.paths.includes(path));
    const stale = entry.paths.filter((path) => !paths.includes(path));
    for (const path of missing)
      result.errors.push(`${id} in ${pkg}: path not allowlisted: ${path}`);
    for (const path of stale)
      result.errors.push(`${id} in ${pkg}: stale allowlisted path: ${path}`);
    const present = [...(installed.get(pkg) ?? [])].sort();
    const unlisted = present.filter((version) => !entry.versions.includes(version));
    const absent = entry.versions.filter((version) => !present.includes(version));
    for (const version of unlisted)
      result.errors.push(`${id} in ${pkg}: installed version ${version} is not allowlisted`);
    for (const version of absent)
      result.errors.push(`${id} in ${pkg}: stale allowlisted version ${version}`);
    if (
      missing.length === 0 &&
      stale.length === 0 &&
      unlisted.length === 0 &&
      absent.length === 0
    ) {
      result.covered.push(
        `${id} in ${pkg} (${severity}, ${entry.scope} only, versions ${entry.versions.join(', ')})`,
      );
    }
  }
  for (const entry of entries) {
    if (!gated.some((advisory) => advisory.id === entry.id && advisory.package === entry.package)) {
      result.errors.push(
        `stale entry ${entry.id} for ${entry.package}: no current high or critical advisory (remove it)`,
      );
    }
    if (runtime.has(entry.package)) {
      result.errors.push(`${entry.id}: ${entry.package} is in the runtime dependency tree`);
    }
  }
  return result;
}

function parseJsonOutput(result: ExecResult, what: string): unknown {
  try {
    return JSON.parse(result.stdout.toString('utf8'));
  } catch {
    throw new CheckError(`${what} did not print JSON`);
  }
}

function readAllowlistText(root: string): string {
  const file = join(root, ALLOWLIST_FILE);
  try {
    if (!lstatSync(file).isFile()) throw new CheckError(`${ALLOWLIST_FILE} is not a regular file`);
  } catch (error) {
    if (error instanceof CheckError) throw error;
    throw new CheckError(`${ALLOWLIST_FILE} is missing`);
  }
  return readFileSync(file, 'utf8');
}

/** CLI: `run.mts audit`, run in the repository root. */
export function main(args: readonly string[], io: CheckIo): number {
  if (args.length > 0) {
    io.err('usage: run.mts audit');
    return 2;
  }
  return reportErrors('audit', io, () => {
    // Explicit includes so an inherited omit=dev setting cannot shrink the tree.
    const audit = io.exec('npm', [
      'audit',
      '--json',
      '--include=dev',
      '--include=optional',
      '--include=peer',
    ]);
    if (audit.status !== 0 && audit.status !== 1) throw new CheckError('npm audit failed to run');
    const report = readAuditReport(parseJsonOutput(audit, 'npm audit'));
    const ls = io.exec('npm', ['ls', '--omit=dev', '--all', '--json']);
    if (ls.status !== 0) throw new CheckError('npm ls --omit=dev failed');
    const runtime = runtimePackages(parseJsonOutput(ls, 'npm ls'));
    const all = io.exec('npm', ['ls', '--all', '--json']);
    if (all.status !== 0) throw new CheckError('npm ls --all failed');
    const installed = installedVersions(parseJsonOutput(all, 'npm ls'));
    const allowlist = parseAllowlist(readAllowlistText(io.cwd));
    const evaluation = evaluateAudit(report.advisories, allowlist.entries, runtime, installed);

    for (const warning of evaluation.warnings) io.out(`audit: warning: ${warning}`);
    for (const covered of evaluation.covered) io.out(`audit: allowlisted: ${covered}`);
    const errors = [...report.problems, ...allowlist.problems, ...evaluation.errors];
    for (const error of errors) io.err(`audit: ${error}`);
    if (errors.length > 0) {
      io.err(`audit: ${String(errors.length)} problem(s); see ${ALLOWLIST_FILE}`);
      return 1;
    }
    io.out(
      `audit: no unreviewed high or critical advisories (${String(report.advisories.length)} advisories)`,
    );
    return 0;
  });
}
