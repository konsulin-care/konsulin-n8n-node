/**
 * `qc --secrets`, second half: the forbidden-content check over the staged
 * blobs or every tracked file (gitleaks is the first half). Rules live in
 * forbidden-rules.mts; output names file, line and rule id only.
 */
import { lstatSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { formatFinding, parseDenylist, scanFile } from './forbidden-rules.mts';
import type { DenylistPattern } from './forbidden-rules.mts';
import { parseScopeArgs, reportErrors } from './io.mts';
import type { CheckIo } from './io.mts';
import { readScope } from './repo-files.mts';

/** Git-ignored, maintainer-only denylist at the repository root. */
export const LOCAL_DENYLIST = '.forbidden-local.txt';

/** Loads the local denylist when it exists as a regular file; none otherwise. */
export function loadDenylist(root: string): DenylistPattern[] {
  const file = join(root, LOCAL_DENYLIST);
  try {
    if (!lstatSync(file).isFile()) return [];
  } catch {
    return [];
  }
  return parseDenylist(readFileSync(file, 'utf8'));
}

/** CLI: `run.mts forbidden-content --scope staged|all`. */
export function main(args: readonly string[], io: CheckIo): number {
  const scope = parseScopeArgs(args);
  if (scope === undefined) {
    io.err('usage: run.mts forbidden-content --scope staged|all');
    return 2;
  }
  return reportErrors('forbidden-content', io, () => {
    const denylist = loadDenylist(io.cwd);
    const files = readScope(io, scope);
    const findings = files.flatMap(({ path, content }) => scanFile(path, content, denylist));
    for (const finding of findings) io.err(`forbidden-content: ${formatFinding(finding)}`);
    const checked = `${String(files.length)} file(s)`;
    const local =
      denylist.length > 0 ? `, local denylist: ${String(denylist.length)} pattern(s)` : '';
    if (findings.length > 0) {
      io.err(`forbidden-content: ${String(findings.length)} finding(s) in ${checked}${local}`);
      return 1;
    }
    io.out(`forbidden-content: checked ${checked}${local}`);
    return 0;
  });
}
