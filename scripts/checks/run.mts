/**
 * Entry point for the qc check programs, run by scripts/qc.sh with Node's
 * type stripping: `node scripts/checks/run.mts <check> [args]`.
 *
 * Check modules have no side effects; this file is the only one that runs
 * anything, so a check can never be skipped by a failed "is main" test.
 */
import { main as audit } from './audit.mts';
import { main as forbiddenContent } from './forbidden-content.mts';
import { processIo } from './io.mts';
import type { CheckMain } from './io.mts';
import { main as lines } from './lines.mts';
import { main as pack } from './pack.mts';

const CHECKS: Readonly<Record<string, CheckMain>> = {
  audit,
  'forbidden-content': forbiddenContent,
  lines,
  pack,
};

const [name, ...args] = process.argv.slice(2);
const check = name !== undefined && Object.hasOwn(CHECKS, name) ? CHECKS[name] : undefined;
if (check === undefined) {
  process.stderr.write(
    `usage: run.mts <check> [args]; checks: ${Object.keys(CHECKS).join(', ')}\n`,
  );
  process.exitCode = 2;
} else {
  process.exitCode = check(args, processIo());
}
