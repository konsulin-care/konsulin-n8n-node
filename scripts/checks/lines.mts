/**
 * `qc --lines`: every tracked text file stays within MAX_LINES lines. Only the
 * lockfile, the mirrored vectors under test/vectors/ and local pi state are
 * exempt.
 */
import { parseScopeArgs, reportErrors } from './io.mts';
import type { CheckIo } from './io.mts';
import { isBinary, readScope } from './repo-files.mts';
import type { ScopedFile } from './repo-files.mts';

/** Maximum number of lines per file. */
export const MAX_LINES = 300;

/** A file over the limit. */
export interface LineOffender {
  path: string;
  lines: number;
}

/** Counts lines: newline characters plus a final unterminated line, if any. */
export function countLines(content: Buffer): number {
  let lines = 0;
  for (const byte of content) {
    if (byte === 0x0a) lines += 1;
  }
  const last = content.at(-1);
  return last === undefined || last === 0x0a ? lines : lines + 1;
}

/** Local pi orchestrator state: the generated test tool it rewrites and commits, the workflow config, the KB outbox. */
const PI_STATE_PREFIX = '.pi/';

/** True for the paths the limit does not apply to. */
export function isLinesExempt(path: string): boolean {
  return (
    path === 'package-lock.json' ||
    path.startsWith('test/vectors/') ||
    path.startsWith(PI_STATE_PREFIX)
  );
}

/** Returns the text files over the limit, in input order; binary and exempt files are skipped. */
export function findLineOffenders(files: readonly ScopedFile[]): LineOffender[] {
  const offenders: LineOffender[] = [];
  for (const { path, content } of files) {
    if (isLinesExempt(path) || isBinary(content)) continue;
    const lines = countLines(content);
    if (lines > MAX_LINES) offenders.push({ path, lines });
  }
  return offenders;
}

/** CLI: `run.mts lines --scope staged|all`. */
export function main(args: readonly string[], io: CheckIo): number {
  const scope = parseScopeArgs(args);
  if (scope === undefined) {
    io.err('usage: run.mts lines --scope staged|all');
    return 2;
  }
  return reportErrors('lines', io, () => {
    const files: ScopedFile[] = [];
    for (const file of readScope(io, scope)) {
      if (file.content !== undefined) files.push({ path: file.path, content: file.content });
    }
    const offenders = findLineOffenders(files);
    for (const { path, lines } of offenders) {
      io.err(`lines: ${path}: ${String(lines)} lines (max ${String(MAX_LINES)})`);
    }
    if (offenders.length > 0) {
      io.err(`lines: ${String(offenders.length)} file(s) over ${String(MAX_LINES)} lines`);
      return 1;
    }
    io.out(`lines: checked ${String(files.length)} file(s)`);
    return 0;
  });
}
