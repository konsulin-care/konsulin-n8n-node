/**
 * Process boundary for the qc check programs: output, child processes and the
 * clock go through a `CheckIo`, so checks stay testable with fixtures.
 */
import { spawnSync } from 'node:child_process';

/** Result of a child process; stdout stays binary so blobs survive intact. */
export interface ExecResult {
  status: number | null;
  stdout: Buffer;
  stderr: string;
}

/** Everything a check may touch outside its own memory. */
export interface CheckIo {
  /** Root the check works on (the repository or package directory). */
  readonly cwd: string;
  /** Writes one line to stdout. */
  out(line: string): void;
  /** Writes one line to stderr. */
  err(line: string): void;
  /** Runs a command in `cwd` without a shell. */
  exec(command: string, args: readonly string[]): ExecResult;
  /** Current time. */
  now(): Date;
}

/** Signature every check program exports as `main`; returns the exit code. */
export type CheckMain = (args: readonly string[], io: CheckIo) => number;

/** A check failure that is reported as one line and exit code 1. */
export class CheckError extends Error {
  override name = 'CheckError';
}

/** Largest child-process output a check accepts (npm audit reports are big). */
const MAX_EXEC_BUFFER = 64 * 1024 * 1024;

/** Runs `command` in `cwd` with no shell, capturing binary stdout. */
export function execIn(cwd: string, command: string, args: readonly string[]): ExecResult {
  const result = spawnSync(command, args, {
    cwd,
    maxBuffer: MAX_EXEC_BUFFER,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  if (result.error !== undefined) {
    return { status: null, stdout: Buffer.alloc(0), stderr: result.error.message };
  }
  return { status: result.status, stdout: result.stdout, stderr: result.stderr.toString('utf8') };
}

/** The real process IO, rooted at the current working directory. */
export function processIo(): CheckIo {
  const cwd = process.cwd();
  return {
    cwd,
    out: (line) => process.stdout.write(`${line}\n`),
    err: (line) => process.stderr.write(`${line}\n`),
    exec: (command, args) => execIn(cwd, command, args),
    now: () => new Date(),
  };
}

/**
 * Parses the `--scope staged|all` arguments shared by the file checks.
 * Returns undefined for anything else (the caller prints usage, exit 2).
 */
export function parseScopeArgs(args: readonly string[]): 'staged' | 'all' | undefined {
  if (args.length !== 2 || args[0] !== '--scope') return undefined;
  const scope = args[1];
  return scope === 'staged' || scope === 'all' ? scope : undefined;
}

/** Runs `body`, turning a thrown CheckError into one error line and exit code 1. */
export function reportErrors(name: string, io: CheckIo, body: () => number): number {
  try {
    return body();
  } catch (error) {
    if (error instanceof CheckError) {
      io.err(`${name}: error: ${error.message}`);
      return 1;
    }
    throw error;
  }
}
