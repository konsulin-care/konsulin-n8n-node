import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

import { repoPath } from './repo';

/** Result of a spawned process with text output. */
export interface RunResult {
  status: number | null;
  stdout: string;
  stderr: string;
}

/** A throwaway git repository under the OS temp dir, for check fixtures. */
export interface TempRepo {
  /** Absolute path of the work tree. */
  readonly root: string;
  /** Writes a file (creating parent dirs) relative to the work tree. */
  write(relativePath: string, content: string | Buffer): void;
  /** Runs git in the work tree; fails the test on a non-zero exit. Returns trimmed stdout. */
  git(...args: string[]): string;
  /** Stages everything and commits it (unsigned: fixture history only). */
  commitAll(message: string): void;
  /** Removes the repository. */
  remove(): void;
}

/**
 * Environment for child processes with every git, lefthook and qc variable
 * removed, so a test running inside a hook can never touch the real
 * repository's index or change a check's scope.
 */
export function cleanEnv(extra: Record<string, string> = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (/^(GIT_|LEFTHOOK|QC_)/.test(key)) continue;
    env[key] = value;
  }
  return { ...env, ...extra };
}

/** Runs a command with a clean environment and returns its text output. */
export function run(
  command: string,
  args: readonly string[],
  options: { cwd: string; env?: Record<string, string>; input?: string },
): RunResult {
  const result = spawnSync(command, args, {
    cwd: options.cwd,
    env: cleanEnv(options.env),
    encoding: 'utf8',
    timeout: 120_000,
    ...(options.input === undefined ? {} : { input: options.input }),
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

/** Node flags that enable type stripping where it is not on by default (Node < 22.18). */
export function typeStripFlags(): string[] {
  return process.features.typescript
    ? []
    : ['--experimental-strip-types', '--disable-warning=ExperimentalWarning'];
}

/** Runs `scripts/checks/run.mts <args>` with the current Node in `cwd`. */
export function runCheck(
  args: readonly string[],
  cwd: string,
  env: Record<string, string> = {},
): RunResult {
  const script = repoPath('scripts/checks/run.mts');
  return run(process.execPath, [...typeStripFlags(), script, ...args], { cwd, env });
}

/** Creates an empty git repository (branch main) in a fresh temp dir. */
export function createTempRepo(prefix: string): TempRepo {
  const root = mkdtempSync(join(tmpdir(), `${prefix}-`));
  const git = (...args: string[]): string => {
    const result = run(
      'git',
      [
        '-c',
        'commit.gpgsign=false',
        '-c',
        'user.name=fixture',
        '-c',
        'user.email=fixture@example.com',
        ...args,
      ],
      { cwd: root },
    );
    if (result.status !== 0) {
      throw new Error(`git ${args.join(' ')} failed: ${result.stderr}`);
    }
    return result.stdout.trim();
  };
  git('init', '-q', '-b', 'main');
  return {
    root,
    write(relativePath, content) {
      const file = join(root, relativePath);
      mkdirSync(dirname(file), { recursive: true });
      writeFileSync(file, content);
    },
    git,
    commitAll(message) {
      git('add', '-A');
      git('commit', '-q', '--allow-empty', '-m', message);
    },
    remove() {
      rmSync(root, { recursive: true, force: true });
    },
  };
}
