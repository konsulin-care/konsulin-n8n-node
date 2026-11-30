/**
 * Docker CLI calls of the smoke test. No argument ever carries a secret:
 * the n8n encryption key reaches containers as `-e NAME` with its value
 * in the docker client's environment, so it never shows in a process list.
 */
import { spawnSync } from 'node:child_process';

/** The outcome of one docker CLI call. */
export interface DockerResult {
  readonly status: number;
  readonly stdout: string;
  readonly stderr: string;
}

/** The last lines of a CLI output, for error messages. */
function tail(text: string, lines = 6): string {
  return text.trim().split('\n').slice(-lines).join('\n');
}

/**
 * Runs `docker <args>` and waits for it.
 *
 * @param env - extra environment of the docker client (values for `-e NAME`)
 */
export function docker(
  args: readonly string[],
  env: Readonly<Record<string, string>> = {},
  timeoutMs = 300_000,
): DockerResult {
  const result = spawnSync('docker', args, {
    encoding: 'utf8',
    env: { ...process.env, ...env },
    timeout: timeoutMs,
    maxBuffer: 64 * 1024 * 1024,
  });
  return { status: result.status ?? -1, stdout: result.stdout, stderr: result.stderr };
}

/** Runs `docker <args>`; throws with the tail of its output unless it succeeds. */
export function dockerOk(
  args: readonly string[],
  env: Readonly<Record<string, string>> = {},
  timeoutMs?: number,
): string {
  const result = docker(args, env, timeoutMs);
  if (result.status !== 0) {
    const output = tail(`${result.stdout}\n${result.stderr}`);
    throw new Error(`docker ${args[0] ?? ''} failed (exit ${String(result.status)}):\n${output}`);
  }
  return result.stdout.trim();
}
