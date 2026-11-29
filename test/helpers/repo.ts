import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';

/** Absolute path of the repository root (two levels above this helper). */
export const REPO_ROOT = resolve(__dirname, '..', '..');

/** Absolute path of a repository-relative path. */
export function repoPath(relativePath: string): string {
  return resolve(REPO_ROOT, relativePath);
}

/** True when the repository-relative path exists. */
export function repoFileExists(relativePath: string): boolean {
  return existsSync(repoPath(relativePath));
}

/** Reads a repository-relative file as UTF-8 text. */
export function readRepoFile(relativePath: string): string {
  return readFileSync(repoPath(relativePath), 'utf8');
}

/** Reads and parses a repository-relative JSON file; the top level must be an object. */
export function readRepoJson(relativePath: string): Record<string, unknown> {
  const parsed: unknown = JSON.parse(readRepoFile(relativePath));
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error(`${relativePath} is not a JSON object`);
  }
  return parsed as Record<string, unknown>;
}

/** Returns the non-empty, non-comment lines of a line-oriented config file. */
export function readConfigLines(relativePath: string): string[] {
  return readRepoFile(relativePath)
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line !== '' && !line.startsWith('#'));
}
