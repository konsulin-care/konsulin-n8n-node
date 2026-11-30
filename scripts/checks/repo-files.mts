/**
 * The files a check looks at. Staged scope reads the staged blobs (what the
 * commit will contain, whatever the work tree holds); all scope reads every
 * tracked file from the work tree.
 */
import { lstatSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { CheckError } from './io.mts';
import type { CheckIo } from './io.mts';

/** File scope of a check, as selected by QC_SCOPE. */
export type Scope = 'staged' | 'all';

/** A repository-relative path and its content in the selected scope. */
export interface ScopedFile {
  path: string;
  content: Buffer;
}

/** Bytes inspected for a NUL to tell binary from text (git's heuristic). */
const BINARY_SNIFF_BYTES = 8000;

/** True when the content looks binary (a NUL byte near the start). */
export function isBinary(content: Buffer): boolean {
  return content.subarray(0, BINARY_SNIFF_BYTES).includes(0);
}

function git(io: CheckIo, args: readonly string[], what: string): Buffer {
  const result = io.exec('git', args);
  if (result.status !== 0) throw new CheckError(`git cannot ${what}`);
  return result.stdout;
}

/**
 * Lists repository-relative paths in scope: staged additions, copies,
 * modifications and renames (never deletions), or every tracked path.
 */
export function listScopePaths(io: CheckIo, scope: Scope): string[] {
  const args =
    scope === 'staged'
      ? ['diff', '--cached', '--name-only', '--diff-filter=d', '-z']
      : ['ls-files', '--cached', '-z'];
  const listing = git(io, args, 'list the files in scope').toString('utf8');
  return [...new Set(listing.split('\0').filter((path) => path !== ''))];
}

/**
 * Reads one path in scope. Staged scope returns the staged blob (failing
 * closed when it cannot be read); all scope returns the work-tree file, or
 * undefined when it is missing or not a regular file (symlinks are never
 * followed).
 */
export function readScopeFile(io: CheckIo, scope: Scope, path: string): Buffer | undefined {
  if (scope === 'staged') {
    return git(io, ['cat-file', 'blob', `:${path}`], `read the staged blob of ${path}`);
  }
  const file = join(io.cwd, path);
  try {
    if (!lstatSync(file).isFile()) return undefined;
  } catch {
    return undefined;
  }
  return readFileSync(file);
}

/** Lists and reads every file in scope; unreadable work-tree paths come back without content. */
export function readScope(io: CheckIo, scope: Scope): { path: string; content?: Buffer }[] {
  return listScopePaths(io, scope).map((path) => {
    const content = readScopeFile(io, scope, path);
    return content === undefined ? { path } : { path, content };
  });
}
