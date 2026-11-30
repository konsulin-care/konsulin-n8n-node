/**
 * `qc --pack`: packs the package for real into a temp dir and checks what
 * would ship. The file list must stay within dist/ (compiled JavaScript and
 * icons only) plus package.json, README.md and LICENSE; the packed
 * package.json must have no dependency fields and no lifecycle scripts.
 *
 * It never builds: without dist/ it fails and asks for `qc --build`, so a
 * pack check can never pass on output it produced itself.
 */
import { lstatSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { CheckError, reportErrors } from './io.mts';
import type { CheckIo } from './io.mts';

/** Root files npm may add next to dist/. */
const ROOT_FILES: ReadonlySet<string> = new Set(['package.json', 'README.md', 'LICENSE']);

/** File types allowed under dist/: compiled code and node icons. */
const DIST_EXTENSIONS = ['.js', '.svg'];

/** Manifest fields that would pull code in at install time. */
const DEPENDENCY_FIELDS = [
  'dependencies',
  'optionalDependencies',
  'bundleDependencies',
  'bundledDependencies',
];

/** npm lifecycle script names that run implicitly (install, pack, publish, version). */
export const LIFECYCLE_SCRIPTS: readonly string[] = [
  'preinstall',
  'install',
  'postinstall',
  'prepublish',
  'preprepare',
  'prepare',
  'postprepare',
  'prepublishOnly',
  'prepack',
  'postpack',
  'publish',
  'postpublish',
  'preuninstall',
  'uninstall',
  'postuninstall',
  'preversion',
  'version',
  'postversion',
  'dependencies',
];

const TARBALL_NAME = /^[A-Za-z0-9._-]+\.tgz$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function distProblem(path: string): string | undefined {
  const segments = path.split('/');
  const name = segments.at(-1) ?? '';
  if (segments.some((segment) => segment === '' || segment === '.' || segment === '..')) {
    return 'unexpected path';
  }
  if (name.includes('.test.')) return 'test file';
  if (name.endsWith('.map')) return 'source map';
  if (segments.slice(1).some((segment) => segment === 'test' || segment === 'vectors')) {
    return 'test data';
  }
  if (!DIST_EXTENSIONS.some((extension) => name.endsWith(extension))) {
    return 'unexpected file type';
  }
  return undefined;
}

/** Problems with the packed file list, as `path: reason` lines in input order. */
export function checkPackFiles(paths: readonly string[]): string[] {
  const problems: string[] = [];
  for (const path of paths) {
    if (ROOT_FILES.has(path)) continue;
    const problem = path.startsWith('dist/') ? distProblem(path) : 'outside the allowlist';
    if (problem !== undefined) problems.push(`${path}: ${problem}`);
  }
  if (!paths.includes('package.json')) problems.push('package.json: missing from the tarball');
  return problems;
}

/** Problems with the package.json inside the tarball. */
export function checkPackedManifest(manifest: unknown): string[] {
  if (!isRecord(manifest)) return ['package.json: not a JSON object'];
  const problems = DEPENDENCY_FIELDS.filter((field) => Object.hasOwn(manifest, field)).map(
    (field) => `package.json: has ${field}`,
  );
  if (Object.hasOwn(manifest, 'scripts')) {
    const scripts = manifest['scripts'];
    if (!isRecord(scripts)) return [...problems, 'package.json: scripts is not an object'];
    for (const name of LIFECYCLE_SCRIPTS) {
      if (Object.hasOwn(scripts, name)) problems.push(`package.json: lifecycle script ${name}`);
    }
  }
  return problems;
}

/** Parses `npm pack --json` output: exactly one entry, no bundled dependencies. */
export function parsePackJson(output: string): { filename: string; files: string[] } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(output);
  } catch {
    throw new CheckError('npm pack did not print JSON');
  }
  if (!Array.isArray(parsed) || parsed.length !== 1 || !isRecord(parsed[0])) {
    throw new CheckError('npm pack must report exactly one package');
  }
  const entry = parsed[0];
  const filename = entry['filename'];
  if (typeof filename !== 'string' || !TARBALL_NAME.test(filename)) {
    throw new CheckError('npm pack reported an unexpected tarball name');
  }
  const bundled = entry['bundled'] ?? [];
  if (!Array.isArray(bundled) || bundled.length > 0) {
    throw new CheckError('the package bundles dependencies');
  }
  const files = entry['files'];
  if (!Array.isArray(files)) throw new CheckError('npm pack reported no file list');
  const paths = files.map((file: unknown) => (isRecord(file) ? file['path'] : undefined));
  if (!paths.every((path): path is string => typeof path === 'string')) {
    throw new CheckError('npm pack reported a file without a path');
  }
  return { filename, files: paths };
}

function isDirectory(path: string): boolean {
  try {
    return lstatSync(path).isDirectory();
  } catch {
    return false;
  }
}

function inspectTarball(io: CheckIo, destination: string): string[] {
  const packed = io.exec('npm', [
    'pack',
    '--json',
    '--ignore-scripts',
    '--pack-destination',
    destination,
  ]);
  if (packed.status !== 0) throw new CheckError('npm pack failed');
  const { filename, files } = parsePackJson(packed.stdout.toString('utf8'));
  const extracted = io.exec('tar', ['-xzOf', join(destination, filename), 'package/package.json']);
  if (extracted.status !== 0) throw new CheckError('cannot read package.json from the tarball');
  let manifest: unknown;
  try {
    manifest = JSON.parse(extracted.stdout.toString('utf8'));
  } catch {
    throw new CheckError('the packed package.json is not JSON');
  }
  const problems = [...checkPackFiles(files), ...checkPackedManifest(manifest)];
  if (problems.length === 0) {
    io.out(`pack: ${String(files.length)} file(s) in ${filename}`);
    for (const file of [...files].sort()) io.out(`  ${file}`);
  }
  return problems;
}

/** CLI: `run.mts pack`, run in the package root. */
export function main(args: readonly string[], io: CheckIo): number {
  if (args.length > 0) {
    io.err('usage: run.mts pack');
    return 2;
  }
  return reportErrors('pack', io, () => {
    if (!isDirectory(join(io.cwd, 'dist'))) {
      throw new CheckError('dist/ is missing: run `mise run qc -- --build` first');
    }
    const destination = mkdtempSync(join(tmpdir(), 'qc-pack-'));
    try {
      const problems = inspectTarball(io, destination);
      for (const problem of problems) io.err(`pack: ${problem}`);
      if (problems.length > 0) {
        io.err(`pack: ${String(problems.length)} problem(s) in the package`);
        return 1;
      }
      return 0;
    } finally {
      rmSync(destination, { recursive: true, force: true });
    }
  });
}
