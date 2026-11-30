import { existsSync, readdirSync } from 'node:fs';
import { isScalar, parseDocument, visit } from 'yaml';

import { readRepoFile, repoPath } from './repo';

/** Repository-relative directory of the GitHub Actions workflows. */
export const WORKFLOWS_DIR = '.github/workflows';

/** A `uses:` value found anywhere in a workflow, with its trailing comment. */
export interface UsesRef {
  value: unknown;
  /** The same-line comment after the value, trimmed ('' when there is none). */
  comment: string;
}

/** One workflow file, parsed strictly as YAML 1.2. */
export interface Workflow {
  /** Repository-relative path. */
  path: string;
  /** Raw file text. */
  text: string;
  /** The document as plain data. */
  data: Record<string, unknown>;
  /** Every `uses:` in the document, in order. */
  uses: UsesRef[];
}

/** True for a plain object (not null, not an array). */
export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Returns `value` as an object or throws with `label`. */
export function asRecord(value: unknown, label: string): Record<string, unknown> {
  if (!isRecord(value)) throw new Error(`${label} must be a mapping`);
  return value;
}

/** Repository-relative paths of the workflow files (*.yml, *.yaml), sorted. */
export function workflowPaths(): string[] {
  if (!existsSync(repoPath(WORKFLOWS_DIR))) return [];
  return readdirSync(repoPath(WORKFLOWS_DIR))
    .filter((name) => /\.ya?ml$/.test(name))
    .sort()
    .map((name) => `${WORKFLOWS_DIR}/${name}`);
}

/**
 * Parses one workflow. Any YAML error or warning (duplicate keys included)
 * throws, so a policy can never pass on a document GitHub reads differently.
 */
export function loadWorkflow(path: string): Workflow {
  const text = readRepoFile(path);
  const doc = parseDocument(text, { uniqueKeys: true, prettyErrors: true });
  const problems = [...doc.errors, ...doc.warnings];
  if (problems.length > 0) {
    throw new Error(`${path}: ${problems.map((problem) => problem.message).join('; ')}`);
  }
  const uses: UsesRef[] = [];
  visit(doc, {
    Pair(_, pair) {
      if (!isScalar(pair.key) || pair.key.value !== 'uses') return;
      const value = isScalar(pair.value) ? pair.value.value : pair.value;
      const comment = isScalar(pair.value) ? (pair.value.comment ?? '') : '';
      uses.push({ value, comment: comment.trim() });
    },
  });
  const data: unknown = doc.toJS();
  return { path, text, data: asRecord(data, path), uses };
}

/** Parses every workflow file. */
export function loadWorkflows(): Workflow[] {
  return workflowPaths().map((path) => loadWorkflow(path));
}

/** The jobs of a workflow as [id, job] pairs. */
export function jobsOf(workflow: Workflow): [string, Record<string, unknown>][] {
  const jobs = asRecord(workflow.data['jobs'], `${workflow.path} jobs`);
  return Object.entries(jobs).map(([id, job]) => [id, asRecord(job, `${workflow.path} job ${id}`)]);
}

/** One job by id; throws when it is missing. */
export function jobOf(workflow: Workflow, id: string): Record<string, unknown> {
  const found = jobsOf(workflow).find(([jobId]) => jobId === id);
  if (found === undefined) throw new Error(`${workflow.path} has no job ${id}`);
  return found[1];
}

/** The steps of a job (empty for a job without steps). */
export function stepsOf(job: Record<string, unknown>): Record<string, unknown>[] {
  const steps = job['steps'];
  if (steps === undefined) return [];
  if (!Array.isArray(steps)) throw new Error('steps must be a sequence');
  return steps.map((step, index) => asRecord(step, `step ${String(index)}`));
}

/** The `matrix.include` entries of a job (empty when it has no matrix). */
export function matrixInclude(job: Record<string, unknown>): Record<string, unknown>[] {
  const strategy = job['strategy'];
  if (strategy === undefined) return [];
  const matrix = asRecord(asRecord(strategy, 'strategy')['matrix'], 'strategy.matrix');
  const include = matrix['include'];
  if (!Array.isArray(include)) throw new Error('strategy.matrix must use include entries');
  return include.map((entry, index) => asRecord(entry, `matrix entry ${String(index)}`));
}

/**
 * The status check names a job reports: its `name` (or id), expanded once
 * per matrix entry for `${{ matrix.<key> }}` placeholders. A matrix job must
 * name itself with a placeholder, so the check names are explicit.
 */
export function checkNamesOf(id: string, job: Record<string, unknown>): string[] {
  const name = typeof job['name'] === 'string' ? job['name'] : id;
  const entries = matrixInclude(job);
  if (entries.length === 0) return [name];
  if (!/\$\{\{\s*matrix\./.test(name)) {
    throw new Error(`job ${id}: a matrix job needs a name with a matrix placeholder`);
  }
  return entries.map((entry) =>
    name.replace(/\$\{\{\s*matrix\.([\w-]+)\s*\}\}/g, (_, key: string) => {
      const value = entry[key];
      if (typeof value !== 'string' && typeof value !== 'number') {
        throw new Error(`job ${id}: matrix key ${key} is missing`);
      }
      return String(value);
    }),
  );
}
