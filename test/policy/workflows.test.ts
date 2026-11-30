import { readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

import { readRepoFile, readRepoJson, repoFileExists, repoPath } from '../helpers/repo';
import {
  asRecord,
  isRecord,
  jobOf,
  jobsOf,
  loadWorkflow,
  loadWorkflows,
  matrixInclude,
  stepsOf,
  workflowPaths,
} from '../helpers/workflows';
import type { Workflow } from '../helpers/workflows';

const PR_CHECK = '.github/workflows/pr-check.yml';

/** owner/repo[/path]@<40-hex commit SHA>; no tags, branches, local or docker actions. */
const PINNED_USES = /^[\w.-]+\/[\w.-]+(\/[\w./-]+)?@[0-9a-f]{40}$/;
const VERSION_COMMENT = /^v\d+\.\d+\.\d+$/;
/** A single mise task call, optionally with check flags after `--`; nothing else. */
const MISE_RUN = /^mise run [a-z][\w:-]*(?: -- --[a-z][a-z0-9-]*(?: --[a-z][a-z0-9-]*)*)?$/;

/** Every workflow, failing when there are none (an empty set proves nothing). */
function workflows(): Workflow[] {
  const all = loadWorkflows();
  expect(all.length, 'no workflow files under .github/workflows').toBeGreaterThan(0);
  return all;
}

/** Every step of every job, labelled `path job#index`. */
function allSteps(): [string, Record<string, unknown>][] {
  return workflows().flatMap((workflow) =>
    jobsOf(workflow).flatMap(([id, job]) =>
      stepsOf(job).map((step, index): [string, Record<string, unknown>] => [
        `${workflow.path} ${id}#${String(index)}`,
        step,
      ]),
    ),
  );
}

function usesOf(step: Record<string, unknown>): string {
  return typeof step['uses'] === 'string' ? step['uses'] : '';
}

function withOf(step: Record<string, unknown>): Record<string, unknown> {
  return isRecord(step['with']) ? step['with'] : {};
}

function runsOf(job: Record<string, unknown>): unknown[] {
  return stepsOf(job)
    .filter((step) => Object.hasOwn(step, 'run'))
    .map((step) => step['run']);
}

function checkoutOf(job: Record<string, unknown>): Record<string, unknown> {
  const step = stepsOf(job).find((entry) => usesOf(entry).startsWith('actions/checkout@'));
  expect(step, 'job has no checkout step').toBeDefined();
  return withOf(step ?? {});
}

/** Repository-relative paths of every file under `dir`. */
function filesUnder(dir: string): string[] {
  return readdirSync(repoPath(dir)).flatMap((name) => {
    const path = join(dir, name);
    return statSync(repoPath(path)).isDirectory() ? filesUnder(path) : [path];
  });
}

describe('GitHub workflows (all files)', () => {
  it('include the pull-request check workflow', () => {
    expect(workflowPaths()).toContain(PR_CHECK);
  });

  it('never mention pull_request_target anywhere under .github/', () => {
    expect(repoFileExists('.github')).toBe(true);
    for (const path of filesUnder('.github')) {
      expect(readRepoFile(path), path).not.toContain('pull_request_target');
    }
  });

  it('trigger on pull_request only', () => {
    for (const workflow of workflows()) {
      const on = workflow.data['on'];
      const triggers =
        typeof on === 'string' ? [on] : Array.isArray(on) ? on : Object.keys(asRecord(on, 'on'));
      expect(triggers, workflow.path).toEqual(['pull_request']);
    }
  });

  it('run only for pull requests that target master', () => {
    for (const workflow of workflows()) {
      const on = asRecord(workflow.data['on'], `${workflow.path} on`);
      const pullRequest = asRecord(on['pull_request'], `${workflow.path} on.pull_request`);
      expect(pullRequest, workflow.path).toEqual({ branches: ['master'] });
    }
  });

  it('grant only contents: read, and no job asks for more than read', () => {
    for (const workflow of workflows()) {
      expect(workflow.data['permissions'], workflow.path).toEqual({ contents: 'read' });
      for (const [id, job] of jobsOf(workflow)) {
        if (!Object.hasOwn(job, 'permissions')) continue;
        const permissions = asRecord(job['permissions'], `${workflow.path} ${id} permissions`);
        for (const [scope, level] of Object.entries(permissions)) {
          expect(['read', 'none'], `${workflow.path} ${id} ${scope}`).toContain(level);
        }
      }
    }
  });

  it('cancel superseded runs of the same pull request', () => {
    for (const workflow of workflows()) {
      expect(workflow.data['concurrency'], workflow.path).toEqual({
        group: '${{ github.workflow }}-${{ github.event.pull_request.number }}',
        'cancel-in-progress': true,
      });
    }
  });

  it('bound every job with timeout-minutes', () => {
    for (const workflow of workflows()) {
      for (const [id, job] of jobsOf(workflow)) {
        const timeout = job['timeout-minutes'];
        expect(Number.isInteger(timeout), `${workflow.path} ${id}`).toBe(true);
        expect(timeout as number).toBeGreaterThan(0);
        expect(timeout as number).toBeLessThanOrEqual(60);
      }
    }
  });

  it('pin every action to a full commit SHA with a version comment', () => {
    for (const workflow of workflows()) {
      expect(workflow.uses.length, workflow.path).toBeGreaterThan(0);
      for (const { value, comment } of workflow.uses) {
        expect(value, workflow.path).toMatch(PINNED_USES);
        expect(comment, `${workflow.path} ${String(value)}`).toMatch(VERSION_COMMENT);
      }
    }
  });

  it('check out without persisting credentials', () => {
    const checkouts = allSteps().filter(([, step]) => usesOf(step).startsWith('actions/checkout@'));
    expect(checkouts.length).toBeGreaterThan(0);
    for (const [label, step] of checkouts) {
      expect(withOf(step)['persist-credentials'], label).toBe(false);
    }
  });

  it('run nothing but single mise task calls', () => {
    for (const [label, step] of allSteps()) {
      if (!Object.hasOwn(step, 'run')) continue;
      expect(step['run'], label).toMatch(MISE_RUN);
      expect(Object.hasOwn(step, 'shell'), label).toBe(false);
    }
  });

  it('reference no secrets and never publish', () => {
    for (const workflow of workflows()) {
      expect(workflow.text, workflow.path).not.toMatch(/secrets\s*[.:[]/);
      expect(workflow.text, workflow.path).not.toMatch(/\bnpm\s+publish\b/i);
      expect(workflow.text, workflow.path).not.toMatch(/\bpublish\b/i);
    }
  });

  it('pin the mise version and keep the mise-action tool cache off', () => {
    const steps = allSteps().filter(([, step]) => usesOf(step).startsWith('jdx/mise-action@'));
    expect(steps.length).toBeGreaterThan(0);
    for (const [label, step] of steps) {
      expect(withOf(step)['version'], label).toMatch(/^\d{4}\.\d{1,2}\.\d{1,2}$/);
      expect(withOf(step)['cache'], label).toBe(false);
    }
  });
});

describe('pr-check.yml jobs', () => {
  const prCheck = (): Workflow => {
    expect(repoFileExists(PR_CHECK), `${PR_CHECK} is missing`).toBe(true);
    return loadWorkflow(PR_CHECK);
  };

  it('quality: full-history checkout, locked deps, then all nine checks over the whole tree', () => {
    const job = jobOf(prCheck(), 'quality');
    expect(checkoutOf(job)['fetch-depth']).toBe(0);
    expect(runsOf(job)).toEqual(['mise run deps', 'mise run qc']);
    const gate = stepsOf(job).find((step) => step['run'] === 'mise run qc');
    expect(gate?.['env']).toEqual({ QC_SCOPE: 'all' });
  });

  it('node-compat: typecheck, test and build on the engines floor and on Node 26', () => {
    const job = jobOf(prCheck(), 'node-compat');
    const engines = asRecord(readRepoJson('package.json')['engines'], 'engines');
    const floor = `${String(engines['node']).replace(/^>=/, '')}.0`;
    const nodes = matrixInclude(job).map((entry) => entry['node']);
    for (const node of nodes) expect(node).toMatch(/^\d+\.\d+\.\d+$/);
    expect(nodes).toContain(floor);
    expect(nodes.some((node) => String(node).startsWith('26.'))).toBe(true);
    expect(asRecord(job['strategy'], 'strategy')['fail-fast']).toBe(false);
    expect(job['env']).toEqual({ MISE_NODE_VERSION: '${{ matrix.node }}' });
    // --test runs the qc tests, which need git history (HEAD~1, gitleaks).
    expect(checkoutOf(job)['fetch-depth']).toBe(0);
    expect(runsOf(job)).toEqual(['mise run deps', 'mise run qc -- --typecheck --test --build']);
  });

  it('e2e-n8n: runs the real-n8n smoke test through qc, with no service or job container', () => {
    const job = jobOf(prCheck(), 'e2e-n8n');
    expect(job['runs-on']).toBe('ubuntu-24.04');
    expect(job['timeout-minutes']).toBeLessThanOrEqual(30);
    expect(Object.hasOwn(job, 'services')).toBe(false);
    expect(Object.hasOwn(job, 'container')).toBe(false);
    expect(Object.hasOwn(job, 'env')).toBe(false);
    expect(runsOf(job)).toEqual(['mise run deps', 'mise run qc -- --e2e']);
  });

  it('actionlint: lints the workflows through qc', () => {
    expect(runsOf(jobOf(prCheck(), 'actionlint'))).toEqual(['mise run qc -- --actions']);
  });

  it('dependency-review: fails on high severity in every scope and never comments', () => {
    const steps = stepsOf(jobOf(prCheck(), 'dependency-review'));
    const review = steps.find((step) =>
      usesOf(step).startsWith('actions/dependency-review-action@'),
    );
    expect(review).toBeDefined();
    const inputs = withOf(review ?? {});
    expect(inputs['fail-on-severity']).toBe('high');
    const scopes = String(inputs['fail-on-scopes'])
      .split(',')
      .map((scope) => scope.trim());
    expect(scopes.sort()).toEqual(['development', 'runtime', 'unknown']);
    expect(inputs['comment-summary-in-pr']).toBe('never');
  });

  it('dependency-review: allow-ghsas mirrors exactly the live dev entries of audit-allowlist.json', () => {
    const review = stepsOf(jobOf(prCheck(), 'dependency-review')).find((step) =>
      usesOf(step).startsWith('actions/dependency-review-action@'),
    );
    const raw = withOf(review ?? {})['allow-ghsas'];
    const allowed = typeof raw === 'string' ? raw.split(',').map((id) => id.trim()) : [];
    const today = new Date().toISOString().slice(0, 10);
    const entries = JSON.parse(readRepoFile('audit-allowlist.json')) as Record<string, unknown>[];
    const live = entries
      .filter((entry) => entry['scope'] === 'dev' && String(entry['expires']) >= today)
      .map((entry) => String(entry['id']));
    // One source of truth: an entry removed from or expired in the allowlist
    // must leave CI too, and nothing else may be allow-listed there.
    expect(allowed.filter((id) => id !== '').sort()).toEqual([...new Set(live)].sort());
    expect(new Set(allowed).size).toBe(allowed.length);
  });
});
