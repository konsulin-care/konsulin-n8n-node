/**
 * Example workflow files (examples/*.json) as the workflow-level tests and
 * the real-n8n smoke test read them: parsed, structurally checked and
 * copied, so a test can change its copy without touching another's.
 */
import type { IConnections, INode, IWorkflowSettings } from 'n8n-workflow';

import { readRepoFile } from '../helpers/repo';

/** The node types an example may use (see test/policy/examples.test.ts). */
export const NODE_TYPES = Object.freeze({
  trigger: '@konsulin/n8n-nodes-konsulin.konsulinTrigger',
  gateway: '@konsulin/n8n-nodes-konsulin.konsulinGateway',
  set: 'n8n-nodes-base.set',
  noOp: 'n8n-nodes-base.noOp',
});

/** The placeholder credential id every example references. */
export const PLACEHOLDER_CREDENTIAL_ID = 'konsulinGatewayApiPlaceholder';

/** A workflow as exported by n8n (the members the examples hold). */
export interface WorkflowFile {
  name: string;
  nodes: INode[];
  connections: IConnections;
  settings: IWorkflowSettings;
  active: boolean;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Parses a workflow file, checking the members the harness relies on. */
export function parseWorkflowFile(text: string, label: string): WorkflowFile {
  const data: unknown = JSON.parse(text);
  if (!isRecord(data)) throw new Error(`${label}: not a JSON object`);
  const { name, nodes, connections, settings } = data;
  const valid =
    typeof name === 'string' &&
    Array.isArray(nodes) &&
    nodes.every((node) => isRecord(node) && typeof node['name'] === 'string') &&
    isRecord(connections) &&
    isRecord(settings);
  if (!valid) throw new Error(`${label}: not an n8n workflow`);
  return structuredClone(data) as unknown as WorkflowFile;
}

/** A fresh copy of examples/<fileName>. */
export function loadExample(fileName: string): WorkflowFile {
  return parseWorkflowFile(readRepoFile(`examples/${fileName}`), fileName);
}

/** The node called `name`; throws when there is none. */
export function nodeNamed(file: WorkflowFile, name: string): INode {
  const node = file.nodes.find((candidate) => candidate.name === name);
  if (node === undefined) throw new Error(`${file.name} has no node ${name}`);
  return node;
}

/**
 * The node after `name` on its first main output, or undefined at the end
 * of the chain. The examples are single chains: a fork throws.
 */
export function successorOf(file: WorkflowFile, name: string): string | undefined {
  const targets = file.connections[name]?.['main']?.[0] ?? [];
  if (targets.length > 1) throw new Error(`${name} forks; the harness runs single chains only`);
  return targets[0]?.node;
}
