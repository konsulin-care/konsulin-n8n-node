/**
 * The workflows the smoke test imports into n8n: the four examples as
 * shipped (plus variants of them), and small workflows only the smoke
 * test needs. Each gets a fresh webhook id, its credential reference and
 * `active: true`; nothing here is committed as a file.
 */
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import type { INode, INodeCredentials, IWorkflowSettings } from 'n8n-workflow';

import {
  NODE_TYPES,
  PLACEHOLDER_CREDENTIAL_ID,
  parseWorkflowFile,
} from '../test/workflows/workflow-file';
import type { WorkflowFile } from '../test/workflows/workflow-file';

/** The ids of the two credentials the run imports. */
export const CREDENTIALS = Object.freeze({
  pinned: 'konsulinE2eCred01',
  wrongPin: 'konsulinE2eCred02',
});

/** Every workflow of the run, by role. */
export type WorkflowKey =
  | 'asyncImmediate'
  | 'asyncNode'
  | 'sync'
  | 'syncQuota'
  | 'events'
  | 'silent'
  | 'syncLate'
  | 'respond402'
  | 'pinOk'
  | 'pinWrongAction'
  | 'pinWrongTrigger'
  | 'saving';

/** A workflow ready to import. */
export interface E2eWorkflow extends WorkflowFile {
  readonly id: string;
  /** The trigger's webhook id: its URL is /webhook/<id>/konsulin. */
  readonly webhookId: string;
}

const NO_SAVING: IWorkflowSettings = {
  executionOrder: 'v1',
  saveDataSuccessExecution: 'none',
  saveDataErrorExecution: 'none',
  saveManualExecutions: false,
};

const credential = (id: string): INodeCredentials => ({
  konsulinGatewayApi: { id, name: id },
});

function node(name: string, type: string, version: number, parameters: object, x: number): INode {
  return {
    id: randomUUID(),
    name,
    type,
    typeVersion: version,
    position: [x, 0],
    parameters: parameters as INode['parameters'],
  };
}

const INVOCATION = {
  service: 'svc-test',
  senderPolicy: 'allowlist',
  senders: 'pty-test-caller',
  maxAgeSeconds: 300,
  dataFormat: 'json',
};

/** A Konsulin Trigger for an async (node mode) or sync invocation. */
function trigger(mode: 'async' | 'sync'): INode {
  const parameters =
    mode === 'async' ? { kind: 'invocation', respond: 'node' } : { kind: 'invocation' };
  return node('Konsulin Trigger', NODE_TYPES.trigger, 1, { ...parameters, ...INVOCATION }, 0);
}

const gateway = (name: string, parameters: object, x: number): INode =>
  node(name, NODE_TYPES.gateway, 1, parameters, x);

/** A Signed Request GET to the mock's echo route `/v1/echo/<tag>`: a visible side effect. */
const echo = (tag: string, x: number): INode =>
  gateway('Echo', { operation: 'signedRequest', method: 'GET', path: `/v1/echo/${tag}` }, x);

/** Respond 200 after other nodes: the handle comes from the trigger's item. */
const acknowledge = (x: number): INode =>
  gateway(
    'Acknowledge',
    {
      operation: 'respond',
      replyHandle: "={{ $('Konsulin Trigger').item.json.konsulin.reply }}",
      status: 200,
    },
    x,
  );

/** A chain of nodes, connected in order. */
function chain(name: string, nodes: INode[], settings = NO_SAVING): WorkflowFile {
  const connections: WorkflowFile['connections'] = {};
  nodes.slice(1).forEach((next, index) => {
    const previous = nodes[index]?.name ?? '';
    connections[previous] = { main: [[{ node: next.name, type: 'main', index: 0 }]] };
  });
  return { name, nodes, connections, settings, active: false };
}

/** The roles of the workflows only the smoke test needs. */
type TestOnlyKey = 'silent' | 'syncLate' | 'respond402' | 'pinOk' | 'pinWrongAction';

/** The workflows only the smoke test needs. */
function testOnly(syncExample: WorkflowFile): Record<TestOnlyKey, WorkflowFile> {
  const buildResult = syncExample.nodes.find((entry) => entry.type === NODE_TYPES.set);
  if (buildResult === undefined) throw new Error('sync-reply.json has no Build Result step');
  const sendResult = { operation: 'sendResult', dataSource: 'jsonField', jsonField: 'result' };
  const wait = node('Wait', 'n8n-nodes-base.wait', 1.1, {}, 480);
  wait.parameters = { resume: 'timeInterval', amount: 14, unit: 'seconds' };
  wait.webhookId = randomUUID();
  return {
    // Ends without answering: n8n's static 500, and the delivery is released.
    silent: chain('e2e silent', [trigger('async'), echo('silent', 240)]),
    // Reaches Send Result after the 13 s sync deadline.
    syncLate: chain('e2e sync late', [
      trigger('sync'),
      echo('sync-late', 240),
      wait,
      { ...structuredClone(buildResult), position: [720, 0] },
      gateway('Send Result', sendResult, 960),
    ]),
    respond402: chain('e2e respond 402', [
      trigger('async'),
      gateway('Payment Required', { operation: 'respond', status: 402 }, 240),
    ]),
    pinOk: chain('e2e pin ok', [trigger('async'), echo('pin-ok', 240), acknowledge(480)]),
    pinWrongAction: chain('e2e pin wrong action', [
      trigger('async'),
      { ...echo('pin-wrong', 240), credentials: credential(CREDENTIALS.wrongPin) },
      acknowledge(480),
    ]),
  };
}

/** Points every Konsulin node of `file` at `credentialId` (keeps an explicit one). */
function withCredentials(file: WorkflowFile, credentialId: string): WorkflowFile {
  for (const entry of file.nodes) {
    const ours = entry.type === NODE_TYPES.trigger || entry.type === NODE_TYPES.gateway;
    const id = entry.credentials?.['konsulinGatewayApi']?.id;
    if (ours && (id === undefined || id === PLACEHOLDER_CREDENTIAL_ID)) {
      entry.credentials = credential(credentialId);
    }
  }
  return file;
}

/** Builds every workflow of the run from the examples under `repo`/examples. */
export function buildWorkflows(repo: string): Record<WorkflowKey, E2eWorkflow> {
  const example = (name: string): WorkflowFile =>
    parseWorkflowFile(readFileSync(join(repo, 'examples', name), 'utf8'), name);
  const syncQuota = example('sync-reply.json');
  const quotaNode = syncQuota.nodes.find((entry) => entry.name === 'Send Result');
  if (quotaNode === undefined) throw new Error('sync-reply.json has no Send Result node');
  quotaNode.parameters['quotaRemaining'] = '42';
  const saving = example('async-ack-immediately.json');
  saving.settings = { executionOrder: 'v1' };
  const files: Record<WorkflowKey, WorkflowFile> = {
    asyncImmediate: example('async-ack-immediately.json'),
    asyncNode: example('async-with-result.json'),
    sync: example('sync-reply.json'),
    syncQuota,
    events: example('gateway-events.json'),
    saving,
    pinWrongTrigger: withCredentials(example('async-ack-immediately.json'), CREDENTIALS.wrongPin),
    ...(testOnly(example('sync-reply.json')) as Record<string, WorkflowFile>),
  } as Record<WorkflowKey, WorkflowFile>;
  const built = {} as Record<WorkflowKey, E2eWorkflow>;
  Object.entries(files).forEach(([key, file], index) => {
    const webhookId = randomUUID();
    const [first] = file.nodes;
    if (first?.type !== NODE_TYPES.trigger) throw new Error(`${key}: no trigger first`);
    first.webhookId = webhookId;
    withCredentials(file, CREDENTIALS.pinned);
    const id = `konsulinE2eFlow${String(index).padStart(2, '0')}`;
    built[key as WorkflowKey] = {
      ...file,
      id,
      webhookId,
      name: `${file.name} (${key})`,
      active: true,
    };
  });
  return built;
}
