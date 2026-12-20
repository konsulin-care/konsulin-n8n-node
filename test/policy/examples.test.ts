import { readdirSync } from 'node:fs';

import { describe, expect, it } from 'vitest';

import { scanFile } from '../../scripts/checks/forbidden-rules.mts';
import { readRepoFile, repoFileExists, repoPath } from '../helpers/repo';

/** The example workflows the README and docs/usage.md point at. */
const EXAMPLES = [
  'async-ack-immediately.json',
  'async-with-result.json',
  'gateway-events.json',
  'sync-reply.json',
];

const TRIGGER = '@konsulin/n8n-nodes-konsulin.konsulinTrigger';
const GATEWAY = '@konsulin/n8n-nodes-konsulin.konsulinGateway';
/** Our nodes plus core pass-through steps; nothing that runs code or reaches the network. */
const ALLOWED_TYPES = [TRIGGER, GATEWAY, 'n8n-nodes-base.noOp', 'n8n-nodes-base.set'];
/** The placeholder credential reference every example uses (no instance ids). */
const CREDENTIAL = { id: 'konsulinGatewayApiPlaceholder', name: 'Konsulin Gateway API' };
const TOP_LEVEL = ['active', 'connections', 'name', 'nodes', 'settings'];
const NODE_MEMBERS = ['credentials', 'id', 'name', 'parameters', 'position', 'type', 'typeVersion'];
const PLACEHOLDER_PARTY = /^pty-test-[a-z]+$/;
/** Directories holding shipped examples, shared fixtures and node tests. */
const NODE_TYPE_TREES = [
  { dir: 'examples', files: /\.json$/ },
  { dir: 'test/helpers', files: /\.ts$/ },
  { dir: 'test/workflows', files: /\.ts$/ },
  { dir: 'nodes/KonsulinGateway', files: /\.test\.ts$/ },
  { dir: 'nodes/KonsulinTrigger', files: /\.test\.ts$/ },
];
/** The old unscoped package name as a node-type prefix (never the scoped one). */
const UNSCOPED_TYPE = /(?<!\/)n8n-nodes-konsulin\./g;

type Json = Record<string, unknown>;

function lineOf(text: string, offset: number): number {
  return text.slice(0, offset).split('\n').length;
}

/** Every old-prefix node type in the examples, shared fixtures and node tests. */
function unscopedTypeUses(): string[] {
  return NODE_TYPE_TREES.flatMap(({ dir, files }) =>
    readdirSync(repoPath(dir), { recursive: true, encoding: 'utf8' })
      .filter((name) => files.test(name))
      .map((name) => `${dir}/${name}`),
  ).flatMap((path) => {
    const text = readRepoFile(path);
    return Array.from(
      text.matchAll(UNSCOPED_TYPE),
      (match) => `${path}:${String(lineOf(text, match.index))}`,
    );
  });
}

function isRecord(value: unknown): value is Json {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function example(name: string): { text: string; data: Json; nodes: Json[] } {
  const path = `examples/${name}`;
  expect(repoFileExists(path), `${path} is missing`).toBe(true);
  const text = readRepoFile(path);
  const data: unknown = JSON.parse(text);
  if (!isRecord(data)) throw new Error(`${path} is not a JSON object`);
  const nodes = data['nodes'];
  if (!Array.isArray(nodes) || !nodes.every(isRecord)) throw new Error(`${path}: nodes`);
  return { text, data, nodes };
}

function parametersOf(node: Json): Json {
  const parameters = node['parameters'];
  if (!isRecord(parameters)) throw new Error(`node ${String(node['name'])}: parameters`);
  return parameters;
}

describe('node type names', () => {
  it('scopes every example, shared fixture and node test with the package name', () => {
    expect(unscopedTypeUses()).toEqual([]);
  });
});

describe('examples/', () => {
  it('holds exactly the four example workflows', () => {
    expect(repoFileExists('examples')).toBe(true);
    expect(readdirSync(repoPath('examples')).sort()).toEqual(EXAMPLES);
  });
});

describe.each(EXAMPLES)('examples/%s', (name) => {
  it('is a sanitized export: no pinned data, ids, versions, owner or instance metadata', () => {
    const { data } = example(name);
    expect(Object.keys(data).sort()).toEqual(TOP_LEVEL);
    expect(data['active']).toBe(false);
    expect(typeof data['name']).toBe('string');
  });

  it('saves no successful, failed or manual execution (the trigger refuses otherwise)', () => {
    expect(example(name).data['settings']).toEqual({
      executionOrder: 'v1',
      saveDataSuccessExecution: 'none',
      saveDataErrorExecution: 'none',
      saveManualExecutions: false,
    });
  });

  it('uses only our nodes and core no-op or set steps, starting with one Konsulin Trigger', () => {
    const { nodes } = example(name);
    for (const node of nodes) {
      expect(ALLOWED_TYPES, String(node['name'])).toContain(node['type']);
      const unknown = Object.keys(node).filter((key) => !NODE_MEMBERS.includes(key));
      expect(unknown, String(node['name'])).toEqual([]);
      // n8n assigns webhook ids on import; a published one would only collide.
      expect(Object.hasOwn(node, 'webhookId'), String(node['name'])).toBe(false);
    }
    expect(nodes.filter((node) => node['type'] === TRIGGER)).toHaveLength(1);
    expect(nodes[0]?.['type']).toBe(TRIGGER);
  });

  it('references only the placeholder Konsulin credential, on every Konsulin node', () => {
    for (const node of example(name).nodes) {
      const ours = node['type'] === TRIGGER || node['type'] === GATEWAY;
      const expected = ours ? { konsulinGatewayApi: CREDENTIAL } : undefined;
      expect(node['credentials'], String(node['name'])).toEqual(expected);
    }
  });

  it('declares its trigger kind as invocation or event, with only gateway-events using event', () => {
    const trigger = example(name).nodes[0] ?? {};
    const kind = parametersOf(trigger)['kind'];
    expect(['invocation', 'event']).toContain(kind);
    expect(kind).toBe(name === 'gateway-events.json' ? 'event' : 'invocation');
  });

  it('carries no legacy accept parameter on its trigger', () => {
    const trigger = example(name).nodes[0] ?? {};
    expect(Object.hasOwn(parametersOf(trigger), 'accept')).toBe(false);
  });

  it('allows only placeholder senders and the placeholder service', () => {
    const trigger = example(name).nodes[0] ?? {};
    const parameters = parametersOf(trigger);
    if (parameters['kind'] === 'event') return;
    expect(parameters['service']).toBe('svc-test');
    expect(parameters['senderPolicy']).toBe('allowlist');
    const senders = String(parameters['senders']).split(/[\s,]+/);
    for (const sender of senders) expect(sender).toMatch(PLACEHOLDER_PARTY);
  });

  it('connects only nodes it contains, in one chain from the trigger', () => {
    const { data, nodes } = example(name);
    const names = nodes.map((node) => node['name']);
    const connections = data['connections'];
    if (!isRecord(connections)) throw new Error('connections');
    for (const [source, outputs] of Object.entries(connections)) {
      expect(names, source).toContain(source);
      const targets = JSON.stringify(outputs).match(/"node":"[^"]*"/g) ?? [];
      expect(targets.length, `${source} has one successor`).toBe(1);
      for (const target of targets) expect(names).toContain(target.slice(8, -1));
    }
    expect(Object.keys(connections)).toHaveLength(nodes.length - 1);
  });

  it('carries no secrets, tokens, reply handles or hosts outside the allowlist', () => {
    const { text } = example(name);
    expect(scanFile(`examples/${name}`, Buffer.from(text), [])).toEqual([]);
    expect(text).not.toMatch(/eyJ[A-Za-z0-9_-]{8,}/);
    expect(text).not.toMatch(/krh1\./);
    expect(text).not.toMatch(/sha256\/[A-Za-z0-9+/]{8,}/);
    expect(text).not.toMatch(/"(?:pinData|password|token|apiKey|secret)"/i);
  });
});
