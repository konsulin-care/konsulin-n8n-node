import { describe, expect, it } from 'vitest';

import { scanFile } from '../../scripts/checks/forbidden-rules.mts';
import { readRepoFile, repoFileExists } from '../helpers/repo';

const DOCS = ['README.md', 'docs/hardening.md', 'docs/usage.md', 'docs/upstream-proposals.md'];

function doc(path: string): string {
  expect(repoFileExists(path), `${path} is missing`).toBe(true);
  return readRepoFile(path);
}

/** Case- and whitespace-insensitive "mentions every phrase". */
function expectPhrases(path: string, phrases: readonly string[]): void {
  const text = doc(path).toLowerCase().replace(/\s+/g, ' ');
  for (const phrase of phrases) {
    expect(text.includes(phrase.toLowerCase()), `${path} must mention: ${phrase}`).toBe(true);
  }
}

describe('documentation (all pages)', () => {
  it.each(DOCS)('%s is safe to publish: no keys, tokens or hosts outside the allowlist', (path) => {
    const text = doc(path);
    expect(scanFile(path, Buffer.from(text), [])).toEqual([]);
    expect(text).not.toMatch(/eyJ[A-Za-z0-9_-]{8,}/);
    expect(text).not.toMatch(/\bpty-(?!test-)[a-z0-9-]+/);
    expect(text).not.toMatch(/sha512-[A-Za-z0-9+/]{20,}/);
  });

  it.each(DOCS)('%s stays within 300 lines', (path) => {
    expect(doc(path).split('\n').length).toBeLessThanOrEqual(301);
  });
});

describe('README.md', () => {
  it('links every guide and the examples', () => {
    const text = doc('README.md');
    for (const target of [
      'docs/hardening.md',
      'docs/usage.md',
      'docs/upstream-proposals.md',
      'examples/',
    ]) {
      expect(text, target).toContain(`](${target})`);
      expect(repoFileExists(target), target).toBe(true);
    }
  });

  it('installs a pinned, checksummed package managed by the environment', () => {
    expectPhrases('README.md', [
      'N8N_COMMUNITY_PACKAGES_MANAGED_BY_ENV=true',
      'N8N_COMMUNITY_PACKAGES=',
      '"checksum"',
      'N8N_UNVERIFIED_PACKAGES_ENABLED=true',
      'N8N_COMMUNITY_PACKAGES=\'[{"name":"@konsulin/n8n-nodes-konsulin"',
      'npm view @konsulin/n8n-nodes-konsulin@',
      'dist.integrity',
    ]);
  });

  it('names the scoped package in the pinned-install snippet', () => {
    const snippet = /N8N_COMMUNITY_PACKAGES='.*'/.exec(doc('README.md'))?.[0] ?? '';
    expect(snippet).toContain('"name":"@konsulin/n8n-nodes-konsulin"');
  });

  it('states the security model: asserted identity is not authorization', () => {
    expectPhrases('README.md', [
      'gateway-asserted',
      'not an authorization',
      'allowlist',
      'rate limit',
      'breached gateway can',
      'cannot',
      'N8N_COMMUNITY_PACKAGES_ALLOW_TOOL_USAGE',
      'AI agent',
    ]);
  });
});

describe('docs/hardening.md', () => {
  it('sets the n8n environment the nodes are built for', () => {
    expectPhrases('docs/hardening.md', [
      'EXECUTIONS_DATA_SAVE_ON_SUCCESS=none',
      'EXECUTIONS_DATA_SAVE_ON_ERROR=none',
      'EXECUTIONS_DATA_SAVE_MANUAL_EXECUTIONS=false',
      'EXECUTIONS_DATA_PRUNE=true',
      'EXECUTIONS_DATA_MAX_AGE',
      'NODES_EXCLUDE',
      'executeCommand',
      'N8N_BLOCK_ENV_ACCESS_IN_NODE=true',
      'N8N_COMMUNITY_PACKAGES_MANAGED_BY_ENV=true',
      'N8N_UNVERIFIED_PACKAGES_ENABLED=true',
      'N8N_COMMUNITY_PACKAGES=\'[{"name":"@konsulin/n8n-nodes-konsulin"',
      'N8N_COMMUNITY_PACKAGES_ALLOW_TOOL_USAGE',
    ]);
  });

  it('names the scoped package in the pinned-install snippet', () => {
    const snippet = /N8N_COMMUNITY_PACKAGES='.*'/.exec(doc('docs/hardening.md'))?.[0] ?? '';
    expect(snippet).toContain('"name":"@konsulin/n8n-nodes-konsulin"');
  });

  it('covers TLS, the single receiving process, key custody, workflow settings and the endpoint', () => {
    expectPhrases('docs/hardening.md', [
      'Ignore SSL Issues',
      'single',
      'webhook',
      'key custody',
      'rotate',
      'Save successful production executions',
      'public https',
      'private',
    ]);
  });
});

describe('docs/usage.md', () => {
  it('documents the credential fields and the trigger parameters', () => {
    expectPhrases('docs/usage.md', [
      'Gateway URL',
      'Party ID',
      'Signing Algorithm',
      'Signing Private Key',
      'Key ID',
      'Encryption Private Key',
      'TLS SPKI Pins',
      'Kind',
      'Mode',
      'Billing',
      'Period',
      'Quota',
      'Allowed Senders',
      'Max Requests per Sender per Minute',
      'Max Envelope Age',
      'Data Format',
      'Event Purposes',
    ]);
  });

  it('documents the status map', () => {
    expectPhrases('docs/usage.md', ['401', '403', '413', '400', '409', '429', '503', '500', '202']);
    expectPhrases('docs/usage.md', ['"duplicate"', 'in flight', 'store is full']);
  });

  it('documents the operations, the deadline, result semantics, restart and replay rules', () => {
    expectPhrases('docs/usage.md', [
      'Respond',
      'Seal Result',
      'Send Result',
      'Signed Request',
      '13 seconds',
      'application/jose',
      'already_reported',
      'restart',
      'at most once',
      'Respond 200 before Send Result',
      'reply.already_answered',
      'Idempotency Key',
      'expression',
      'JSON',
      'Text',
      'Binary',
      'Update Listing',
      'Get Listing',
      'List My Listings',
      'token.mode',
      'body.shape',
    ]);
    expect(doc('docs/usage.md')).not.toMatch(/\bAccept\b/);
  });
});

describe('docs/usage.md: Create Listing', () => {
  it('documents the parameters, permanence, idempotency and refusals', () => {
    expectPhrases('docs/usage.md', [
      'Create Listing',
      'POST /v1/listings',
      'Endpoint URL',
      'Price Scope',
      'Metering',
      'Invocation',
      'minor units',
      'cannot be deleted',
      'GW-PAY-008',
      'listing_id',
    ]);
  });
});

describe('CHANGELOG.md', () => {
  it('carries a 0.2.0 entry with a breaking-changes section', () => {
    const text = doc('CHANGELOG.md');
    expect(text).toMatch(/^##\s+\[?0\.2\.0\]?/m);
    const entry = text.slice(text.search(/^##\s+\[?0\.2\.0\]?/m));
    expect(entry).toMatch(/^###\s+Breaking/m);
    expectPhrases('CHANGELOG.md', ['Kind', 'mode claim', 'npm version minor']);
  });
});

describe('docs/upstream-proposals.md', () => {
  it('drafts every contract contradiction and the proposals', () => {
    const text = doc('docs/upstream-proposals.md');
    for (let index = 1; index <= 11; index += 1) {
      expect(text, `C${String(index)}`).toMatch(new RegExp(`^#+ C${String(index)}\\b`, 'm'));
    }
    expectPhrases('docs/upstream-proposals.md', [
      '`mode` claim',
      'pinned peer',
      'sender attestation',
      'use:enc',
      'rotation',
      'static data',
      'expires between',
    ]);
  });
});
