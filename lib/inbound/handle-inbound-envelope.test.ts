import { beforeEach, describe, expect, it } from 'vitest';

import { NOW, OTHER } from '../../test/helpers/gateway-tokens';
import { InboundHarness, T0, WEBHOOK_ID } from '../../test/helpers/inbound';
import { sealWrapper, wrapperMembers } from '../../test/helpers/envelope';
import { x25519Pair } from '../../test/helpers/jwe';
import { MAX_DATA_CHARS } from '../envelope/wrapper';
import { ReplayState } from '../replay/replay-state';
import type { InboundOutcome, InvocationItem } from './types';

let harness: InboundHarness;

beforeEach(() => {
  harness = new InboundHarness();
});

function expectRefused(outcome: InboundOutcome, status: number, reason: string): void {
  expect({ status: outcome.status, reason: outcome.reason }).toEqual({ status, reason });
  expect(outcome.emit).toBeUndefined();
  expect(outcome.webhookId).toBe(WEBHOOK_ID);
}

/** Runs an async invocation whose wrapper has these member overrides. */
function runWrapper(wrapper: Record<string, unknown>, config = {}): Promise<InboundOutcome> {
  return harness.run(harness.invocation({ wrapper, ticket: false }), config);
}

describe('handleInbound: bound envelope (400)', () => {
  it.each([
    ['an unknown wrapper version', { v: 2 }, 'envelope.version'],
    ['another recipient', { to: OTHER }, 'envelope.to'],
    ['another sender than the token sub', { from: OTHER }, 'envelope.from'],
    ['another service', { service: 'svc-test-other' }, 'envelope.service'],
    ['an iat older than the window', { iat: NOW - 301 }, 'envelope.iat_stale'],
    ['an iat beyond the 60 s skew', { iat: NOW + 61 }, 'envelope.iat_future'],
    ['a nonce over 64 bytes', { nonce: 'n'.repeat(65) }, 'envelope.nonce'],
    ['data that is not base64', { data: 'not base64!' }, 'envelope.data_encoding'],
  ])('refuses a wrapper with %s', async (_label, wrapper, reason) => {
    expectRefused(await runWrapper(wrapper), 400, reason);
    expect((await runWrapper(wrapper)).body).toBe('{"status":"rejected"}');
  });

  it('refuses an envelope that does not decrypt', async () => {
    const outcome = await harness.run(harness.invocation({ envelope: 'x.y.z', ticket: false }));
    expectRefused(outcome, 400, 'envelope.decrypt');
  });

  it('refuses an envelope sealed to another key', async () => {
    const envelope = sealWrapper(x25519Pair().publicKey, wrapperMembers());
    const outcome = await harness.run(harness.invocation({ envelope, ticket: false }));
    expectRefused(outcome, 400, 'envelope.decrypt');
  });

  it('refuses a plaintext that is not a JSON object', async () => {
    const envelope = sealWrapper(harness.encKeys.publicKey, '[1]');
    const outcome = await harness.run(harness.invocation({ envelope, ticket: false }));
    expectRefused(outcome, 400, 'envelope.shape');
  });

  it('applies the configured freshness window', async () => {
    expect((await runWrapper({ iat: NOW - 900 }, { maxAgeSeconds: 900 })).reason).toBe('accepted');
  });
});

describe('handleInbound: oversized data (413) and restart (409)', () => {
  it('refuses data over 524 288 characters with 413 (decision C2)', async () => {
    const outcome = await runWrapper({ data: 'A'.repeat(MAX_DATA_CHARS + 4) });
    expectRefused(outcome, 413, 'envelope.data_size');
  });

  it('refuses a wrapper sealed before the replay store started with 409', async () => {
    harness.replay = new ReplayState({ createdAt: T0 });
    expectRefused(await runWrapper({ iat: NOW - 61 }), 409, 'envelope.pre_restart');
    expect((await runWrapper({ iat: NOW - 60 })).reason).toBe('accepted');
  });
});

describe('handleInbound: data formats', () => {
  const data = (bytes: Buffer): Record<string, unknown> => ({ data: bytes.toString('base64') });

  it('emits text data as a string', async () => {
    const outcome = await runWrapper(data(Buffer.from('héllo\n')), { dataFormat: 'text' });
    expect((outcome.emit?.json as InvocationItem).data).toBe('héllo\n');
    expect(outcome.emit?.binary).toBeUndefined();
  });

  it('emits binary data separately, with no data member in the item', async () => {
    const bytes = Buffer.from([0x00, 0xff, 0x10]);
    const outcome = await runWrapper(data(bytes), { dataFormat: 'binary' });
    expect(outcome.emit?.binary).toEqual(bytes);
    expect(Object.keys(outcome.emit?.json ?? {})).toEqual(['konsulin']);
  });

  it('emits any JSON value', async () => {
    const outcome = await runWrapper(data(Buffer.from('[1,"two",null]')));
    expect((outcome.emit?.json as InvocationItem).data).toEqual([1, 'two', null]);
  });

  it.each([
    ['json', 'not json', 'data.json'],
    ['json', '\u{feff}{}', 'data.json'],
    ['text', Buffer.from([0x61, 0xff]), 'data.utf8'],
    ['json', Buffer.from([0x22, 0xff, 0x22]), 'data.json'],
  ])('refuses %s data %j with 400', async (dataFormat, payload, reason) => {
    const bytes = Buffer.isBuffer(payload) ? payload : Buffer.from(payload, 'utf8');
    expectRefused(await runWrapper(data(bytes), { dataFormat }), 400, reason);
  });

  it('emits empty binary and text data', async () => {
    const binary = await runWrapper(data(Buffer.alloc(0)), { dataFormat: 'binary' });
    expect(binary.emit?.binary).toEqual(Buffer.alloc(0));
    const request = harness.invocation({
      webhookId: 'wh-test-text',
      wrapper: data(Buffer.alloc(0)),
      ticket: false,
    });
    const text = await harness.run(request, { dataFormat: 'text' });
    expect((text.emit?.json as InvocationItem).data).toBe('');
  });
});
