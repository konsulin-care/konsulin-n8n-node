import { generateKeyPairSync } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

import { beforeEach, describe, expect, it } from 'vitest';

import { InboundHarness } from '../../test/helpers/inbound';
import { MAX_BODY_BYTES } from './request-checks';
import type { InboundOutcome, InboundRequest } from './types';

let harness: InboundHarness;

beforeEach(() => {
  harness = new InboundHarness();
});

/** A request that passes the request checks but carries no Authorization header. */
function unsigned(overrides: Partial<InboundRequest> = {}): InboundRequest {
  return {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    rawBody: Buffer.from('{}'),
    receivedAt: harness.clock.now,
    ...overrides,
  };
}

function expectRejected(outcome: InboundOutcome, status: number, reason: string): void {
  expect({ status: outcome.status, reason: outcome.reason }).toEqual({ status, reason });
  expect(outcome.respond).toBe('now');
  expect(outcome.contentType).toBe('application/json');
  expect(outcome.emit).toBeUndefined();
  expect(outcome.webhookId).toBeUndefined();
  expect(() => {
    outcome.settle(200);
  }).not.toThrow();
}

describe('handleInbound: execution saving and configuration (500)', () => {
  it.each([false, undefined, 'true', 1])(
    'refuses when execution saving is not explicitly disabled (%s)',
    async (executionSavingDisabled) => {
      const outcome = await harness.run(harness.invocation(), { executionSavingDisabled });
      expectRejected(outcome, 500, 'executions.saving_enabled');
      expect(outcome.body).toBe('{"status":"error"}');
    },
  );

  it('checks execution saving before anything else', async () => {
    const outcome = await harness.run(unsigned({ method: 'GET' }), {
      executionSavingDisabled: false,
      partyId: '',
    });
    expectRejected(outcome, 500, 'executions.saving_enabled');
  });

  it('refuses an invalid configuration before reading the request', async () => {
    const outcome = await harness.run(unsigned({ method: 'GET' }), {
      senderPolicy: { mode: 'allowlist', senders: [] },
    });
    expectRejected(outcome, 500, 'config.invalid');
  });

  it.each([
    ['an Ed25519 key', () => generateKeyPairSync('ed25519').privateKey],
    ['an X25519 public key', () => generateKeyPairSync('x25519').publicKey],
    ['a value that is not a key', () => 'not-a-key' as unknown as KeyObject],
  ])('refuses %s as the encryption key', async (_label, key) => {
    const outcome = await harness.run(unsigned(), {}, { encPrivateKey: key() });
    expectRejected(outcome, 500, 'config.invalid');
  });

  it.each([Number.NaN, 0, -1, 1.5, Number.POSITIVE_INFINITY, 8_640_000_000_000_001])(
    'refuses a receivedAt of %s',
    async (receivedAt) => {
      const outcome = await harness.run(unsigned({ receivedAt }));
      expectRejected(outcome, 500, 'internal.received_at');
    },
  );
});

describe('handleInbound: request checks', () => {
  it.each(['GET', 'PUT', 'post'])('refuses method %s with 400', async (method) => {
    expectRejected(await harness.run(unsigned({ method })), 400, 'request.method');
  });

  it.each([
    ['missing', undefined],
    ['text/plain', 'text/plain'],
    ['application/jsonx', 'application/jsonx'],
    ['application/jose', 'application/jose'],
    ['a repeated header', ['application/json', 'application/json']],
  ])('refuses content type %s with 400', async (_label, contentType) => {
    const outcome = await harness.run(unsigned({ headers: { 'content-type': contentType } }));
    expectRejected(outcome, 400, 'request.content_type');
  });

  it.each(['application/json', 'Application/JSON; charset=utf-8', ' application/json ;x=1'])(
    'accepts content type %j (then asks for a token)',
    async (contentType) => {
      const outcome = await harness.run(unsigned({ headers: { 'content-type': contentType } }));
      expectRejected(outcome, 401, 'auth.bearer');
    },
  );

  it.each([['gzip'], ['identity'], [''], [['gzip', 'br']]])(
    'refuses any Content-Encoding (%j) with 400',
    async (encoding) => {
      const headers = { 'content-type': 'application/json', 'content-encoding': encoding };
      expectRejected(await harness.run(unsigned({ headers })), 400, 'request.content_encoding');
    },
  );

  it('refuses a request without a raw body with 400', async () => {
    const outcome = await harness.run(unsigned({ rawBody: undefined }));
    expectRejected(outcome, 400, 'request.body_missing');
  });

  it('accepts exactly 1 MiB and refuses one byte more with 413', async () => {
    expect(MAX_BODY_BYTES).toBe(1_048_576);
    const limit = await harness.run(unsigned({ rawBody: Buffer.alloc(MAX_BODY_BYTES, 0x20) }));
    expectRejected(limit, 401, 'auth.bearer');
    const over = await harness.run(unsigned({ rawBody: Buffer.alloc(MAX_BODY_BYTES + 1) }));
    expectRejected(over, 413, 'request.too_large');
    expect(over.body).toBe('{"status":"rejected"}');
  });

  it('checks the method, then the content type, then the encoding, then the size', async () => {
    const big = Buffer.alloc(MAX_BODY_BYTES + 1);
    const encoded = { 'content-type': 'text/plain', 'content-encoding': 'gzip' };
    const cases: [Partial<InboundRequest>, string][] = [
      [{ method: 'GET', headers: encoded, rawBody: big }, 'request.method'],
      [{ headers: encoded, rawBody: big }, 'request.content_type'],
      [
        {
          headers: { 'content-type': 'application/json', 'content-encoding': 'gzip' },
          rawBody: big,
        },
        'request.content_encoding',
      ],
    ];
    for (const [overrides, reason] of cases) {
      expect((await harness.run(unsigned(overrides))).reason).toBe(reason);
    }
  });
});

describe('handleInbound: bearer token (401)', () => {
  it.each([
    ['missing', undefined],
    ['another scheme', 'Basic dXNlcjpwYXNz'],
    ['no token', 'Bearer'],
    ['an empty token', 'Bearer '],
    ['two spaces', 'Bearer  abc.def.ghi'],
    ['a space in the token', 'Bearer abc def'],
    ['a trailing newline', 'Bearer abc.def.ghi\n'],
    ['a non-ASCII token', 'Bearer abc.dé.ghi'],
    ['a repeated header', ['Bearer abc.def.ghi', 'Bearer abc.def.ghi']],
  ])('refuses an Authorization header with %s', async (_label, authorization) => {
    const headers = { 'content-type': 'application/json', authorization };
    expectRejected(await harness.run(unsigned({ headers })), 401, 'auth.bearer');
  });
});
