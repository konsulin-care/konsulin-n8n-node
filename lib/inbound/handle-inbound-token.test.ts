import { beforeEach, describe, expect, it } from 'vitest';

import { NOW, SELF, segment } from '../../test/helpers/gateway-tokens';
import { InboundHarness, WEBHOOK_ID } from '../../test/helpers/inbound';
import { JWKS_REFETCH_INTERVAL_MS } from '../gateway/jwks-cache';
import type { InboundOutcome, InboundRequest } from './types';

let harness: InboundHarness;

beforeEach(() => {
  harness = new InboundHarness();
});

const JWKS_PATH = '/.well-known/jwks';

function jwksFetches(): number {
  return harness.mock.requests.filter((request) => request.path === JWKS_PATH).length;
}

/** The request with its bearer token replaced. */
function withToken(request: InboundRequest, token: string): InboundRequest {
  return { ...request, headers: { ...request.headers, authorization: `Bearer ${token}` } };
}

/** The bearer token of a request. */
function tokenOf(request: InboundRequest): string {
  return String(request.headers['authorization']).slice('Bearer '.length);
}

function expectRefused(outcome: InboundOutcome, status: number, reason: string): void {
  expect({ status: outcome.status, reason: outcome.reason }).toEqual({ status, reason });
  expect(outcome.respond).toBe('now');
  expect(outcome.emit).toBeUndefined();
}

describe('handleInbound: delivery token (401)', () => {
  it('refuses a token whose signature does not verify', async () => {
    const request = harness.invocation();
    const [header, payload] = tokenOf(request).split('.');
    const forged = `${String(header)}.${String(payload)}.${segment('not-a-signature')}`;
    const outcome = await harness.run(withToken(request, forged));
    expectRefused(outcome, 401, 'token.signature');
    expect(outcome.webhookId).toBeUndefined();
    expect(outcome.body).toBe('{"status":"rejected"}');
  });

  it('refuses a token whose claims were changed after signing', async () => {
    const request = harness.invocation();
    const [header, , signature] = tokenOf(request).split('.');
    const claims = { iss: 'gateway', aud: SELF, sub: 'pty-test-other', iat: NOW, exp: NOW + 300 };
    const outcome = await harness.run(
      withToken(request, `${String(header)}.${segment(claims)}.${String(signature)}`),
    );
    expectRefused(outcome, 401, 'token.signature');
  });

  it('refuses an unknown kid with 401 only after a fresh JWKS fetch lacks it', async () => {
    const stale = harness.mock.keys.add({ activate: false });
    harness.mock.keys.remove(stale);
    const outcome = await harness.run(harness.invocation({ token: { kid: stale } }));
    expectRefused(outcome, 401, 'token.kid_unknown');
    expect(jwksFetches()).toBe(1);
  });

  it('answers 503 when the gateway JWKS cannot be fetched', async () => {
    harness.mock.inject({ path: JWKS_PATH }, [{ status: 503 }]);
    const outcome = await harness.run(harness.invocation());
    expectRefused(outcome, 503, 'token.keys_unavailable');
    expect(outcome.body).toBe('{"status":"unavailable"}');
  });

  it('answers 503 while an unknown-kid refetch is throttled, then 401 once it may run', async () => {
    const accepted = await harness.run(harness.invocation({ token: { aud: 'pty-test-other' } }));
    expect(accepted.reason).toBe('token.aud');
    const stale = harness.mock.keys.add({ activate: false });
    harness.mock.keys.remove(stale);
    harness.clock.now += JWKS_REFETCH_INTERVAL_MS - 1;
    const throttled = await harness.run(harness.invocation({ token: { kid: stale } }));
    expectRefused(throttled, 503, 'token.keys_unavailable');
    harness.clock.now += 1;
    const refused = await harness.run(harness.invocation({ token: { kid: stale } }));
    expectRefused(refused, 401, 'token.kid_unknown');
    expect(jwksFetches()).toBe(2);
  });

  it.each([
    ['an event token', { typ: 'ks-event+jwt' }, 'token.typ'],
    ['a result ticket', { typ: 'ks-result+jwt' }, 'token.typ'],
    ['alg none', { header: { alg: 'none' } }, 'token.alg'],
    ['another audience', { aud: 'pty-test-other' }, 'token.aud'],
    ['two audiences', { claims: { aud: [SELF, 'pty-test-other'] } }, 'token.aud'],
    ['another issuer', { claims: { iss: 'pty-test-other' } }, 'token.iss'],
    ['an expiry past the 60 s skew', { iat: NOW - 400, exp: NOW - 61 }, 'token.expired'],
    ['an iat beyond the 60 s skew', { iat: NOW + 61, exp: NOW + 400 }, 'token.iat_future'],
    ['another purpose', { purpose: 'webhook-result' }, 'token.purpose'],
    ['a string iat', { claims: { iat: String(NOW) } }, 'token.claims'],
    ['no webhook_id', { claims: { webhook_id: undefined } }, 'token.claims'],
  ])('refuses a delivery token with %s', async (_label, token, reason) => {
    expectRefused(await harness.run(harness.invocation({ token })), 401, reason);
  });

  it('refuses a body that differs from the hashed one (tampered body)', async () => {
    const request = harness.invocation();
    const tampered = Buffer.from(String(request.rawBody).replace('{', '{ '), 'utf8');
    const outcome = await harness.run({ ...request, rawBody: tampered });
    expectRefused(outcome, 401, 'token.body_hash');
  });

  it('refuses a delivery token on an event trigger and a retyped event token', async () => {
    const outcome = await harness.run(harness.invocation(), {
      accept: 'event',
      eventPurposes: ['service-result'],
    });
    expectRefused(outcome, 401, 'token.typ');
    const event = await harness.run(harness.event({ token: { typ: 'ks-delivery+jwt' } }), {
      accept: 'event',
    });
    expectRefused(event, 401, 'token.typ');
  });

  it.each([
    ['no mode', { claims: { mode: undefined } }],
    ['an invalid mode', { claims: { mode: 'push' } }],
  ])('refuses a delivery token with %s', async (_label, token) => {
    expectRefused(await harness.run(harness.invocation({ token })), 401, 'token.mode');
  });

  it('measures token time on the dependency clock', async () => {
    const request = harness.invocation();
    const outcome = await harness.run(request, {}, { now: () => (NOW + 361) * 1000 });
    expectRefused(outcome, 401, 'token.expired');
  });
});

describe('handleInbound: webhook_id shape (401)', () => {
  // A result can only be posted to /v1/webhooks/{webhook_id}/result when the
  // id is one safe path segment, so no other id is accepted at all.
  const UNSAFE_IDS = [
    ['a path', 'wh/../x'],
    ['a space', 'wh test'],
    ['a dot segment', '..'],
    ['an encoded slash', 'wh%2Fx'],
    ['a non-ASCII letter', 'wh-é'],
    ['129 characters', 'w'.repeat(129)],
  ] as const;

  it.each(UNSAFE_IDS)('refuses an invocation whose webhook_id has %s', async (_label, id) => {
    const outcome = await harness.run(harness.invocation({ webhookId: id }));
    expectRefused(outcome, 401, 'token.webhook_id_shape');
    expect(outcome.webhookId).toBeUndefined();
  });

  it.each(UNSAFE_IDS)('refuses an event whose webhook_id has %s', async (_label, id) => {
    const outcome = await harness.run(harness.event({ webhookId: id }), { accept: 'event' });
    expectRefused(outcome, 401, 'token.webhook_id_shape');
  });

  it('checks the shape before the Webhook-Id header', async () => {
    const request = harness.invocation({ webhookId: 'wh test', headers: { 'webhook-id': 'x' } });
    expectRefused(await harness.run(request), 401, 'token.webhook_id_shape');
  });

  it('accepts a 128-character id of every allowed character', async () => {
    const id = `${'A-z.0_9:'.repeat(15)}ULID0123`;
    expect(id).toHaveLength(128);
    const outcome = await harness.run(harness.invocation({ webhookId: id }));
    expect({ status: outcome.status, webhookId: outcome.webhookId }).toEqual({
      status: 200,
      webhookId: id,
    });
  });
});

describe('handleInbound: Webhook-Id header (401)', () => {
  it('refuses a Webhook-Id header that differs from the claim, naming the verified id', async () => {
    const request = harness.invocation({ headers: { 'webhook-id': 'wh-test-other' } });
    const outcome = await harness.run(request);
    expectRefused(outcome, 401, 'auth.webhook_id_header');
    expect(outcome.webhookId).toBe(WEBHOOK_ID);
  });

  it.each([[''], [[WEBHOOK_ID, WEBHOOK_ID]], [`${WEBHOOK_ID} `]])(
    'refuses Webhook-Id %j',
    async (value) => {
      const request = harness.invocation({ headers: { 'webhook-id': value } });
      expectRefused(await harness.run(request), 401, 'auth.webhook_id_header');
    },
  );
});
