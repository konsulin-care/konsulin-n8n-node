import { describe, expect, it } from 'vitest';

import type { HttpRequest, HttpResponse } from '../../lib/gateway/transport';
import { CALLER, NOW, SELF } from '../helpers/gateway-tokens';
import { MOCK_ORIGIN, createMockGateway } from './mock-gateway';
import type { MockGateway } from './mock-gateway';

const WEBHOOK = '01JD0000000000000000000000';
const DAY_MS = 86_400_000;
/** Low-entropy idempotency keys (not secrets). */
const KEY_A = 'a'.repeat(12);
const KEY_B = 'b'.repeat(12);

function post(
  ticket: string | undefined,
  body: string,
  key: string | null = KEY_A,
  webhookId: string = WEBHOOK,
): HttpRequest {
  return {
    method: 'POST',
    url: `${MOCK_ORIGIN}/v1/webhooks/${webhookId}/result`,
    headers: {
      'Content-Type': 'application/json',
      ...(ticket === undefined ? {} : { Authorization: `Bearer ${ticket}` }),
      ...(key === null ? {} : { 'Idempotency-Key': key }),
    },
    body: Buffer.from(body, 'utf8'),
    timeoutMs: 1000,
    maxResponseBytes: 1_048_576,
  };
}

const RESULT = JSON.stringify({ result: 'jwe-placeholder' });

function setup(): { mock: MockGateway; clock: { ms: number }; ticket: string } {
  const clock = { ms: NOW * 1000 };
  const mock = createMockGateway({ nowMs: () => clock.ms });
  const ticket = mock.mintResultTicket({
    aud: SELF,
    sub: CALLER,
    webhookId: WEBHOOK,
    jti: 'jti-1',
  });
  return { mock, clock, ticket };
}

const errorCodeOf = (response: HttpResponse): unknown =>
  (JSON.parse(response.body.toString('utf8')) as { error?: { code?: unknown } }).error?.code;

describe('mock gateway: POST /v1/webhooks/{id}/result', () => {
  it('accepts a valid ticket once: 202 accepted, result recorded', async () => {
    const { mock, ticket } = setup();
    const response = await mock.transport.request(post(ticket, RESULT));
    expect(response.status).toBe(202);
    expect(JSON.parse(response.body.toString('utf8'))).toEqual({ status: 'accepted' });
    expect(response.headers['idempotent-replay']).toBeUndefined();
    expect(mock.results).toEqual([
      { webhookId: WEBHOOK, result: 'jwe-placeholder', idempotencyKey: KEY_A, jti: 'jti-1' },
    ]);
  });

  it('replays the stored 202 for the same key and identical bytes, recording once', async () => {
    const { mock, ticket } = setup();
    await mock.transport.request(post(ticket, RESULT));
    const replay = await mock.transport.request(post(ticket, RESULT));
    expect(replay.status).toBe(202);
    expect(replay.headers['idempotent-replay']).toBe('true');
    expect(JSON.parse(replay.body.toString('utf8'))).toEqual({ status: 'accepted' });
    expect(mock.results).toHaveLength(1);
  });

  it('answers 422 GW-HOOK-008 for the same key with a different body', async () => {
    const { mock, ticket } = setup();
    await mock.transport.request(post(ticket, RESULT));
    const other = await mock.transport.request(post(ticket, JSON.stringify({ result: 'other' })));
    expect(other.status).toBe(422);
    expect(errorCodeOf(other)).toBe('GW-HOOK-008');
    const reformatted = await mock.transport.request(post(ticket, `${RESULT} `));
    expect(reformatted.status).toBe(422);
    expect(mock.results).toHaveLength(1);
  });

  it('answers 401 GW-HOOK-007 for a ticket already used under another key', async () => {
    const { mock, ticket } = setup();
    await mock.transport.request(post(ticket, RESULT, KEY_A));
    const reuse = await mock.transport.request(post(ticket, RESULT, KEY_B));
    expect(reuse.status).toBe(401);
    expect(errorCodeOf(reuse)).toBe('GW-HOOK-007');
    expect(mock.resultFailures).toEqual(['jti_reused']);
  });

  it('keeps idempotent replays for 24 h only; then the spent ticket is refused', async () => {
    const { mock, clock, ticket } = setup();
    await mock.transport.request(post(ticket, RESULT));
    clock.ms += DAY_MS - 1;
    expect((await mock.transport.request(post(ticket, RESULT))).status).toBe(202);
    clock.ms += 1;
    const late = await mock.transport.request(post(ticket, RESULT));
    expect(late.status).toBe(401);
    expect(errorCodeOf(late)).toBe('GW-HOOK-007');
  });

  it('requires an Idempotency-Key (400) without spending the ticket', async () => {
    const { mock, ticket } = setup();
    const missing = await mock.transport.request(post(ticket, RESULT, null));
    expect(missing.status).toBe(400);
    expect(errorCodeOf(missing)).toBe('MOCK-IDEMPOTENCY-KEY');
    expect((await mock.transport.request(post(ticket, RESULT, ''))).status).toBe(400);
    expect((await mock.transport.request(post(ticket, RESULT))).status).toBe(202);
  });

  it.each([
    ['not JSON', 'nope'],
    ['a JSON array', '["x"]'],
    ['no result', '{}'],
    ['an empty result', '{"result":""}'],
    ['a non-string result', '{"result":7}'],
  ])('answers 400 for a body that is %s', async (_label, body) => {
    const { mock, ticket } = setup();
    const response = await mock.transport.request(post(ticket, body));
    expect(response.status).toBe(400);
    expect(errorCodeOf(response)).toBe('MOCK-BAD-REQUEST');
    expect(mock.results).toEqual([]);
  });

  it('refuses a missing bearer token', async () => {
    const { mock } = setup();
    const response = await mock.transport.request(post(undefined, RESULT));
    expect(response.status).toBe(401);
    expect(errorCodeOf(response)).toBe('GW-HOOK-007');
    expect(mock.resultFailures).toEqual(['bearer']);
  });

  it.each([
    ['for another webhook', { webhookId: 'wh-other' }, 'webhook_id'],
    ['expired beyond the skew', { iat: NOW - 1000, exp: NOW - 61 }, 'expired'],
    ['with another typ', { typ: 'ks-delivery+jwt' }, 'typ'],
    ['with another purpose', { purpose: 'webhook-delivery' }, 'purpose'],
    ['with another issuer', { claims: { iss: 'pty-test-other' } }, 'iss'],
    ['without a jti', { claims: { jti: undefined } }, 'claims'],
    ['with a string exp', { claims: { exp: String(NOW + 100) } }, 'claims'],
    ['with another alg', { header: { alg: 'ES256' } }, 'alg'],
    ['with an unknown kid', { header: { kid: 'kid-unknown' } }, 'kid'],
  ])('refuses a ticket %s', async (_label, overrides, reason) => {
    const { mock } = setup();
    const ticket = mock.mintResultTicket({
      aud: SELF,
      sub: CALLER,
      webhookId: WEBHOOK,
      ...overrides,
    });
    const response = await mock.transport.request(post(ticket, RESULT));
    expect(response.status).toBe(401);
    expect(errorCodeOf(response)).toBe('GW-HOOK-007');
    expect(mock.resultFailures).toEqual([reason]);
  });

  it('refuses a ticket signed by a key no longer published', async () => {
    const { mock } = setup();
    const old = mock.keys.activeKid;
    mock.keys.add();
    mock.keys.remove(old);
    const ticket = mock.mintResultTicket({ aud: SELF, sub: CALLER, webhookId: WEBHOOK, kid: old });
    expect((await mock.transport.request(post(ticket, RESULT))).status).toBe(401);
    expect(mock.resultFailures).toEqual(['kid']);
  });

  it('refuses a malformed or forged ticket', async () => {
    const { mock, ticket } = setup();
    expect((await mock.transport.request(post('a.b.c', RESULT))).status).toBe(401);
    const [header, payload] = ticket.split('.');
    const forged = `${header ?? ''}.${payload ?? ''}.${Buffer.alloc(64).toString('base64url')}`;
    expect((await mock.transport.request(post(forged, RESULT))).status).toBe(401);
    expect(mock.resultFailures).toEqual(['malformed', 'signature']);
  });

  it('accepts a ticket expired within the 60 s skew', async () => {
    const { mock } = setup();
    const ticket = mock.mintResultTicket({
      aud: SELF,
      sub: CALLER,
      webhookId: WEBHOOK,
      iat: NOW - 1000,
      exp: NOW - 60,
    });
    expect((await mock.transport.request(post(ticket, RESULT))).status).toBe(202);
  });

  it('decodes the webhook id from the path; a bad escape is not found', async () => {
    const { mock } = setup();
    const ticket = mock.mintResultTicket({ aud: SELF, sub: CALLER, webhookId: 'wh:1' });
    expect((await mock.transport.request(post(ticket, RESULT, KEY_A, 'wh%3A1'))).status).toBe(202);
    const bad = await mock.transport.request(post(ticket, RESULT, KEY_A, '%zz'));
    expect(bad.status).toBe(404);
  });
});
