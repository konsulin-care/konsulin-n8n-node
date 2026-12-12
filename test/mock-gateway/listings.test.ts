import { describe, expect, it } from 'vitest';

import type { HttpRequest } from '../../lib/gateway/transport';
import { mintPartyToken } from '../../lib/tokens/party';
import { CALLER, NOW, SELF } from '../helpers/gateway-tokens';
import { MOCK_ORIGIN, createMockGateway } from './mock-gateway';
import type { MockGateway } from './mock-gateway';
import { createTestParty, registrationOf } from './test-party';
import type { TestParty } from './test-party';

const NOW_MS = NOW * 1000;
/** Low-entropy idempotency keys (not secret). */
const KEY_A = 'listing-key-a';
const KEY_B = 'listing-key-b';

const LISTING = {
  name: 'Test listing',
  endpoint_url: 'https://provider.example.com/channel',
  price: 0,
};

interface Setup {
  readonly mock: MockGateway;
  readonly self: TestParty;
  readonly caller: TestParty;
}

function setup(): Setup {
  const mock = createMockGateway({ nowMs: () => NOW_MS });
  const self = createTestParty(SELF);
  const caller = createTestParty(CALLER);
  mock.registerParty(registrationOf(self));
  mock.registerParty(registrationOf(caller));
  return { mock, self, caller };
}

function tokenFor(party: TestParty): string {
  return mintPartyToken({
    partyId: party.partyId,
    kid: party.kid,
    key: party.signingPrivateKey,
    alg: party.alg,
    now: NOW,
  });
}

/** A POST /v1/listings; `token` undefined sends none, `key` undefined sends none. */
function post(body: unknown, token: string | undefined, key: string | undefined): HttpRequest {
  return {
    method: 'POST',
    url: `${MOCK_ORIGIN}/v1/listings`,
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/json',
      ...(token === undefined ? {} : { Authorization: `Bearer ${token}` }),
      ...(key === undefined ? {} : { 'Idempotency-Key': key }),
    },
    body: Buffer.from(typeof body === 'string' ? body : JSON.stringify(body), 'utf8'),
    timeoutMs: 1000,
    maxResponseBytes: 1_048_576,
  };
}

async function send(
  mock: MockGateway,
  request: HttpRequest,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const response = await mock.transport.request(request);
  return {
    status: response.status,
    body: JSON.parse(response.body.toString('utf8')) as Record<string, unknown>,
  };
}

function codeOf(body: Record<string, unknown>): unknown {
  return (body['error'] as Record<string, unknown> | undefined)?.['code'];
}

describe('mock gateway: POST /v1/listings', () => {
  it('creates an active listing with the gateway defaults and records it', async () => {
    const { mock, self } = setup();
    const answer = await send(mock, post(LISTING, tokenFor(self), KEY_A));
    expect(answer).toEqual({ status: 200, body: { listing_id: 'lst-test-1', state: 'active' } });
    expect(mock.listings).toEqual([
      {
        listingId: 'lst-test-1',
        partyId: SELF,
        name: 'Test listing',
        endpointUrl: 'https://provider.example.com/channel',
        price: 0,
        invocation: 'commodity',
        priceScope: 'party',
        metering: 'gateway',
        state: 'active',
      },
    ]);
  });

  it('keeps the optional members it was given', async () => {
    const { mock, self } = setup();
    const body = {
      ...LISTING,
      description: 'A test listing',
      price: 1500,
      invocation: 'webhook',
      price_scope: 'user',
      metering: 'provider',
    };
    expect((await send(mock, post(body, tokenFor(self), KEY_A))).status).toBe(200);
    expect(mock.listings[0]).toMatchObject({
      description: 'A test listing',
      price: 1500,
      invocation: 'webhook',
      priceScope: 'user',
      metering: 'provider',
    });
  });

  it('answers 401 to a missing or invalid party token', async () => {
    const { mock } = setup();
    for (const token of [undefined, 'abc.def.ghi']) {
      const answer = await send(mock, post(LISTING, token, KEY_A));
      expect(answer.status).toBe(401);
      expect(codeOf(answer.body)).toBe('MOCK-AUTH');
    }
    expect(mock.listings).toEqual([]);
  });

  it('answers 400 without an Idempotency-Key', async () => {
    const { mock, self } = setup();
    const answer = await send(mock, post(LISTING, tokenFor(self), undefined));
    expect(answer.status).toBe(400);
    expect(codeOf(answer.body)).toBe('MOCK-IDEMPOTENCY-KEY');
  });

  it.each([
    ['not JSON', '{'],
    ['an array', []],
    ['no name', { ...LISTING, name: undefined }],
    ['an empty name', { ...LISTING, name: '' }],
    ['no endpoint_url', { ...LISTING, endpoint_url: undefined }],
    ['a non-string description', { ...LISTING, description: 5 }],
    ['no price', { ...LISTING, price: undefined }],
    ['a fractional price', { ...LISTING, price: 1.5 }],
    ['a negative price', { ...LISTING, price: -1 }],
    ['a string price', { ...LISTING, price: '5' }],
    ['an unknown invocation', { ...LISTING, invocation: 'stream' }],
    ['an unknown price_scope', { ...LISTING, price_scope: 'team' }],
    ['an unknown metering', { ...LISTING, metering: 'none' }],
  ])('answers 400 to %s', async (_label, body) => {
    const { mock, self } = setup();
    const answer = await send(mock, post(body, tokenFor(self), KEY_A));
    expect(answer.status).toBe(400);
    expect(codeOf(answer.body)).toBe('MOCK-LISTING-INVALID');
    expect(mock.listings).toEqual([]);
  });

  it("answers 409 GW-PAY-008 to a name among the party's active listings only", async () => {
    const { mock, self, caller } = setup();
    expect((await send(mock, post(LISTING, tokenFor(self), KEY_A))).status).toBe(200);
    const duplicate = await send(mock, post(LISTING, tokenFor(self), KEY_B));
    expect(duplicate.status).toBe(409);
    expect(codeOf(duplicate.body)).toBe('GW-PAY-008');
    const otherParty = await send(mock, post(LISTING, tokenFor(caller), KEY_A));
    expect(otherParty).toEqual({
      status: 200,
      body: { listing_id: 'lst-test-2', state: 'active' },
    });
  });

  it('replays the stored answer for the same key and identical body', async () => {
    const { mock, self } = setup();
    const first = await send(mock, post(LISTING, tokenFor(self), KEY_A));
    const replay = await send(mock, post(LISTING, tokenFor(self), KEY_A));
    expect(replay).toEqual(first);
    expect(mock.listings).toHaveLength(1);
  });

  it('refuses the same key with a different body', async () => {
    const { mock, self } = setup();
    expect((await send(mock, post(LISTING, tokenFor(self), KEY_A))).status).toBe(200);
    const changed = await send(mock, post({ ...LISTING, price: 1 }, tokenFor(self), KEY_A));
    expect(changed.status).toBe(409);
    expect(codeOf(changed.body)).toBe('MOCK-IDEMPOTENCY-MISMATCH');
    expect(mock.listings).toHaveLength(1);
  });

  it('answers 404 to other methods on the path', async () => {
    const { mock, self } = setup();
    const request = { ...post(LISTING, tokenFor(self), KEY_A), method: 'PUT' as const };
    expect((await send(mock, request)).status).toBe(404);
  });
});
