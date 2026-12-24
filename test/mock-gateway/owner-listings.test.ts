import { describe, expect, it } from 'vitest';

import type { HttpMethod, HttpRequest } from '../../lib/gateway/transport';
import { mintPartyToken } from '../../lib/tokens/party';
import { CALLER, NOW, SELF } from '../helpers/gateway-tokens';
import { MOCK_ORIGIN, createMockGateway } from './mock-gateway';
import type { MockGateway } from './mock-gateway';
import { createTestParty, registrationOf } from './test-party';
import type { TestParty } from './test-party';

const NOW_MS = NOW * 1000;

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

function request(
  method: HttpMethod,
  path: string,
  token: string | undefined,
  body?: unknown,
  key?: string,
): HttpRequest {
  return {
    method,
    url: `${MOCK_ORIGIN}${path}`,
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/json',
      ...(token === undefined ? {} : { Authorization: `Bearer ${token}` }),
      ...(key === undefined ? {} : { 'Idempotency-Key': key }),
    },
    body: body === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(body), 'utf8'),
    timeoutMs: 1000,
    maxResponseBytes: 1_048_576,
  };
}

async function send(
  mock: MockGateway,
  req: HttpRequest,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const response = await mock.transport.request(req);
  return {
    status: response.status,
    body: JSON.parse(response.body.toString('utf8')) as Record<string, unknown>,
  };
}

function codeOf(body: Record<string, unknown>): unknown {
  return (body['error'] as Record<string, unknown> | undefined)?.['code'];
}

async function create(
  mock: MockGateway,
  party: TestParty,
  body: Record<string, unknown>,
  key = `create-${String(Math.random())}`,
): Promise<string> {
  const answer = await send(mock, request('POST', '/v1/listings', tokenFor(party), body, key));
  expect(answer.status).toBe(200);
  return String(answer.body['listing_id']);
}

const BASE = {
  name: 'listing-a',
  description: 'A listing',
  endpoint_url: 'https://n8n.example.com/hook',
  price: 0,
  invocation: 'webhook',
  mode: 'async',
  price_scope: 'user',
  metering: 'gateway',
  billing: 'one_time',
};

describe('mock gateway: owner listing reads', () => {
  it('returns all states of the caller rows, filters by exact name and excludes other parties', async () => {
    const { mock, self, caller } = setup();
    const first = await create(mock, self, BASE);
    const second = await create(mock, self, { ...BASE, name: 'listing-b', mode: 'sync' });
    await create(mock, caller, { ...BASE, name: 'listing-c' });
    await send(
      mock,
      request('PATCH', `/v1/listings/${second}`, tokenFor(self), { state: 'paused' }, 'k1'),
    );
    await send(
      mock,
      request('PATCH', `/v1/listings/${first}`, tokenFor(self), { state: 'retired' }, 'k2'),
    );
    const all = await send(mock, request('GET', '/v1/listings/mine', tokenFor(self)));
    expect(all.status).toBe(200);
    const rows = all.body['listings'] as Record<string, unknown>[];
    expect(rows.map((row) => row['listing_id'])).toEqual([first, second]);
    expect(rows.map((row) => row['state'])).toEqual(['retired', 'paused']);
    expect(rows.every((row) => row['pending_deliveries'] === 0)).toBe(true);
    const filtered = await send(
      mock,
      request('GET', '/v1/listings/mine?name=listing-b', tokenFor(self)),
    );
    expect(
      (filtered.body['listings'] as Record<string, unknown>[]).map((r) => r['listing_id']),
    ).toEqual([second]);
    const none = await send(mock, request('GET', '/v1/listings/mine?name=nope', tokenFor(self)));
    expect(none.body).toEqual({ listings: [] });
  });
  it('returns one owned row or 404 GW-PAY-005 for unknown and foreign ids', async () => {
    const { mock, self, caller } = setup();
    const id = await create(mock, self, BASE);
    const row = await send(mock, request('GET', `/v1/listings/${id}`, tokenFor(self)));
    expect(row.status).toBe(200);
    expect(row.body).toMatchObject({
      listing_id: id,
      provider_party_id: SELF,
      name: 'listing-a',
      description: 'A listing',
      endpoint_url: 'https://n8n.example.com/hook',
      state: 'active',
      invocation: 'webhook',
      price_scope: 'user',
      metering: 'gateway',
      mode: 'async',
      billing: 'one_time',
      pending_deliveries: 0,
    });
    for (const [path, party] of [
      ['/v1/listings/lst-unknown', self],
      [`/v1/listings/${id}`, caller],
    ] as const) {
      const answer = await send(mock, request('GET', path, tokenFor(party)));
      expect(answer.status).toBe(404);
      expect(codeOf(answer.body)).toBe('GW-PAY-005');
    }
  });
  it('allows a retired name to be reused', async () => {
    const { mock, self } = setup();
    const id = await create(mock, self, BASE, 'c1');
    await send(
      mock,
      request('PATCH', `/v1/listings/${id}`, tokenFor(self), { state: 'retired' }, 'r1'),
    );
    const again = await create(mock, self, BASE, 'c2');
    expect(again).not.toBe(id);
  });
});

describe('mock gateway: owner listing PATCH', () => {
  it('requires an Idempotency-Key', async () => {
    const { mock, self } = setup();
    const id = await create(mock, self, BASE);
    const answer = await send(
      mock,
      request('PATCH', `/v1/listings/${id}`, tokenFor(self), { price: 5 }),
    );
    expect(answer.status).toBe(400);
    expect(codeOf(answer.body)).toBe('GW-PAY-006');
  });
  it('applies mutable fields under the state machine and returns the full row', async () => {
    const { mock, self } = setup();
    const id = await create(mock, self, BASE);
    const paused = await send(
      mock,
      request(
        'PATCH',
        `/v1/listings/${id}`,
        tokenFor(self),
        {
          description: 'Updated',
          endpoint_url: 'https://n8n.example.com/new',
          price: 100,
          state: 'paused',
        },
        'p1',
      ),
    );
    expect(paused.status).toBe(200);
    expect(paused.body).toMatchObject({
      listing_id: id,
      description: 'Updated',
      endpoint_url: 'https://n8n.example.com/new',
      price: 100,
      state: 'paused',
      mode: 'async',
    });
    const mode = await send(
      mock,
      request('PATCH', `/v1/listings/${id}`, tokenFor(self), { mode: 'sync' }, 'p2'),
    );
    expect(mode.status).toBe(200);
    expect(mode.body['mode']).toBe('sync');
    const active = await send(
      mock,
      request('PATCH', `/v1/listings/${id}`, tokenFor(self), { state: 'active' }, 'p3'),
    );
    expect(active.status).toBe(200);
    const activeMode = await send(
      mock,
      request('PATCH', `/v1/listings/${id}`, tokenFor(self), { mode: 'async' }, 'p4'),
    );
    expect(activeMode.status).toBe(400);
    expect(codeOf(activeMode.body)).toBe('GW-PAY-006');
    const retired = await send(
      mock,
      request('PATCH', `/v1/listings/${id}`, tokenFor(self), { state: 'retired' }, 'p5'),
    );
    expect(retired.status).toBe(200);
    expect(retired.body['state']).toBe('retired');
    const after = await send(
      mock,
      request('PATCH', `/v1/listings/${id}`, tokenFor(self), { description: 'late' }, 'p6'),
    );
    expect(after.status).toBe(400);
    expect(codeOf(after.body)).toBe('GW-PAY-006');
  });
  it('refuses immutable fields, empty patches and invalid values with 400 GW-PAY-006', async () => {
    const { mock, self } = setup();
    const id = await create(mock, self, BASE);
    const cases: unknown[] = [
      {},
      { name: 'other' },
      { invocation: 'commodity' },
      { billing: 'subscription' },
      { period: 'month' },
      { price: -1 },
      { state: 'gone' },
      { quota: 3 },
    ];
    for (const [index, body] of cases.entries()) {
      const answer = await send(
        mock,
        request('PATCH', `/v1/listings/${id}`, tokenFor(self), body, `bad-${String(index)}`),
      );
      expect(answer.status).toBe(400);
      expect(codeOf(answer.body)).toBe('GW-PAY-006');
    }
  });
  it('replays the same key and body and answers 422 to the same key with another body', async () => {
    const { mock, self } = setup();
    const id = await create(mock, self, BASE);
    const first = await send(
      mock,
      request('PATCH', `/v1/listings/${id}`, tokenFor(self), { price: 7 }, 'same-key'),
    );
    const replay = await send(
      mock,
      request('PATCH', `/v1/listings/${id}`, tokenFor(self), { price: 7 }, 'same-key'),
    );
    expect(replay).toEqual(first);
    const changed = await send(
      mock,
      request('PATCH', `/v1/listings/${id}`, tokenFor(self), { price: 8 }, 'same-key'),
    );
    expect(changed.status).toBe(422);
    expect(mock.listings.find((listing) => listing.listingId === id)?.price).toBe(7);
  });
  it('returns 404 GW-PAY-005 for unknown and foreign ids', async () => {
    const { mock, self, caller } = setup();
    const id = await create(mock, self, BASE);
    for (const [path, party] of [
      ['/v1/listings/lst-unknown', self],
      [`/v1/listings/${id}`, caller],
    ] as const) {
      const answer = await send(mock, request('PATCH', path, tokenFor(party), { price: 1 }, 'nf'));
      expect(answer.status).toBe(404);
      expect(codeOf(answer.body)).toBe('GW-PAY-005');
    }
  });
  it('treats mine as never a listing id', async () => {
    const { mock, self } = setup();
    const answer = await send(
      mock,
      request('PATCH', '/v1/listings/mine', tokenFor(self), { price: 1 }, 'mine-key'),
    );
    expect(answer.status).toBe(404);
    expect(codeOf(answer.body)).toBe('MOCK-NOT-FOUND');
  });
});
