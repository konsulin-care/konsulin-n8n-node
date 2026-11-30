import { describe, expect, it } from 'vitest';

import { rejectionOf } from '../../test/helpers/errors';
import { CALLER, NOW, SELF } from '../../test/helpers/gateway-tokens';
import { brokenTransport } from '../../test/helpers/transports';
import { gatewayErrorFault } from '../../test/mock-gateway/faults';
import type { Fault } from '../../test/mock-gateway/faults';
import { MOCK_ORIGIN, createMockGateway } from '../../test/mock-gateway/mock-gateway';
import type { MockGateway } from '../../test/mock-gateway/mock-gateway';
import {
  GatewayError,
  GatewayRequestError,
  GatewayUnavailableError,
  PaymentRequiredError,
} from './errors';
import { postResult } from './post-result';
import type { PostResultDeps, PostResultInput } from './post-result';

const T0 = NOW * 1000;
const WEBHOOK = '01JD0000000000000000000000';
/** A compact-JWE-shaped placeholder (the mock does not decrypt results). */
const JWE = ['aGRy', '', 'aXY', 'Y3Q', 'dGFn'].join('.');
const RESULT_PATH = `/v1/webhooks/${WEBHOOK}/result`;
const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

function setup(faults: readonly Fault[] = []): {
  mock: MockGateway;
  input: PostResultInput;
  deps: PostResultDeps;
  slept: number[];
} {
  const mock = createMockGateway({ nowMs: () => T0 });
  const ticket = mock.mintResultTicket({ aud: SELF, sub: CALLER, webhookId: WEBHOOK });
  mock.inject({ path: RESULT_PATH }, faults);
  const slept: number[] = [];
  const deps: PostResultDeps = {
    origin: MOCK_ORIGIN,
    transport: mock.transport,
    sleep: (ms) => {
      slept.push(ms);
      return Promise.resolve();
    },
  };
  return { mock, input: { webhookId: WEBHOOK, ticket, jwe: JWE }, deps, slept };
}

/** Spends the ticket under another Idempotency-Key, as an earlier send would have. */
async function spendTicket(mock: MockGateway, ticket: string): Promise<void> {
  const response = await mock.handle({
    method: 'POST',
    path: RESULT_PATH,
    search: '',
    headers: { authorization: `Bearer ${ticket}`, 'idempotency-key': 'z'.repeat(12) },
    body: Buffer.from(JSON.stringify({ result: 'earlier' })),
  });
  expect(response).toMatchObject({ kind: 'response', response: { status: 202 } });
  mock.clearRequests();
}

/** Like setup, with the ticket already spent before the faults are queued. */
async function setupSpent(faults: readonly Fault[] = []): Promise<ReturnType<typeof setup>> {
  const context = setup();
  await spendTicket(context.mock, context.input.ticket);
  context.mock.inject({ path: RESULT_PATH }, faults);
  return context;
}

describe('postResult: delivery', () => {
  it('posts {"result": jwe} with the ticket as Bearer and one generated key', async () => {
    const { mock, input, deps } = setup();
    const outcome = await postResult(input, deps);
    const [logged] = mock.requests;
    expect(logged?.method).toBe('POST');
    expect(logged?.path).toBe(RESULT_PATH);
    expect(logged?.headers).toEqual({
      accept: 'application/json',
      authorization: `Bearer ${input.ticket}`,
      'content-type': 'application/json',
      'idempotency-key': outcome.idempotencyKey,
    });
    expect(outcome.idempotencyKey).toMatch(UUID_V4);
    expect(logged?.body).toEqual(Buffer.from(`{"result":"${JWE}"}`, 'utf8'));
    expect(outcome).toEqual({
      status: 'accepted',
      attempts: 1,
      idempotencyKey: outcome.idempotencyKey,
    });
    expect(mock.results).toEqual([
      expect.objectContaining({
        webhookId: WEBHOOK,
        result: JWE,
        idempotencyKey: outcome.idempotencyKey,
      }),
    ]);
  });

  it('URL-encodes the webhook id and uses the injected random source', async () => {
    const mock = createMockGateway({ nowMs: () => T0 });
    const ticket = mock.mintResultTicket({ aud: SELF, sub: CALLER, webhookId: 'wh:1' });
    const outcome = await postResult(
      { webhookId: 'wh:1', ticket, jwe: JWE },
      {
        origin: MOCK_ORIGIN,
        transport: mock.transport,
        sleep: () => Promise.resolve(),
        randomBytes: () => Buffer.alloc(16, 0xff),
      },
    );
    expect(mock.requests[0]?.path).toBe('/v1/webhooks/wh%3A1/result');
    expect(outcome.idempotencyKey).toBe('ffffffff-ffff-4fff-bfff-ffffffffffff');
  });

  it.each<[string, Fault[]]>([
    ['a 503', [{ status: 503 }]],
    ['a network failure', [{ networkError: true }]],
    ['a 429 and a timeout', [{ status: 429 }, { timeout: true }]],
  ])('retries after %s with the same key, bytes and ticket', async (_label, faults) => {
    const { mock, input, deps, slept } = setup(faults);
    const outcome = await postResult(input, deps);
    expect(outcome.status).toBe('accepted');
    expect(outcome.attempts).toBe(faults.length + 1);
    const sent = mock.requests.map((r) => [
      r.headers['idempotency-key'],
      r.headers['authorization'],
    ]);
    expect(new Set(sent.map((pair) => pair.join('|'))).size).toBe(1);
    expect(new Set(mock.requests.map((r) => r.body.toString('hex'))).size).toBe(1);
    expect(slept).toEqual([500, 1500].slice(0, faults.length));
  });

  it('is accepted through the idempotent replay when an applied response was lost', async () => {
    const { mock, input, deps } = setup([{ dropResponse: true }]);
    expect(await postResult(input, deps)).toMatchObject({ status: 'accepted', attempts: 2 });
    expect(mock.results).toHaveLength(1);
  });
});

describe('postResult: replayed ticket (decision C4)', () => {
  it('(a) is an error when attempt 1 gets 401 GW-HOOK-007', async () => {
    const { mock, input, deps } = await setupSpent();
    const error = await rejectionOf(postResult(input, deps), GatewayRequestError);
    expect(error.status).toBe(401);
    expect(error.gatewayCode).toBe('GW-HOOK-007');
    expect(mock.requests).toHaveLength(1);
  });

  it.each<[string, Fault]>([
    ['a network failure', { networkError: true }],
    ['a timeout', { timeout: true }],
    ['a 503', { status: 503 }],
    ['a 500', gatewayErrorFault(500, 'GW-API-500')],
  ])('(b) is already_reported when 401 GW-HOOK-007 follows our own %s', async (_label, fault) => {
    const { input, deps } = await setupSpent([fault]);
    expect(await postResult(input, deps)).toMatchObject({
      status: 'already_reported',
      attempts: 2,
    });
  });

  it('is already_reported on attempt 3 after an earlier failure in transit', async () => {
    const { input, deps } = await setupSpent([{ networkError: true }, { status: 429 }]);
    expect(await postResult(input, deps)).toMatchObject({
      status: 'already_reported',
      attempts: 3,
    });
  });

  it('stays an error after a 429 only (not a failure in transit)', async () => {
    const { input, deps } = await setupSpent([{ status: 429 }]);
    const error = await rejectionOf(postResult(input, deps), GatewayRequestError);
    expect(error.gatewayCode).toBe('GW-HOOK-007');
  });

  it('stays an error for a 401 with another code after a failure in transit', async () => {
    const { input, deps } = setup([{ networkError: true }, gatewayErrorFault(401, 'GW-OTHER')]);
    const error = await rejectionOf(postResult(input, deps), GatewayRequestError);
    expect(error.status).toBe(401);
    expect(error.gatewayCode).toBe('GW-OTHER');
  });

  it('stays an error for GW-HOOK-007 under another status', async () => {
    const { input, deps } = setup([{ networkError: true }, gatewayErrorFault(403, 'GW-HOOK-007')]);
    const error = await rejectionOf(postResult(input, deps), GatewayRequestError);
    expect(error.status).toBe(403);
  });
});

describe('postResult: terminal answers and exhaustion', () => {
  it('maps 422 GW-HOOK-008 (same key, other bytes) to a terminal error', async () => {
    const { input, deps } = setup([gatewayErrorFault(422, 'GW-HOOK-008')]);
    const error = await rejectionOf(postResult(input, deps), GatewayRequestError);
    expect(error).toMatchObject({ status: 422, gatewayCode: 'GW-HOOK-008' });
  });

  it.each([400, 404])('maps %i to a terminal error without retrying', async (status) => {
    const { mock, input, deps, slept } = setup([{ status }]);
    const error = await rejectionOf(postResult(input, deps), GatewayRequestError);
    expect(error.status).toBe(status);
    expect(mock.requests).toHaveLength(1);
    expect(slept).toEqual([]);
  });

  it('maps 402 to PaymentRequiredError', async () => {
    const { input, deps } = setup([gatewayErrorFault(402, 'GW-PAY-402')]);
    const error = await rejectionOf(postResult(input, deps), PaymentRequiredError);
    expect(error.gatewayCode).toBe('GW-PAY-402');
  });

  it('reports an unknown outcome after three retryable answers', async () => {
    const { mock, input, deps, slept } = setup([{ status: 503 }, { status: 502 }, { status: 503 }]);
    const error = await rejectionOf(postResult(input, deps), GatewayUnavailableError);
    expect(error).toMatchObject({ code: 'gateway.outcome_unknown', attempts: 3, lastStatus: 503 });
    expect(mock.requests).toHaveLength(3);
    expect(slept).toEqual([500, 1500]);
  });

  it('reports no last status when the last attempt failed in transit', async () => {
    const faults: Fault[] = [{ timeout: true }, { networkError: true }, { networkError: true }];
    const { input, deps } = setup(faults);
    const error = await rejectionOf(postResult(input, deps), GatewayUnavailableError);
    expect(error.lastStatus).toBeUndefined();
  });

  it('fails without retrying on an oversized response or a transport bug', async () => {
    const { mock, input, deps } = setup([{ status: 202, body: Buffer.alloc(1_048_577) }]);
    expect((await rejectionOf(postResult(input, deps), GatewayError)).code).toBe(
      'gateway.response_size',
    );
    expect(mock.requests).toHaveLength(1);
    const broken = await rejectionOf(
      postResult(input, { ...deps, transport: brokenTransport() }),
      GatewayError,
    );
    expect(broken.code).toBe('gateway.transport');
  });
});

describe('postResult: refused before any transport call', () => {
  const refused = async (change: Partial<PostResultInput>, origin?: string): Promise<string> => {
    const { mock, input, deps } = setup();
    const error = await rejectionOf(
      postResult({ ...input, ...change }, { ...deps, ...(origin === undefined ? {} : { origin }) }),
      GatewayError,
    );
    expect(mock.requests).toEqual([]);
    return error.code;
  };

  it.each(['', '.', '..', 'wh/1', 'wh 1', 'wh%2e', 'w'.repeat(129)])(
    'refuses the webhook id %j',
    async (webhookId) => {
      expect(await refused({ webhookId })).toBe('gateway.input');
    },
  );

  it.each([
    ['empty', ''],
    ['two segments', 'a.b'],
    ['a line break', 'a.b.c\r\nX-Injected: 1'],
    ['a space', 'a.b c.d'],
    ['padding', 'a.b.c='],
    ['over 8192 characters', `a.b.${'c'.repeat(8189)}`],
  ])('refuses a ticket that is %s', async (_label, ticket) => {
    expect(await refused({ ticket })).toBe('gateway.input');
  });

  it.each([
    ['empty', ''],
    ['four segments', 'a..b.c'],
    ['an encrypted key', 'a.k.b.c.d'],
    ['a quote', 'a..b.c"d.e'],
    ['a line break', 'a..b.c.d\n'],
  ])('refuses a JWE that is %s', async (_label, jwe) => {
    expect(await refused({ jwe })).toBe('gateway.input');
  });

  it('refuses an origin that is not https', async () => {
    expect(await refused({}, 'http://gateway.example.com')).toBe('gateway.origin');
  });
});
