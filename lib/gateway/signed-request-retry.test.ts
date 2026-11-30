import { describe, expect, it } from 'vitest';

import { rejectionOf } from '../../test/helpers/errors';
import { CALLER, NOW } from '../../test/helpers/gateway-tokens';
import { brokenTransport } from '../../test/helpers/transports';
import { gatewayErrorFault } from '../../test/mock-gateway/faults';
import type { Fault } from '../../test/mock-gateway/faults';
import { MOCK_ORIGIN, createMockGateway } from '../../test/mock-gateway/mock-gateway';
import type { MockGateway } from '../../test/mock-gateway/mock-gateway';
import { createTestParty, registrationOf } from '../../test/mock-gateway/test-party';
import { parseCompactJws } from '../jws/compact';
import {
  GatewayError,
  GatewayRequestError,
  GatewayUnavailableError,
  PaymentRequiredError,
} from './errors';
import { signedRequest } from './signed-request';
import type { SignedRequestDeps, SignedRequestInput } from './signed-request';

const T0 = NOW * 1000;
const POST: SignedRequestInput = { method: 'POST', path: '/v1/echo', body: { order: 7 } };

function setup(faults: readonly Fault[] = []): {
  mock: MockGateway;
  deps: SignedRequestDeps;
  slept: number[];
} {
  const mock = createMockGateway({ nowMs: () => T0 });
  const party = createTestParty(CALLER);
  mock.registerParty(registrationOf(party));
  mock.inject({ path: '/v1/echo' }, faults);
  const slept: number[] = [];
  let tick = 0;
  const deps: SignedRequestDeps = {
    origin: MOCK_ORIGIN,
    partyId: CALLER,
    kid: party.kid,
    key: party.signingPrivateKey,
    alg: 'EdDSA',
    transport: mock.transport,
    nowMs: () => T0 + 1000 * tick++,
    sleep: (ms) => {
      slept.push(ms);
      return Promise.resolve();
    },
  };
  return { mock, deps, slept };
}

const header = (mock: MockGateway, index: number, name: string): string =>
  mock.requests[index]?.headers[name] ?? '';
const jtiOf = (mock: MockGateway, index: number): unknown =>
  parseCompactJws(header(mock, index, 'authorization').replace(/^Bearer /, '')).payload['jti'];

describe('signedRequest: retries', () => {
  it('retries a 503 with a new token, the same Idempotency-Key and identical bytes', async () => {
    const { mock, deps, slept } = setup([{ status: 503 }]);
    const response = await signedRequest(POST, deps);
    expect(response.status).toBe(200);
    expect(mock.requests).toHaveLength(2);
    expect(jtiOf(mock, 0)).not.toBe(jtiOf(mock, 1));
    expect(header(mock, 0, 'authorization')).not.toBe(header(mock, 1, 'authorization'));
    expect(header(mock, 1, 'idempotency-key')).toBe(header(mock, 0, 'idempotency-key'));
    expect(response.idempotencyKey).toBe(header(mock, 0, 'idempotency-key'));
    expect(mock.requests[1]?.body).toEqual(mock.requests[0]?.body);
    expect(slept).toEqual([500]);
  });

  it('reads the clock per attempt, so each token has its own iat', async () => {
    const { mock, deps } = setup([{ status: 502 }]);
    await signedRequest(POST, deps);
    const iat = (index: number): unknown =>
      parseCompactJws(header(mock, index, 'authorization').replace(/^Bearer /, '')).payload['iat'];
    expect(iat(1)).toBe((iat(0) as number) + 1);
  });

  it.each<[string, Fault[]]>([
    ['429 then 502', [{ status: 429 }, { status: 502 }]],
    ['500 then 504', [{ status: 500 }, { status: 504 }]],
    ['a network failure then a timeout', [{ networkError: true }, { timeout: true }]],
    ['a lost response then 599', [{ dropResponse: true }, { status: 599 }]],
  ])('succeeds on attempt 3 after %s, backing off 500 then 1500 ms', async (_label, faults) => {
    const { mock, deps, slept } = setup(faults);
    expect((await signedRequest(POST, deps)).status).toBe(200);
    expect(mock.requests).toHaveLength(3);
    expect(new Set(mock.requests.map((r) => r.headers['idempotency-key'])).size).toBe(1);
    expect(new Set([0, 1, 2].map((index) => jtiOf(mock, index))).size).toBe(3);
    expect(slept).toEqual([500, 1500]);
  });

  it('gives up after 3 attempts with an unknown outcome and the last status', async () => {
    const { mock, deps, slept } = setup([{ status: 503 }, { status: 429 }, { status: 503 }]);
    const error = await rejectionOf(signedRequest(POST, deps), GatewayUnavailableError);
    expect(error.code).toBe('gateway.outcome_unknown');
    expect(error.attempts).toBe(3);
    expect(error.lastStatus).toBe(503);
    expect(mock.requests).toHaveLength(3);
    expect(slept).toEqual([500, 1500]);
  });

  it('reports no last status when the last attempt failed in transit', async () => {
    const { deps } = setup([{ status: 503 }, { status: 503 }, { networkError: true }]);
    const error = await rejectionOf(signedRequest(POST, deps), GatewayUnavailableError);
    expect(error.lastStatus).toBeUndefined();
  });

  it('retries a GET the same way, without an Idempotency-Key', async () => {
    const { mock, deps } = setup([{ timeout: true }]);
    const response = await signedRequest({ method: 'GET', path: '/v1/echo' }, deps);
    expect(response).not.toHaveProperty('idempotencyKey');
    expect(mock.requests.map((r) => r.headers['idempotency-key'])).toEqual([undefined, undefined]);
  });

  it('stops when the injected sleep rejects (cancellation)', async () => {
    const { mock, deps } = setup([{ status: 503 }]);
    const cancelled = new Error('cancelled');
    const outcome = await signedRequest(POST, { ...deps, sleep: () => Promise.reject(cancelled) })
      .then(() => undefined)
      .catch((error: unknown) => error);
    expect(outcome).toBe(cancelled);
    expect(mock.requests).toHaveLength(1);
  });
});

describe('signedRequest: terminal answers', () => {
  it('maps 402 to PaymentRequiredError without retrying', async () => {
    const { mock, deps, slept } = setup([gatewayErrorFault(402, 'GW-PAY-402')]);
    const error = await rejectionOf(signedRequest(POST, deps), PaymentRequiredError);
    expect(error.status).toBe(402);
    expect(error.gatewayCode).toBe('GW-PAY-402');
    expect(mock.requests).toHaveLength(1);
    expect(slept).toEqual([]);
  });

  it.each([400, 401, 403, 404, 409, 413, 422])(
    'maps %i to GatewayRequestError with the envelope code, once',
    async (status) => {
      const { mock, deps, slept } = setup([gatewayErrorFault(status, `GW-TEST-${String(status)}`)]);
      const error = await rejectionOf(signedRequest(POST, deps), GatewayRequestError);
      expect(error.status).toBe(status);
      expect(error.gatewayCode).toBe(`GW-TEST-${String(status)}`);
      expect(mock.requests).toHaveLength(1);
      expect(slept).toEqual([]);
    },
  );

  it('never follows a redirect: a 3xx is terminal', async () => {
    const { mock, deps } = setup([
      { status: 307, headers: { Location: 'https://evil.example.com/v1/echo' } },
    ]);
    const error = await rejectionOf(signedRequest(POST, deps), GatewayRequestError);
    expect(error.status).toBe(307);
    expect(error.gatewayCode).toBeUndefined();
    expect(mock.requests).toHaveLength(1);
  });

  it('maps the mock refusing a party token to a terminal 401', async () => {
    const { deps } = setup();
    const error = await rejectionOf(
      signedRequest(POST, { ...deps, partyId: 'pty-test-other' }),
      GatewayRequestError,
    );
    expect(error.status).toBe(401);
    expect(error.gatewayCode).toBe('MOCK-AUTH');
  });

  it('fails without retrying on an oversized response or a transport bug', async () => {
    const { mock, deps } = setup([{ status: 200, body: Buffer.alloc(1_048_577) }]);
    const tooLarge = await rejectionOf(signedRequest(POST, deps), GatewayError);
    expect(tooLarge.code).toBe('gateway.response_size');
    expect(mock.requests).toHaveLength(1);
    const broken = await rejectionOf(
      signedRequest(POST, { ...deps, transport: brokenTransport() }),
      GatewayError,
    );
    expect(broken.code).toBe('gateway.transport');
  });
});

describe('signedRequest: single-use party tokens', () => {
  it('the mock refuses a replayed token; the client never replays one', async () => {
    const { mock, deps } = setup([{ dropResponse: true }]);
    expect((await signedRequest(POST, deps)).status).toBe(200);
    expect(mock.authFailures).toEqual([]);
    const replay = await mock.transport.request({
      method: 'POST',
      url: `${MOCK_ORIGIN}/v1/echo`,
      headers: {
        Authorization: header(mock, 0, 'authorization'),
        'Idempotency-Key': header(mock, 0, 'idempotency-key'),
      },
      timeoutMs: 1000,
      maxResponseBytes: 1_048_576,
    });
    expect(replay.status).toBe(401);
    expect(mock.authFailures).toEqual(['jti_reused']);
  });
});
