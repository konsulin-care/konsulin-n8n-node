import { generateKeyPairSync } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { rejectionOf } from '../../test/helpers/errors';
import { CALLER, NOW } from '../../test/helpers/gateway-tokens';
import { MOCK_ORIGIN, createMockGateway } from '../../test/mock-gateway/mock-gateway';
import type { MockGateway } from '../../test/mock-gateway/mock-gateway';
import { createTestParty, registrationOf } from '../../test/mock-gateway/test-party';
import type { TestParty } from '../../test/mock-gateway/test-party';
import { parseCompactJws } from '../jws/compact';
import { TokenError } from '../tokens/errors';
import { GatewayError } from './errors';
import { MAX_REQUEST_BODY_BYTES, signedRequest } from './signed-request';
import type { SignedRequestDeps, SignedRequestInput } from './signed-request';

const T0 = NOW * 1000;
const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
/** A low-entropy caller idempotency key (not secret). */
const CALLER_KEY = 'c'.repeat(16);

function setup(alg: 'EdDSA' | 'ES256' = 'EdDSA'): {
  mock: MockGateway;
  party: TestParty;
  deps: SignedRequestDeps;
} {
  const mock = createMockGateway({ nowMs: () => T0 });
  const party = createTestParty(CALLER, { alg });
  mock.registerParty(registrationOf(party));
  const deps: SignedRequestDeps = {
    origin: MOCK_ORIGIN,
    partyId: CALLER,
    kid: party.kid,
    key: party.signingPrivateKey,
    alg,
    transport: mock.transport,
    nowMs: () => T0 + 999,
    sleep: () => Promise.resolve(),
  };
  return { mock, party, deps };
}

const bearerOf = (mock: MockGateway, index = 0): string =>
  (mock.requests[index]?.headers['authorization'] ?? '').replace(/^Bearer /, '');

describe('signedRequest: requests', () => {
  it('sends a GET with a fresh ks-party+jwt and returns the parsed JSON body', async () => {
    const { mock, party, deps } = setup();
    const response = await signedRequest(
      { method: 'GET', path: '/v1/echo/items', query: [['q', 'a b']] },
      deps,
    );
    expect(response).toEqual({
      status: 200,
      body: {
        party: CALLER,
        method: 'GET',
        path: '/v1/echo/items',
        query: [['q', 'a b']],
        body: null,
      },
    });
    const [logged] = mock.requests;
    expect(logged?.search).toBe('?q=a+b');
    expect(Object.keys(logged?.headers ?? {}).sort()).toEqual(['accept', 'authorization']);
    expect(logged?.headers['accept']).toBe('application/json');
    expect(logged?.body).toEqual(Buffer.alloc(0));
    const token = parseCompactJws(bearerOf(mock));
    expect(token.header).toEqual({ alg: 'EdDSA', kid: party.kid, typ: 'ks-party+jwt' });
    expect(token.payload).toMatchObject({ aud: 'gateway', iss: CALLER, iat: NOW, exp: NOW + 60 });
  });

  it.each(['POST', 'PUT', 'PATCH', 'DELETE'] as const)(
    'sends a %s with a generated Idempotency-Key and the JSON body serialized once',
    async (method) => {
      const { mock, deps } = setup();
      const body = { b: 1, a: [true, null, 'x'] };
      const response = await signedRequest({ method, path: '/v1/echo', body }, deps);
      const [logged] = mock.requests;
      const key = logged?.headers['idempotency-key'];
      expect(key).toMatch(UUID_V4);
      expect(logged?.headers['content-type']).toBe('application/json');
      expect(logged?.body).toEqual(Buffer.from(JSON.stringify(body), 'utf8'));
      expect(response).toEqual({
        status: 200,
        idempotencyKey: key,
        body: { party: CALLER, method, path: '/v1/echo', query: [], idempotencyKey: key, body },
      });
    },
  );

  it('sends a write without a body and without Content-Type', async () => {
    const { mock, deps } = setup();
    await signedRequest({ method: 'DELETE', path: '/v1/echo/x' }, deps);
    expect(mock.requests[0]?.headers['content-type']).toBeUndefined();
    expect(mock.requests[0]?.body).toEqual(Buffer.alloc(0));
  });

  it('uses a valid caller Idempotency-Key and the injected random source otherwise', async () => {
    const { mock, deps } = setup();
    await signedRequest({ method: 'POST', path: '/v1/echo', idempotencyKey: CALLER_KEY }, deps);
    expect(mock.requests[0]?.headers['idempotency-key']).toBe(CALLER_KEY);
    const fixed = await signedRequest(
      { method: 'POST', path: '/v1/echo' },
      { ...deps, randomBytes: () => Buffer.alloc(16) },
    );
    expect(fixed.idempotencyKey).toBe('00000000-0000-4000-8000-000000000000');
  });

  it('signs ES256 when the credential says so', async () => {
    const { mock, deps } = setup('ES256');
    expect((await signedRequest({ method: 'GET', path: '/v1/echo' }, deps)).status).toBe(200);
    expect(parseCompactJws(bearerOf(mock)).header).toMatchObject({ alg: 'ES256' });
  });

  it('returns a text body as a string and an empty body as an empty string', async () => {
    const { mock, deps } = setup();
    mock.inject({}, [{ status: 200, body: 'plain text' }, { status: 204 }]);
    expect((await signedRequest({ method: 'GET', path: '/v1/echo' }, deps)).body).toBe(
      'plain text',
    );
    expect(await signedRequest({ method: 'GET', path: '/v1/echo' }, deps)).toEqual({
      status: 204,
      body: '',
    });
  });

  it('sends requests only with a request timeout and the 1 MiB response cap', async () => {
    const { deps } = setup();
    const seen: number[][] = [];
    await signedRequest(
      { method: 'GET', path: '/v1/echo' },
      {
        ...deps,
        timeoutMs: 4321,
        transport: {
          request: (request) => {
            seen.push([request.timeoutMs, request.maxResponseBytes]);
            return deps.transport.request(request);
          },
        },
      },
    );
    expect(seen).toEqual([[4321, 1_048_576]]);
  });
});

describe('signedRequest: refused before any transport call', () => {
  const refused = async (
    input: SignedRequestInput,
    change: Partial<SignedRequestDeps> = {},
  ): Promise<string> => {
    const { mock, deps } = setup();
    const error = await rejectionOf(signedRequest(input, { ...deps, ...change }), GatewayError);
    expect(mock.requests).toEqual([]);
    return error.code;
  };

  it.each([
    '/v1/../admin',
    '/v1/%2e%2e/admin',
    '/v1/%2E%2E/admin',
    '/v1/.%2e/admin',
    '/v1/echo/..',
    '/v1/./echo',
    '/v1\\..\\admin',
    '/v1/a%5c..%5cadmin',
    '/v1//echo',
    '//evil.example.com/v1/echo',
    'https://evil.example.com/v1/echo',
    '/v1/echo?x=1',
    '/v1/echo#x',
    '/v1/echo\r\nX-Injected: 1',
    '/v2/echo',
    '/admin',
  ])('refuses the path %j', async (path) => {
    expect(await refused({ method: 'GET', path })).toBe('gateway.path');
  });

  it('refuses an origin that is not the https credential origin', async () => {
    expect(
      await refused({ method: 'GET', path: '/v1/echo' }, { origin: 'http://gateway.example.com' }),
    ).toBe('gateway.origin');
  });

  it.each(['HEAD', 'get', 'TRACE', 'CONNECT'])('refuses the method %s', async (method) => {
    expect(await refused({ method: method as never, path: '/v1/echo' })).toBe('gateway.input');
  });

  it('refuses a GET with a body or an Idempotency-Key', async () => {
    expect(await refused({ method: 'GET', path: '/v1/echo', body: {} })).toBe('gateway.input');
    expect(await refused({ method: 'GET', path: '/v1/echo', idempotencyKey: CALLER_KEY })).toBe(
      'gateway.input',
    );
  });

  it('refuses an invalid caller Idempotency-Key', async () => {
    expect(await refused({ method: 'POST', path: '/v1/echo', idempotencyKey: 'short' })).toBe(
      'gateway.idempotency_key',
    );
  });

  it.each([
    ['a BigInt', { n: 1n }],
    ['a function', () => 1],
    ['a symbol', Symbol('x')],
  ])('refuses a body that is %s', async (_label, body) => {
    expect(await refused({ method: 'POST', path: '/v1/echo', body })).toBe('gateway.input');
  });

  it('refuses a circular body and one over 1 MiB', async () => {
    const circular: Record<string, unknown> = {};
    circular['self'] = circular;
    expect(await refused({ method: 'POST', path: '/v1/echo', body: circular })).toBe(
      'gateway.input',
    );
    expect(MAX_REQUEST_BODY_BYTES).toBe(1_048_576);
    const big = 'x'.repeat(MAX_REQUEST_BODY_BYTES - 1);
    expect(await refused({ method: 'POST', path: '/v1/echo', body: big })).toBe('gateway.input');
  });

  it('refuses a bad query and a bad timeout', async () => {
    expect(await refused({ method: 'GET', path: '/v1/echo', query: [['', 'x']] })).toBe(
      'gateway.input',
    );
    expect(await refused({ method: 'GET', path: '/v1/echo' }, { timeoutMs: 0 })).toBe(
      'gateway.input',
    );
  });

  it('refuses a signing key that does not fit the algorithm (token error)', async () => {
    const { mock, deps } = setup();
    const x25519 = generateKeyPairSync('x25519').privateKey;
    const error = await rejectionOf(
      signedRequest({ method: 'GET', path: '/v1/echo' }, { ...deps, key: x25519 }),
      TokenError,
    );
    expect(error.code).toBe('token.mint_input');
    expect(mock.requests).toEqual([]);
  });
});
