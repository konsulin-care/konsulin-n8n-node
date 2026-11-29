import { describe, expect, it } from 'vitest';

import { TransportError } from '../../lib/gateway/errors';
import type { HttpRequest } from '../../lib/gateway/transport';
import { exportPublicJwk, jwkThumbprint } from '../../lib/keys/jwk';
import { parseJwks } from '../../lib/keys/jwks';
import { selectGatewaySigningKey, selectSingleEncKey } from '../../lib/keys/select';
import { mintPartyToken } from '../../lib/tokens/party';
import { rejectionOf } from '../helpers/errors';
import { CALLER, NOW, SELF } from '../helpers/gateway-tokens';
import { MOCK_ORIGIN, createMockGateway } from './mock-gateway';
import { createTestParty, registrationOf } from './test-party';
import type { TestParty } from './test-party';

const NOW_MS = NOW * 1000;
/** A low-entropy idempotency key (not secret). */
const IDEM_KEY = 'idem'.repeat(3);

function get(path: string, extra: Partial<HttpRequest> = {}): HttpRequest {
  return {
    method: 'GET',
    url: `${MOCK_ORIGIN}${path}`,
    headers: { Accept: 'application/json' },
    timeoutMs: 1000,
    maxResponseBytes: 1_048_576,
    ...extra,
  };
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

const json = (body: Buffer): unknown => JSON.parse(body.toString('utf8'));

describe('mock gateway: gateway JWKS', () => {
  it('serves the published gateway keys with Cache-Control no-store', async () => {
    const mock = createMockGateway({ nowMs: () => NOW_MS });
    expect(mock.origin).toBe(MOCK_ORIGIN);
    const response = await mock.transport.request(get('/.well-known/jwks'));
    expect(response.status).toBe(200);
    expect(response.headers['cache-control']).toBe('no-store');
    expect(response.headers['content-type']).toBe('application/json');
    const jwks = parseJwks(response.body);
    expect(selectGatewaySigningKey(jwks, mock.keys.activeKid)).toBeDefined();
  });

  it('follows rotation: an added key appears, a removed key disappears', async () => {
    const mock = createMockGateway({ nowMs: () => NOW_MS });
    const old = mock.keys.activeKid;
    const added = mock.keys.add();
    mock.keys.remove(old);
    const jwks = parseJwks((await mock.transport.request(get('/.well-known/jwks'))).body);
    expect(jwks.keys.map((key) => key.kid)).toEqual([added]);
  });
});

describe('mock gateway: party JWKS', () => {
  it('serves the signing key and the single use:enc X25519 key (kid = thumbprint)', async () => {
    const mock = createMockGateway({ nowMs: () => NOW_MS });
    const party = createTestParty(CALLER);
    mock.registerParty(registrationOf(party));
    const response = await mock.transport.request(get(`/v1/parties/${CALLER}/jwks`));
    expect(response.status).toBe(200);
    expect(response.headers['cache-control']).toBe('no-store');
    const document = json(response.body) as { keys: Record<string, unknown>[] };
    expect(document.keys).toEqual([
      {
        kty: 'OKP',
        crv: 'Ed25519',
        kid: party.kid,
        x: exportPublicJwk(party.signingPublicKey).x,
        alg: 'EdDSA',
        use: 'sig',
      },
      {
        kty: 'OKP',
        crv: 'X25519',
        kid: jwkThumbprint(exportPublicJwk(party.encPublicKey as never)),
        x: exportPublicJwk(party.encPublicKey as never).x,
        use: 'enc',
      },
    ]);
    const enc = selectSingleEncKey(parseJwks(response.body));
    expect(enc.publicKey.equals(party.encPublicKey as never)).toBe(true);
  });

  it('serves an ES256 signing key as an EC P-256 JWK', async () => {
    const mock = createMockGateway({ nowMs: () => NOW_MS });
    const party = createTestParty(CALLER, { alg: 'ES256', withEncKey: false });
    mock.registerParty(registrationOf(party));
    const response = await mock.transport.request(get(`/v1/parties/${CALLER}/jwks`));
    const jwk = exportPublicJwk(party.signingPublicKey);
    expect(json(response.body)).toEqual({
      keys: [{ ...jwk, kid: party.kid, alg: 'ES256', use: 'sig', kty: 'EC', crv: 'P-256' }],
    });
  });

  it('serves several enc keys when registered so (resolver negatives)', async () => {
    const mock = createMockGateway({ nowMs: () => NOW_MS });
    const party = createTestParty(CALLER);
    const second = createTestParty(CALLER);
    mock.registerParty({
      ...registrationOf(party),
      encPublicKey: [party.encPublicKey as never, second.encPublicKey as never],
    });
    const document = json((await mock.transport.request(get(`/v1/parties/${CALLER}/jwks`))).body);
    expect((document as { keys: unknown[] }).keys).toHaveLength(3);
  });

  it('decodes the party id from the path', async () => {
    const mock = createMockGateway({ nowMs: () => NOW_MS });
    mock.registerParty(registrationOf(createTestParty('pty:test')));
    const response = await mock.transport.request(get('/v1/parties/pty%3Atest/jwks'));
    expect(response.status).toBe(200);
  });

  it.each(['/v1/parties/pty-unknown/jwks', '/v1/parties/%zz/jwks'])(
    'answers 404 GW-PARTY-001 for %s',
    async (path) => {
      const mock = createMockGateway({ nowMs: () => NOW_MS });
      const response = await mock.transport.request(get(path));
      expect(response.status).toBe(404);
      const body = json(response.body) as { error: Record<string, unknown> };
      expect(Object.keys(body.error)).toEqual(['code', 'message', 'request_id']);
      expect(body.error['code']).toBe('GW-PARTY-001');
      expect(body.error['request_id']).toMatch(/^[0-9a-f]{16}$/);
    },
  );
});

describe('mock gateway: generic party-authenticated routes', () => {
  it('echoes an authenticated GET with the party, path and query', async () => {
    const mock = createMockGateway({ nowMs: () => NOW_MS });
    const party = createTestParty(CALLER);
    mock.registerParty(registrationOf(party));
    const response = await mock.transport.request(
      get('/v1/echo/items?b=2&a=1', { headers: { Authorization: `Bearer ${tokenFor(party)}` } }),
    );
    expect(response.status).toBe(200);
    expect(json(response.body)).toEqual({
      party: CALLER,
      method: 'GET',
      path: '/v1/echo/items',
      query: [
        ['b', '2'],
        ['a', '1'],
      ],
      body: null,
    });
  });

  it.each(['POST', 'PUT', 'PATCH', 'DELETE'] as const)(
    'requires an Idempotency-Key on %s and echoes the key and JSON body',
    async (method) => {
      const mock = createMockGateway({ nowMs: () => NOW_MS });
      const party = createTestParty(CALLER);
      mock.registerParty(registrationOf(party));
      const request = (key?: string): HttpRequest =>
        get('/v1/echo', {
          method,
          headers: {
            Authorization: `Bearer ${tokenFor(party)}`,
            'Content-Type': 'application/json',
            ...(key === undefined ? {} : { 'Idempotency-Key': key }),
          },
          body: Buffer.from('{"a":1}'),
        });
      const missing = await mock.transport.request(request());
      expect(missing.status).toBe(400);
      expect(json(missing.body)).toMatchObject({ error: { code: 'MOCK-IDEMPOTENCY-KEY' } });
      const ok = await mock.transport.request(request(IDEM_KEY));
      expect(ok.status).toBe(200);
      expect(json(ok.body)).toMatchObject({
        method,
        idempotencyKey: IDEM_KEY,
        body: { a: 1 },
      });
    },
  );

  it('answers 404 for an unknown route', async () => {
    const mock = createMockGateway({ nowMs: () => NOW_MS });
    const response = await mock.transport.request(get('/v1/unknown'));
    expect(response.status).toBe(404);
    expect(json(response.body)).toMatchObject({ error: { code: 'MOCK-NOT-FOUND' } });
  });
});

describe('mock gateway: transport and request log', () => {
  it('logs every request with lower-case headers and exact body bytes', async () => {
    const mock = createMockGateway({ nowMs: () => NOW_MS });
    await mock.transport.request(
      get('/v1/echo?x=1', {
        method: 'POST',
        headers: { Authorization: 'Bearer abc', 'Idempotency-Key': IDEM_KEY },
        body: Buffer.from('{"a":1}'),
      }),
    );
    expect(mock.requests).toEqual([
      {
        method: 'POST',
        path: '/v1/echo',
        search: '?x=1',
        headers: { authorization: 'Bearer abc', 'idempotency-key': IDEM_KEY },
        body: Buffer.from('{"a":1}'),
      },
    ]);
    mock.clearRequests();
    expect(mock.requests).toEqual([]);
  });

  it('logs an empty body for a request without one', async () => {
    const mock = createMockGateway({ nowMs: () => NOW_MS });
    await mock.transport.request(get('/.well-known/jwks'));
    expect(mock.requests[0]?.body).toEqual(Buffer.alloc(0));
  });

  it('fails like an unreachable host for another origin', async () => {
    const mock = createMockGateway({ nowMs: () => NOW_MS });
    const request = {
      ...get('/.well-known/jwks'),
      url: 'https://other.example.com/.well-known/jwks',
    };
    const error = await rejectionOf(mock.transport.request(request), TransportError);
    expect(error.code).toBe('transport.network');
    expect(mock.requests).toEqual([]);
  });

  it('refuses to read a response over maxResponseBytes', async () => {
    const mock = createMockGateway({ nowMs: () => NOW_MS });
    const error = await rejectionOf(
      mock.transport.request(get('/.well-known/jwks', { maxResponseBytes: 10 })),
      TransportError,
    );
    expect(error.code).toBe('transport.too_large');
  });

  it('accepts a custom origin and defaults the clock to the wall clock', async () => {
    const mock = createMockGateway({ origin: 'https://gw.example.com' });
    expect(mock.origin).toBe('https://gw.example.com');
    expect(Math.abs(mock.nowMs() - Date.now())).toBeLessThan(5000);
    const response = await mock.transport.request({
      ...get('/.well-known/jwks'),
      url: 'https://gw.example.com/.well-known/jwks',
    });
    expect(response.status).toBe(200);
  });

  it('mints tokens on its own clock with its own keys', () => {
    const mock = createMockGateway({ nowMs: () => NOW_MS + 999 });
    const token = mock.mintResultTicket({ aud: SELF, sub: CALLER, webhookId: 'wh-1' });
    const payload = JSON.parse(
      Buffer.from(token.split('.')[1] ?? '', 'base64url').toString('utf8'),
    ) as Record<string, unknown>;
    expect(payload['iat']).toBe(NOW);
    expect(
      mock.mintDelivery({ aud: SELF, sub: CALLER, webhookId: 'w', body: Buffer.alloc(0) }),
    ).toMatch(/^[\w-]+\.[\w-]+\.[\w-]+$/);
    expect(
      mock.mintEvent({
        aud: SELF,
        purpose: 'service-result',
        webhookId: 'w',
        body: Buffer.alloc(0),
      }),
    ).toMatch(/^[\w-]+\.[\w-]+\.[\w-]+$/);
  });
});
