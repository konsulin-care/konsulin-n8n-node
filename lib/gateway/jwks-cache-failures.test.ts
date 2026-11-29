import { describe, expect, it } from 'vitest';

import { rejectionOf } from '../../test/helpers/errors';
import { CALLER, NOW, SELF, SERVICE } from '../../test/helpers/gateway-tokens';
import { brokenTransport, deferredTransport, jsonOk } from '../../test/helpers/transports';
import { MOCK_ORIGIN, createMockGateway } from '../../test/mock-gateway/mock-gateway';
import type { MockGateway } from '../../test/mock-gateway/mock-gateway';
import { TokenError } from '../tokens/errors';
import { verifyGatewayToken } from '../tokens/verify';
import { GatewayJwksCache, JWKS_REFETCH_INTERVAL_MS, JWKS_TTL_MS } from './jwks-cache';

const T0 = NOW * 1000;

function setup(): { mock: MockGateway; cache: GatewayJwksCache; fetches: () => number } {
  const mock = createMockGateway({ nowMs: () => T0 });
  const cache = new GatewayJwksCache({ gatewayOrigin: MOCK_ORIGIN, transport: mock.transport });
  const fetches = (): number => mock.requests.filter((r) => r.path === '/.well-known/jwks').length;
  return { mock, cache, fetches };
}

describe('GatewayJwksCache: failures', () => {
  it.each([
    ['a network failure', { networkError: true as const }],
    ['a timeout', { timeout: true as const }],
    ['a 503', { status: 503 }],
    ['a 404', { status: 404 }],
    ['a 204', { status: 204 }],
    ['a malformed document', { status: 200, body: '{"keys":"nope"}' }],
    ['a document over 1 MiB', { status: 200, body: Buffer.alloc(1_048_577, 0x20) }],
  ])('answers unavailable after %s', async (_label, fault) => {
    const { mock, cache } = setup();
    mock.inject({}, [fault]);
    expect(await cache.resolve(mock.keys.activeKid, T0)).toEqual({ kind: 'unavailable' });
  });

  it('answers unavailable when the transport fails outside its contract', async () => {
    const cache = new GatewayJwksCache({
      gatewayOrigin: MOCK_ORIGIN,
      transport: brokenTransport(),
    });
    expect((await cache.resolve('kid', T0)).kind).toBe('unavailable');
  });

  it('keeps serving known kids inside the TTL when an unknown-kid refetch fails', async () => {
    const { mock, cache } = setup();
    const kid = mock.keys.activeKid;
    await cache.resolve(kid, T0);
    mock.inject({}, [{ status: 503 }]);
    expect((await cache.resolve('kid-new', T0 + JWKS_REFETCH_INTERVAL_MS)).kind).toBe(
      'unavailable',
    );
    expect((await cache.resolve(kid, T0 + JWKS_REFETCH_INTERVAL_MS + 1)).kind).toBe('key');
  });

  it('never serves a stale set after the TTL: a failed refresh is unavailable', async () => {
    const { mock, cache } = setup();
    const kid = mock.keys.activeKid;
    await cache.resolve(kid, T0);
    mock.inject({}, [{ networkError: true }]);
    expect((await cache.resolve(kid, T0 + JWKS_TTL_MS)).kind).toBe('unavailable');
    expect((await cache.resolve(kid, T0 + JWKS_TTL_MS + 1)).kind).toBe('unavailable');
  });

  it('throttles fetch attempts after a failure, then retries', async () => {
    const { mock, cache, fetches } = setup();
    mock.inject({}, [{ status: 500 }]);
    const kid = mock.keys.activeKid;
    expect((await cache.resolve(kid, T0)).kind).toBe('unavailable');
    expect((await cache.resolve(kid, T0 + JWKS_REFETCH_INTERVAL_MS - 1)).kind).toBe('unavailable');
    expect(fetches()).toBe(1);
    expect((await cache.resolve(kid, T0 + JWKS_REFETCH_INTERVAL_MS)).kind).toBe('key');
    expect(fetches()).toBe(2);
  });

  it.each([Number.NaN, Number.POSITIVE_INFINITY])(
    'answers unavailable for a clock reading of %s',
    async (nowMs) => {
      const { mock, cache, fetches } = setup();
      expect((await cache.resolve(mock.keys.activeKid, nowMs)).kind).toBe('unavailable');
      expect(fetches()).toBe(0);
    },
  );
});

describe('GatewayJwksCache: concurrent requests', () => {
  it('shares one fetch between requests that arrive while it runs', async () => {
    const mock = createMockGateway({ nowMs: () => T0 });
    const { transport, release } = deferredTransport();
    const cache = new GatewayJwksCache({ gatewayOrigin: MOCK_ORIGIN, transport });
    const first = cache.resolve(mock.keys.activeKid, T0);
    const second = cache.resolve(mock.keys.activeKid, T0 + 5);
    release(jsonOk(mock.keys.jwks()));
    expect((await first).kind).toBe('key');
    expect((await second).kind).toBe('key');
  });

  it('answers unavailable, not unknown, from a fetch that started before the request', async () => {
    const mock = createMockGateway({ nowMs: () => T0 });
    const { transport, release } = deferredTransport();
    const cache = new GatewayJwksCache({ gatewayOrigin: MOCK_ORIGIN, transport });
    const starter = cache.resolve('kid-a', T0);
    const joiner = cache.resolve('kid-b', T0 + 5);
    release(jsonOk(mock.keys.jwks()));
    expect((await starter).kind).toBe('unknown');
    expect((await joiner).kind).toBe('unavailable');
  });

  it('lets a waiter join a newer fetch started after it arrived', async () => {
    const mock = createMockGateway({ nowMs: () => T0 });
    const { transport, release } = deferredTransport();
    const cache = new GatewayJwksCache({
      gatewayOrigin: MOCK_ORIGIN,
      transport,
      refetchIntervalMs: 1,
    });
    const rotated = mock.keys.add({ activate: false });
    const old = { keys: mock.keys.jwks().keys.filter((key) => key.kid !== rotated) };
    const first = cache.resolve('kid-x', T0);
    const second = cache.resolve(rotated, T0 + 10);
    const third = cache.resolve(rotated, T0 + 10);
    release(jsonOk(old));
    expect((await first).kind).toBe('unknown');
    await Promise.resolve();
    release(jsonOk(mock.keys.jwks()));
    expect((await second).kind).toBe('key');
    expect((await third).kind).toBe('key');
  });
});

describe('GatewayJwksCache: as the lib/tokens key resolver', () => {
  const body = Buffer.from('{"envelope":"x"}');

  it('verifies a gateway token by header kid', async () => {
    const { mock, cache } = setup();
    const token = mock.mintDelivery({
      aud: SELF,
      sub: CALLER,
      webhookId: 'wh',
      service: SERVICE,
      body,
    });
    const claims = await verifyGatewayToken({
      token,
      typ: 'ks-delivery+jwt',
      self: SELF,
      body,
      resolveKey: cache.resolverAt(T0),
      now: NOW,
    });
    expect(claims.webhookId).toBe('wh');
  });

  it('maps an unknown kid to token.kid_unknown and a failed fetch to retryable unavailable', async () => {
    const { mock, cache } = setup();
    const old = mock.keys.activeKid;
    mock.keys.add();
    mock.keys.remove(old);
    const token = mock.mintDelivery({ aud: SELF, sub: CALLER, webhookId: 'wh', body, kid: old });
    const input = { token, typ: 'ks-delivery+jwt', self: SELF, body, now: NOW } as const;
    const unknown = await rejectionOf(
      verifyGatewayToken({ ...input, resolveKey: cache.resolverAt(T0) }),
      TokenError,
    );
    expect(unknown.code).toBe('token.kid_unknown');
    const throttled = await rejectionOf(
      verifyGatewayToken({ ...input, resolveKey: cache.resolverAt(T0 + 1) }),
      TokenError,
    );
    expect(throttled.code).toBe('token.keys_unavailable');
    expect(throttled.retryable).toBe(true);
  });
});
