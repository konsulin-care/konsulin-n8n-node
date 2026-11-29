import { generateKeyPairSync } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { errorCode } from '../../test/helpers/errors';
import { NOW } from '../../test/helpers/gateway-tokens';
import { brokenTransport, recordingTransport } from '../../test/helpers/transports';
import { MOCK_ORIGIN, createMockGateway } from '../../test/mock-gateway/mock-gateway';
import type { MockGateway } from '../../test/mock-gateway/mock-gateway';
import { exportPublicJwk } from '../keys/jwk';
import { GatewayError } from './errors';
import { GatewayJwksCache, JWKS_REFETCH_INTERVAL_MS, JWKS_TTL_MS } from './jwks-cache';

const T0 = NOW * 1000;

function setup(): { mock: MockGateway; cache: GatewayJwksCache; fetches: () => number } {
  const mock = createMockGateway({ nowMs: () => T0 });
  const cache = new GatewayJwksCache({ gatewayOrigin: MOCK_ORIGIN, transport: mock.transport });
  const fetches = (): number => mock.requests.filter((r) => r.path === '/.well-known/jwks').length;
  return { mock, cache, fetches };
}

describe('GatewayJwksCache: defaults and options', () => {
  it('caches for 5 minutes and refetches an unknown kid at most every 30 s', () => {
    expect(JWKS_TTL_MS).toBe(300_000);
    expect(JWKS_REFETCH_INTERVAL_MS).toBe(30_000);
  });

  it('refuses a gateway origin that is not https', () => {
    const transport = brokenTransport();
    expect(
      errorCode(
        () => new GatewayJwksCache({ gatewayOrigin: 'http://gateway.example.com', transport }),
        GatewayError,
      ),
    ).toBe('gateway.origin');
  });

  it.each([
    ['ttlMs', 0],
    ['ttlMs', 1.5],
    ['refetchIntervalMs', -1],
    ['timeoutMs', Number.NaN],
  ])('refuses %s = %s', (name, value) => {
    const transport = brokenTransport();
    expect(
      errorCode(
        () => new GatewayJwksCache({ gatewayOrigin: MOCK_ORIGIN, transport, [name]: value }),
        GatewayError,
      ),
    ).toBe('gateway.input');
  });
});

describe('GatewayJwksCache: fetching and TTL', () => {
  it('fetches the gateway JWKS on first use with a bounded GET', async () => {
    const mock = createMockGateway({ nowMs: () => T0 });
    const { transport, seen } = recordingTransport(mock.transport);
    const cache = new GatewayJwksCache({ gatewayOrigin: `${MOCK_ORIGIN}/`, transport });
    const resolution = await cache.resolve(mock.keys.activeKid, T0);
    expect(resolution.kind).toBe('key');
    expect(resolution.kind === 'key' && resolution.key.equals(mock.keys.signer().publicKey)).toBe(
      true,
    );
    expect(seen).toEqual([
      {
        method: 'GET',
        url: `${MOCK_ORIGIN}/.well-known/jwks`,
        headers: { Accept: 'application/json' },
        timeoutMs: 10_000,
        maxResponseBytes: 1_048_576,
      },
    ]);
  });

  it('serves known kids from the cache until the TTL ends, then refetches', async () => {
    const { mock, cache, fetches } = setup();
    const kid = mock.keys.activeKid;
    await cache.resolve(kid, T0);
    expect((await cache.resolve(kid, T0 + JWKS_TTL_MS - 1)).kind).toBe('key');
    expect(fetches()).toBe(1);
    expect((await cache.resolve(kid, T0 + JWKS_TTL_MS)).kind).toBe('key');
    expect(fetches()).toBe(2);
  });

  it('honours custom TTL, interval and timeout', async () => {
    const mock = createMockGateway({ nowMs: () => T0 });
    const { transport, seen } = recordingTransport(mock.transport);
    const cache = new GatewayJwksCache({
      gatewayOrigin: MOCK_ORIGIN,
      transport,
      ttlMs: 1000,
      refetchIntervalMs: 100,
      timeoutMs: 2500,
    });
    await cache.resolve(mock.keys.activeKid, T0);
    await cache.resolve(mock.keys.activeKid, T0 + 1000);
    expect(seen.map((request) => request.timeoutMs)).toEqual([2500, 2500]);
    expect((await cache.resolve('kid-unknown', T0 + 1050)).kind).toBe('unavailable');
    expect((await cache.resolve('kid-unknown', T0 + 1100)).kind).toBe('unknown');
  });
});

describe('GatewayJwksCache: unknown kids', () => {
  it('refetches for a kid that appeared after a rotation and finds it', async () => {
    const { mock, cache, fetches } = setup();
    await cache.resolve(mock.keys.activeKid, T0);
    const rotated = mock.keys.add();
    const resolution = await cache.resolve(rotated, T0 + JWKS_REFETCH_INTERVAL_MS);
    expect(resolution.kind).toBe('key');
    expect(fetches()).toBe(2);
  });

  it('answers unknown when a fetch made for this request lacks the kid', async () => {
    const { mock, cache, fetches } = setup();
    await cache.resolve(mock.keys.activeKid, T0);
    expect(await cache.resolve('kid-unknown', T0 + JWKS_REFETCH_INTERVAL_MS)).toEqual({
      kind: 'unknown',
    });
    expect(fetches()).toBe(2);
  });

  it('answers unknown on the very first fetch when it lacks the kid', async () => {
    const { cache } = setup();
    expect((await cache.resolve('kid-unknown', T0)).kind).toBe('unknown');
  });

  it('answers unavailable without fetching while the refetch is throttled', async () => {
    const { mock, cache, fetches } = setup();
    await cache.resolve(mock.keys.activeKid, T0);
    const rotated = mock.keys.add();
    expect(await cache.resolve(rotated, T0 + JWKS_REFETCH_INTERVAL_MS - 1)).toEqual({
      kind: 'unavailable',
    });
    expect(fetches()).toBe(1);
    expect((await cache.resolve(rotated, T0 + JWKS_REFETCH_INTERVAL_MS)).kind).toBe('key');
  });

  it('treats a kid held only by a non-signing or duplicated key as unknown', async () => {
    const mock = createMockGateway({ nowMs: () => T0 });
    const enc = exportPublicJwk(generateKeyPairSync('x25519').publicKey);
    const signing = mock.keys.jwks().keys[0];
    mock.inject({ path: '/.well-known/jwks' }, [
      {
        status: 200,
        body: { keys: [{ ...enc, kid: 'kid-enc', use: 'enc' }, signing, { ...signing }] },
      },
    ]);
    const cache = new GatewayJwksCache({ gatewayOrigin: MOCK_ORIGIN, transport: mock.transport });
    expect((await cache.resolve('kid-enc', T0)).kind).toBe('unknown');
    expect((await cache.resolve(mock.keys.activeKid, T0 + 1)).kind).toBe('unavailable');
  });

  it('answers unknown for an empty kid without fetching', async () => {
    const { cache, fetches } = setup();
    expect((await cache.resolve('', T0)).kind).toBe('unknown');
    expect(fetches()).toBe(0);
  });
});
