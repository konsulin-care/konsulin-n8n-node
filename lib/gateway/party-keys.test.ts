import { describe, expect, it } from 'vitest';

import { errorCode, rejectionOf } from '../../test/helpers/errors';
import { CALLER, NOW, OTHER } from '../../test/helpers/gateway-tokens';
import { brokenTransport, recordingTransport } from '../../test/helpers/transports';
import type { Fault } from '../../test/mock-gateway/faults';
import { MOCK_ORIGIN, createMockGateway } from '../../test/mock-gateway/mock-gateway';
import type { MockGateway } from '../../test/mock-gateway/mock-gateway';
import { createTestParty, registrationOf } from '../../test/mock-gateway/test-party';
import type { TestParty } from '../../test/mock-gateway/test-party';
import { exportPublicJwk, jwkThumbprint } from '../keys/jwk';
import { GatewayError } from './errors';
import { PARTY_KEYS_TTL_MS, PartyEncKeyResolver } from './party-keys';
import type { PartyEncKeyResolverOptions } from './party-keys';

const T0 = NOW * 1000;

function setup(options: Partial<PartyEncKeyResolverOptions> = {}): {
  mock: MockGateway;
  party: TestParty;
  resolver: PartyEncKeyResolver;
  fetches: () => number;
} {
  const mock = createMockGateway({ nowMs: () => T0 });
  const party = createTestParty(CALLER);
  mock.registerParty(registrationOf(party));
  const resolver = new PartyEncKeyResolver({
    gatewayOrigin: MOCK_ORIGIN,
    transport: mock.transport,
    ...options,
  });
  const fetches = (): number => mock.requests.length;
  return { mock, party, resolver, fetches };
}

const codeOf = async (promise: Promise<unknown>): Promise<string> =>
  (await rejectionOf(promise, GatewayError)).code;

describe('PartyEncKeyResolver', () => {
  it('keeps resolved keys for 60 s', () => {
    expect(PARTY_KEYS_TTL_MS).toBe(60_000);
  });

  it("resolves the party's single use:enc X25519 key from GET /v1/parties/{id}/jwks", async () => {
    const mock = createMockGateway({ nowMs: () => T0 });
    const party = createTestParty('pty:test');
    mock.registerParty(registrationOf(party));
    const { transport, seen } = recordingTransport(mock.transport);
    const resolver = new PartyEncKeyResolver({ gatewayOrigin: MOCK_ORIGIN, transport });
    const key = await resolver.resolve('pty:test', T0);
    expect(key.publicKey.equals(party.encPublicKey as never)).toBe(true);
    expect(key.kid).toBe(jwkThumbprint(exportPublicJwk(party.encPublicKey as never)));
    expect(key.use).toBe('enc');
    expect(seen).toEqual([
      {
        method: 'GET',
        url: `${MOCK_ORIGIN}/v1/parties/pty%3Atest/jwks`,
        headers: { Accept: 'application/json' },
        timeoutMs: 10_000,
        maxResponseBytes: 1_048_576,
      },
    ]);
  });

  it('serves a resolved key from the cache for 60 s, then refetches', async () => {
    const { resolver, fetches } = setup();
    const first = await resolver.resolve(CALLER, T0);
    expect(await resolver.resolve(CALLER, T0 + PARTY_KEYS_TTL_MS - 1)).toBe(first);
    expect(fetches()).toBe(1);
    await resolver.resolve(CALLER, T0 + PARTY_KEYS_TTL_MS);
    expect(fetches()).toBe(2);
  });

  it('never serves an expired key when the refetch fails (no stale-on-error)', async () => {
    const { mock, resolver, fetches } = setup();
    await resolver.resolve(CALLER, T0);
    mock.inject({}, [{ status: 503 }]);
    expect(await codeOf(resolver.resolve(CALLER, T0 + PARTY_KEYS_TTL_MS))).toBe(
      'gateway.party_keys_unavailable',
    );
    await resolver.resolve(CALLER, T0 + PARTY_KEYS_TTL_MS + 1);
    expect(fetches()).toBe(3);
  });

  it('denies a party without an encryption key', async () => {
    const mock = createMockGateway({ nowMs: () => T0 });
    mock.registerParty(registrationOf(createTestParty(CALLER, { withEncKey: false })));
    const resolver = new PartyEncKeyResolver({
      gatewayOrigin: MOCK_ORIGIN,
      transport: mock.transport,
    });
    expect(await codeOf(resolver.resolve(CALLER, T0))).toBe('gateway.enc_key');
  });

  it('denies a party with two encryption keys', async () => {
    const mock = createMockGateway({ nowMs: () => T0 });
    const party = createTestParty(CALLER);
    const extra = createTestParty(OTHER);
    mock.registerParty({
      ...registrationOf(party),
      encPublicKey: [party.encPublicKey as never, extra.encPublicKey as never],
    });
    const resolver = new PartyEncKeyResolver({
      gatewayOrigin: MOCK_ORIGIN,
      transport: mock.transport,
    });
    expect(await codeOf(resolver.resolve(CALLER, T0))).toBe('gateway.enc_key');
  });

  it('denies an unknown party (404)', async () => {
    const { resolver } = setup();
    expect(await codeOf(resolver.resolve(OTHER, T0))).toBe('gateway.party_unknown');
  });

  it.each<[string, Fault]>([
    ['a 503', { status: 503 }],
    ['a 429', { status: 429 }],
    ['a 401', { status: 401 }],
    ['a redirect', { status: 302, headers: { Location: 'https://evil.example.com/' } }],
    ['a network failure', { networkError: true }],
    ['a timeout', { timeout: true }],
    ['a body over 1 MiB', { status: 200, body: Buffer.alloc(1_048_577, 0x20) }],
  ])('denies as unavailable after %s', async (_label, fault) => {
    const { mock, resolver } = setup();
    mock.inject({}, [fault]);
    expect(await codeOf(resolver.resolve(CALLER, T0))).toBe('gateway.party_keys_unavailable');
  });

  it('denies as unavailable when the transport fails outside its contract', async () => {
    const resolver = new PartyEncKeyResolver({
      gatewayOrigin: MOCK_ORIGIN,
      transport: brokenTransport(),
    });
    expect(await codeOf(resolver.resolve(CALLER, T0))).toBe('gateway.party_keys_unavailable');
  });

  it.each([
    ['not JSON', 'nope'],
    ['no keys member', '{}'],
    ['an invalid key', '{"keys":[{"kty":"OKP","crv":"X25519","x":"short","use":"enc"}]}'],
  ])('denies a JWKS that is %s', async (_label, body) => {
    const { mock, resolver } = setup();
    mock.inject({}, [{ status: 200, body }]);
    expect(await codeOf(resolver.resolve(CALLER, T0))).toBe('gateway.enc_key');
  });

  it.each([
    ['empty', ''],
    ['a dot segment', '..'],
    ['a slash', 'pty/x'],
    ['an encoded dot', '%2e'],
    ['a space', 'pty x'],
    ['too long', 'p'.repeat(129)],
  ])('refuses a party id that is %s before any request', async (_label, partyId) => {
    const { resolver, fetches } = setup();
    expect(await codeOf(resolver.resolve(partyId, T0))).toBe('gateway.party_id');
    expect(fetches()).toBe(0);
  });

  it.each([Number.NaN, Number.NEGATIVE_INFINITY])('refuses a clock reading of %s', async (now) => {
    const { resolver, fetches } = setup();
    expect(await codeOf(resolver.resolve(CALLER, now))).toBe('gateway.input');
    expect(fetches()).toBe(0);
  });

  it('keeps at most maxEntries parties, dropping the least recently used', async () => {
    const mock = createMockGateway({ nowMs: () => T0 });
    for (const id of ['pty-a', 'pty-b', 'pty-c']) {
      mock.registerParty(registrationOf(createTestParty(id)));
    }
    const resolver = new PartyEncKeyResolver({
      gatewayOrigin: MOCK_ORIGIN,
      transport: mock.transport,
      maxEntries: 2,
    });
    await resolver.resolve('pty-a', T0);
    await resolver.resolve('pty-b', T0);
    await resolver.resolve('pty-a', T0);
    await resolver.resolve('pty-c', T0);
    expect(mock.requests).toHaveLength(3);
    await resolver.resolve('pty-b', T0);
    await resolver.resolve('pty-c', T0);
    expect(mock.requests).toHaveLength(4);
  });

  it('honours a custom TTL and timeout', async () => {
    const mock = createMockGateway({ nowMs: () => T0 });
    mock.registerParty(registrationOf(createTestParty(CALLER)));
    const { transport, seen } = recordingTransport(mock.transport);
    const resolver = new PartyEncKeyResolver({
      gatewayOrigin: MOCK_ORIGIN,
      transport,
      ttlMs: 10,
      timeoutMs: 1234,
    });
    await resolver.resolve(CALLER, T0);
    await resolver.resolve(CALLER, T0 + 10);
    expect(seen.map((request) => request.timeoutMs)).toEqual([1234, 1234]);
  });

  it('refuses bad options', () => {
    const transport = brokenTransport();
    expect(
      errorCode(
        () => new PartyEncKeyResolver({ gatewayOrigin: 'https://x.example.com/v1', transport }),
        GatewayError,
      ),
    ).toBe('gateway.origin');
    for (const bad of [{ ttlMs: 0 }, { maxEntries: 0 }, { timeoutMs: 1.5 }]) {
      expect(
        errorCode(
          () => new PartyEncKeyResolver({ gatewayOrigin: MOCK_ORIGIN, transport, ...bad }),
          GatewayError,
        ),
      ).toBe('gateway.input');
    }
  });
});
