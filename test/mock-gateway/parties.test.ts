import { generateKeyPairSync } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import type { HttpRequest } from '../../lib/gateway/transport';
import { mintPartyToken } from '../../lib/tokens/party';
import { CALLER, NOW, OTHER, encodeJws } from '../helpers/gateway-tokens';
import { MOCK_ORIGIN, createMockGateway } from './mock-gateway';
import type { MockGateway } from './mock-gateway';
import { createTestParty, registrationOf } from './test-party';
import type { TestParty } from './test-party';

const NOW_MS = NOW * 1000;

function echo(token: string | undefined): HttpRequest {
  return {
    method: 'GET',
    url: `${MOCK_ORIGIN}/v1/echo`,
    headers: token === undefined ? {} : { Authorization: `Bearer ${token}` },
    timeoutMs: 1000,
    maxResponseBytes: 1_048_576,
  };
}

function setup(alg: 'EdDSA' | 'ES256' = 'EdDSA'): { mock: MockGateway; party: TestParty } {
  const mock = createMockGateway({ nowMs: () => NOW_MS });
  const party = createTestParty(CALLER, { alg });
  mock.registerParty(registrationOf(party));
  return { mock, party };
}

/** A party token with arbitrary header and claims, signed with the party's Ed25519 key. */
function crafted(party: TestParty, header: object = {}, claims: object = {}): string {
  return encodeJws(
    { alg: 'EdDSA', kid: party.kid, typ: 'ks-party+jwt', ...header },
    { aud: 'gateway', exp: NOW + 60, iat: NOW, iss: party.partyId, jti: 'jti-1', ...claims },
    party.signingPrivateKey,
  );
}

async function statusOf(mock: MockGateway, token: string | undefined): Promise<number> {
  return (await mock.transport.request(echo(token))).status;
}

describe('mock gateway: ks-party+jwt verification', () => {
  it('accepts a token minted by lib/tokens for a registered EdDSA party', async () => {
    const { mock, party } = setup();
    const token = mintPartyToken({
      partyId: CALLER,
      kid: party.kid,
      key: party.signingPrivateKey,
      alg: 'EdDSA',
      now: NOW,
    });
    expect(await statusOf(mock, token)).toBe(200);
    expect(mock.authFailures).toEqual([]);
  });

  it('accepts an ES256 party token (IEEE P1363 signature)', async () => {
    const { mock, party } = setup('ES256');
    const token = mintPartyToken({
      partyId: CALLER,
      kid: party.kid,
      key: party.signingPrivateKey,
      alg: 'ES256',
      now: NOW,
    });
    expect(await statusOf(mock, token)).toBe(200);
  });

  it('accepts each jti once: a replayed token is refused', async () => {
    const { mock, party } = setup();
    const token = crafted(party);
    expect(await statusOf(mock, token)).toBe(200);
    expect(await statusOf(mock, token)).toBe(401);
    expect(mock.authFailures).toEqual(['jti_reused']);
  });

  it('accepts the clock skew edges: iat = now + 60, exp = now - 60, lifetime 300', async () => {
    const { mock, party } = setup();
    expect(
      await statusOf(mock, crafted(party, {}, { iat: NOW + 60, exp: NOW + 120, jti: 'a' })),
    ).toBe(200);
    expect(
      await statusOf(mock, crafted(party, {}, { iat: NOW - 120, exp: NOW - 60, jti: 'b' })),
    ).toBe(200);
    expect(await statusOf(mock, crafted(party, {}, { iat: NOW, exp: NOW + 300, jti: 'c' }))).toBe(
      200,
    );
  });

  it.each([
    ['no Authorization header', undefined, 'bearer'],
    ['a malformed token', 'not-a-token', 'malformed'],
  ])('refuses %s', async (_label, token, reason) => {
    const { mock } = setup();
    expect(await statusOf(mock, token)).toBe(401);
    expect(mock.authFailures).toEqual([reason]);
  });

  it('refuses a non-Bearer scheme', async () => {
    const { mock, party } = setup();
    const response = await mock.transport.request({
      ...echo(undefined),
      headers: { Authorization: `Basic ${crafted(party)}` },
    });
    expect(response.status).toBe(401);
    expect(JSON.parse(response.body.toString('utf8'))).toMatchObject({
      error: { code: 'MOCK-AUTH', message: 'unauthorized' },
    });
    expect(mock.authFailures).toEqual(['bearer']);
  });

  it.each([
    ['another typ', { typ: 'ks-delivery+jwt' }, {}, 'typ'],
    ['a missing typ', { typ: undefined }, {}, 'typ'],
    ['an unknown kid', { kid: 'kid-unknown' }, {}, 'kid'],
    ['a non-string kid', { kid: 7 }, {}, 'kid'],
    ['an alg that does not fit the key', { alg: 'ES256' }, {}, 'alg'],
    ['another issuer', {}, { iss: OTHER }, 'iss'],
    ['another audience', {}, { aud: 'pty-test-provider' }, 'aud'],
    ['an audience array', {}, { aud: ['gateway'] }, 'aud'],
    ['a non-integer iat', {}, { iat: NOW + 0.5 }, 'claims'],
    ['a string exp', {}, { exp: String(NOW + 60) }, 'claims'],
    ['a missing jti', {}, { jti: undefined }, 'claims'],
    ['an empty jti', {}, { jti: '' }, 'claims'],
    ['iat more than 60 s ahead', {}, { iat: NOW + 61, exp: NOW + 120 }, 'iat'],
    ['a lifetime over 300 s', {}, { iat: NOW, exp: NOW + 301 }, 'lifetime'],
    ['exp not after iat', {}, { iat: NOW, exp: NOW }, 'lifetime'],
    ['an expired token', {}, { iat: NOW - 200, exp: NOW - 61 }, 'expired'],
  ])('refuses %s', async (_label, header, claims, reason) => {
    const { mock, party } = setup();
    const token = crafted(party, header, claims);
    expect(await statusOf(mock, token)).toBe(401);
    expect(mock.authFailures).toEqual([reason]);
  });

  it('refuses a token signed with another key', async () => {
    const { mock, party } = setup();
    const impostor = { ...party, signingPrivateKey: generateKeyPairSync('ed25519').privateKey };
    expect(await statusOf(mock, crafted(impostor))).toBe(401);
    expect(mock.authFailures).toEqual(['signature']);
  });

  it('refuses an ES256 token with a DER-encoded or truncated signature', async () => {
    const { mock, party } = setup('ES256');
    const token = mintPartyToken({
      partyId: CALLER,
      kid: party.kid,
      key: party.signingPrivateKey,
      alg: 'ES256',
      now: NOW,
    });
    const [header, payload] = token.split('.');
    const short = `${header ?? ''}.${payload ?? ''}.${Buffer.alloc(63, 1).toString('base64url')}`;
    expect(await statusOf(mock, short)).toBe(401);
    expect(mock.authFailures).toEqual(['signature']);
  });

  it('does not burn a jti on a refused token', async () => {
    const { mock, party } = setup();
    expect(await statusOf(mock, crafted(party, {}, { aud: 'x' }))).toBe(401);
    expect(await statusOf(mock, crafted(party))).toBe(200);
  });

  it('keeps jtis per party', async () => {
    const mock = createMockGateway({ nowMs: () => NOW_MS });
    const first = createTestParty(CALLER);
    const second = createTestParty(OTHER);
    mock.registerParty(registrationOf(first));
    mock.registerParty(registrationOf(second));
    expect(await statusOf(mock, crafted(first))).toBe(200);
    expect(await statusOf(mock, crafted(second))).toBe(200);
  });
});

describe('mock gateway: party registration', () => {
  it('refuses a key that does not fit the algorithm', () => {
    const mock = createMockGateway({ nowMs: () => NOW_MS });
    const party = createTestParty(CALLER);
    expect(() => {
      mock.registerParty({ ...registrationOf(party), alg: 'ES256' });
    }).toThrow(/does not fit/);
    const p256 = createTestParty(CALLER, { alg: 'ES256' });
    expect(() => {
      mock.registerParty({ ...registrationOf(p256), alg: 'EdDSA' });
    }).toThrow(/does not fit/);
  });

  it('refuses a duplicate party id or kid, and a non-X25519 enc key', () => {
    const mock = createMockGateway({ nowMs: () => NOW_MS });
    const party = createTestParty(CALLER, { kid: 'kid-1' });
    mock.registerParty(registrationOf(party));
    expect(() => {
      mock.registerParty(registrationOf(createTestParty(CALLER)));
    }).toThrow(/already registered/);
    expect(() => {
      mock.registerParty(registrationOf(createTestParty(OTHER, { kid: 'kid-1' })));
    }).toThrow(/already registered/);
    expect(() => {
      mock.registerParty({
        ...registrationOf(createTestParty(OTHER)),
        encPublicKey: party.signingPublicKey,
      });
    }).toThrow(/X25519/);
  });
});
