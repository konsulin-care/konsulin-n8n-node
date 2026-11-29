import { generateKeyPairSync, verify } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { errorCode, thrownBy } from '../../test/helpers/errors';
import { CALLER, NOW } from '../../test/helpers/gateway-tokens';
import {
  readVectorJson,
  readVectorText,
  vectorObject,
  vectorString,
} from '../../test/helpers/vectors';
import { decodeBase64Url } from '../encoding/base64';
import { ownMember } from '../encoding/json';
import { parseCompactJws } from '../jws/compact';
import { exportPublicJwk, jwkThumbprint } from '../keys/jwk';
import { parsePrivateKey } from '../keys/private-key';
import { TokenError } from './errors';
import {
  mintPartyToken,
  PARTY_TOKEN_DEFAULT_LIFETIME_SECONDS,
  PARTY_TOKEN_MAX_LIFETIME_SECONDS,
} from './party';
import type { MintPartyTokenInput } from './party';

const ed25519 = generateKeyPairSync('ed25519');
const p256 = generateKeyPairSync('ec', { namedCurve: 'P-256' });
const kidOf = (key: KeyObject): string => jwkThumbprint(exportPublicJwk(key));

const base: MintPartyTokenInput = {
  partyId: CALLER,
  kid: kidOf(ed25519.publicKey),
  key: ed25519.privateKey,
  alg: 'EdDSA',
  now: NOW,
};

const decoded = (token: string, index: number): string =>
  Buffer.from(token.split('.')[index] ?? '', 'base64url').toString('utf8');

const signingWith = (key: KeyObject): Partial<MintPartyTokenInput> => ({ key });

const jtiOf = (token: string): string => String(ownMember(parseCompactJws(token).payload, 'jti'));

const code = (input: Partial<MintPartyTokenInput>): string =>
  errorCode(() => mintPartyToken({ ...base, ...input }), TokenError);

describe('mintPartyToken', () => {
  it('reproduces the SDK ks-party token byte for byte', () => {
    const vector = readVectorJson('sdk-v0.1.1/ks-party.json');
    const claims = vectorObject(vector, 'claims');
    const parsed = parsePrivateKey(
      readVectorText('sdk-v0.1.1/testonly-party-private.key'),
      'Ed25519',
    );
    const token = mintPartyToken({
      partyId: String(claims['iss']),
      kid: jwkThumbprint(parsed.publicJwk),
      key: parsed.privateKey,
      alg: 'EdDSA',
      now: Number(claims['iat']),
      lifetimeSeconds: Number(claims['exp']) - Number(claims['iat']),
      jti: String(claims['jti']),
    });
    expect(token).toBe(vectorString(vector, 'jwt'));
  });

  it('signs an EdDSA token with header alg, kid, typ and claims aud, exp, iat, iss, jti', () => {
    const token = mintPartyToken(base);
    expect(decoded(token, 0)).toBe(
      JSON.stringify({ alg: 'EdDSA', kid: base.kid, typ: 'ks-party+jwt' }),
    );
    const claims = JSON.parse(decoded(token, 1)) as Record<string, unknown>;
    expect(Object.keys(claims)).toEqual(['aud', 'exp', 'iat', 'iss', 'jti']);
    expect(claims).toMatchObject({
      aud: 'gateway',
      iat: NOW,
      exp: NOW + PARTY_TOKEN_DEFAULT_LIFETIME_SECONDS,
      iss: CALLER,
    });
    expect(PARTY_TOKEN_DEFAULT_LIFETIME_SECONDS).toBe(60);
    const parsed = parseCompactJws(token);
    expect(verify(null, parsed.signingInput, ed25519.publicKey, parsed.signature)).toBe(true);
  });

  it('mints a fresh 128-bit base64url jti', () => {
    const jti = jtiOf(mintPartyToken(base));
    expect(jti).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(decodeBase64Url(jti)).toHaveLength(16);
  });

  it('never gives two tokens the same jti', () => {
    const jtis = new Set<string>();
    for (let i = 0; i < 1000; i += 1) {
      jtis.add(jtiOf(mintPartyToken(base)));
    }
    expect(jtis.size).toBe(1000);
    expect(mintPartyToken(base)).not.toBe(mintPartyToken(base));
  });

  it('round-trips an ES256 token that verifies as IEEE P1363 over SHA-256', () => {
    const kid = kidOf(p256.publicKey);
    const token = mintPartyToken({ ...base, kid, key: p256.privateKey, alg: 'ES256' });
    const parsed = parseCompactJws(token);
    expect(parsed.header).toEqual({ alg: 'ES256', kid, typ: 'ks-party+jwt' });
    expect(Object.keys(parsed.header)).toEqual(['alg', 'kid', 'typ']);
    expect(parsed.payload).toMatchObject({ aud: 'gateway', iss: CALLER, iat: NOW });
    expect(parsed.signature).toHaveLength(64);
    const key = { key: p256.publicKey, dsaEncoding: 'ieee-p1363' } as const;
    expect(verify('sha256', parsed.signingInput, key, parsed.signature)).toBe(true);
  });

  it('keeps a caller-chosen kid such as a credential override', () => {
    const token = mintPartyToken({ ...base, kid: 'registered-kid-1' });
    expect(parseCompactJws(token).header).toMatchObject({ kid: 'registered-kid-1' });
  });

  it('truncates a fractional clock to whole seconds', () => {
    const claims = parseCompactJws(mintPartyToken({ ...base, now: NOW + 0.999 })).payload;
    expect(claims).toMatchObject({ iat: NOW, exp: NOW + 60 });
  });

  it('accepts lifetimes from 1 to 300 seconds', () => {
    expect(PARTY_TOKEN_MAX_LIFETIME_SECONDS).toBe(300);
    for (const lifetimeSeconds of [1, 299, 300]) {
      const claims = parseCompactJws(mintPartyToken({ ...base, lifetimeSeconds })).payload;
      expect(claims).toMatchObject({ exp: NOW + lifetimeSeconds });
    }
  });

  it.each([301, 3600, 0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY])(
    'rejects a lifetime of %s seconds',
    (lifetimeSeconds) => {
      expect(code({ lifetimeSeconds })).toBe('token.lifetime');
    },
  );

  it.each([
    ['an empty party id', { partyId: '' }],
    ['an empty kid', { kid: '' }],
    ['an empty jti', { jti: '' }],
    ['a NaN clock', { now: Number.NaN }],
    ['an infinite clock', { now: Number.POSITIVE_INFINITY }],
    ['a zero clock', { now: 0 }],
    ['a negative clock', { now: -5 }],
    ['an Ed25519 key for ES256', { alg: 'ES256' as const }],
    ['a P-256 key for EdDSA', signingWith(p256.privateKey)],
    ['a public key', signingWith(ed25519.publicKey)],
    ['an X25519 key', signingWith(generateKeyPairSync('x25519').privateKey)],
  ])('rejects %s', (_label, input) => {
    expect(code(input)).toBe('token.mint_input');
  });

  it('never puts key material or claims in an error', () => {
    const error = thrownBy(() => mintPartyToken({ ...base, alg: 'ES256' })) as TokenError;
    expect(error.message).not.toContain(CALLER);
    expect(error.message).not.toContain(base.kid);
    expect(Object.keys(error)).not.toContain('cause');
  });
});
