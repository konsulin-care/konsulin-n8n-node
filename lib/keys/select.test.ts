import { generateKeyPairSync, verify } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { errorCode } from '../../test/helpers/errors';
import { readVectorJson, readVectorText, vectorString } from '../../test/helpers/vectors';
import { ownMember, parseJsonObject } from '../encoding/json';
import { KeyError } from './errors';
import { exportPublicJwk } from './jwk';
import { parseJwks } from './jwks';
import { selectGatewaySigningKey, selectSingleEncKey } from './select';

type Members = Record<string, unknown>;

const ed25519 = (extra: Members = {}): Members => ({
  ...exportPublicJwk(generateKeyPairSync('ed25519').publicKey),
  ...extra,
});
const x25519 = (extra: Members = {}): Members => ({
  ...exportPublicJwk(generateKeyPairSync('x25519').publicKey),
  use: 'enc',
  ...extra,
});
const p256 = (extra: Members = {}): Members => ({
  ...exportPublicJwk(generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey),
  ...extra,
});
const jwks = (...keys: Members[]): ReturnType<typeof parseJwks> =>
  parseJwks(JSON.stringify({ keys }));

describe('selectGatewaySigningKey', () => {
  const gateway = parseJwks(readVectorText('sdk-v0.1.1/gateway-jwks.json'));

  it.each(['ks-delivery.json', 'ks-event-service-result.json', 'ks-result.json'])(
    'selects the key that verifies the SDK %s token by its header kid',
    (file) => {
      const jwt = vectorString(readVectorJson(`sdk-v0.1.1/${file}`), 'jwt');
      const [header = '', payload = '', signature = ''] = jwt.split('.');
      const kid = ownMember(parseJsonObject(Buffer.from(header, 'base64url')), 'kid');
      const key = selectGatewaySigningKey(gateway, String(kid));
      expect(key?.asymmetricKeyType).toBe('ed25519');
      const input = Buffer.from(`${header}.${payload}`);
      expect(
        verify(
          null,
          input,
          key ?? generateKeyPairSync('ed25519').publicKey,
          Buffer.from(signature, 'base64url'),
        ),
      ).toBe(true);
    },
  );

  it('selects among several keys by kid only', () => {
    const set = jwks(ed25519({ kid: 'old', use: 'sig' }), ed25519({ kid: 'new', alg: 'EdDSA' }));
    const [older, newer] = set.keys;
    expect(newer?.publicKey).toBeDefined();
    expect(selectGatewaySigningKey(set, 'new')).toBe(newer?.publicKey);
    expect(selectGatewaySigningKey(set, 'old')).toBe(older?.publicKey);
  });

  it('accepts a key without use or alg', () => {
    const set = jwks(ed25519({ kid: 'bare' }));
    expect(selectGatewaySigningKey(set, 'bare')).toBe(set.keys[0]?.publicKey);
  });

  it('returns undefined for an unknown, empty, prefixed or differently cased kid', () => {
    const set = jwks(ed25519({ kid: 'key-1' }), ed25519());
    for (const kid of ['key-2', '', 'key-', 'key-1 ', 'KEY-1']) {
      expect(selectGatewaySigningKey(set, kid), kid).toBeUndefined();
    }
  });

  it('never selects a key that is not an Ed25519 signing key', () => {
    const set = jwks(
      x25519({ kid: 'enc' }),
      p256({ kid: 'ec', use: 'sig' }),
      ed25519({ kid: 'enc-use', use: 'enc' }),
      ed25519({ kid: 'other-use', use: 'wrap' }),
    );
    for (const kid of ['enc', 'ec', 'enc-use', 'other-use']) {
      expect(selectGatewaySigningKey(set, kid), kid).toBeUndefined();
    }
  });

  it('refuses a kid that more than one key carries', () => {
    expect(
      selectGatewaySigningKey(jwks(ed25519({ kid: 'dup' }), ed25519({ kid: 'dup' })), 'dup'),
    ).toBeUndefined();
    expect(
      selectGatewaySigningKey(jwks(ed25519({ kid: 'dup' }), x25519({ kid: 'dup' })), 'dup'),
    ).toBeUndefined();
  });
});

describe('selectSingleEncKey', () => {
  it('returns the only X25519 encryption key with its kid', () => {
    const set = jwks(ed25519({ kid: 'sig', use: 'sig' }), x25519({ kid: 'enc-kid' }), p256());
    const key = selectSingleEncKey(set);
    expect(key.kid).toBe('enc-kid');
    expect(key.jwk.crv).toBe('X25519');
    expect(key.publicKey.asymmetricKeyType).toBe('x25519');
    expect(key).toBe(set.keys[1]);
  });

  it('returns a key without kid as is', () => {
    expect(selectSingleEncKey(jwks(x25519())).kid).toBeUndefined();
  });

  it.each([
    ['no keys', []],
    ['only signing keys', [ed25519({ use: 'enc' }), p256({ use: 'enc' })]],
    ['two encryption keys', [x25519({ kid: 'a' }), x25519({ kid: 'b' })]],
  ])('refuses a set with %s', (_label, keys) => {
    expect(errorCode(() => selectSingleEncKey(jwks(...keys)), KeyError)).toBe('keys.enc_key_count');
  });
});
