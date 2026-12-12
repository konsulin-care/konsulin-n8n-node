import {
  createPublicKey,
  createSecretKey,
  ECDH,
  generateKeyPairSync,
  randomBytes,
} from 'node:crypto';
import type { KeyObject, webcrypto } from 'node:crypto';
type JsonWebKey = webcrypto.JsonWebKey;

import { describe, expect, it } from 'vitest';

import { errorCode } from '../../test/helpers/errors';
import { readVectorJson, vectorObject, vectorString } from '../../test/helpers/vectors';
import { KonsulinError } from '../errors';
import { KeyError } from './errors';
import { exportPublicJwk, jwkThumbprint, publicKeyFromJwk } from './jwk';
import type { EcPublicJwk, OkpPublicJwk } from './jwk';

/** Node's own public JWK export, as an independent reference. */
function nodeJwk(key: KeyObject): JsonWebKey {
  return (key.type === 'private' ? createPublicKey(key) : key).export({ format: 'jwk' });
}

describe('exportPublicJwk', () => {
  it.each(['ed25519', 'x25519'] as const)('exports %s as crv, kty, x in that order', (type) => {
    const { publicKey, privateKey } =
      type === 'ed25519' ? generateKeyPairSync('ed25519') : generateKeyPairSync('x25519');
    const jwk = exportPublicJwk(publicKey);
    expect(Object.keys(jwk)).toEqual(['crv', 'kty', 'x']);
    expect(jwk).toEqual({
      crv: type === 'ed25519' ? 'Ed25519' : 'X25519',
      kty: 'OKP',
      x: nodeJwk(publicKey).x,
    });
    expect(exportPublicJwk(privateKey)).toEqual(jwk);
  });

  it('exports P-256 as crv, kty, x, y in that order', () => {
    const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const jwk = exportPublicJwk(publicKey);
    expect(Object.keys(jwk)).toEqual(['crv', 'kty', 'x', 'y']);
    const expected = nodeJwk(publicKey);
    expect(jwk).toEqual({ crv: 'P-256', kty: 'EC', x: expected.x, y: expected.y });
    expect(exportPublicJwk(privateKey)).toEqual(jwk);
  });

  it('round-trips through a JWK import', () => {
    const jwk = exportPublicJwk(generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey);
    expect(exportPublicJwk(createPublicKey({ key: { ...jwk }, format: 'jwk' }))).toEqual(jwk);
  });

  it('exports uncompressed coordinates for a key imported from a compressed point', () => {
    const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const point = publicKey.export({ format: 'der', type: 'spki' }).subarray(26);
    const compressed = ECDH.convertKey(point, 'prime256v1', undefined, undefined, 'compressed');
    const spkiPrefix = Buffer.from('3039301306072a8648ce3d020106082a8648ce3d030107032200', 'hex');
    const imported = createPublicKey({
      key: Buffer.concat([spkiPrefix, compressed]),
      format: 'der',
      type: 'spki',
    });
    expect(imported.export({ format: 'der', type: 'spki' })).toHaveLength(59);
    expect(exportPublicJwk(imported)).toEqual(exportPublicJwk(publicKey));
  });

  it.each([
    ['RSA', () => generateKeyPairSync('rsa', { modulusLength: 1024 }).publicKey],
    ['Ed448', () => generateKeyPairSync('ed448').publicKey],
    ['X448', () => generateKeyPairSync('x448').privateKey],
    ['P-384', () => generateKeyPairSync('ec', { namedCurve: 'P-384' }).publicKey],
    ['secp256k1', () => generateKeyPairSync('ec', { namedCurve: 'secp256k1' }).publicKey],
    ['a secret key', () => createSecretKey(randomBytes(32))],
  ])('rejects %s', (_label, key) => {
    expect(errorCode(() => exportPublicJwk(key()), KeyError)).toBe('keys.algorithm');
  });

  it('raises KeyError as a KonsulinError with a constant message', () => {
    try {
      exportPublicJwk(createSecretKey(randomBytes(32)));
    } catch (error) {
      expect(error).toBeInstanceOf(KonsulinError);
      expect((error as KeyError).name).toBe('KeyError');
      expect((error as KeyError).message).toMatch(/^[a-z]/);
      return;
    }
    throw new Error('expected a KeyError');
  });
});

describe('jwkThumbprint (RFC 7638)', () => {
  it('matches RFC 8037 A.3 for the Ed25519 example key', () => {
    const vector = readVectorJson('rfc/rfc8037-ed25519.json');
    const jwk: OkpPublicJwk = {
      crv: 'Ed25519',
      kty: 'OKP',
      x: vectorString(vector, 'publicJwk', 'x'),
    };
    expect(jwkThumbprint(jwk)).toBe(vectorString(vector, 'thumbprint'));
  });

  it('covers y for EC keys (RFC 9449 example jkt)', () => {
    const vector = readVectorJson('rfc/rfc9449-ec-p256-thumbprint.json');
    const jwk: EcPublicJwk = {
      crv: 'P-256',
      kty: 'EC',
      x: vectorString(vector, 'publicJwk', 'x'),
      y: vectorString(vector, 'publicJwk', 'y'),
    };
    expect(jwkThumbprint(jwk)).toBe(vectorString(vector, 'thumbprint'));
    expect(jwkThumbprint({ ...jwk, y: jwk.x })).not.toBe(vectorString(vector, 'thumbprint'));
  });

  it('equals the kid of the SDK gateway JWKS key', () => {
    const jwks = readVectorJson('sdk-v0.1.1/gateway-jwks.json');
    const keys = jwks['keys'] as Record<string, unknown>[];
    expect(keys).toHaveLength(1);
    const key = keys[0] ?? {};
    const jwk: OkpPublicJwk = { crv: 'Ed25519', kty: 'OKP', x: vectorString(key, 'x') };
    expect(jwkThumbprint(jwk)).toBe(vectorString(key, 'kid'));
  });

  it('ignores member order and members outside the required set', () => {
    const vector = readVectorJson('rfc/rfc8037-ed25519.json');
    const x = vectorString(vectorObject(vector, 'publicJwk'), 'x');
    const reordered = { x, kty: 'OKP', kid: 'other', use: 'sig', crv: 'Ed25519' } as const;
    expect(jwkThumbprint(reordered)).toBe(vectorString(vector, 'thumbprint'));
  });

  it('distinguishes curves with the same x', () => {
    const x = exportPublicJwk(generateKeyPairSync('x25519').publicKey).x;
    expect(jwkThumbprint({ crv: 'X25519', kty: 'OKP', x })).not.toBe(
      jwkThumbprint({ crv: 'Ed25519', kty: 'OKP', x }),
    );
  });
});

describe('publicKeyFromJwk', () => {
  it.each([
    ['Ed25519', () => generateKeyPairSync('ed25519').publicKey],
    ['X25519', () => generateKeyPairSync('x25519').publicKey],
    ['P-256', () => generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey],
  ] as const)('round-trips a %s key', (_curve, generate) => {
    const jwk = exportPublicJwk(generate());
    const key = publicKeyFromJwk(jwk);
    expect(key.type).toBe('public');
    expect(exportPublicJwk(key)).toEqual(jwk);
  });

  it('rejects a P-256 point that is not on the curve', () => {
    const { x } = exportPublicJwk(generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey);
    expect(() => publicKeyFromJwk({ crv: 'P-256', kty: 'EC', x, y: x })).toThrow();
  });

  it('rejects a coordinate that is not strict base64url', () => {
    expect(() => publicKeyFromJwk({ crv: 'Ed25519', kty: 'OKP', x: 'A=' })).toThrow();
  });
});
