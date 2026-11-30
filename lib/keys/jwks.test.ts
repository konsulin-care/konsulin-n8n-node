import { generateKeyPairSync, randomBytes } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { errorCode } from '../../test/helpers/errors';
import { readVectorText } from '../../test/helpers/vectors';
import { KeyError } from './errors';
import { exportPublicJwk } from './jwk';
import { MAX_JWKS_BYTES, parseJwks } from './jwks';

type Members = Record<string, unknown>;

const ed25519 = (): Members => ({
  ...exportPublicJwk(generateKeyPairSync('ed25519').publicKey),
  kid: 'sig-1',
  use: 'sig',
  alg: 'EdDSA',
});
const x25519 = (): Members => ({
  ...exportPublicJwk(generateKeyPairSync('x25519').publicKey),
  kid: 'enc-1',
  use: 'enc',
});
const p256 = (): Members => ({
  ...exportPublicJwk(generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey),
  kid: 'es-1',
});

const set = (...keys: unknown[]): string => JSON.stringify({ keys });
const invalid = (input: string | Uint8Array): string => errorCode(() => parseJwks(input), KeyError);

describe('parseJwks', () => {
  it('parses the SDK gateway JWKS', () => {
    const text = readVectorText('sdk-v0.1.1/gateway-jwks.json');
    const { keys } = parseJwks(text);
    expect(keys).toHaveLength(1);
    const [key] = keys;
    expect(key?.jwk).toEqual({
      crv: 'Ed25519',
      kty: 'OKP',
      x: 'iRjI0Qr9WRzkvTcY4bv8tAGPgBGrj83PSikHxaRFKyM',
    });
    expect([key?.kid, key?.use, key?.alg]).toEqual([
      'UKdQhmfoDfmQoA5U3p6EACeE-5iHXUt6y4nf28IWRmU',
      'sig',
      'EdDSA',
    ]);
    expect(key?.publicKey.type).toBe('public');
    expect(key?.publicKey.asymmetricKeyType).toBe('ed25519');
    expect(parseJwks(Buffer.from(text)).keys[0]?.jwk).toEqual(key?.jwk);
  });

  it('parses every supported key type with canonical JWKs and optional metadata', () => {
    const [sig, enc, es] = [ed25519(), x25519(), p256()];
    const keys = parseJwks(set(sig, enc, es)).keys;
    expect(keys.map((key) => key.jwk.crv)).toEqual(['Ed25519', 'X25519', 'P-256']);
    expect(keys[2]?.jwk).toEqual({ crv: 'P-256', kty: 'EC', x: es['x'], y: es['y'] });
    expect(exportPublicJwk(keys[2]?.publicKey ?? generateKeyPairSync('x25519').publicKey)).toEqual(
      keys[2]?.jwk,
    );
    expect(keys[2]).not.toHaveProperty('use');
    expect(keys[2]).not.toHaveProperty('alg');
    const bare = parseJwks(set({ crv: 'Ed25519', kty: 'OKP', x: sig['x'] })).keys[0];
    expect(bare).not.toHaveProperty('kid');
  });

  it('accepts an empty key list', () => {
    expect(parseJwks('{"keys":[]}').keys).toEqual([]);
  });

  it('ignores keys whose kty or curve is not supported', () => {
    const keys = parseJwks(
      set(
        { kty: 'RSA', n: 'AQAB', e: 'AQAB', kid: 'rsa' },
        { kty: 'oct', k: 'c2VjcmV0' },
        { kty: 'OKP', crv: 'Ed448', x: 'AA' },
        { kty: 'OKP', crv: 'X448', x: 'AA' },
        { kty: 'EC', crv: 'P-384', x: 'AA', y: 'AA' },
        { kty: 'EC', crv: 'secp256k1', x: 'AA', y: 'AA' },
        ed25519(),
      ),
    ).keys;
    expect(keys.map((key) => key.kid)).toEqual(['sig-1']);
  });

  it.each([
    ['invalid JSON', '{"keys":['],
    ['a top-level array', '[]'],
    ['a missing keys member', '{"other":[]}'],
    ['keys as an object', '{"keys":{}}'],
    ['keys as null', '{"keys":null}'],
    ['a string element', set('key')],
    ['a null element', set(null)],
    ['an array element', set([])],
    ['an element without kty', set({ crv: 'Ed25519', x: 'AA' })],
    ['a non-string kty', set({ kty: 1, crv: 'Ed25519', x: 'AA' })],
  ])('rejects %s', (_label, text) => {
    expect(invalid(text)).toBe('keys.jwks_invalid');
  });

  it.each([
    ['without crv', { crv: undefined }],
    ['with a non-string crv', { crv: 25519 }],
    ['without x', { x: undefined }],
    ['with a padded x', { x: `${randomBytes(32).toString('base64url')}=` }],
    ['with a standard-alphabet x', { x: Buffer.alloc(32, 0xfb).toString('base64') }],
    ['with a 31-byte x', { x: randomBytes(31).toString('base64url') }],
    ['with a non-string kid', { kid: 7 }],
    ['with a non-string use', { use: true }],
    ['with a non-string alg', { alg: null }],
    ['with alg ES256', { alg: 'ES256' }],
  ])('rejects the whole set for an Ed25519 key %s', (_label, change) => {
    expect(invalid(set(x25519(), { ...ed25519(), ...change }))).toBe('keys.jwks_invalid');
  });

  it.each([
    ['without use', { use: undefined }],
    ['with use sig', { use: 'sig' }],
    ['with alg EdDSA', { alg: 'EdDSA' }],
  ])('rejects the whole set for an X25519 key %s', (_label, change) => {
    expect(invalid(set(ed25519(), { ...x25519(), ...change }))).toBe('keys.jwks_invalid');
  });

  it('accepts X25519 with alg ECDH-ES and P-256 with alg ES256', () => {
    const keys = parseJwks(set({ ...x25519(), alg: 'ECDH-ES' }, { ...p256(), alg: 'ES256' })).keys;
    expect(keys.map((key) => key.alg)).toEqual(['ECDH-ES', 'ES256']);
  });

  it.each([
    ['without y', { y: undefined }],
    ['with a 33-byte y', { y: randomBytes(33).toString('base64url') }],
    ['with alg EdDSA', { alg: 'EdDSA' }],
  ])('rejects the whole set for a P-256 key %s', (_label, change) => {
    expect(invalid(set({ ...p256(), ...change }))).toBe('keys.jwks_invalid');
  });

  it('rejects the whole set for a P-256 point that is not on the curve', () => {
    const key = p256();
    const y = Buffer.from(String(key['y']), 'base64url');
    y.writeUInt8(y.readUInt8(31) ^ 1, 31);
    expect(invalid(set({ ...key, y: y.toString('base64url') }))).toBe('keys.jwks_invalid');
  });

  it('accepts a document of exactly 1 MiB and rejects one byte more', () => {
    const base = set(ed25519());
    const exact = base + ' '.repeat(MAX_JWKS_BYTES - base.length);
    expect(MAX_JWKS_BYTES).toBe(1_048_576);
    expect(parseJwks(exact).keys).toHaveLength(1);
    expect(parseJwks(Buffer.from(exact)).keys).toHaveLength(1);
    expect(invalid(`${exact} `)).toBe('keys.jwks_size');
    expect(invalid(Buffer.from(`${exact} `))).toBe('keys.jwks_size');
  });

  it('counts the size of a string in UTF-8 bytes', () => {
    const base = set({ ...ed25519(), kid: 'café' });
    const filler = MAX_JWKS_BYTES - Buffer.byteLength(base) + 1;
    expect(invalid(base + ' '.repeat(filler))).toBe('keys.jwks_size');
  });
});
