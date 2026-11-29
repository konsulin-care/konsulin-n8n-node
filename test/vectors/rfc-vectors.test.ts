import {
  createECDH,
  createHash,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  sign,
  verify,
} from 'node:crypto';
import type { KeyObject } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { readRepoJson } from '../helpers/repo';

// Recomputes every value transcribed from the RFCs under test/vectors/rfc/
// with node:crypto alone (independent of lib/), so a transcription error
// cannot hide behind the code under test.

type Json = Record<string, unknown>;

function vector(name: string): Json {
  return readRepoJson(`test/vectors/rfc/${name}`);
}

function member(source: Json, name: string): unknown {
  if (!Object.hasOwn(source, name)) throw new Error(`missing member ${name}`);
  return source[name];
}

function str(source: Json, name: string): string {
  const value = member(source, name);
  if (typeof value !== 'string') throw new Error(`${name} is not a string`);
  return value;
}

function obj(source: Json, name: string): Json {
  const value = member(source, name);
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new Error(`${name} is not an object`);
  }
  return value as Json;
}

function octets(source: Json, name: string): Buffer {
  const value = member(source, name);
  if (!Array.isArray(value) || !value.every((n) => Number.isInteger(n) && n >= 0 && n < 256)) {
    throw new Error(`${name} is not an octet array`);
  }
  return Buffer.from(value as number[]);
}

const hex = (source: Json, name: string): Buffer => Buffer.from(str(source, name), 'hex');
const b64u = (bytes: Uint8Array | string): string => Buffer.from(bytes).toString('base64url');
const sha256 = (bytes: Uint8Array | string): Buffer => createHash('sha256').update(bytes).digest();

/** PKCS#8 prefixes for a raw 32-byte OKP private key (RFC 8410). */
const OKP_PKCS8 = {
  Ed25519: Buffer.from('302e020100300506032b657004220420', 'hex'),
  X25519: Buffer.from('302e020100300506032b656e04220420', 'hex'),
};

function okpPrivate(crv: keyof typeof OKP_PKCS8, raw: Buffer): KeyObject {
  return createPrivateKey({
    key: Buffer.concat([OKP_PKCS8[crv], raw]),
    format: 'der',
    type: 'pkcs8',
  });
}

function publicX(key: KeyObject): string {
  const x = createPublicKey(key).export({ format: 'jwk' }).x;
  if (x === undefined) throw new Error('no x');
  return x;
}

describe('RFC 8037 A.1-A.4 (Ed25519)', () => {
  const v = vector('rfc8037-ed25519.json');
  const key = okpPrivate('Ed25519', hex(v, 'privateKeyHex'));

  it('has a private JWK whose d and x match the hex dumps', () => {
    const jwk = obj(v, 'privateJwk');
    expect(Object.keys(jwk)).toEqual(['kty', 'crv', 'd', 'x']);
    expect([str(jwk, 'kty'), str(jwk, 'crv')]).toEqual(['OKP', 'Ed25519']);
    expect(str(jwk, 'd')).toBe(b64u(hex(v, 'privateKeyHex')));
    expect(str(jwk, 'x')).toBe(b64u(hex(v, 'publicKeyHex')));
    expect(publicX(key)).toBe(str(jwk, 'x'));
  });

  it('has the public JWK and its RFC 7638 thumbprint', () => {
    const pub = obj(v, 'publicJwk');
    expect(pub).toEqual({ kty: 'OKP', crv: 'Ed25519', x: str(obj(v, 'privateJwk'), 'x') });
    const input = `{"crv":"Ed25519","kty":"OKP","x":"${str(pub, 'x')}"}`;
    expect(str(v, 'thumbprintInput')).toBe(input);
    expect(sha256(input).toString('hex')).toBe(str(v, 'thumbprintSha256Hex'));
    expect(b64u(sha256(input))).toBe(str(v, 'thumbprint'));
  });

  it('reproduces the A.4 signature byte for byte', () => {
    const jws = obj(v, 'jws');
    expect(b64u(str(jws, 'protectedHeader'))).toBe(str(jws, 'protectedHeaderB64'));
    expect(b64u(str(jws, 'payload'))).toBe(str(jws, 'payloadB64'));
    const input = `${str(jws, 'protectedHeaderB64')}.${str(jws, 'payloadB64')}`;
    expect(str(jws, 'signingInput')).toBe(input);
    const signature = sign(null, Buffer.from(input), key);
    expect(signature.toString('hex')).toBe(str(jws, 'signatureHex'));
    expect(b64u(signature)).toBe(str(jws, 'signatureB64'));
    expect(str(jws, 'compact')).toBe(`${input}.${str(jws, 'signatureB64')}`);
    expect(verify(null, Buffer.from(input), createPublicKey(key), signature)).toBe(true);
  });
});

describe('RFC 8037 A.6 (ECDH-ES with X25519)', () => {
  const v = vector('rfc8037-x25519.json');
  const recipient = okpPrivate('X25519', hex(v, 'recipientPrivateKeyHex'));
  const ephemeral = okpPrivate('X25519', hex(v, 'ephemeralPrivateKeyHex'));

  it('has public keys that match the private keys and the JWKs', () => {
    expect(publicX(recipient)).toBe(b64u(hex(v, 'recipientPublicKeyHex')));
    expect(publicX(ephemeral)).toBe(b64u(hex(v, 'ephemeralPublicKeyHex')));
    expect(obj(v, 'recipientPublicJwk')).toEqual({
      kty: 'OKP',
      crv: 'X25519',
      kid: 'Bob',
      x: b64u(hex(v, 'recipientPublicKeyHex')),
    });
    const epk = { kty: 'OKP', crv: 'X25519', x: b64u(hex(v, 'ephemeralPublicKeyHex')) };
    expect(obj(v, 'ephemeralPublicJwk')).toEqual(epk);
    expect(obj(v, 'exampleProtectedHeader')).toEqual({
      alg: 'ECDH-ES+A128KW',
      epk,
      enc: 'A128GCM',
      kid: 'Bob',
    });
  });

  it('derives the same Z on both sides', () => {
    const z = str(v, 'sharedSecretHex');
    const sender = diffieHellman({ privateKey: ephemeral, publicKey: createPublicKey(recipient) });
    const receiver = diffieHellman({
      privateKey: recipient,
      publicKey: createPublicKey(ephemeral),
    });
    expect(sender.toString('hex')).toBe(z);
    expect(receiver.toString('hex')).toBe(z);
  });
});

describe('RFC 7518 Appendix C (ECDH-ES and Concat KDF)', () => {
  const v = vector('rfc7518-ecdh-es.json');

  /** Recomputes x and y from d (Node 22 JWK import does not check them). */
  function checkPrivateJwk(jwk: Json): ReturnType<typeof createECDH> {
    expect([str(jwk, 'kty'), str(jwk, 'crv')]).toEqual(['EC', 'P-256']);
    const ecdh = createECDH('prime256v1');
    ecdh.setPrivateKey(Buffer.from(str(jwk, 'd'), 'base64url'));
    const point = ecdh.getPublicKey();
    expect(b64u(point.subarray(1, 33))).toBe(str(jwk, 'x'));
    expect(b64u(point.subarray(33))).toBe(str(jwk, 'y'));
    return ecdh;
  }

  const lengthPrefixed = (text: string): Buffer => {
    const prefix = Buffer.alloc(4);
    prefix.writeUInt32BE(Buffer.byteLength(text));
    return Buffer.concat([prefix, Buffer.from(text)]);
  };

  it('has consistent P-256 key pairs, header and Z', () => {
    const alice = checkPrivateJwk(obj(v, 'ephemeralPrivateJwk'));
    const bob = checkPrivateJwk(obj(v, 'recipientPrivateJwk'));
    const header = obj(v, 'protectedHeader');
    const ephemeralJwk = obj(v, 'ephemeralPrivateJwk');
    const epk = Object.fromEntries(['kty', 'crv', 'x', 'y'].map((m) => [m, ephemeralJwk[m]]));
    expect(header).toEqual({
      alg: str(v, 'alg'),
      enc: str(v, 'enc'),
      apu: b64u(str(v, 'apu')),
      apv: b64u(str(v, 'apv')),
      epk,
    });
    const z = octets(v, 'z');
    expect(alice.computeSecret(bob.getPublicKey()).equals(z)).toBe(true);
    expect(bob.computeSecret(alice.getPublicKey()).equals(z)).toBe(true);
  });

  it('derives the stated key through one Concat KDF round', () => {
    expect(member(v, 'keyDataLenBits')).toBe(128);
    expect(str(v, 'algorithmId')).toBe(str(v, 'enc'));
    const suppPubInfo = Buffer.from([0, 0, 0, 128]);
    const otherInfo = Buffer.concat([
      lengthPrefixed(str(v, 'algorithmId')),
      lengthPrefixed(str(v, 'apu')),
      lengthPrefixed(str(v, 'apv')),
      suppPubInfo,
    ]);
    expect(octets(v, 'otherInfo').equals(otherInfo)).toBe(true);
    const round1 = Buffer.concat([Buffer.from([0, 0, 0, 1]), octets(v, 'z'), otherInfo]);
    expect(octets(v, 'round1HashInput').equals(round1)).toBe(true);
    const derived = sha256(round1).subarray(0, 16);
    expect(octets(v, 'derivedKey').equals(derived)).toBe(true);
    expect(b64u(derived)).toBe(str(v, 'derivedKeyB64'));
  });
});

describe('RFC 9449 EC P-256 JWK thumbprint (RFC 7638 members crv, kty, x, y)', () => {
  const v = vector('rfc9449-ec-p256-thumbprint.json');

  it('matches the stated jkt', () => {
    const jwk = obj(v, 'publicJwk');
    expect(str(jwk, 'kty')).toBe('EC');
    const input = `{"crv":"${str(jwk, 'crv')}","kty":"EC","x":"${str(jwk, 'x')}","y":"${str(jwk, 'y')}"}`;
    expect(b64u(sha256(input))).toBe(str(v, 'thumbprint'));
    expect(createPublicKey({ key: jwk, format: 'jwk' }).asymmetricKeyType).toBe('ec');
  });
});
