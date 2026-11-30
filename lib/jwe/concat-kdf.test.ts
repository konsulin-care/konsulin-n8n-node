import { createHash } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { errorCode } from '../../test/helpers/errors';
import { readVectorJson, vectorString, vectorValue } from '../../test/helpers/vectors';
import { concatKdf, MAX_KDF_KEY_BITS } from './concat-kdf';
import { JweError } from './errors';

/** A 4-byte big-endian length (or counter) followed by the bytes. */
function prefixed(bytes: Uint8Array): Buffer {
  const length = Buffer.alloc(4);
  length.writeUInt32BE(bytes.length);
  return Buffer.concat([length, bytes]);
}

/**
 * Independent Concat KDF (RFC 7518 section 4.6.2, SHA-256): written out
 * round by round here so the module is checked against a second reading.
 */
function referenceKdf(
  z: Uint8Array,
  algorithmId: string,
  apu: Uint8Array,
  apv: Uint8Array,
  keyBits: number,
): Buffer {
  const suppPubInfo = Buffer.alloc(4);
  suppPubInfo.writeUInt32BE(keyBits);
  const otherInfo = Buffer.concat([
    prefixed(Buffer.from(algorithmId, 'ascii')),
    prefixed(apu),
    prefixed(apv),
    suppPubInfo,
  ]);
  const rounds: Buffer[] = [];
  for (let counter = 1; rounds.length * 32 < keyBits / 8; counter += 1) {
    const block = Buffer.alloc(4);
    block.writeUInt32BE(counter);
    rounds.push(createHash('sha256').update(block).update(z).update(otherInfo).digest());
  }
  return Buffer.concat(rounds).subarray(0, keyBits / 8);
}

function octets(value: unknown): Buffer {
  if (!Array.isArray(value)) throw new Error('not an octet array');
  return Buffer.from(value as number[]);
}

const EMPTY = new Uint8Array(0);

describe('concatKdf', () => {
  it('derives the RFC 7518 Appendix C key (A128GCM, apu Alice, apv Bob)', () => {
    const v = readVectorJson('rfc/rfc7518-ecdh-es.json');
    const key = concatKdf(
      octets(vectorValue(v, 'z')),
      vectorString(v, 'algorithmId'),
      Buffer.from(vectorString(v, 'apu')),
      Buffer.from(vectorString(v, 'apv')),
      128,
    );
    expect(key.equals(octets(vectorValue(v, 'derivedKey')))).toBe(true);
    expect(key.toString('base64url')).toBe(vectorString(v, 'derivedKeyB64'));
  });

  it('derives the RFC 8037 A.6 key for its stated ECDH-ES+A128KW and 128 bits', () => {
    // A.6 states Z but no derived key: the key is recomputed independently.
    const v = readVectorJson('rfc/rfc8037-x25519.json');
    const z = Buffer.from(vectorString(v, 'sharedSecretHex'), 'hex');
    const alg = String(vectorValue(v, 'exampleProtectedHeader', 'alg'));
    expect(alg).toBe('ECDH-ES+A128KW');
    const key = concatKdf(z, alg, EMPTY, EMPTY, 128);
    expect(key).toHaveLength(16);
    expect(key.equals(referenceKdf(z, alg, EMPTY, EMPTY, 128))).toBe(true);
  });

  it('derives the envelope content key: A256GCM, empty apu and apv, 256 bits', () => {
    const z = Buffer.alloc(32, 0x5a);
    const key = concatKdf(z, 'A256GCM', EMPTY, EMPTY, 256);
    expect(key).toHaveLength(32);
    expect(key.equals(referenceKdf(z, 'A256GCM', EMPTY, EMPTY, 256))).toBe(true);
  });

  it('runs further counter rounds and truncates for longer keys', () => {
    const z = Buffer.alloc(32, 7);
    const apu = Buffer.from('caller');
    const apv = Buffer.from('provider');
    for (const bits of [8, 248, 264, 384, 512, 1024]) {
      const key = concatKdf(z, 'A256GCM', apu, apv, bits);
      expect(key, String(bits)).toHaveLength(bits / 8);
      expect(key.equals(referenceKdf(z, 'A256GCM', apu, apv, bits)), String(bits)).toBe(true);
    }
    // The first 32 bytes of a longer key are not the 256-bit key: keydatalen is bound.
    const long = concatKdf(z, 'A256GCM', apu, apv, 512);
    expect(long.subarray(0, 32).equals(concatKdf(z, 'A256GCM', apu, apv, 256))).toBe(false);
  });

  it('binds every input', () => {
    const z = Buffer.alloc(32, 1);
    const base = concatKdf(z, 'A256GCM', EMPTY, EMPTY, 256).toString('hex');
    const variants = [
      concatKdf(Buffer.alloc(32, 2), 'A256GCM', EMPTY, EMPTY, 256),
      concatKdf(z, 'A128GCM', EMPTY, EMPTY, 256),
      concatKdf(z, 'A256GCM', Buffer.from('a'), EMPTY, 256),
      concatKdf(z, 'A256GCM', EMPTY, Buffer.from('a'), 256),
    ].map((key) => key.toString('hex'));
    expect(new Set([base, ...variants]).size).toBe(5);
  });

  it('leaves its inputs unchanged', () => {
    const z = Buffer.alloc(32, 9);
    const apu = Buffer.from('u');
    concatKdf(z, 'A256GCM', apu, EMPTY, 256);
    expect(z.equals(Buffer.alloc(32, 9))).toBe(true);
    expect(apu.toString()).toBe('u');
  });

  it('accepts key lengths up to MAX_KDF_KEY_BITS', () => {
    expect(MAX_KDF_KEY_BITS).toBe(8192);
    expect(concatKdf(Buffer.alloc(32), 'A256GCM', EMPTY, EMPTY, MAX_KDF_KEY_BITS)).toHaveLength(
      1024,
    );
  });

  it('refuses a key length that is not a positive whole number of bytes within the limit', () => {
    for (const bits of [0, -8, 12, 8.5, Number.NaN, Infinity, MAX_KDF_KEY_BITS + 8]) {
      const code = errorCode(
        () => concatKdf(Buffer.alloc(32), 'A256GCM', EMPTY, EMPTY, bits),
        JweError,
      );
      expect(code, String(bits)).toBe('jwe.kdf_input');
    }
  });

  it('refuses an algorithm id that is not printable ASCII', () => {
    for (const id of ['', 'A256GCMé', 'A256\nGCM']) {
      expect(errorCode(() => concatKdf(Buffer.alloc(32), id, EMPTY, EMPTY, 256), JweError)).toBe(
        'jwe.kdf_input',
      );
    }
  });
});
