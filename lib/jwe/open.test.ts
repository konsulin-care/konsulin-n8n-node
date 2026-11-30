import { createPublicKey, generateKeyPairSync } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { errorCode } from '../../test/helpers/errors';
import {
  craftJwe,
  encodeJson,
  epkOf,
  flipSegmentBit,
  SEGMENT,
  withSegment,
  x25519Pair,
} from '../../test/helpers/jwe';
import { readVectorJson, vectorString } from '../../test/helpers/vectors';
import { privateKeyFromScalar } from '../keys/scalar';
import { JweError } from './errors';
import { MAX_JWE_CIPHERTEXT_BYTES, openJwe } from './open';

const recipient = x25519Pair();
const codeFor = (compact: string, key = recipient.privateKey): string =>
  errorCode(() => openJwe(compact, key), JweError);
const bytesOfLength = (length: number): string => Buffer.alloc(length, 3).toString('base64url');

describe('openJwe', () => {
  it('opens the SDK bound-v1 vector with its recipient key', () => {
    const v = readVectorJson('sdk-v0.1.1/bound-v1-decrypt.json');
    const key = privateKeyFromScalar(
      'X25519',
      Buffer.from(vectorString(v, 'recipientPrivate'), 'hex'),
    );
    const opened = openJwe(vectorString(v, 'compact'), key);
    expect(opened.header).toEqual({ kid: 'vector-kid' });
    expect(opened.plaintext.equals(Buffer.from(vectorString(v, 'plaintext'), 'base64'))).toBe(true);
    expect(Object.isFrozen(opened)).toBe(true);
    expect(Object.isFrozen(opened.header)).toBe(true);
  });

  it('opens a JWE sealed independently, returning only the kid of the header', () => {
    const plaintext = Buffer.from('{"v":1,"data":"AA=="}');
    const opened = openJwe(
      craftJwe(recipient.publicKey, {
        plaintext,
        header: { kid: 'enc-1', typ: 'JWE', cty: 'json' },
      }),
      recipient.privateKey,
    );
    expect(opened.plaintext.equals(plaintext)).toBe(true);
    expect(opened.header).toEqual({ kid: 'enc-1' });
  });

  it('opens an empty plaintext (empty ciphertext segment)', () => {
    const compact = craftJwe(recipient.publicKey, { plaintext: Buffer.alloc(0) });
    expect(compact.split('.')[SEGMENT.ciphertext]).toBe('');
    expect(openJwe(compact, recipient.privateKey).plaintext).toHaveLength(0);
  });

  it(`opens a ciphertext of exactly ${String(MAX_JWE_CIPHERTEXT_BYTES)} bytes and refuses one more`, () => {
    expect(MAX_JWE_CIPHERTEXT_BYTES).toBe(1024 * 1024);
    const largest = Buffer.alloc(MAX_JWE_CIPHERTEXT_BYTES, 0x61);
    const opened = openJwe(
      craftJwe(recipient.publicKey, { plaintext: largest }),
      recipient.privateKey,
    );
    expect(opened.plaintext.equals(largest)).toBe(true);
    const oversized = craftJwe(recipient.publicKey, {
      plaintext: Buffer.alloc(MAX_JWE_CIPHERTEXT_BYTES + 1, 0x61),
    });
    expect(codeFor(oversized)).toBe('jwe.size');
  });

  it('refuses a recipient key that is not an X25519 private key', () => {
    const compact = craftJwe(recipient.publicKey);
    const ed = generateKeyPairSync('ed25519');
    const ec = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    for (const key of [recipient.publicKey, ed.privateKey, ec.privateKey]) {
      expect(codeFor(compact, key)).toBe('jwe.key');
    }
  });

  it('refuses anything but five segments', () => {
    const compact = craftJwe(recipient.publicKey);
    for (const text of [
      '',
      compact.split('.').slice(0, 4).join('.'),
      `${compact}.`,
      `${compact}.x`,
    ]) {
      expect(codeFor(text)).toBe('jwe.format');
    }
  });

  it('refuses a non-empty encrypted-key segment', () => {
    expect(codeFor(craftJwe(recipient.publicKey, { encryptedKey: bytesOfLength(40) }))).toBe(
      'jwe.encrypted_key',
    );
  });

  it('refuses a header that fails validation', () => {
    expect(codeFor(craftJwe(recipient.publicKey, { header: { alg: 'ECDH-ES+A256KW' } }))).toBe(
      'jwe.alg',
    );
    expect(codeFor(craftJwe(recipient.publicKey, { header: { zip: 'DEF' } }))).toBe(
      'jwe.header_member',
    );
  });

  it('refuses an IV that is not 12 bytes', () => {
    // A JWE really sealed with a 16-byte IV, and segments swapped for others.
    expect(codeFor(craftJwe(recipient.publicKey, { iv: Buffer.alloc(16, 1) }))).toBe('jwe.iv');
    const compact = craftJwe(recipient.publicKey);
    for (const length of [0, 1, 11, 13]) {
      expect(codeFor(withSegment(compact, SEGMENT.iv, bytesOfLength(length))), String(length)).toBe(
        'jwe.iv',
      );
    }
  });

  it('refuses a tag that is not 16 bytes', () => {
    const compact = craftJwe(recipient.publicKey);
    for (const length of [0, 12, 15, 17]) {
      expect(
        codeFor(withSegment(compact, SEGMENT.tag, bytesOfLength(length))),
        String(length),
      ).toBe('jwe.tag');
    }
  });

  it('refuses IV, ciphertext or tag segments that are not canonical base64url', () => {
    const compact = craftJwe(recipient.publicKey);
    const parts = compact.split('.');
    for (const index of [SEGMENT.iv, SEGMENT.ciphertext, SEGMENT.tag]) {
      const original = parts[index] ?? '';
      for (const bad of [`${original}=`, `${original}+`, ` ${original}`]) {
        expect(codeFor(withSegment(compact, index, bad)), `${String(index)} ${bad}`).toBe(
          'jwe.format',
        );
      }
    }
  });

  it.each([
    ['IV', SEGMENT.iv],
    ['ciphertext', SEGMENT.ciphertext],
    ['tag', SEGMENT.tag],
  ])('refuses a JWE whose %s was altered', (_name, index) => {
    const compact = craftJwe(recipient.publicKey);
    expect(codeFor(flipSegmentBit(compact, index))).toBe('jwe.decrypt');
    expect(codeFor(flipSegmentBit(compact, index, 5))).toBe('jwe.decrypt');
  });

  it('refuses a JWE whose protected header was altered but still validates', () => {
    const ephemeral = x25519Pair().privateKey;
    const compact = craftJwe(recipient.publicKey, { ephemeral });
    const altered = [
      { alg: 'ECDH-ES', enc: 'A256GCM', kid: 'other-kid', epk: epkOf(ephemeral) },
      { alg: 'ECDH-ES', enc: 'A256GCM', kid: 'test-kid', epk: epkOf(ephemeral), typ: 'JWE' },
      { enc: 'A256GCM', alg: 'ECDH-ES', kid: 'test-kid', epk: epkOf(ephemeral) },
    ];
    for (const header of altered) {
      expect(codeFor(withSegment(compact, SEGMENT.header, encodeJson(header)))).toBe('jwe.decrypt');
    }
  });

  it('refuses a JWE whose epk was replaced by another valid key', () => {
    const compact = craftJwe(recipient.publicKey);
    const other = {
      alg: 'ECDH-ES',
      enc: 'A256GCM',
      kid: 'test-kid',
      epk: epkOf(x25519Pair().privateKey),
    };
    expect(codeFor(withSegment(compact, SEGMENT.header, encodeJson(other)))).toBe('jwe.decrypt');
  });

  it('refuses a truncated ciphertext', () => {
    const compact = craftJwe(recipient.publicKey);
    const ciphertext = Buffer.from(compact.split('.')[SEGMENT.ciphertext] ?? '', 'base64url');
    const truncated = ciphertext.subarray(0, -1).toString('base64url');
    expect(codeFor(withSegment(compact, SEGMENT.ciphertext, truncated))).toBe('jwe.decrypt');
  });

  it('refuses the wrong recipient key', () => {
    expect(codeFor(craftJwe(recipient.publicKey), x25519Pair().privateKey)).toBe('jwe.decrypt');
  });

  it('refuses an epk of small order before any decryption', () => {
    const compact = craftJwe(recipient.publicKey);
    for (const x of [Buffer.alloc(32), Buffer.from([1, ...Buffer.alloc(31)])]) {
      const header = {
        alg: 'ECDH-ES',
        enc: 'A256GCM',
        kid: 'test-kid',
        epk: { kty: 'OKP', crv: 'X25519', x: x.toString('base64url') },
      };
      expect(codeFor(withSegment(compact, SEGMENT.header, encodeJson(header)))).toBe(
        'jwe.agreement',
      );
    }
  });

  it('checks in a fixed order: key, segments, encrypted key, header, IV, tag, ciphertext', () => {
    const compact = craftJwe(recipient.publicKey, { header: { alg: 'dir' }, iv: Buffer.alloc(1) });
    expect(codeFor(compact, createPublicKey(recipient.privateKey))).toBe('jwe.key');
    expect(codeFor(withSegment(compact, SEGMENT.encryptedKey, 'AAAA'))).toBe('jwe.encrypted_key');
    expect(codeFor(compact)).toBe('jwe.alg');
    const badIvAndTag = withSegment(
      craftJwe(recipient.publicKey, { iv: Buffer.alloc(1) }),
      SEGMENT.tag,
      '',
    );
    expect(codeFor(badIvAndTag)).toBe('jwe.iv');
    const badTag = withSegment(craftJwe(recipient.publicKey), SEGMENT.tag, '');
    expect(codeFor(withSegment(badTag, SEGMENT.ciphertext, '+'))).toBe('jwe.tag');
  });
});
