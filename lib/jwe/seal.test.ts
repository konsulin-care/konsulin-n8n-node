import { createPublicKey, generateKeyPairSync } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { errorCode } from '../../test/helpers/errors';
import { referenceOpen, SEGMENT, x25519Pair, x25519X } from '../../test/helpers/jwe';
import { readVectorJson, vectorString } from '../../test/helpers/vectors';
import { privateKeyFromScalar } from '../keys/scalar';
import { JweError } from './errors';
import { MAX_JWE_CIPHERTEXT_BYTES, openJwe } from './open';
import { sealJwe, sealJweWith } from './seal';

const recipient = x25519Pair();
const plaintext = Buffer.from('{"v":1,"data":"AQID"}');
const fixedIv = (): Buffer => Buffer.from('000102030405060708090a0b', 'hex');
const sealCode = (fn: () => unknown): string => errorCode(fn, JweError);

describe('sealJwe', () => {
  it('seals a JWE that an independent implementation opens', () => {
    const compact = sealJwe(plaintext, recipient.publicKey, 'enc-kid');
    const opened = referenceOpen(compact, recipient.privateKey);
    expect(opened.plaintext.equals(plaintext)).toBe(true);
    expect(opened.encryptedKey).toBe('');
    expect(opened.ivBytes).toBe(12);
    expect(opened.tagBytes).toBe(16);
    const ciphertext = compact.split('.')[SEGMENT.ciphertext] ?? '';
    expect(Buffer.from(ciphertext, 'base64url')).toHaveLength(plaintext.length);
  });

  it('round-trips through openJwe', () => {
    const opened = openJwe(
      sealJwe(plaintext, recipient.publicKey, 'enc-kid'),
      recipient.privateKey,
    );
    expect(opened.plaintext.equals(plaintext)).toBe(true);
    expect(opened.header.kid).toBe('enc-kid');
  });

  it('writes the header members alg, enc, kid, epk {kty, crv, x} in that order', () => {
    const compact = sealJwe(plaintext, recipient.publicKey, 'enc-kid');
    const { headerJson } = referenceOpen(compact, recipient.privateKey);
    const { epk } = JSON.parse(headerJson) as { epk: { x: string } };
    expect(headerJson).toBe(
      `{"alg":"ECDH-ES","enc":"A256GCM","kid":"enc-kid","epk":{"kty":"OKP","crv":"X25519","x":"${epk.x}"}}`,
    );
    expect(Buffer.from(epk.x, 'base64url')).toHaveLength(32);
  });

  it('uses a fresh ephemeral key and IV for every seal', () => {
    const compacts = Array.from({ length: 16 }, () => sealJwe(plaintext, recipient.publicKey, 'k'));
    const epks = compacts.map((compact) => compact.split('.')[SEGMENT.header]);
    const ivs = compacts.map((compact) => compact.split('.')[SEGMENT.iv]);
    expect(new Set(epks).size).toBe(16);
    expect(new Set(ivs).size).toBe(16);
  });

  it('carries any non-empty kid verbatim', () => {
    for (const kid of ['a', 'kid "quoted" \\ </x>', 'kid-é-\u{1f511}']) {
      const compact = sealJwe(plaintext, recipient.publicKey, kid);
      expect(openJwe(compact, recipient.privateKey).header.kid).toBe(kid);
    }
  });

  it('seals an empty plaintext and one of exactly the size limit', () => {
    expect(
      openJwe(sealJwe(Buffer.alloc(0), recipient.publicKey, 'k'), recipient.privateKey).plaintext,
    ).toHaveLength(0);
    const largest = Buffer.alloc(MAX_JWE_CIPHERTEXT_BYTES, 1);
    const opened = openJwe(sealJwe(largest, recipient.publicKey, 'k'), recipient.privateKey);
    expect(opened.plaintext.equals(largest)).toBe(true);
  });

  it('refuses a plaintext over the size limit, an empty kid or a key that is not an X25519 public key', () => {
    const tooLarge = Buffer.alloc(MAX_JWE_CIPHERTEXT_BYTES + 1);
    expect(sealCode(() => sealJwe(tooLarge, recipient.publicKey, 'k'))).toBe('jwe.size');
    expect(sealCode(() => sealJwe(plaintext, recipient.publicKey, ''))).toBe('jwe.kid');
    const ed = generateKeyPairSync('ed25519');
    for (const key of [recipient.privateKey, ed.publicKey, ed.privateKey]) {
      expect(sealCode(() => sealJwe(plaintext, key, 'k'))).toBe('jwe.key');
    }
  });

  it('refuses a recipient key of small order', () => {
    const spki = Buffer.concat([Buffer.from('302a300506032b656e032100', 'hex'), Buffer.alloc(32)]);
    const lowOrder = createPublicKey({ key: spki, format: 'der', type: 'spki' });
    expect(sealCode(() => sealJwe(plaintext, lowOrder, 'k'))).toBe('jwe.agreement');
  });
});

describe('sealJweWith (deterministic seam for conformance tests)', () => {
  const v = readVectorJson('sdk-v0.1.1/bound-v1-decrypt.json');
  const vectorRecipient = createPublicKey(
    privateKeyFromScalar('X25519', Buffer.from(vectorString(v, 'recipientPrivate'), 'hex')),
  );
  // The SDK pinned the RFC 7748 section 6.1 Alice key (the RFC 8037 A.6 ephemeral).
  const rfc = readVectorJson('rfc/rfc8037-x25519.json');
  const ephemeral = privateKeyFromScalar(
    'X25519',
    Buffer.from(vectorString(rfc, 'ephemeralPrivateKeyHex'), 'hex'),
  );

  it('reproduces the SDK bound-v1 vector byte for byte from its pinned inputs', () => {
    const compact = sealJweWith(
      Buffer.from(vectorString(v, 'plaintext'), 'base64'),
      vectorRecipient,
      'vector-kid',
      { ephemeralPrivateKey: ephemeral, iv: fixedIv() },
    );
    expect(compact).toBe(vectorString(v, 'compact'));
    expect(x25519X(ephemeral)).toBe(vectorString(rfc, 'ephemeralPublicJwk', 'x'));
  });

  it('leaves the IV it was given unchanged', () => {
    const iv = fixedIv();
    sealJweWith(plaintext, recipient.publicKey, 'k', { ephemeralPrivateKey: ephemeral, iv });
    expect(iv.equals(fixedIv())).toBe(true);
  });

  it('refuses an ephemeral key that is not an X25519 private key, or an IV that is not 12 bytes', () => {
    const ed = generateKeyPairSync('ed25519').privateKey;
    for (const key of [ed, createPublicKey(ephemeral)]) {
      expect(
        sealCode(() =>
          sealJweWith(plaintext, recipient.publicKey, 'k', {
            ephemeralPrivateKey: key,
            iv: fixedIv(),
          }),
        ),
      ).toBe('jwe.key');
    }
    for (const length of [0, 11, 13]) {
      expect(
        sealCode(() =>
          sealJweWith(plaintext, recipient.publicKey, 'k', {
            ephemeralPrivateKey: ephemeral,
            iv: Buffer.alloc(length),
          }),
        ),
      ).toBe('jwe.iv');
    }
  });
});
