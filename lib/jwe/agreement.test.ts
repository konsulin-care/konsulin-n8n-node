import { createPublicKey, generateKeyPairSync } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { errorCode } from '../../test/helpers/errors';
import { referenceContentKey, x25519Pair } from '../../test/helpers/jwe';
import { readVectorJson, vectorString } from '../../test/helpers/vectors';
import { privateKeyFromScalar } from '../keys/scalar';
import { deriveContentKey, isAllZero, isX25519Key } from './agreement';
import { JweError } from './errors';

/** X25519 public keys of small order: every shared secret with them is zero. */
const LOW_ORDER_POINTS = [
  '0000000000000000000000000000000000000000000000000000000000000000',
  '0100000000000000000000000000000000000000000000000000000000000000',
  'e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800',
  '5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
];

function x25519Public(hex: string): ReturnType<typeof createPublicKey> {
  const spki = Buffer.concat([
    Buffer.from('302a300506032b656e032100', 'hex'),
    Buffer.from(hex, 'hex'),
  ]);
  return createPublicKey({ key: spki, format: 'der', type: 'spki' });
}

describe('isX25519Key', () => {
  it('tells X25519 public and private keys apart from every other key', () => {
    const x = x25519Pair();
    const ed = generateKeyPairSync('ed25519');
    const ec = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    expect(isX25519Key(x.privateKey, 'private')).toBe(true);
    expect(isX25519Key(x.publicKey, 'public')).toBe(true);
    expect(isX25519Key(x.publicKey, 'private')).toBe(false);
    expect(isX25519Key(x.privateKey, 'public')).toBe(false);
    for (const key of [ed.privateKey, ed.publicKey, ec.privateKey, ec.publicKey]) {
      expect(isX25519Key(key, 'private')).toBe(false);
      expect(isX25519Key(key, 'public')).toBe(false);
    }
  });
});

describe('isAllZero', () => {
  it('is true only when every byte is zero', () => {
    expect(isAllZero(Buffer.alloc(32))).toBe(true);
    expect(isAllZero(Buffer.alloc(0))).toBe(true);
    for (const at of [0, 15, 31]) {
      const bytes = Buffer.alloc(32);
      bytes[at] = 0x80;
      expect(isAllZero(bytes), String(at)).toBe(false);
    }
  });
});

describe('deriveContentKey', () => {
  it('derives the A256GCM key from the RFC 8037 A.6 shared secret, from either side', () => {
    const v = readVectorJson('rfc/rfc8037-x25519.json');
    const recipient = privateKeyFromScalar(
      'X25519',
      Buffer.from(vectorString(v, 'recipientPrivateKeyHex'), 'hex'),
    );
    const ephemeral = privateKeyFromScalar(
      'X25519',
      Buffer.from(vectorString(v, 'ephemeralPrivateKeyHex'), 'hex'),
    );
    const expected = referenceContentKey(Buffer.from(vectorString(v, 'sharedSecretHex'), 'hex'));
    const sender = deriveContentKey(ephemeral, createPublicKey(recipient));
    const receiver = deriveContentKey(recipient, createPublicKey(ephemeral));
    expect(sender.equals(expected)).toBe(true);
    expect(receiver.equals(expected)).toBe(true);
    expect(sender).toHaveLength(32);
  });

  it.each(LOW_ORDER_POINTS)('refuses the low-order point %s', (hex) => {
    const { privateKey } = x25519Pair();
    expect(errorCode(() => deriveContentKey(privateKey, x25519Public(hex)), JweError)).toBe(
      'jwe.agreement',
    );
  });

  it('refuses keys that cannot agree', () => {
    const x = x25519Pair();
    const ed = generateKeyPairSync('ed25519');
    expect(errorCode(() => deriveContentKey(ed.privateKey, x.publicKey), JweError)).toBe(
      'jwe.agreement',
    );
    expect(errorCode(() => deriveContentKey(x.privateKey, ed.publicKey), JweError)).toBe(
      'jwe.agreement',
    );
  });
});
