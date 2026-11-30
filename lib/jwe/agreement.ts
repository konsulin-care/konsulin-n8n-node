/**
 * X25519 key agreement for ECDH-ES and the derivation of the A256GCM
 * content key from it (gateway "JWE Envelope" rule 2).
 */
import { diffieHellman } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

import { attempt } from '../errors';
import { keyCurve } from '../keys/jwk';
import { concatKdf } from './concat-kdf';
import { JweError } from './errors';
import { JWE_ENC } from './header';

/** Content-key length for A256GCM, in bits. */
const CEK_BITS = 256;

/** ECDH-ES on the envelope carries no apu/apv: both party infos are empty. */
const NO_PARTY_INFO = new Uint8Array(0);

/** True when `key` is an X25519 key of the given type. */
export function isX25519Key(key: KeyObject, type: 'public' | 'private'): boolean {
  return key.type === type && keyCurve(key) === 'X25519';
}

/** True when every byte is zero, examining all of them whatever their values. */
export function isAllZero(bytes: Uint8Array): boolean {
  let accumulated = 0;
  for (const byte of bytes) accumulated |= byte;
  return accumulated === 0;
}

/**
 * Agrees on the X25519 shared secret Z and derives the A256GCM content
 * key from it: Concat KDF with AlgorithmID "A256GCM", empty PartyUInfo
 * and PartyVInfo, 256 bits. Z is wiped once the key is derived. An
 * all-zero Z (a peer key of small order) is refused, whether OpenSSL
 * reports it or returns the zero secret.
 *
 * @param privateKey - our X25519 private key (recipient key or sender ephemeral)
 * @param publicKey - the peer X25519 public key (epk or recipient key)
 * @throws JweError `jwe.agreement` when the keys cannot agree or Z is all zero
 */
export function deriveContentKey(privateKey: KeyObject, publicKey: KeyObject): Buffer {
  const z = attempt(() => diffieHellman({ privateKey, publicKey }));
  if (z === undefined || isAllZero(z)) throw new JweError('jwe.agreement');
  try {
    return concatKdf(z, JWE_ENC, NO_PARTY_INFO, NO_PARTY_INFO, CEK_BITS);
  } finally {
    z.fill(0);
  }
}
