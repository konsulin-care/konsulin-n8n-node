/**
 * Sealing of a compact JWE envelope to a recipient's X25519 encryption key
 * (gateway "JWE Envelope"): ECDH-ES direct key agreement with a fresh
 * ephemeral key, A256GCM with a fresh 12-byte IV, an empty encrypted-key
 * segment and the encoded protected header as AAD.
 */
import { createCipheriv, generateKeyPairSync, randomBytes } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

import { encodeBase64Url } from '../encoding/base64';
import { exportPublicJwk } from '../keys/jwk';
import { deriveContentKey, isX25519Key } from './agreement';
import { JweError } from './errors';
import { JWE_ALG, JWE_ENC } from './header';
import { JWE_IV_BYTES, JWE_TAG_BYTES, MAX_JWE_CIPHERTEXT_BYTES } from './open';

/** The per-message randomness of a seal. */
export interface SealRandomness {
  /** Sender ephemeral X25519 private key; its public key becomes `epk`. */
  readonly ephemeralPrivateKey: KeyObject;
  /** 12-byte GCM initialization vector. */
  readonly iv: Uint8Array;
}

/**
 * Seals with the randomness given. This is the deterministic seam that
 * lets tests reproduce published vectors; shipped code calls
 * {@link sealJwe}, which always draws fresh randomness (a policy test
 * keeps every other shipped module from naming this function). Reusing an
 * ephemeral key or an IV across messages breaks the envelope's security.
 *
 * @throws JweError `jwe.kid`, `jwe.key`, `jwe.iv`, `jwe.size` or
 *   `jwe.agreement`
 */
export function sealJweWith(
  plaintext: Uint8Array,
  recipientPublicKey: KeyObject,
  kid: string,
  randomness: SealRandomness,
): string {
  const { ephemeralPrivateKey, iv } = randomness;
  if (kid === '') throw new JweError('jwe.kid');
  if (!isX25519Key(recipientPublicKey, 'public') || !isX25519Key(ephemeralPrivateKey, 'private')) {
    throw new JweError('jwe.key');
  }
  if (iv.length !== JWE_IV_BYTES) throw new JweError('jwe.iv');
  if (plaintext.length > MAX_JWE_CIPHERTEXT_BYTES) throw new JweError('jwe.size');

  const header = {
    alg: JWE_ALG,
    enc: JWE_ENC,
    kid,
    epk: { kty: 'OKP', crv: 'X25519', x: exportPublicJwk(ephemeralPrivateKey).x },
  };
  const encodedHeader = encodeBase64Url(Buffer.from(JSON.stringify(header), 'utf8'));
  const key = deriveContentKey(ephemeralPrivateKey, recipientPublicKey);
  try {
    const cipher = createCipheriv('aes-256-gcm', key, iv, { authTagLength: JWE_TAG_BYTES });
    cipher.setAAD(Buffer.from(encodedHeader, 'ascii'));
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    return [
      encodedHeader,
      '',
      encodeBase64Url(iv),
      encodeBase64Url(ciphertext),
      encodeBase64Url(cipher.getAuthTag()),
    ].join('.');
  } finally {
    key.fill(0);
  }
}

/**
 * Seals `plaintext` to the recipient's X25519 public key with a fresh
 * ephemeral key and a fresh random IV. The protected header members are
 * alg, enc, kid, epk {kty, crv, x}, in that order (as the SDK writes
 * them). The plaintext may be at most 1 MiB, the most `openJwe` accepts.
 *
 * @param plaintext - bytes to protect
 * @param recipientPublicKey - the recipient's `use:enc` X25519 public key
 * @param kid - the recipient key id, carried verbatim; must be non-empty
 * @throws JweError `jwe.kid`, `jwe.key`, `jwe.size` or `jwe.agreement`;
 *   never with plaintext or keys
 */
export function sealJwe(plaintext: Uint8Array, recipientPublicKey: KeyObject, kid: string): string {
  return sealJweWith(plaintext, recipientPublicKey, kid, {
    ephemeralPrivateKey: generateKeyPairSync('x25519').privateKey,
    iv: randomBytes(JWE_IV_BYTES),
  });
}
