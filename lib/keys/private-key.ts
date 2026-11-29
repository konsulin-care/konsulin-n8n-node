/**
 * Private-key parsing for the credential's signing key (Ed25519 or P-256)
 * and encryption key (X25519). The caller states the curve it expects; a
 * key of any other type is refused. Whatever the input format, the key is
 * rebuilt from its raw private value and every public part supplied with
 * it must match the public key derived from that value.
 */
import { createPublicKey } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

import { decodeBase64, encodeBase64Url } from '../encoding/base64';
import { attempt } from '../errors';
import { KeyError } from './errors';
import { exportPublicJwk, jwkThumbprint } from './jwk';
import type { KeyCurve, PublicJwk } from './jwk';
import { privateKeyFromScalar, SCALAR_BYTES } from './scalar';

/** A parsed private key with its derived public key. */
export interface ParsedPrivateKey {
  readonly curve: KeyCurve;
  readonly privateKey: KeyObject;
  readonly publicKey: KeyObject;
  /** Public JWK in RFC 7638 member order. */
  readonly publicJwk: PublicJwk;
}

/**
 * Rebuilds the key from its raw private value and, when the input carried a
 * public key too, requires it to equal the derived one.
 */
function fromScalar(curve: KeyCurve, scalar: Uint8Array, claimed?: PublicJwk): ParsedPrivateKey {
  const privateKey = privateKeyFromScalar(curve, scalar);
  const publicKey = createPublicKey(privateKey);
  const publicJwk = exportPublicJwk(publicKey);
  if (claimed !== undefined && jwkThumbprint(claimed) !== jwkThumbprint(publicJwk)) {
    throw new KeyError('keys.mismatch');
  }
  return { curve, privateKey, publicKey, publicJwk };
}

/**
 * SDK raw format: standard padded base64 of the Ed25519 seed (32 bytes) or
 * seed || public key (64 bytes, public half verified), or of the X25519
 * private key (32 bytes). P-256 has no raw format.
 */
function parseRaw(text: string, curve: KeyCurve): ParsedPrivateKey {
  if (curve === 'P-256') throw new KeyError('keys.format');
  const raw = attempt(() => decodeBase64(text));
  if (raw === undefined) throw new KeyError('keys.format');
  try {
    if (curve === 'Ed25519' && raw.length === 2 * SCALAR_BYTES) {
      const x = encodeBase64Url(raw.subarray(SCALAR_BYTES));
      return fromScalar(curve, raw.subarray(0, SCALAR_BYTES), { crv: curve, kty: 'OKP', x });
    }
    return fromScalar(curve, raw);
  } finally {
    raw.fill(0);
  }
}

/**
 * Parses a private key of the expected curve. Surrounding whitespace is
 * ignored.
 *
 * @param input - the key text as entered in the credential
 * @param curve - the curve the caller requires
 * @throws KeyError `keys.format`, `keys.algorithm`, `keys.length`,
 *   `keys.mismatch` or `keys.invalid`; never with key material
 */
export function parsePrivateKey(input: string, curve: KeyCurve): ParsedPrivateKey {
  const text = input.trim();
  if (text === '') throw new KeyError('keys.format');
  return parseRaw(text, curve);
}
