/**
 * Private-key parsing for the credential's signing key (Ed25519 or P-256)
 * and encryption key (X25519). The caller states the curve it expects; a
 * key of any other type is refused. Whatever the input format, the key is
 * rebuilt from its raw private value and every public part supplied with
 * it must match the public key derived from that value.
 */
import { createPrivateKey, createPublicKey } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

import { decodeBase64, encodeBase64Url } from '../encoding/base64';
import { attempt } from '../errors';
import { KeyError } from './errors';
import { exportPublicJwk, jwkThumbprint, keyCurve } from './jwk';
import type { KeyCurve, PublicJwk } from './jwk';
import { decodePkcs8Pem, PEM_MARKER } from './pem';
import { readPrivateJwk } from './private-jwk';
import { privateKeyFromScalar, SCALAR_BYTES } from './scalar';

/** A parsed private key with its derived public key. */
export interface ParsedPrivateKey {
  readonly curve: KeyCurve;
  readonly privateKey: KeyObject;
  readonly publicKey: KeyObject;
  /** Public JWK in RFC 7638 member order. */
  readonly publicJwk: PublicJwk;
}

/** Rebuilds the key from its raw private value; all public parts are derived. */
function fromScalar(curve: KeyCurve, scalar: Uint8Array): ParsedPrivateKey {
  const privateKey = privateKeyFromScalar(curve, scalar);
  const publicKey = createPublicKey(privateKey);
  return { curve, privateKey, publicKey, publicJwk: exportPublicJwk(publicKey) };
}

/** Requires a public key supplied with the private value to equal the derived one. */
function assertSamePublicKey(parsed: ParsedPrivateKey, claimed: PublicJwk): void {
  if (jwkThumbprint(claimed) !== jwkThumbprint(parsed.publicJwk)) {
    throw new KeyError('keys.mismatch');
  }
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
      const parsed = fromScalar(curve, raw.subarray(0, SCALAR_BYTES));
      const x = encodeBase64Url(raw.subarray(SCALAR_BYTES));
      assertSamePublicKey(parsed, { crv: curve, kty: 'OKP', x });
      return parsed;
    }
    return fromScalar(curve, raw);
  } finally {
    raw.fill(0);
  }
}

/** Offset of the 32-byte private scalar in Node's SEC1 DER export (`30 LL 02 01 01 04 20`). */
const SEC1_SCALAR_OFFSET = 7;

/**
 * The raw private value of a loaded key, read from Node's own DER export:
 * an OKP PKCS#8 export ends with the 32-byte seed, and a P-256 SEC1 export
 * holds the scalar padded to 32 bytes at a fixed offset. JWK export is
 * avoided: for an invalid EC scalar it fails and, on Node 24, leaves an
 * OpenSSL error queued that breaks the next unrelated key operation. Were a
 * layout ever different, the derived public key would not match and the
 * caller fails closed.
 */
function privateScalar(key: KeyObject, curve: KeyCurve): Buffer {
  if (curve === 'P-256') {
    const sec1 = key.export({ format: 'der', type: 'sec1' });
    return sec1.subarray(SEC1_SCALAR_OFFSET, SEC1_SCALAR_OFFSET + SCALAR_BYTES);
  }
  return key.export({ format: 'der', type: 'pkcs8' }).subarray(-SCALAR_BYTES);
}

/**
 * Unencrypted PKCS#8 PEM. Node loads the key only to check its type and
 * read its private value; the result is rebuilt from that value (which
 * rejects an invalid EC scalar first), and the public key Node loaded
 * (for EC possibly an embedded point it never checked against the scalar)
 * must equal the derived one.
 */
function parsePem(text: string, curve: KeyCurve): ParsedPrivateKey {
  const der = decodePkcs8Pem(text);
  const loaded = attempt(() => createPrivateKey({ key: der, format: 'der', type: 'pkcs8' }));
  der.fill(0);
  if (loaded === undefined) throw new KeyError('keys.format');
  if (keyCurve(loaded) !== curve) throw new KeyError('keys.algorithm');
  const scalar = privateScalar(loaded, curve);
  try {
    const parsed = fromScalar(curve, scalar);
    assertSamePublicKey(parsed, exportPublicJwk(loaded));
    return parsed;
  } finally {
    scalar.fill(0);
  }
}

/** Private JWK: rebuilt from `d`; the claimed x (and y) must match. */
function parseJwk(text: string, curve: KeyCurve): ParsedPrivateKey {
  const { scalar, claimed } = readPrivateJwk(text, curve);
  try {
    const parsed = fromScalar(curve, scalar);
    assertSamePublicKey(parsed, claimed);
    return parsed;
  } finally {
    scalar.fill(0);
  }
}

/**
 * Parses a private key of the expected curve. Surrounding whitespace is
 * ignored. Formats: unencrypted PKCS#8 PEM, a private JWK (JSON object),
 * or the SDK raw base64 form.
 *
 * @param input - the key text as entered in the credential
 * @param curve - the curve the caller requires
 * @throws KeyError `keys.format`, `keys.algorithm`, `keys.length`,
 *   `keys.mismatch` or `keys.invalid`; never with key material
 */
export function parsePrivateKey(input: string, curve: KeyCurve): ParsedPrivateKey {
  const text = input.trim();
  if (text === '') throw new KeyError('keys.format');
  if (text.startsWith(PEM_MARKER)) return parsePem(text, curve);
  if (text.startsWith('{')) return parseJwk(text, curve);
  return parseRaw(text, curve);
}
