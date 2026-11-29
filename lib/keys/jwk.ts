/**
 * Public JWKs and RFC 7638 thumbprints for the three supported curves.
 * JWK objects are always built here in canonical member order: Node's own
 * JWK export orders members differently across versions.
 */
import { createHash, createPublicKey, ECDH } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

import { decodeBase64Url, encodeBase64Url } from '../encoding/base64';
import { KeyError } from './errors';

/** The only curves this package handles. */
export type KeyCurve = 'Ed25519' | 'X25519' | 'P-256';

/** Public OKP key (RFC 8037): Ed25519 for signatures, X25519 for ECDH-ES. */
export interface OkpPublicJwk {
  readonly crv: 'Ed25519' | 'X25519';
  readonly kty: 'OKP';
  readonly x: string;
}

/** Public EC P-256 key (RFC 7518 section 6.2). */
export interface EcPublicJwk {
  readonly crv: 'P-256';
  readonly kty: 'EC';
  readonly x: string;
  readonly y: string;
}

/** A public JWK of a supported curve, holding only the RFC 7638 members. */
export type PublicJwk = OkpPublicJwk | EcPublicJwk;

/** Length of an Ed25519/X25519 public key and of one P-256 coordinate. */
const COORDINATE_BYTES = 32;

/** DER prefix length of a named-curve P-256 SPKI, compressed or not. */
const P256_SPKI_PREFIX_BYTES = 26;

/** The supported curve of an asymmetric key, or undefined. */
export function keyCurve(key: KeyObject): KeyCurve | undefined {
  switch (key.asymmetricKeyType) {
    case 'ed25519':
      return 'Ed25519';
    case 'x25519':
      return 'X25519';
    case 'ec':
      return key.asymmetricKeyDetails?.namedCurve === 'prime256v1' ? 'P-256' : undefined;
    default:
      return undefined;
  }
}

/**
 * Exports the public JWK of a public or private key, members in RFC 7638
 * order (OKP: crv, kty, x; EC: crv, kty, x, y).
 *
 * @throws KeyError `keys.algorithm` for any other key type or curve
 */
export function exportPublicJwk(key: KeyObject): PublicJwk {
  const curve = keyCurve(key);
  if (curve === undefined) throw new KeyError('keys.algorithm');
  const publicKey = key.type === 'private' ? createPublicKey(key) : key;
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  if (curve !== 'P-256') {
    return { crv: curve, kty: 'OKP', x: encodeBase64Url(spki.subarray(-COORDINATE_BYTES)) };
  }
  // A key imported from a compressed point exports a compressed SPKI.
  const point = ECDH.convertKey(
    spki.subarray(P256_SPKI_PREFIX_BYTES),
    'prime256v1',
    undefined,
    undefined,
    'uncompressed',
  ) as Buffer;
  return {
    crv: 'P-256',
    kty: 'EC',
    x: encodeBase64Url(point.subarray(1, 1 + COORDINATE_BYTES)),
    y: encodeBase64Url(point.subarray(1 + COORDINATE_BYTES)),
  };
}

/** SPKI DER prefixes that wrap a raw public key (RFC 8410, RFC 5480). */
const SPKI_PREFIX: Readonly<Record<KeyCurve, Buffer>> = {
  Ed25519: Buffer.from('302a300506032b6570032100', 'hex'),
  X25519: Buffer.from('302a300506032b656e032100', 'hex'),
  // Ends with the uncompressed-point marker 0x04.
  'P-256': Buffer.from('3059301306072a8648ce3d020106082a8648ce3d03010703420004', 'hex'),
};

/**
 * Imports a public JWK through its SPKI encoding (Node's JWK import
 * differs across versions). OpenSSL checks that a P-256 point lies on the
 * curve; Ed25519 and X25519 accept any 32 bytes.
 *
 * @throws EncodingError for a coordinate that is not strict base64url;
 *   Node's error for a point it rejects
 */
export function publicKeyFromJwk(jwk: PublicJwk): KeyObject {
  const parts = jwk.kty === 'EC' ? [jwk.x, jwk.y] : [jwk.x];
  const spki = Buffer.concat([SPKI_PREFIX[jwk.crv], ...parts.map((part) => decodeBase64Url(part))]);
  return createPublicKey({ key: spki, format: 'der', type: 'spki' });
}

/**
 * RFC 7638 SHA-256 thumbprint, base64url: the required members only (OKP:
 * crv, kty, x; EC: crv, kty, x, y) in lexicographic order, no whitespace.
 * Any other member of `jwk` is ignored.
 */
export function jwkThumbprint(jwk: PublicJwk): string {
  const q = (value: string): string => JSON.stringify(value);
  const canonical =
    jwk.kty === 'EC'
      ? `{"crv":${q(jwk.crv)},"kty":"EC","x":${q(jwk.x)},"y":${q(jwk.y)}}`
      : `{"crv":${q(jwk.crv)},"kty":"OKP","x":${q(jwk.x)}}`;
  return encodeBase64Url(createHash('sha256').update(canonical, 'utf8').digest());
}
