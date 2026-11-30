/**
 * Strict JWKS parsing (RFC 7517 section 5) for the gateway's signing keys
 * and a party's encryption key.
 *
 * Policy: the document is at most 1 MiB and must be an object with a
 * `keys` array of objects, each with a string `kty`. Keys whose kty is not
 * OKP or EC, or whose crv is not Ed25519, X25519 or P-256, are ignored:
 * they can never be selected. A supported key with any invalid member
 * rejects the whole set: x (and y) must be base64url of 32 bytes (a P-256
 * point must lie on the curve), kid, use and alg must be strings when
 * present, alg must fit the curve (EdDSA, ECDH-ES, ES256), and an X25519
 * key must carry use `enc`.
 */
import type { KeyObject } from 'node:crypto';

import { decodeBase64Url } from '../encoding/base64';
import { isJsonObject, ownMember, parseJsonObject } from '../encoding/json';
import type { JsonObject } from '../encoding/json';
import { attempt } from '../errors';
import { KeyError } from './errors';
import { publicKeyFromJwk } from './jwk';
import type { KeyCurve, PublicJwk } from './jwk';
import { SCALAR_BYTES } from './scalar';

/** Largest JWKS document accepted, in bytes. */
export const MAX_JWKS_BYTES = 1_048_576;

/** A validated key of a supported curve, with the metadata it carried. */
export interface JwksKey {
  /** The RFC 7638 members only, in canonical order. */
  readonly jwk: PublicJwk;
  readonly publicKey: KeyObject;
  readonly kid?: string;
  readonly use?: string;
  readonly alg?: string;
}

/** A parsed JWKS: the supported keys, in document order. */
export interface Jwks {
  readonly keys: readonly JwksKey[];
}

const SUPPORTED_CURVES: Readonly<Record<'OKP' | 'EC', readonly KeyCurve[]>> = {
  OKP: ['Ed25519', 'X25519'],
  EC: ['P-256'],
};

const ALG_FOR_CURVE: Readonly<Record<KeyCurve, string>> = {
  Ed25519: 'EdDSA',
  X25519: 'ECDH-ES',
  'P-256': 'ES256',
};

function fail(): never {
  throw new KeyError('keys.jwks_invalid');
}

function optionalString(entry: JsonObject, name: string): string | undefined {
  const value = ownMember(entry, name);
  if (value !== undefined && typeof value !== 'string') fail();
  return value;
}

/** A base64url member holding exactly 32 bytes, returned as given. */
function coordinate(entry: JsonObject, name: string): string {
  const value = ownMember(entry, name);
  if (typeof value !== 'string') fail();
  const bytes = attempt(() => decodeBase64Url(value));
  if (bytes?.length !== SCALAR_BYTES) fail();
  return value;
}

/** The validated key, or undefined for a key of an unsupported kty or curve. */
function parseEntry(entry: unknown): JwksKey | undefined {
  if (!isJsonObject(entry)) fail();
  const kty = ownMember(entry, 'kty');
  if (typeof kty !== 'string') fail();
  if (kty !== 'OKP' && kty !== 'EC') return undefined;
  const crv = ownMember(entry, 'crv');
  if (typeof crv !== 'string') fail();
  const curve = SUPPORTED_CURVES[kty].find((supported) => supported === crv);
  if (curve === undefined) return undefined;
  const kid = optionalString(entry, 'kid');
  const use = optionalString(entry, 'use');
  const alg = optionalString(entry, 'alg');
  if (alg !== undefined && alg !== ALG_FOR_CURVE[curve]) fail();
  if (curve === 'X25519' && use !== 'enc') fail();
  const x = coordinate(entry, 'x');
  const jwk: PublicJwk =
    curve === 'P-256'
      ? { crv: curve, kty: 'EC', x, y: coordinate(entry, 'y') }
      : { crv: curve, kty: 'OKP', x };
  const publicKey = attempt(() => publicKeyFromJwk(jwk));
  if (publicKey === undefined) fail();
  return {
    jwk,
    publicKey,
    ...(kid === undefined ? {} : { kid }),
    ...(use === undefined ? {} : { use }),
    ...(alg === undefined ? {} : { alg }),
  };
}

/**
 * Parses a JWKS document (UTF-8 bytes or string) under the policy above.
 *
 * @throws KeyError `keys.jwks_size` over 1 MiB, else `keys.jwks_invalid`
 */
export function parseJwks(input: Uint8Array | string): Jwks {
  const size = typeof input === 'string' ? Buffer.byteLength(input, 'utf8') : input.byteLength;
  if (size > MAX_JWKS_BYTES) throw new KeyError('keys.jwks_size');
  const document = attempt(() => parseJsonObject(input));
  if (document === undefined) fail();
  const entries = ownMember(document, 'keys');
  if (!Array.isArray(entries)) fail();
  const keys: JwksKey[] = [];
  for (const entry of entries as readonly unknown[]) {
    const key = parseEntry(entry);
    if (key !== undefined) keys.push(key);
  }
  return { keys };
}
