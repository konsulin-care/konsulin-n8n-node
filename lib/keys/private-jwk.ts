/**
 * Reads a private JWK (RFC 8037 OKP, RFC 7518 EC) for an expected curve.
 * It only extracts and type-checks members; the caller rebuilds the key
 * from `d` and compares the public parts claimed here with the derived ones.
 */
import { decodeBase64Url } from '../encoding/base64';
import { ownMember, parseJsonObject } from '../encoding/json';
import type { JsonObject } from '../encoding/json';
import { attempt } from '../errors';
import { KeyError } from './errors';
import type { KeyCurve, PublicJwk } from './jwk';
import { SCALAR_BYTES } from './scalar';

/** What a private JWK holds: the raw private value and the public key it claims. */
export interface PrivateJwkParts {
  readonly scalar: Buffer;
  readonly claimed: PublicJwk;
}

/** The kty and, when present, the alg and use a key of each curve must carry. */
const PROFILE: Readonly<Record<KeyCurve, { kty: 'OKP' | 'EC'; alg: string; use: string }>> = {
  Ed25519: { kty: 'OKP', alg: 'EdDSA', use: 'sig' },
  X25519: { kty: 'OKP', alg: 'ECDH-ES', use: 'enc' },
  'P-256': { kty: 'EC', alg: 'ES256', use: 'sig' },
};

function requiredString(jwk: JsonObject, name: string): string {
  const value = ownMember(jwk, name);
  if (typeof value !== 'string') throw new KeyError('keys.format');
  return value;
}

/** A required base64url member holding exactly 32 bytes. */
function requiredOctets(jwk: JsonObject, name: string): Buffer {
  const text = requiredString(jwk, name);
  const bytes = attempt(() => decodeBase64Url(text));
  if (bytes === undefined) throw new KeyError('keys.format');
  if (bytes.length !== SCALAR_BYTES) throw new KeyError('keys.length');
  return bytes;
}

/** An optional member must, when present, equal the expected value. */
function optionalMatches(jwk: JsonObject, name: string, expected: string): void {
  const value = ownMember(jwk, name);
  if (value !== undefined && value !== expected) throw new KeyError('keys.algorithm');
}

/**
 * Parses a private JWK text for `curve`: kty and crv must name that curve
 * (keys.algorithm), alg and use must fit it when present, and d, x (and y
 * for EC) must be base64url strings of 32 bytes. Other members are ignored.
 *
 * @throws KeyError `keys.format`, `keys.algorithm` or `keys.length`
 */
export function readPrivateJwk(text: string, curve: KeyCurve): PrivateJwkParts {
  const jwk = attempt(() => parseJsonObject(text));
  if (jwk === undefined) throw new KeyError('keys.format');
  const profile = PROFILE[curve];
  const kty = requiredString(jwk, 'kty');
  const crv = requiredString(jwk, 'crv');
  if (kty !== profile.kty || crv !== curve) throw new KeyError('keys.algorithm');
  optionalMatches(jwk, 'alg', profile.alg);
  optionalMatches(jwk, 'use', profile.use);
  const x = requiredOctets(jwk, 'x');
  const claimed: PublicJwk =
    curve === 'P-256'
      ? {
          crv: curve,
          kty: 'EC',
          x: x.toString('base64url'),
          y: requiredOctets(jwk, 'y').toString('base64url'),
        }
      : { crv: curve, kty: 'OKP', x: x.toString('base64url') };
  return { scalar: requiredOctets(jwk, 'd'), claimed };
}
