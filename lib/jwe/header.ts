/**
 * Strict reading of the compact JWE protected header of the envelope
 * (gateway "JWE Envelope", RFC 7516/7518): ECDH-ES direct key agreement,
 * A256GCM, a recipient kid and an ephemeral X25519 epk. Members are an
 * allowlist: alg, enc, kid and epk, plus typ and cty, which are accepted
 * as strings and ignored because neither changes how the JWE is
 * decrypted. Everything else is refused, notably crit (no extension is
 * understood), zip (no decompression), apu/apv (the KDF uses empty party
 * info) and the key-reference members jwk, jku, x5u, x5c, x5t and
 * x5t#S256 (the recipient key is never taken from the message).
 */
import type { KeyObject } from 'node:crypto';

import { decodeBase64Url } from '../encoding/base64';
import { isJsonObject, ownMember, parseJsonObject } from '../encoding/json';
import type { JsonObject } from '../encoding/json';
import { attempt } from '../errors';
import { publicKeyFromJwk } from '../keys/jwk';
import { JweError } from './errors';

/** The only key-management algorithm: ECDH-ES direct key agreement. */
export const JWE_ALG = 'ECDH-ES';

/** The only content-encryption algorithm. */
export const JWE_ENC = 'A256GCM';

/** Longest encoded protected header accepted, in characters. */
export const MAX_JWE_HEADER_LENGTH = 8192;

const ALLOWED_MEMBERS: ReadonlySet<string> = new Set(['alg', 'enc', 'kid', 'epk', 'typ', 'cty']);

/** An epk has exactly the members kty, crv and x. */
const EPK_MEMBER_COUNT = 3;

/** Length of an X25519 public key. */
const X25519_BYTES = 32;

/** The protected header members the envelope uses, validated. */
export interface JweProtectedHeader {
  /** Recipient key id: a non-empty string, not matched against anything here. */
  readonly kid: string;
  /** The sender's ephemeral X25519 public key. */
  readonly epk: KeyObject;
}

function decodeHeader(encoded: string): JsonObject {
  if (encoded.length > MAX_JWE_HEADER_LENGTH) throw new JweError('jwe.size');
  const bytes = encoded === '' ? undefined : attempt(() => decodeBase64Url(encoded));
  if (bytes === undefined) throw new JweError('jwe.format');
  const header = attempt(() => parseJsonObject(bytes));
  if (header === undefined) throw new JweError('jwe.header');
  return header;
}

/** The epk as a public key: exactly `{kty: OKP, crv: X25519, x}` with a 32-byte x. */
function readEpk(value: unknown): KeyObject {
  if (!isJsonObject(value) || Object.keys(value).length !== EPK_MEMBER_COUNT) {
    throw new JweError('jwe.epk');
  }
  const x = ownMember(value, 'x');
  const shape =
    ownMember(value, 'kty') === 'OKP' &&
    ownMember(value, 'crv') === 'X25519' &&
    typeof x === 'string';
  const raw = shape ? attempt(() => decodeBase64Url(x)) : undefined;
  if (raw?.length !== X25519_BYTES) throw new JweError('jwe.epk');
  return publicKeyFromJwk({ crv: 'X25519', kty: 'OKP', x: raw.toString('base64url') });
}

/**
 * Decodes and validates an encoded protected header. Checks, in order:
 * at most {@link MAX_JWE_HEADER_LENGTH} characters, non-empty canonical
 * base64url, a JSON object, only allowed members, `alg` exactly ECDH-ES,
 * `enc` exactly A256GCM, a non-empty string `kid`, `typ` and `cty` strings
 * when present, and an exact OKP/X25519 `epk`.
 *
 * @throws JweError `jwe.size`, `jwe.format`, `jwe.header`,
 *   `jwe.header_member`, `jwe.alg`, `jwe.enc`, `jwe.kid` or `jwe.epk`
 */
export function readProtectedHeader(encoded: string): JweProtectedHeader {
  const header = decodeHeader(encoded);
  if (Object.keys(header).some((name) => !ALLOWED_MEMBERS.has(name))) {
    throw new JweError('jwe.header_member');
  }
  if (ownMember(header, 'alg') !== JWE_ALG) throw new JweError('jwe.alg');
  if (ownMember(header, 'enc') !== JWE_ENC) throw new JweError('jwe.enc');
  const kid = ownMember(header, 'kid');
  if (typeof kid !== 'string' || kid === '') throw new JweError('jwe.kid');
  const informational = [ownMember(header, 'typ'), ownMember(header, 'cty')];
  if (informational.some((value) => value !== undefined && typeof value !== 'string')) {
    throw new JweError('jwe.header');
  }
  return Object.freeze({ kid, epk: readEpk(ownMember(header, 'epk')) });
}
