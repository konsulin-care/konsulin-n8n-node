import { KonsulinError } from '../errors';

/** Reason codes of {@link JweError}. */
export type JweErrorCode =
  | 'jwe.kdf_input'
  | 'jwe.size'
  | 'jwe.format'
  | 'jwe.encrypted_key'
  | 'jwe.header'
  | 'jwe.header_member'
  | 'jwe.alg'
  | 'jwe.enc'
  | 'jwe.kid'
  | 'jwe.epk'
  | 'jwe.iv'
  | 'jwe.tag'
  | 'jwe.key'
  | 'jwe.agreement'
  | 'jwe.decrypt';

const MESSAGES: Readonly<Record<JweErrorCode, string>> = {
  'jwe.kdf_input': 'Concat KDF inputs are invalid',
  'jwe.size': 'JWE exceeds the size limit',
  'jwe.format': 'compact JWE must be five canonical base64url segments',
  'jwe.encrypted_key': 'JWE encrypted-key segment must be empty for ECDH-ES',
  'jwe.header': 'JWE protected header is malformed',
  'jwe.header_member': 'JWE protected header carries a member that is not allowed',
  'jwe.alg': 'JWE alg must be ECDH-ES',
  'jwe.enc': 'JWE enc must be A256GCM',
  'jwe.kid': 'JWE kid must be a non-empty string',
  'jwe.epk': 'JWE epk must be an OKP X25519 public key',
  'jwe.iv': 'JWE initialization vector must be 12 bytes',
  'jwe.tag': 'JWE authentication tag must be 16 bytes',
  'jwe.key': 'key is not an X25519 key of the required type',
  'jwe.agreement': 'X25519 key agreement failed',
  'jwe.decrypt': 'JWE does not decrypt: wrong recipient key or altered JWE',
};

/** A compact JWE framing, sealing or opening failure. Never carries plaintext or keys. */
export class JweError extends KonsulinError {
  declare readonly code: JweErrorCode;

  /** @param code - which JWE rule failed */
  constructor(code: JweErrorCode) {
    super(code, MESSAGES[code]);
  }
}
