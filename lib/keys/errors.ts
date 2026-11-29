import { KonsulinError } from '../errors';

/** Reason codes of {@link KeyError}. */
export type KeyErrorCode =
  | 'keys.format'
  | 'keys.algorithm'
  | 'keys.length'
  | 'keys.mismatch'
  | 'keys.invalid'
  | 'keys.jwks_size'
  | 'keys.jwks_invalid'
  | 'keys.enc_key_count';

const MESSAGES: Readonly<Record<KeyErrorCode, string>> = {
  'keys.format': 'unsupported or malformed key encoding',
  'keys.algorithm': 'key type or curve is not the expected one',
  'keys.length': 'key material has the wrong length',
  'keys.mismatch': 'public key does not match the private key',
  'keys.invalid': 'key material is not a valid key for its curve',
  'keys.jwks_size': 'JWKS document exceeds the size limit',
  'keys.jwks_invalid': 'JWKS document is malformed',
  'keys.enc_key_count': 'JWKS does not hold exactly one X25519 encryption key',
};

/** A key parsing, export or selection failure. Never carries key material. */
export class KeyError extends KonsulinError {
  declare readonly code: KeyErrorCode;

  /** @param code - which key rule failed */
  constructor(code: KeyErrorCode) {
    super(code, MESSAGES[code]);
  }
}
