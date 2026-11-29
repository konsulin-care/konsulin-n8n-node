import { verify } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

/** Length of an Ed25519 signature (RFC 8032 section 5.1.6). */
export const ED25519_SIGNATURE_BYTES = 64;

/**
 * Verifies an Ed25519 signature over the exact JWS signing input. Returns
 * false, never throws, for a signature that is not exactly 64 bytes, for a
 * key that is not an Ed25519 public key, and for any signature that does
 * not verify (OpenSSL also refuses a non-canonical S, so signatures are not
 * malleable).
 *
 * @param signingInput - ASCII bytes of `<header>.<payload>` as received
 * @param signature - decoded signature segment
 * @param publicKey - the Ed25519 public key selected by the token's kid
 */
export function verifyEd25519(
  signingInput: Uint8Array,
  signature: Uint8Array,
  publicKey: KeyObject,
): boolean {
  if (signature.length !== ED25519_SIGNATURE_BYTES) return false;
  if (publicKey.type !== 'public' || publicKey.asymmetricKeyType !== 'ed25519') return false;
  return verify(null, signingInput, publicKey, signature);
}
