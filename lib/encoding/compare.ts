import { createHash, timingSafeEqual } from 'node:crypto';

function digest(text: string): Buffer {
  // UTF-16LE keeps every code unit (a lone surrogate is not replaced), so
  // distinct strings always hash distinct inputs.
  return createHash('sha256').update(Buffer.from(text, 'utf16le')).digest();
}

/**
 * Constant-time string equality for values that come from tokens (audience,
 * body hashes, ids). Both strings are hashed with SHA-256 and the digests
 * compared with `timingSafeEqual`, so strings of different lengths compare
 * without throwing and the comparison time does not depend on where they
 * differ. No Unicode normalization is applied.
 */
export function timingSafeEqualString(a: string, b: string): boolean {
  return timingSafeEqual(digest(a), digest(b));
}
