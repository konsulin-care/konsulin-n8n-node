import { createPrivateKey } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

import { KeyError } from './errors';
import type { KeyCurve } from './jwk';

/**
 * DER prefixes of a PKCS#8 PrivateKeyInfo that wraps a raw 32-byte private
 * value: RFC 8410 for Ed25519 and X25519, RFC 5915 ECPrivateKey (no public
 * key, so it is always derived from the scalar) for P-256.
 */
const PKCS8_PREFIX: Readonly<Record<KeyCurve, Buffer>> = {
  Ed25519: Buffer.from('302e020100300506032b657004220420', 'hex'),
  X25519: Buffer.from('302e020100300506032b656e04220420', 'hex'),
  'P-256': Buffer.from(
    '308141020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420',
    'hex',
  ),
};

/** Length of every supported private value (seed or scalar). */
export const SCALAR_BYTES = 32;

/** Order n of the P-256 group; a private scalar must lie in [1, n - 1]. */
const P256_ORDER = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');

/**
 * Builds a private key from its raw 32-byte value: the Ed25519 seed, the
 * X25519 private key, or the big-endian P-256 scalar. Every other public
 * part is derived from this value, never taken from the input.
 *
 * @throws KeyError `keys.length` unless 32 bytes; `keys.invalid` for a
 *   P-256 scalar outside [1, n - 1]
 */
export function privateKeyFromScalar(curve: KeyCurve, scalar: Uint8Array): KeyObject {
  if (scalar.length !== SCALAR_BYTES) throw new KeyError('keys.length');
  if (curve === 'P-256') {
    const d = BigInt(`0x${Buffer.from(scalar).toString('hex')}`);
    if (d === 0n || d >= P256_ORDER) throw new KeyError('keys.invalid');
  }
  const der = Buffer.concat([PKCS8_PREFIX[curve], scalar]);
  try {
    return createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  } finally {
    der.fill(0);
  }
}
