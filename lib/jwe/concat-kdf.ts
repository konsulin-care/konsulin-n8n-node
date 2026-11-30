/**
 * The Concat KDF of NIST SP 800-56A as profiled for JWE ECDH-ES (RFC 7518
 * section 4.6.2), with SHA-256. The function is generic; the envelope only
 * ever derives with AlgorithmID "A256GCM", empty PartyUInfo and
 * PartyVInfo, and 256 bits.
 */
import { createHash } from 'node:crypto';

import { JweError } from './errors';

/** Longest key this KDF derives, in bits (1024 bytes). */
export const MAX_KDF_KEY_BITS = 8192;

/** SHA-256 output length, in bytes: one counter round. */
const ROUND_BYTES = 32;

/** AlgorithmID values are JOSE algorithm names: printable ASCII. */
const ALGORITHM_ID = /^[\x21-\x7e]+$/;

/** A 4-byte big-endian unsigned integer. */
function uint32(value: number): Buffer {
  const bytes = Buffer.alloc(4);
  bytes.writeUInt32BE(value);
  return bytes;
}

/** One OtherInfo field: its 4-byte big-endian length, then its bytes. */
function lengthPrefixed(bytes: Uint8Array): Buffer {
  return Buffer.concat([uint32(bytes.length), bytes]);
}

/**
 * Derives `keyBits / 8` bytes from the shared secret `z`. Each round
 * hashes `counter || Z || OtherInfo` with a 4-byte big-endian counter from
 * 1; OtherInfo is the length-prefixed AlgorithmID, PartyUInfo and
 * PartyVInfo followed by keydatalen as 4-byte big-endian SuppPubInfo.
 *
 * @param z - the raw ECDH shared secret
 * @param algorithmId - `enc` for direct key agreement, else the `alg` value
 * @param apu - PartyUInfo bytes (decoded `apu`), empty when absent
 * @param apv - PartyVInfo bytes (decoded `apv`), empty when absent
 * @param keyBits - key length in bits: a multiple of 8 from 8 to {@link MAX_KDF_KEY_BITS}
 * @throws JweError `jwe.kdf_input` for any other key length or an
 *   AlgorithmID that is not printable ASCII
 */
export function concatKdf(
  z: Uint8Array,
  algorithmId: string,
  apu: Uint8Array,
  apv: Uint8Array,
  keyBits: number,
): Buffer {
  const validLength =
    Number.isSafeInteger(keyBits) &&
    keyBits > 0 &&
    keyBits % 8 === 0 &&
    keyBits <= MAX_KDF_KEY_BITS;
  if (!validLength || !ALGORITHM_ID.test(algorithmId)) throw new JweError('jwe.kdf_input');
  const otherInfo = Buffer.concat([
    lengthPrefixed(Buffer.from(algorithmId, 'ascii')),
    lengthPrefixed(apu),
    lengthPrefixed(apv),
    uint32(keyBits),
  ]);
  const keyBytes = keyBits / 8;
  const rounds: Buffer[] = [];
  for (let counter = 1; rounds.length * ROUND_BYTES < keyBytes; counter += 1) {
    rounds.push(createHash('sha256').update(uint32(counter)).update(z).update(otherInfo).digest());
  }
  // concat truncates to keyBytes; the full rounds are then wiped.
  const key = Buffer.concat(rounds, keyBytes);
  for (const round of rounds) round.fill(0);
  return key;
}
