/**
 * Sealing of a bound envelope (gateway "Bound Envelope", SDK SDKP-001):
 * the wrapper `{v, from, to, service, iat, nonce, data}` encrypted to the
 * recipient's `use:enc` key. Replies swap from and to: a provider seals
 * from itself to the caller.
 */
import { randomBytes } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

import { encodeBase64, encodeBase64Url } from '../encoding/base64';
import { sealJwe, sealJweWith } from '../jwe/seal';
import type { SealRandomness } from '../jwe/seal';
import { EnvelopeError } from './errors';
import { BOUND_VERSION, MAX_DATA_BYTES, MAX_NONCE_BYTES, NONCE_BYTES } from './wrapper';

/** The recipient's single `use:enc` key, as resolved from its party JWKS. */
export interface BoundRecipient {
  /** The JWKS kid of the key, carried in the JWE header. */
  readonly kid: string;
  /** The X25519 public key. */
  readonly publicKey: KeyObject;
}

/** Input of {@link sealBound}. */
export interface SealBoundInput {
  /** The application payload; at most 393 216 bytes. */
  readonly payload: Uint8Array;
  /** The sending party id (ours, on a reply). */
  readonly from: string;
  /** The recipient party id. */
  readonly to: string;
  /** The service invoked. */
  readonly service: string;
  readonly recipient: BoundRecipient;
  /** Current time in Unix seconds; truncated to whole seconds for iat. */
  readonly now: number;
}

/** The per-message randomness of a bound seal. */
export interface BoundRandomness {
  /** The wrapper nonce: 1 to 64 UTF-8 bytes. */
  readonly nonce: string;
  readonly jwe: SealRandomness;
}

/** The wrapper JSON bytes, members in the SDK order, after checking the inputs. */
function boundPlaintext(input: SealBoundInput, nonce: string): Buffer {
  const { payload, from, to, service } = input;
  const iat = Math.floor(input.now);
  const validClock = Number.isSafeInteger(iat) && iat > 0;
  const validNonce = nonce !== '' && Buffer.byteLength(nonce) <= MAX_NONCE_BYTES;
  if (from === '' || to === '' || service === '' || !validClock || !validNonce) {
    throw new EnvelopeError('envelope.seal_input');
  }
  if (payload.length > MAX_DATA_BYTES) throw new EnvelopeError('envelope.data_size');
  const wrapper = { v: BOUND_VERSION, from, to, service, iat, nonce, data: encodeBase64(payload) };
  return Buffer.from(JSON.stringify(wrapper), 'utf8');
}

/** Runs `seal` over the plaintext, then wipes the plaintext bytes. */
function sealWiping(plaintext: Buffer, seal: (bytes: Buffer) => string): string {
  try {
    return seal(plaintext);
  } finally {
    plaintext.fill(0);
  }
}

/**
 * Seals with the randomness given. This is the deterministic seam that
 * lets tests reproduce published vectors; shipped code calls
 * {@link sealBound}, which always draws a fresh nonce, ephemeral key and
 * IV (a policy test keeps every other shipped module from naming this
 * function).
 *
 * @throws EnvelopeError `envelope.seal_input` or `envelope.data_size`;
 *   JweError for the recipient key, the kid or the JWE randomness
 */
export function sealBoundWith(input: SealBoundInput, randomness: BoundRandomness): string {
  const { kid, publicKey } = input.recipient;
  return sealWiping(boundPlaintext(input, randomness.nonce), (plaintext) =>
    sealJweWith(plaintext, publicKey, kid, randomness.jwe),
  );
}

/**
 * Seals `payload` in a bound envelope to the recipient: wrapper members v
 * (1), from, to, service, iat, nonce and data, in that order (as the SDK
 * writes them), with a fresh 128-bit base64url nonce and `data` as
 * standard padded base64 (decision C1), sealed with `sealJwe` (fresh
 * ephemeral key and IV).
 *
 * @throws EnvelopeError `envelope.seal_input` for an empty party id or
 *   service or a clock that is not a positive time, `envelope.data_size`
 *   for a payload over 393 216 bytes; JweError `jwe.kid`, `jwe.key` or
 *   `jwe.agreement` for the recipient
 */
export function sealBound(input: SealBoundInput): string {
  const { kid, publicKey } = input.recipient;
  const nonce = encodeBase64Url(randomBytes(NONCE_BYTES));
  return sealWiping(boundPlaintext(input, nonce), (plaintext) =>
    sealJwe(plaintext, publicKey, kid),
  );
}
