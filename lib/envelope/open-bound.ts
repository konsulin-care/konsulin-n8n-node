/**
 * Opening of a bound envelope (gateway "Bound Envelope", SDK SDKP-001):
 * the JWE is decrypted and its wrapper checked in the normative order. The
 * nonce is NOT reserved here: the caller commits it to the replay store
 * atomically with the webhook id once every check has passed.
 */
import type { KeyObject } from 'node:crypto';

import { decodeDataField } from '../encoding/base64';
import { ownMember, parseJsonObject } from '../encoding/json';
import type { JsonObject } from '../encoding/json';
import { attempt } from '../errors';
import { openJwe } from '../jwe/open';
import { EnvelopeError } from './errors';
import {
  BOUND_VERSION,
  DEFAULT_MAX_AGE_SECONDS,
  IAT_FUTURE_SKEW_SECONDS,
  MAX_DATA_BYTES,
  MAX_DATA_CHARS,
  MAX_MAX_AGE_SECONDS,
  MAX_NONCE_BYTES,
  RESTART_SKEW_SECONDS,
} from './wrapper';

/** The binding a wrapper must carry, taken from the verified delivery token. */
export interface BoundExpectations {
  /** The authenticated sender: the delivery token `sub`. */
  readonly from: string;
  /** Our own party id: the delivery token's single `aud`. */
  readonly to: string;
  /** The delivery token `service` claim. */
  readonly service: string;
}

/** Input of {@link openBound}. */
export interface OpenBoundInput {
  /** The compact JWE from the delivery body. */
  readonly compact: string;
  /** Our X25519 encryption private key. */
  readonly privateKey: KeyObject;
  readonly expect: BoundExpectations;
  /** Freshness window: an integer from 1 to 900 seconds; default 300. */
  readonly maxAgeSeconds?: number;
  /** Current time, in Unix seconds. */
  readonly now: number;
  /** When the replay store was created, in Unix seconds. */
  readonly storeCreatedAt: number;
}

/** An opened, checked bound envelope. */
export interface OpenedBound {
  /** The decoded application payload. */
  readonly data: Buffer;
  /** The wrapper sender (equal to the expected sender). */
  readonly from: string;
  /** The wrapper nonce, for the caller's (from, nonce) replay reservation. */
  readonly nonce: string;
  /** The wrapper iat, in Unix seconds. */
  readonly iat: number;
}

/** True for a non-empty string equal to the expected value. */
function matches(value: unknown, expected: string): value is string {
  return typeof value === 'string' && value !== '' && value === expected;
}

/** Decrypts the JWE and parses its plaintext as a JSON object. */
function openWrapper(compact: string, privateKey: KeyObject): JsonObject {
  const plaintext = attempt(() => openJwe(compact, privateKey).plaintext);
  if (plaintext === undefined) throw new EnvelopeError('envelope.decrypt');
  const wrapper = attempt(() => parseJsonObject(plaintext));
  plaintext.fill(0);
  if (wrapper === undefined) throw new EnvelopeError('envelope.shape');
  return wrapper;
}

/** Steps 2 to 5: version, to, from, service, compared exactly. */
function checkBinding(wrapper: JsonObject, expected: BoundExpectations): string {
  if (ownMember(wrapper, 'v') !== BOUND_VERSION) throw new EnvelopeError('envelope.version');
  if (!matches(ownMember(wrapper, 'to'), expected.to)) throw new EnvelopeError('envelope.to');
  const from = ownMember(wrapper, 'from');
  if (!matches(from, expected.from)) throw new EnvelopeError('envelope.from');
  if (!matches(ownMember(wrapper, 'service'), expected.service)) {
    throw new EnvelopeError('envelope.service');
  }
  return from;
}

/**
 * Step 6 and the restart rule: iat is a safe integer within
 * [now - maxAge, now + 60] (both bounds inclusive, as in the SDK) and not
 * older than the replay store's creation minus 60 s. The comparisons are
 * positive, so a clock that is not a number fails closed.
 */
function checkIat(wrapper: JsonObject, input: OpenBoundInput, maxAge: number): number {
  const iat = ownMember(wrapper, 'iat');
  if (typeof iat !== 'number' || !Number.isSafeInteger(iat)) {
    throw new EnvelopeError('envelope.shape');
  }
  if (!(iat >= input.now - maxAge)) throw new EnvelopeError('envelope.iat_stale');
  if (!(iat <= input.now + IAT_FUTURE_SKEW_SECONDS)) throw new EnvelopeError('envelope.iat_future');
  if (!(iat >= input.storeCreatedAt - RESTART_SKEW_SECONDS)) {
    throw new EnvelopeError('envelope.pre_restart');
  }
  return iat;
}

/** The nonce format: any string of 1 to 64 UTF-8 bytes. Its freshness is the caller's. */
function checkNonce(wrapper: JsonObject): string {
  const nonce = ownMember(wrapper, 'nonce');
  if (typeof nonce !== 'string' || nonce === '' || Buffer.byteLength(nonce) > MAX_NONCE_BYTES) {
    throw new EnvelopeError('envelope.nonce');
  }
  return nonce;
}

/** Fails with `envelope.data_size` unless `withinLimit`. */
function checkDataSize(withinLimit: boolean): void {
  if (!withinLimit) throw new EnvelopeError('envelope.data_size');
}

/**
 * Step 8: data is a string of at most 524 288 characters, checked before
 * decoding, then canonical standard base64 or base64url (decision C1) of
 * at most 393 216 bytes (decision C2). The encoded limit already implies
 * the decoded one; the second check keeps that true if either changes.
 */
function decodeData(wrapper: JsonObject): Buffer {
  const data = ownMember(wrapper, 'data');
  if (typeof data !== 'string') throw new EnvelopeError('envelope.data_encoding');
  checkDataSize(data.length <= MAX_DATA_CHARS);
  const bytes = attempt(() => decodeDataField(data));
  if (bytes === undefined) throw new EnvelopeError('envelope.data_encoding');
  checkDataSize(bytes.length <= MAX_DATA_BYTES);
  return bytes;
}

/**
 * Opens and checks a bound envelope. The freshness window is validated
 * first; then, in the normative order: the JWE decrypts, the plaintext is
 * a JSON object, `v` is exactly 1, `to`, `from` and `service` equal the
 * expectations (non-empty, exact string equality), `iat` is within the
 * window and not before the replay store's creation (minus 60 s), the
 * nonce has 1 to 64 bytes, and `data` is within the size limits and
 * decodes. Unknown wrapper members are ignored, as in the SDK.
 *
 * @throws EnvelopeError naming the first failed check; never with wrapper
 *   values or data. `envelope.data_size` maps to 413 and
 *   `envelope.pre_restart` to 409 at the inbound layer, the rest to 400.
 */
export function openBound(input: OpenBoundInput): OpenedBound {
  const maxAge = input.maxAgeSeconds ?? DEFAULT_MAX_AGE_SECONDS;
  if (!Number.isSafeInteger(maxAge) || maxAge < 1 || maxAge > MAX_MAX_AGE_SECONDS) {
    throw new EnvelopeError('envelope.max_age');
  }
  const wrapper = openWrapper(input.compact, input.privateKey);
  const from = checkBinding(wrapper, input.expect);
  const iat = checkIat(wrapper, input, maxAge);
  const nonce = checkNonce(wrapper);
  return Object.freeze({ data: decodeData(wrapper), from, nonce, iat });
}
