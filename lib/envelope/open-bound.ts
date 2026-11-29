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
import { BOUND_VERSION, DEFAULT_MAX_AGE_SECONDS, MAX_MAX_AGE_SECONDS } from './wrapper';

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
 * Opens and checks a bound envelope. The freshness window is validated
 * first; then, in order: the JWE decrypts, the plaintext is a JSON object,
 * `v` is exactly 1, and `to`, `from` and `service` equal the expectations
 * (non-empty, exact string equality).
 *
 * @throws EnvelopeError naming the first failed check; never with wrapper
 *   values or data
 */
export function openBound(input: OpenBoundInput): OpenedBound {
  const maxAge = input.maxAgeSeconds ?? DEFAULT_MAX_AGE_SECONDS;
  if (!Number.isSafeInteger(maxAge) || maxAge < 1 || maxAge > MAX_MAX_AGE_SECONDS) {
    throw new EnvelopeError('envelope.max_age');
  }
  const wrapper = openWrapper(input.compact, input.privateKey);
  const from = checkBinding(wrapper, input.expect);
  const data = decodeDataField(String(ownMember(wrapper, 'data')));
  return Object.freeze({
    data,
    from,
    nonce: String(ownMember(wrapper, 'nonce')),
    iat: Number(ownMember(wrapper, 'iat')),
  });
}
