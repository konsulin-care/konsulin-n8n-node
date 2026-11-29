import { KonsulinError } from '../errors';

/**
 * Reason codes of {@link EnvelopeError}. The inbound layer answers
 * `envelope.data_size` with 413 and `envelope.pre_restart` with 409; every
 * other code that opening raises is a 400.
 */
export type EnvelopeErrorCode =
  | 'envelope.decrypt'
  | 'envelope.shape'
  | 'envelope.version'
  | 'envelope.to'
  | 'envelope.from'
  | 'envelope.service'
  | 'envelope.iat_stale'
  | 'envelope.iat_future'
  | 'envelope.pre_restart'
  | 'envelope.nonce'
  | 'envelope.data_size'
  | 'envelope.data_encoding'
  | 'envelope.max_age'
  | 'envelope.seal_input';

const MESSAGES: Readonly<Record<EnvelopeErrorCode, string>> = {
  'envelope.decrypt': 'bound envelope JWE does not open',
  'envelope.shape': 'bound envelope wrapper is malformed',
  'envelope.version': 'bound envelope wrapper version is not supported',
  'envelope.to': 'bound envelope wrapper to does not match the recipient',
  'envelope.from': 'bound envelope wrapper from does not match the sender',
  'envelope.service': 'bound envelope wrapper service does not match',
  'envelope.iat_stale': 'bound envelope wrapper iat is older than the window',
  'envelope.iat_future': 'bound envelope wrapper iat is too far in the future',
  'envelope.pre_restart': 'bound envelope wrapper was sealed before the replay store started',
  'envelope.nonce': 'bound envelope wrapper nonce must be 1 to 64 bytes',
  'envelope.data_size': 'bound envelope wrapper data exceeds the size limit',
  'envelope.data_encoding': 'bound envelope wrapper data is not valid base64',
  'envelope.max_age': 'bound envelope max age must be an integer from 1 to 900 seconds',
  'envelope.seal_input': 'bound envelope cannot be sealed from these inputs',
};

/** A bound-envelope sealing or opening failure. Never carries wrapper values or data. */
export class EnvelopeError extends KonsulinError {
  declare readonly code: EnvelopeErrorCode;

  /** @param code - which envelope rule failed */
  constructor(code: EnvelopeErrorCode) {
    super(code, MESSAGES[code]);
  }
}

/** Reason codes of {@link ReplyHandleError}. */
export type ReplyHandleErrorCode = 'reply.invalid' | 'reply.context' | 'reply.key';

const REPLY_MESSAGES: Readonly<Record<ReplyHandleErrorCode, string>> = {
  'reply.invalid': 'reply handle is not valid for this credential',
  'reply.context': 'reply context is invalid and cannot be sealed',
  'reply.key': 'reply handle key must be an X25519 private key',
};

/**
 * A reply-handle failure. A handle that is malformed, truncated, tampered
 * with, sealed for another party or under another key is always
 * `reply.invalid`, with nothing to tell those cases apart.
 */
export class ReplyHandleError extends KonsulinError {
  declare readonly code: ReplyHandleErrorCode;

  /** @param code - which reply-handle rule failed */
  constructor(code: ReplyHandleErrorCode) {
    super(code, REPLY_MESSAGES[code]);
  }
}
