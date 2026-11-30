import { KonsulinError } from '../errors';

/**
 * Reason codes of {@link ReplayError}. Every one is a programming or
 * configuration error (the inbound layer answers 500): a full store or a
 * duplicate is reported as a result, never thrown.
 */
export type ReplayErrorCode =
  'replay.capacity' | 'replay.full' | 'replay.clock' | 'replay.input' | 'replay.rate_limit';

const MESSAGES: Readonly<Record<ReplayErrorCode, string>> = {
  'replay.capacity': 'replay store capacity must be a positive integer',
  'replay.full': 'replay store has no room for another entry',
  'replay.clock': 'replay clock reading must be a non-negative integer of milliseconds',
  'replay.input': 'replay reservation input is invalid',
  'replay.rate_limit': 'rate limit must be a non-negative integer per minute',
};

/** A replay-store or rate-limiter misuse. Never carries keys, ids or nonces. */
export class ReplayError extends KonsulinError {
  declare readonly code: ReplayErrorCode;

  /** @param code - which replay rule failed */
  constructor(code: ReplayErrorCode) {
    super(code, MESSAGES[code]);
  }
}
