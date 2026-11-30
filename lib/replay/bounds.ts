/** Input checks shared by the replay stores and the rate limiter. */
import { ReplayError } from './errors';

/** True for a clock reading: a non-negative safe integer of Unix milliseconds. */
export function isClockReading(value: number): boolean {
  return Number.isSafeInteger(value) && value >= 0;
}

/**
 * Refuses a capacity that is not a positive safe integer.
 *
 * @throws ReplayError `replay.capacity`
 */
export function checkCapacity(capacity: number): void {
  if (!Number.isSafeInteger(capacity) || capacity < 1) throw new ReplayError('replay.capacity');
}
