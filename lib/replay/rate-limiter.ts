/**
 * Per-sender rate limit of the trigger: a fixed one-minute window per key,
 * aligned to floor(now / 60 000), held in a bounded map. The clock is
 * injected (Unix milliseconds); no timers run.
 */
import { checkCapacity, isClockReading } from './bounds';
import { ReplayError } from './errors';

/** Length of one rate-limit window, in milliseconds. */
export const RATE_WINDOW_MS = 60_000;

/** Most keys a limiter tracks. */
export const DEFAULT_RATE_LIMITER_CAPACITY = 100_000;

interface WindowCount {
  window: number;
  count: number;
}

/**
 * Counts requests per key in fixed minute windows. When the map is full, a
 * sweep drops keys whose window has passed (only once one can have); if it
 * is still full, a key it does not know is denied, failing closed (the
 * inbound layer's 429). Known keys are always counted.
 */
export class FixedWindowRateLimiter {
  /** Most keys tracked. */
  readonly capacity: number;

  readonly #counts = new Map<string, WindowCount>();

  /** A lower bound on every tracked window: no key is older than it. */
  #oldestWindow = Number.POSITIVE_INFINITY;

  #sweeps = 0;

  /** @param capacity - most keys tracked; a positive safe integer */
  constructor(capacity: number = DEFAULT_RATE_LIMITER_CAPACITY) {
    checkCapacity(capacity);
    this.capacity = capacity;
  }

  /** Keys tracked, including keys whose window has passed. */
  get size(): number {
    return this.#counts.size;
  }

  /** How many full scans have run (diagnostic; shows the sweep is bounded). */
  get sweeps(): number {
    return this.#sweeps;
  }

  /**
   * Counts one request for `key` and says whether it is within the limit.
   * A denied request is not counted. A clock step backwards counts against
   * the latest window seen for the key.
   *
   * @param key - who is limited, for example the sender party id
   * @param limitPerMinute - requests allowed per window; 0 or undefined disables the limit
   * @param now - the current time, in Unix milliseconds
   * @throws ReplayError `replay.rate_limit` for a limit that is not a
   *   non-negative safe integer, `replay.clock` for a bad clock reading
   */
  allow(key: string, limitPerMinute: number | undefined, now: number): boolean {
    if (limitPerMinute === undefined || limitPerMinute === 0) return true;
    if (!Number.isSafeInteger(limitPerMinute) || limitPerMinute < 0) {
      throw new ReplayError('replay.rate_limit');
    }
    if (!isClockReading(now)) throw new ReplayError('replay.clock');
    const window = Math.floor(now / RATE_WINDOW_MS);
    const entry = this.#counts.get(key);
    if (entry === undefined) return this.#track(key, window);
    if (entry.window < window) {
      entry.window = window;
      entry.count = 1;
      return true;
    }
    if (entry.count >= limitPerMinute) return false;
    entry.count += 1;
    return true;
  }

  /** Starts counting a new key, if there is room for it. */
  #track(key: string, window: number): boolean {
    if (this.#counts.size >= this.capacity && this.#oldestWindow < window) this.#sweep(window);
    if (this.#counts.size >= this.capacity) return false;
    this.#counts.set(key, { window, count: 1 });
    this.#oldestWindow = Math.min(this.#oldestWindow, window);
    return true;
  }

  /** Drops every key whose window is before `window`. */
  #sweep(window: number): void {
    this.#sweeps += 1;
    let oldest = Number.POSITIVE_INFINITY;
    for (const [key, entry] of this.#counts) {
      if (entry.window < window) this.#counts.delete(key);
      else oldest = Math.min(oldest, entry.window);
    }
    this.#oldestWindow = oldest;
  }
}
