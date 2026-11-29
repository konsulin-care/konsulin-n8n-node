/**
 * A bounded in-memory map whose entries expire strictly by time. It never
 * evicts a live entry: when full, the caller is told there is no room. The
 * clock is injected (Unix milliseconds); no timers run.
 */
import { ReplayError } from './errors';

interface Slot<V> {
  readonly value: V;
  readonly until: number;
}

/**
 * Keys with values that stop counting once `now >= until`. An expired entry
 * is dropped when its own key is read, or by a sweep that runs only when the
 * store is at capacity and some entry can have expired, so a full store of
 * live entries answers in constant time. Every comparison is written so a
 * clock that is not a number keeps entries live (fails closed).
 */
export class ExpiringStore<V> {
  /** Most keys the store holds. */
  readonly capacity: number;

  readonly #slots = new Map<string, Slot<V>>();

  /** A lower bound on every entry's end: no entry can expire before it. */
  #earliestUntil = Number.POSITIVE_INFINITY;

  #sweeps = 0;

  /** @param capacity - most keys held; a positive safe integer */
  constructor(capacity: number) {
    if (!Number.isSafeInteger(capacity) || capacity < 1) throw new ReplayError('replay.capacity');
    this.capacity = capacity;
  }

  /** Keys held, including expired ones not yet dropped. */
  get size(): number {
    return this.#slots.size;
  }

  /** How many full scans have run (diagnostic; shows the sweep is bounded). */
  get sweeps(): number {
    return this.#sweeps;
  }

  /**
   * The live value of `key`, or undefined. An expired entry is dropped.
   *
   * @param key - the entry key
   * @param now - the current time, in Unix milliseconds
   */
  get(key: string, now: number): V | undefined {
    const slot = this.#slots.get(key);
    if (slot === undefined) return undefined;
    if (slot.until <= now) {
      this.#slots.delete(key);
      return undefined;
    }
    return slot.value;
  }

  /**
   * Stores `value` under `key` until `until`, replacing any entry of that
   * key. Adding a new key to a full store throws `replay.full`: callers ask
   * {@link hasRoom} first, and nothing is ever evicted to make room.
   *
   * @param key - the entry key
   * @param value - the value to hold
   * @param until - when the entry stops counting, in Unix milliseconds
   */
  set(key: string, value: V, until: number): void {
    if (!this.#slots.has(key) && this.#slots.size >= this.capacity) {
      throw new ReplayError('replay.full');
    }
    this.#slots.set(key, { value, until });
    this.#earliestUntil = Math.min(this.#earliestUntil, until);
  }

  /** Removes `key`, live or not. */
  delete(key: string): void {
    this.#slots.delete(key);
  }

  /**
   * True when one more key fits. At capacity, expired entries are swept
   * first, but only once `now` has reached the earliest possible end.
   *
   * @param now - the current time, in Unix milliseconds
   */
  hasRoom(now: number): boolean {
    if (this.#slots.size < this.capacity) return true;
    if (now >= this.#earliestUntil) this.#sweep(now);
    return this.#slots.size < this.capacity;
  }

  /** Drops every expired entry and recomputes the earliest end. */
  #sweep(now: number): void {
    this.#sweeps += 1;
    let earliest = Number.POSITIVE_INFINITY;
    for (const [key, slot] of this.#slots) {
      if (slot.until <= now) this.#slots.delete(key);
      else earliest = Math.min(earliest, slot.until);
    }
    this.#earliestUntil = earliest;
  }
}
