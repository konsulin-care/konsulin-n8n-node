import { describe, expect, it } from 'vitest';

import { errorCode } from '../../test/helpers/errors';
import { ReplayError } from './errors';
import {
  DEFAULT_RATE_LIMITER_CAPACITY,
  FixedWindowRateLimiter,
  RATE_WINDOW_MS,
} from './rate-limiter';

/** The start of a minute window, in Unix milliseconds. */
const T0 = 1_767_225_600_000;
const MINUTE = 60_000;

/** Calls `allow` `times` times and returns the answers. */
function calls(
  limiter: FixedWindowRateLimiter,
  key: string,
  limit: number,
  now: number,
  times: number,
): boolean[] {
  return Array.from({ length: times }, () => limiter.allow(key, limit, now));
}

describe('FixedWindowRateLimiter windows', () => {
  it('uses one-minute windows', () => {
    expect(T0 % MINUTE).toBe(0);
    expect(RATE_WINDOW_MS).toBe(MINUTE);
  });

  it('allows up to the limit in a window, then denies', () => {
    const limiter = new FixedWindowRateLimiter();
    expect(calls(limiter, 'a', 3, T0, 4)).toEqual([true, true, true, false]);
    expect(limiter.allow('a', 3, T0 + 1)).toBe(false);
  });

  it('aligns the window to floor(now / 60 000)', () => {
    const limiter = new FixedWindowRateLimiter();
    expect(limiter.allow('a', 1, T0)).toBe(true);
    expect(limiter.allow('a', 1, T0 + MINUTE - 1)).toBe(false);
    expect(limiter.allow('a', 1, T0 + MINUTE)).toBe(true);
    expect(limiter.allow('a', 1, T0 + 2 * MINUTE - 1)).toBe(false);
  });

  it('is a fixed window, not a sliding one', () => {
    const limiter = new FixedWindowRateLimiter();
    expect(calls(limiter, 'a', 2, T0 + MINUTE - 1000, 2)).toEqual([true, true]);
    expect(calls(limiter, 'a', 2, T0 + MINUTE, 3)).toEqual([true, true, false]);
  });

  it('starts a fresh count after windows with no requests', () => {
    const limiter = new FixedWindowRateLimiter();
    expect(calls(limiter, 'a', 1, T0, 2)).toEqual([true, false]);
    expect(limiter.allow('a', 1, T0 + 10 * MINUTE)).toBe(true);
  });

  it('counts a clock step backwards against the latest window', () => {
    const limiter = new FixedWindowRateLimiter();
    expect(limiter.allow('a', 1, T0 + MINUTE)).toBe(true);
    expect(limiter.allow('a', 1, T0)).toBe(false);
  });

  it('keeps keys apart', () => {
    const limiter = new FixedWindowRateLimiter();
    expect(calls(limiter, 'a', 1, T0, 2)).toEqual([true, false]);
    expect(limiter.allow('b', 1, T0)).toBe(true);
    expect(limiter.allow('b', 1, T0)).toBe(false);
  });
});

describe('FixedWindowRateLimiter limits', () => {
  it.each([0, undefined])('treats limit %s as disabled and records nothing', (limit) => {
    const limiter = new FixedWindowRateLimiter(1);
    for (let i = 0; i < 5; i += 1) expect(limiter.allow(`k-${String(i)}`, limit, T0)).toBe(true);
    expect(limiter.size).toBe(0);
  });

  it.each([-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY])('refuses limit %s', (limit) => {
    const limiter = new FixedWindowRateLimiter();
    expect(errorCode(() => limiter.allow('a', limit, T0), ReplayError)).toBe('replay.rate_limit');
  });

  it.each([Number.NaN, -1, 1.5])('refuses the clock reading %s', (now) => {
    const limiter = new FixedWindowRateLimiter();
    expect(errorCode(() => limiter.allow('a', 1, now), ReplayError)).toBe('replay.clock');
    expect(limiter.size).toBe(0);
  });
});

describe('FixedWindowRateLimiter bounds', () => {
  it.each([0, -1, 1.5, Number.NaN])('refuses capacity %s', (capacity) => {
    expect(errorCode(() => new FixedWindowRateLimiter(capacity), ReplayError)).toBe(
      'replay.capacity',
    );
  });

  it('defaults to 100 000 keys', () => {
    expect(DEFAULT_RATE_LIMITER_CAPACITY).toBe(100_000);
    expect(new FixedWindowRateLimiter().capacity).toBe(100_000);
  });

  it('denies new keys when full of current windows, without scanning', () => {
    const limiter = new FixedWindowRateLimiter(2);
    expect(limiter.allow('a', 2, T0)).toBe(true);
    expect(limiter.allow('b', 2, T0)).toBe(true);
    expect(limiter.allow('c', 2, T0)).toBe(false);
    expect(limiter.size).toBe(2);
    expect(limiter.sweeps).toBe(0);
    expect(limiter.allow('a', 2, T0)).toBe(true);
    expect(limiter.allow('b', 2, T0)).toBe(true);
  });

  it('still serves a known key moving to a new window when full', () => {
    const limiter = new FixedWindowRateLimiter(1);
    expect(limiter.allow('a', 1, T0)).toBe(true);
    expect(limiter.allow('a', 1, T0 + MINUTE)).toBe(true);
    expect(limiter.sweeps).toBe(0);
  });

  it('sweeps past windows when full to make room for a new key', () => {
    const limiter = new FixedWindowRateLimiter(2);
    limiter.allow('a', 1, T0);
    limiter.allow('b', 1, T0);
    expect(limiter.allow('c', 1, T0 + MINUTE)).toBe(true);
    expect(limiter.sweeps).toBe(1);
    expect(limiter.size).toBe(1);
  });

  it('does not rescan until an entry can belong to a past window', () => {
    const limiter = new FixedWindowRateLimiter(2);
    limiter.allow('a', 1, T0);
    limiter.allow('b', 1, T0 + MINUTE);
    expect(limiter.allow('c', 1, T0 + MINUTE)).toBe(true);
    expect(limiter.sweeps).toBe(1);
    expect(limiter.allow('d', 1, T0 + MINUTE)).toBe(false);
    expect(limiter.sweeps).toBe(1);
    expect(limiter.allow('d', 1, T0 + 2 * MINUTE)).toBe(true);
    expect(limiter.sweeps).toBe(2);
  });
});
