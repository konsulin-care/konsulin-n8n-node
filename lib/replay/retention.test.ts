import { describe, expect, it } from 'vitest';

import { DEFAULT_REPLAY_CAPACITY, nonceKey, nonceRetention, webhookIdRetention } from './retention';

const MINUTE = 60_000;
const DAY = 24 * 60 * MINUTE;
/** A fixed clock, in Unix milliseconds. */
const NOW_MS = 1_767_225_600_000;

describe('webhookIdRetention', () => {
  it('keeps an id 24 hours when the token expires sooner', () => {
    expect(webhookIdRetention(NOW_MS / 1000 + 300, NOW_MS)).toBe(NOW_MS + DAY);
  });

  it('keeps an id until exp + 60 s when that is later than 24 hours', () => {
    const exp = NOW_MS / 1000 + 2 * 86_400;
    expect(webhookIdRetention(exp, NOW_MS)).toBe(exp * 1000 + MINUTE);
  });

  it('meets at the boundary where exp + 60 s equals 24 hours', () => {
    const exp = (NOW_MS + DAY - MINUTE) / 1000;
    expect(webhookIdRetention(exp, NOW_MS)).toBe(NOW_MS + DAY);
    expect(webhookIdRetention(exp + 1, NOW_MS)).toBe(NOW_MS + DAY + 1000);
  });

  it('converts exp from seconds and keeps now in milliseconds', () => {
    expect(webhookIdRetention(0, 5)).toBe(5 + DAY);
  });
});

describe('nonceRetention', () => {
  it('keeps a nonce at least 10 minutes', () => {
    expect(nonceRetention(300, NOW_MS)).toBe(NOW_MS + 10 * MINUTE);
    expect(nonceRetention(1, NOW_MS)).toBe(NOW_MS + 10 * MINUTE);
  });

  it('keeps a nonce max age + 60 s when that is longer', () => {
    expect(nonceRetention(900, NOW_MS)).toBe(NOW_MS + 16 * MINUTE);
  });

  it('meets at the boundary where max age + 60 s equals 10 minutes', () => {
    expect(nonceRetention(540, NOW_MS)).toBe(NOW_MS + 10 * MINUTE);
    expect(nonceRetention(541, NOW_MS)).toBe(NOW_MS + 10 * MINUTE + 1000);
  });
});

describe('nonceKey', () => {
  it('keys a (from, nonce) pair as a JSON array', () => {
    expect(nonceKey('pty-test-caller', 'n-1')).toBe('["pty-test-caller","n-1"]');
  });

  it('never lets distinct pairs collide, even with NUL, quotes or commas', () => {
    const pairs: [string, string][] = [
      ['a\u0000b', 'c'],
      ['a', 'b\u0000c'],
      ['a","b', 'c'],
      ['a', '","b'],
      ['a,b', 'c'],
      ['a', 'b,c'],
    ];
    const keys = pairs.map(([from, nonce]) => nonceKey(from, nonce));
    expect(new Set(keys).size).toBe(pairs.length);
  });
});

describe('DEFAULT_REPLAY_CAPACITY', () => {
  it('bounds each store to 100 000 entries', () => {
    expect(DEFAULT_REPLAY_CAPACITY).toBe(100_000);
  });
});
