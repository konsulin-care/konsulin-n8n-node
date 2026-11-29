import { describe, expect, it } from 'vitest';

import { errorCode } from '../../test/helpers/errors';
import { ReplayError } from './errors';
import { ReplayState } from './replay-state';
import type { AcceptInput } from './replay-state';
import { nonceKey } from './retention';

const T0 = 1_767_225_600_000;
const HOUR = 3_600_000;
const N1 = nonceKey('pty-test-caller', 'nonce-1');
const N2 = nonceKey('pty-test-caller', 'nonce-2');

/** An invocation reservation: id kept 24 h, nonce kept 10 min. */
function invocation(webhookId: string, key: string, now = T0): AcceptInput {
  return { webhookId, idUntil: now + 24 * HOUR, nonce: { key, until: now + 600_000 } };
}

const fresh = (capacity?: number): ReplayState =>
  new ReplayState(capacity === undefined ? { createdAt: T0 } : { createdAt: T0, capacity });

describe('ReplayState construction', () => {
  it('keeps createdAt as the restart anchor', () => {
    expect(fresh().createdAt).toBe(T0);
  });

  it.each([Number.NaN, -1, 1.5, Number.POSITIVE_INFINITY])('refuses createdAt %s', (createdAt) => {
    expect(errorCode(() => new ReplayState({ createdAt }), ReplayError)).toBe('replay.clock');
  });

  it.each([0, 1.5, -3])('refuses capacity %s', (capacity) => {
    expect(errorCode(() => fresh(capacity), ReplayError)).toBe('replay.capacity');
  });
});

describe('ReplayState accept and lookup', () => {
  it('moves a webhook id from fresh to in-flight and reserves its nonce', () => {
    const state = fresh();
    expect(state.lookup('wh-1', T0)).toEqual({ state: 'fresh' });
    expect(state.seen(N1, T0)).toBe(false);
    const result = state.accept(invocation('wh-1', N1), T0);
    expect(result).toEqual({ kind: 'ok', reservation: { webhookId: 'wh-1', nonceKey: N1 } });
    expect(state.lookup('wh-1', T0)).toEqual({ state: 'in-flight' });
    expect(state.seen(N1, T0)).toBe(true);
  });

  it('reports a duplicate webhook id while in flight and writes nothing', () => {
    const state = fresh();
    state.accept(invocation('wh-1', N1), T0);
    expect(state.accept(invocation('wh-1', N2), T0)).toEqual({
      kind: 'duplicate',
      of: 'webhook-id',
    });
    expect(state.seen(N2, T0)).toBe(false);
  });

  it('reports a nonce replayed under another webhook id and writes nothing', () => {
    const state = fresh();
    state.accept(invocation('wh-1', N1), T0);
    expect(state.accept(invocation('wh-2', N1), T0)).toEqual({ kind: 'duplicate', of: 'nonce' });
    expect(state.lookup('wh-2', T0)).toEqual({ state: 'fresh' });
  });

  it('checks the webhook id before the nonce', () => {
    const state = fresh();
    state.accept(invocation('wh-1', N1), T0);
    expect(state.accept(invocation('wh-1', N1), T0)).toEqual({
      kind: 'duplicate',
      of: 'webhook-id',
    });
  });

  it('accepts an event with no nonce', () => {
    const state = fresh(1);
    expect(state.accept({ webhookId: 'ev-1', idUntil: T0 + HOUR }, T0)).toEqual({
      kind: 'ok',
      reservation: { webhookId: 'ev-1', nonceKey: undefined },
    });
    expect(state.lookup('ev-1', T0)).toEqual({ state: 'in-flight' });
  });

  it('treats an expired webhook id as fresh and removes it', () => {
    const state = fresh();
    state.accept({ webhookId: 'wh-1', idUntil: T0 + 10 }, T0);
    expect(state.lookup('wh-1', T0 + 9)).toEqual({ state: 'in-flight' });
    expect(state.lookup('wh-1', T0 + 10)).toEqual({ state: 'fresh' });
    expect(state.accept({ webhookId: 'wh-1', idUntil: T0 + 20 }, T0 + 10)).toMatchObject({
      kind: 'ok',
    });
  });

  it('forgets a nonce at the end of its retention', () => {
    const state = fresh();
    state.accept(invocation('wh-1', N1), T0);
    expect(state.seen(N1, T0 + 599_999)).toBe(true);
    expect(state.seen(N1, T0 + 600_000)).toBe(false);
    expect(state.accept(invocation('wh-2', N1, T0 + 600_000), T0 + 600_000)).toMatchObject({
      kind: 'ok',
    });
  });

  it('keeps entries live when the clock is not a number', () => {
    const state = fresh();
    state.accept(invocation('wh-1', N1), T0);
    expect(state.lookup('wh-1', Number.NaN)).toEqual({ state: 'in-flight' });
    expect(state.seen(N1, Number.NaN)).toBe(true);
  });
});

describe('ReplayState capacity', () => {
  it('answers full once a store is at capacity and writes nothing', () => {
    const state = fresh(2);
    state.accept(invocation('wh-1', N1), T0);
    state.accept(invocation('wh-2', N2), T0);
    const n3 = nonceKey('pty-test-caller', 'nonce-3');
    expect(state.accept(invocation('wh-3', n3), T0)).toEqual({ kind: 'full' });
    expect(state.lookup('wh-3', T0)).toEqual({ state: 'fresh' });
    expect(state.seen(n3, T0)).toBe(false);
  });

  it('writes neither entry when the id store has room but the nonce store is full', () => {
    const state = fresh(1);
    state.accept({ webhookId: 'wh-1', idUntil: T0 + 1, nonce: { key: N1, until: T0 + HOUR } }, T0);
    expect(state.accept(invocation('wh-2', N2, T0 + 1), T0 + 1)).toEqual({ kind: 'full' });
    expect(state.lookup('wh-2', T0 + 1)).toEqual({ state: 'fresh' });
    expect(state.seen(N2, T0 + 1)).toBe(false);
  });

  it('writes neither entry when the nonce store has room but the id store is full', () => {
    const state = fresh(1);
    state.accept({ webhookId: 'ev-1', idUntil: T0 + HOUR }, T0);
    expect(state.accept(invocation('wh-2', N2), T0)).toEqual({ kind: 'full' });
    expect(state.seen(N2, T0)).toBe(false);
  });

  it('frees capacity once entries expire, never by eviction', () => {
    const state = fresh(1);
    state.accept({ webhookId: 'wh-1', idUntil: T0 + HOUR, nonce: { key: N1, until: T0 + 10 } }, T0);
    const before = T0 + HOUR - 1;
    expect(state.accept(invocation('wh-2', N2, before), before)).toEqual({ kind: 'full' });
    expect(state.lookup('wh-1', before)).toEqual({ state: 'in-flight' });
    const later = T0 + HOUR;
    expect(state.accept(invocation('wh-2', N2, later), later)).toMatchObject({ kind: 'ok' });
  });

  it('defaults to 100 000 entries per store', () => {
    const state = fresh();
    for (let i = 0; i < 100_000; i += 1) {
      state.accept(invocation(`wh-${String(i)}`, `n-${String(i)}`), T0);
    }
    expect(state.accept(invocation('wh-x', 'n-x'), T0)).toEqual({ kind: 'full' });
  });
});

describe('ReplayState accept input', () => {
  const cases: [string, AcceptInput][] = [
    ['an empty webhook id', { webhookId: '', idUntil: T0 + 1 }],
    ['a non-string webhook id', { webhookId: 7 as unknown as string, idUntil: T0 + 1 }],
    ['an id end at now', { webhookId: 'wh-1', idUntil: T0 }],
    ['an id end that is not a number', { webhookId: 'wh-1', idUntil: Number.NaN }],
    ['a fractional id end', { webhookId: 'wh-1', idUntil: T0 + 0.5 }],
    [
      'an empty nonce key',
      { webhookId: 'wh-1', idUntil: T0 + 1, nonce: { key: '', until: T0 + 1 } },
    ],
    ['a nonce end at now', { webhookId: 'wh-1', idUntil: T0 + 1, nonce: { key: N1, until: T0 } }],
    [
      'a nonce end that is not a number',
      { webhookId: 'wh-1', idUntil: T0 + 1, nonce: { key: N1, until: Number.NaN } },
    ],
  ];

  it.each(cases)('refuses %s before writing anything', (_name, input) => {
    const state = fresh();
    expect(errorCode(() => state.accept(input, T0), ReplayError)).toBe('replay.input');
    expect(state.lookup('wh-1', T0)).toEqual({ state: 'fresh' });
    expect(state.seen(N1, T0)).toBe(false);
  });

  it.each([Number.NaN, -1, 1.5])('refuses the clock reading %s', (now) => {
    const state = fresh();
    expect(errorCode(() => state.accept(invocation('wh-1', N1), now), ReplayError)).toBe(
      'replay.clock',
    );
    expect(state.lookup('wh-1', T0)).toEqual({ state: 'fresh' });
  });
});
