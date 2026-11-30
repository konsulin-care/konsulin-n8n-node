import { describe, expect, it } from 'vitest';

import { ReplayState } from './replay-state';
import type { AcceptInput, Reservation } from './replay-state';
import { nonceKey } from './retention';

const T0 = 1_767_225_600_000;
const HOUR = 3_600_000;
const N1 = nonceKey('pty-test-caller', 'nonce-1');

function invocation(webhookId: string, key: string, now = T0): AcceptInput {
  return { webhookId, idUntil: now + 24 * HOUR, nonce: { key, until: now + 600_000 } };
}

/** Accepts `input` and returns its reservation; fails on any other result. */
function reserve(state: ReplayState, input: AcceptInput, now = T0): Reservation {
  const result = state.accept(input, now);
  if (result.kind !== 'ok') throw new Error(`expected ok, got ${result.kind}`);
  return result.reservation;
}

/** A state with wh-1 / N1 accepted and in flight. */
function inFlight(): { state: ReplayState; reservation: Reservation } {
  const state = new ReplayState({ createdAt: T0 });
  return { state, reservation: reserve(state, invocation('wh-1', N1)) };
}

describe('ReplayState settle as done', () => {
  it.each([200, 202, 299, 400, 401, 402, 403, 404, 409, 413, 499])(
    'status %s marks the id done and keeps the nonce reserved',
    (status) => {
      const { state, reservation } = inFlight();
      state.settle(reservation, status, T0);
      expect(state.lookup('wh-1', T0)).toEqual({ state: 'done', status });
      expect(state.seen(N1, T0)).toBe(true);
      expect(state.accept(invocation('wh-1', N1), T0)).toEqual({
        kind: 'duplicate',
        of: 'webhook-id',
      });
      expect(state.accept(invocation('wh-2', N1), T0)).toEqual({ kind: 'duplicate', of: 'nonce' });
    },
  );

  it('keeps the expiry the id was accepted with', () => {
    const state = new ReplayState({ createdAt: T0 });
    const reservation = reserve(state, { webhookId: 'wh-1', idUntil: T0 + HOUR });
    state.settle(reservation, 200, T0 + 1);
    expect(state.lookup('wh-1', T0 + HOUR - 1)).toEqual({ state: 'done', status: 200 });
    expect(state.lookup('wh-1', T0 + HOUR)).toEqual({ state: 'fresh' });
  });
});

describe('ReplayState settle as released', () => {
  it.each<number | 'aborted'>([429, 500, 502, 503, 504, 599, 'aborted'])(
    '%s releases the id and the nonce so the gateway retry is processed',
    (outcome) => {
      const { state, reservation } = inFlight();
      state.settle(reservation, outcome, T0);
      expect(state.lookup('wh-1', T0)).toEqual({ state: 'fresh' });
      expect(state.seen(N1, T0)).toBe(false);
      expect(state.accept(invocation('wh-1', N1, T0 + 1), T0 + 1)).toMatchObject({ kind: 'ok' });
    },
  );

  it.each([100, 199, 204.5, 300, 302, 600, Number.NaN, -200])(
    'status %s, which proves no final answer, releases too',
    (status) => {
      const { state, reservation } = inFlight();
      state.settle(reservation, status, T0);
      expect(state.lookup('wh-1', T0)).toEqual({ state: 'fresh' });
      expect(state.seen(N1, T0)).toBe(false);
    },
  );

  it('releases an event that carries no nonce', () => {
    const state = new ReplayState({ createdAt: T0 });
    const reservation = reserve(state, { webhookId: 'ev-1', idUntil: T0 + HOUR });
    state.settle(reservation, 503, T0);
    expect(state.lookup('ev-1', T0)).toEqual({ state: 'fresh' });
  });
});

describe('ReplayState settle is first-wins', () => {
  it('ignores a second settle after done', () => {
    const { state, reservation } = inFlight();
    state.settle(reservation, 200, T0);
    state.settle(reservation, 503, T0);
    expect(state.lookup('wh-1', T0)).toEqual({ state: 'done', status: 200 });
    expect(state.seen(N1, T0)).toBe(true);
  });

  it('ignores a second settle after a release', () => {
    const { state, reservation } = inFlight();
    state.settle(reservation, 503, T0);
    state.settle(reservation, 200, T0);
    expect(state.lookup('wh-1', T0)).toEqual({ state: 'fresh' });
    expect(state.seen(N1, T0)).toBe(false);
  });

  it('never lets a stale reservation settle the retry that re-accepted the id', () => {
    const { state, reservation: first } = inFlight();
    state.settle(first, 503, T0);
    const retry = reserve(state, invocation('wh-1', N1, T0 + 1), T0 + 1);
    state.settle(first, 'aborted', T0 + 2);
    state.settle(first, 200, T0 + 2);
    expect(state.lookup('wh-1', T0 + 2)).toEqual({ state: 'in-flight' });
    expect(state.seen(N1, T0 + 2)).toBe(true);
    state.settle(retry, 202, T0 + 3);
    expect(state.lookup('wh-1', T0 + 3)).toEqual({ state: 'done', status: 202 });
  });

  it('ignores a copy of a reservation that accept did not return', () => {
    const { state } = inFlight();
    state.settle({ webhookId: 'wh-1', nonceKey: N1 }, 503, T0);
    expect(state.lookup('wh-1', T0)).toEqual({ state: 'in-flight' });
    expect(state.seen(N1, T0)).toBe(true);
  });

  it('ignores a reservation whose id has expired', () => {
    const state = new ReplayState({ createdAt: T0 });
    const reservation = reserve(state, { webhookId: 'wh-1', idUntil: T0 + 10 });
    state.settle(reservation, 200, T0 + 10);
    expect(state.lookup('wh-1', T0 + 10)).toEqual({ state: 'fresh' });
  });

  it('leaves a nonce that another delivery reserved after ours expired', () => {
    const state = new ReplayState({ createdAt: T0 });
    const ours = reserve(state, {
      webhookId: 'wh-1',
      idUntil: T0 + HOUR,
      nonce: { key: N1, until: T0 + 10 },
    });
    reserve(state, invocation('wh-2', N1, T0 + 10), T0 + 10);
    state.settle(ours, 503, T0 + 20);
    expect(state.lookup('wh-1', T0 + 20)).toEqual({ state: 'fresh' });
    expect(state.seen(N1, T0 + 20)).toBe(true);
  });
});
