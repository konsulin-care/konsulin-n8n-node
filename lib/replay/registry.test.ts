import { beforeEach, describe, expect, it } from 'vitest';

import { errorCode } from '../../test/helpers/errors';
import { OTHER, SELF } from '../../test/helpers/gateway-tokens';
import { repoPath } from '../../test/helpers/repo';
import { ReplayError } from './errors';
import { FixedWindowRateLimiter } from './rate-limiter';
import { getRateLimiter, getReplayState, resetReplayRegistryForTests } from './registry';
import { ReplayState } from './replay-state';

const T0 = 1_767_225_600_000;

beforeEach(() => {
  resetReplayRegistryForTests();
});

describe('getReplayState', () => {
  it('creates one state per party, anchored at the first clock reading', () => {
    const state = getReplayState(SELF, T0);
    expect(state).toBeInstanceOf(ReplayState);
    expect(state.createdAt).toBe(T0);
  });

  it('returns the same state for the process lifetime, with a stable createdAt', () => {
    const state = getReplayState(SELF, T0);
    expect(getReplayState(SELF, T0 + 3_600_000)).toBe(state);
    expect(getReplayState(SELF, T0 - 1)).toBe(state);
    expect(state.createdAt).toBe(T0);
  });

  it('is one module instance for every importer', async () => {
    const again: unknown = await import(repoPath('lib/replay/registry.ts'));
    expect(again).toHaveProperty('getReplayState', getReplayState);
    expect(again).toHaveProperty('getRateLimiter', getRateLimiter);
  });

  it('keeps parties apart', () => {
    const ours = getReplayState(SELF, T0);
    const theirs = getReplayState(OTHER, T0 + 5);
    expect(theirs).not.toBe(ours);
    expect(theirs.createdAt).toBe(T0 + 5);
    ours.accept({ webhookId: 'wh-1', idUntil: T0 + 1000 }, T0);
    expect(theirs.lookup('wh-1', T0)).toEqual({ state: 'fresh' });
    expect(ours.lookup('wh-1', T0)).toEqual({ state: 'in-flight' });
  });

  it('creates nothing when the first clock reading is invalid', () => {
    expect(errorCode(() => getReplayState(SELF, Number.NaN), ReplayError)).toBe('replay.clock');
    expect(getReplayState(SELF, T0).createdAt).toBe(T0);
  });

  it('starts over only through the test reset hook', () => {
    const state = getReplayState(SELF, T0);
    resetReplayRegistryForTests();
    const next = getReplayState(SELF, T0 + 7);
    expect(next).not.toBe(state);
    expect(next.createdAt).toBe(T0 + 7);
  });
});

describe('getRateLimiter', () => {
  it('returns one limiter per party for the process lifetime', () => {
    const limiter = getRateLimiter(SELF);
    expect(limiter).toBeInstanceOf(FixedWindowRateLimiter);
    expect(getRateLimiter(SELF)).toBe(limiter);
  });

  it('keeps parties apart', () => {
    const ours = getRateLimiter(SELF);
    expect(ours.allow('pty-test-caller', 1, T0)).toBe(true);
    expect(getRateLimiter(OTHER).allow('pty-test-caller', 1, T0)).toBe(true);
    expect(ours.allow('pty-test-caller', 1, T0)).toBe(false);
  });

  it('is reset by the test reset hook', () => {
    const limiter = getRateLimiter(SELF);
    resetReplayRegistryForTests();
    expect(getRateLimiter(SELF)).not.toBe(limiter);
  });
});
