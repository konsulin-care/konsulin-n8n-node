/**
 * Process-wide replay registry: one {@link ReplayState} and one
 * {@link FixedWindowRateLimiter} per party id, kept for the life of the
 * process. Node caches this module, so the trigger and the action node share
 * the same instances. State is per process and lost on restart (the restart
 * rule covers that); the number of entries is bounded by the configured
 * credentials, not by request input.
 */
import { FixedWindowRateLimiter } from './rate-limiter';
import { ReplayState } from './replay-state';

const REPLAY_STATES = new Map<string, ReplayState>();
const RATE_LIMITERS = new Map<string, FixedWindowRateLimiter>();

/**
 * The replay state of a party, created on first use with `createdAt = now`
 * (the anchor of the restart rule) and returned unchanged afterwards.
 *
 * @param partyId - our party id (the credential's `partyId`)
 * @param now - the current time, in Unix milliseconds; used only on creation
 * @throws ReplayError `replay.clock` when creating with a bad clock reading
 */
export function getReplayState(partyId: string, now: number): ReplayState {
  const existing = REPLAY_STATES.get(partyId);
  if (existing !== undefined) return existing;
  const created = new ReplayState({ createdAt: now });
  REPLAY_STATES.set(partyId, created);
  return created;
}

/**
 * The per-sender rate limiter of a party, created on first use.
 *
 * @param partyId - our party id (the credential's `partyId`)
 */
export function getRateLimiter(partyId: string): FixedWindowRateLimiter {
  const existing = RATE_LIMITERS.get(partyId);
  if (existing !== undefined) return existing;
  const created = new FixedWindowRateLimiter();
  RATE_LIMITERS.set(partyId, created);
  return created;
}

/**
 * TEST ONLY: forgets every party's replay state and rate limiter, so each
 * test starts from an empty registry with its own clock. Shipped code must
 * never call it (wiping the state would re-admit replays); a policy test
 * fails if any shipped source other than this module names it.
 */
export function resetReplayRegistryForTests(): void {
  REPLAY_STATES.clear();
  RATE_LIMITERS.clear();
}
