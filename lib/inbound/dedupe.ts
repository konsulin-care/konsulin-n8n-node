/**
 * The replay-state steps shared by invocations and events (decision
 * record "Dedupe"): the duplicate lookup that opens the synchronous
 * block, the reservation that closes it, and the settle that keeps or
 * releases the delivery once its response status is known.
 */
import type { AcceptInput, Reservation, SettleOutcome } from '../replay/replay-state';
import { capture, refuse } from './refusal';
import type { InboundDeps } from './types';

/**
 * The duplicate lookup: 503 `replay.in_flight` while the same webhook id
 * is in flight; true when it is done (the caller answers the duplicate),
 * false when it is fresh.
 *
 * @param nowMs - the block's clock reading, in Unix milliseconds
 * @throws InboundRefusal 503 for an id in flight
 */
export function isDone(deps: InboundDeps, webhookId: string, nowMs: number): boolean {
  const { state } = deps.replay.lookup(webhookId, nowMs);
  if (state === 'in-flight') refuse(503, 'replay.in_flight');
  return state === 'done';
}

/**
 * Reserves the webhook id (and the nonce, for invocations) atomically:
 * a full store is 503 `replay.full` (nothing is evicted); an id reserved
 * since the lookup is 503 `replay.in_flight`; a nonce reserved since the
 * nonce check is 400 `envelope.nonce_replay`.
 *
 * @throws InboundRefusal when nothing was reserved
 */
export function reserve(deps: InboundDeps, input: AcceptInput, nowMs: number): Reservation {
  const result = deps.replay.accept(input, nowMs);
  if (result.kind === 'full') refuse(503, 'replay.full');
  if (result.kind === 'duplicate') {
    if (result.of === 'nonce') refuse(400, 'envelope.nonce_replay');
    refuse(503, 'replay.in_flight');
  }
  return result.reservation;
}

/**
 * The settle of an accepted delivery: it reports the status finally sent
 * (or `aborted`) on the dependency clock, and never throws, even if the
 * clock does, so it is safe in a response `finish`/`close` listener.
 */
export function settlerOf(
  deps: InboundDeps,
  reservation: Reservation,
): (outcome: SettleOutcome) => void {
  return (outcome) => {
    capture(() => {
      deps.replay.settle(reservation, outcome, deps.now());
    });
  };
}
