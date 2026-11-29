/**
 * Per-party dedupe state (decision record "Dedupe" and "Restart"): a
 * webhook-id store whose entries are in flight or done, and a (from, nonce)
 * store. Every method is synchronous, so a check and the write that follows
 * it cannot interleave with another request. Times are Unix MILLISECONDS.
 */
import { ExpiringStore } from './expiring-store';
import { ReplayError } from './errors';
import { DEFAULT_REPLAY_CAPACITY } from './retention';

/** Options of {@link ReplayState}. */
export interface ReplayStateOptions {
  /** When the state was created (the restart anchor), in Unix milliseconds. */
  readonly createdAt: number;
  /** Most entries per store; default {@link DEFAULT_REPLAY_CAPACITY}. */
  readonly capacity?: number;
}

/** What the webhook-id store holds for an id. */
export type WebhookIdState =
  | { readonly state: 'fresh' }
  | { readonly state: 'in-flight' }
  | { readonly state: 'done'; readonly status: number };

/** A (from, nonce) reservation: the key from `nonceKey` and its end. */
export interface NonceReservation {
  readonly key: string;
  /** End of the reservation, in Unix milliseconds (see `nonceRetention`). */
  readonly until: number;
}

/** Input of {@link ReplayState.accept}. Events carry no nonce. */
export interface AcceptInput {
  /** The verified `webhook_id` claim. */
  readonly webhookId: string;
  /** End of the id reservation, in Unix milliseconds (see `webhookIdRetention`). */
  readonly idUntil: number;
  readonly nonce?: NonceReservation;
}

/**
 * Handle of one accepted delivery, passed back to settle it. Only the exact
 * object `accept` returned settles anything; an equal copy does not.
 */
export interface Reservation {
  readonly webhookId: string;
  readonly nonceKey: string | undefined;
}

/**
 * Result of {@link ReplayState.accept}. `duplicate` names which store
 * matched, so the inbound layer can tell a repeated delivery (`webhook-id`)
 * from a replayed envelope (`nonce`).
 */
export type AcceptResult =
  | { readonly kind: 'ok'; readonly reservation: Reservation }
  | { readonly kind: 'duplicate'; readonly of: 'webhook-id' | 'nonce' }
  | { readonly kind: 'full' };

/** How a delivery ended: the response status sent, or `aborted` when none was. */
export type SettleOutcome = number | 'aborted';

/**
 * True for a status that is a final answer the gateway will not retry:
 * any 2xx, or any 4xx except 429.
 */
function isFinalStatus(outcome: SettleOutcome): outcome is number {
  if (outcome === 'aborted' || !Number.isInteger(outcome)) return false;
  return (
    (outcome >= 200 && outcome <= 299) || (outcome >= 400 && outcome <= 499 && outcome !== 429)
  );
}

interface IdEntry {
  readonly reservation: Reservation;
  /** The final status once done; undefined while in flight. */
  status: number | undefined;
}

const FRESH: WebhookIdState = { state: 'fresh' };
const IN_FLIGHT: WebhookIdState = { state: 'in-flight' };
const DUPLICATE_ID: AcceptResult = { kind: 'duplicate', of: 'webhook-id' };
const DUPLICATE_NONCE: AcceptResult = { kind: 'duplicate', of: 'nonce' };
const FULL: AcceptResult = { kind: 'full' };

/** True for a clock reading: a non-negative safe integer of milliseconds. */
function isClock(value: number): boolean {
  return Number.isSafeInteger(value) && value >= 0;
}

/** True for a reservation end: a safe integer after `now`. */
function isEnd(until: number, now: number): boolean {
  return Number.isSafeInteger(until) && until > now;
}

function isKey(value: unknown): value is string {
  return typeof value === 'string' && value !== '';
}

/** Refuses a malformed accept call before anything is read or written. */
function checkAcceptInput(input: AcceptInput, now: number): void {
  if (!isClock(now)) throw new ReplayError('replay.clock');
  if (!isKey(input.webhookId) || !isEnd(input.idUntil, now)) throw new ReplayError('replay.input');
  const { nonce } = input;
  if (nonce !== undefined && (!isKey(nonce.key) || !isEnd(nonce.until, now))) {
    throw new ReplayError('replay.input');
  }
}

/**
 * The dedupe state of one party. Webhook ids are `in-flight` from accept
 * until settled, then `done(status)` or released. Nothing is ever evicted:
 * a full store makes `accept` answer `full` (the inbound layer's 503).
 */
export class ReplayState {
  /** When this state was created, in Unix milliseconds (the restart anchor). */
  readonly createdAt: number;

  readonly #ids: ExpiringStore<IdEntry>;
  readonly #nonces: ExpiringStore<Reservation>;

  /** @param options - restart anchor and optional per-store capacity */
  constructor(options: ReplayStateOptions) {
    if (!isClock(options.createdAt)) throw new ReplayError('replay.clock');
    const capacity = options.capacity ?? DEFAULT_REPLAY_CAPACITY;
    this.#ids = new ExpiringStore(capacity);
    this.#nonces = new ExpiringStore(capacity);
    this.createdAt = options.createdAt;
  }

  /**
   * The state of a webhook id. An expired entry is fresh (and dropped).
   *
   * @param webhookId - the verified `webhook_id` claim
   * @param now - the current time, in Unix milliseconds
   */
  lookup(webhookId: string, now: number): WebhookIdState {
    const entry = this.#ids.get(webhookId, now);
    if (entry === undefined) return FRESH;
    return entry.status === undefined ? IN_FLIGHT : { state: 'done', status: entry.status };
  }

  /**
   * True while a (from, nonce) pair is reserved.
   *
   * @param key - the pair's key from `nonceKey`
   * @param now - the current time, in Unix milliseconds
   */
  seen(key: string, now: number): boolean {
    return this.#nonces.get(key, now) !== undefined;
  }

  /**
   * Atomically reserves a webhook id (as in flight) and, for invocations,
   * its nonce. In order: the id must not be live, the nonce must not be
   * live, and both stores must have room (expired entries are swept first);
   * only then are both written. Any refusal writes nothing.
   *
   * @param input - the id, the nonce if any, and when each reservation ends
   * @param now - the current time, in Unix milliseconds
   * @throws ReplayError `replay.clock` or `replay.input` for a malformed call
   */
  accept(input: AcceptInput, now: number): AcceptResult {
    checkAcceptInput(input, now);
    const { webhookId, nonce } = input;
    if (this.#ids.get(webhookId, now) !== undefined) return DUPLICATE_ID;
    if (nonce !== undefined && this.#nonces.get(nonce.key, now) !== undefined) {
      return DUPLICATE_NONCE;
    }
    if (!this.#ids.hasRoom(now) || (nonce !== undefined && !this.#nonces.hasRoom(now))) {
      return FULL;
    }
    const reservation: Reservation = Object.freeze({ webhookId, nonceKey: nonce?.key });
    this.#ids.set(webhookId, { reservation, status: undefined }, input.idUntil);
    if (nonce !== undefined) this.#nonces.set(nonce.key, reservation, nonce.until);
    return { kind: 'ok', reservation };
  }

  /**
   * Records how an accepted delivery ended. A final answer (2xx, or 4xx
   * other than 429) marks the id `done(status)`, keeping its expiry and
   * its nonce reservation. Anything else (429, 5xx, `aborted`, or a status
   * that proves no final answer) releases the id and its nonce, so the
   * gateway's retry is processed. Only the first settle of a reservation
   * counts; a stale, copied or expired reservation is a no-op. Never
   * throws, so it is safe in a response `finish`/`close` listener.
   *
   * @param reservation - the object `accept` returned
   * @param outcome - the response status sent, or `aborted` if none was
   * @param now - the current time, in Unix milliseconds
   */
  settle(reservation: Reservation, outcome: SettleOutcome, now: number): void {
    const entry = this.#ids.get(reservation.webhookId, now);
    if (entry?.reservation !== reservation || entry.status !== undefined) return;
    if (isFinalStatus(outcome)) {
      entry.status = outcome;
      return;
    }
    this.#ids.delete(reservation.webhookId);
    const { nonceKey } = reservation;
    if (nonceKey !== undefined && this.#nonces.get(nonceKey, now) === reservation) {
      this.#nonces.delete(nonceKey);
    }
  }
}
