/**
 * How a pipeline step ends a request: it throws an {@link InboundRefusal}
 * carrying the response status and the reason code, and handleInbound
 * turns it into an outcome with a constant body. Errors of the lower
 * layers are captured (never rethrown from a catch block) and mapped onto
 * refusals by the decision record's status map.
 */
import { KonsulinError } from '../errors';
import type { InboundReason } from './types';

/** Every status a refusal can carry (decision record "Inbound status map"). */
export type RefusalStatus = 400 | 401 | 403 | 409 | 413 | 429 | 500 | 503;

/** A refused request: the status to answer and the reason to log. */
export class InboundRefusal extends KonsulinError {
  declare readonly code: InboundReason;
  readonly status: RefusalStatus;

  /**
   * @param status - the response status
   * @param reason - the reason code (also the error code)
   */
  constructor(status: RefusalStatus, reason: InboundReason) {
    super(reason, 'inbound request refused');
    this.status = status;
  }
}

/** Ends the request with `status` and `reason`. */
export function refuse(status: RefusalStatus, reason: InboundReason): never {
  throw new InboundRefusal(status, reason);
}

/** What running a step produced: its value, or what it threw. */
export type Captured<T> =
  { readonly ok: true; readonly value: T } | { readonly ok: false; readonly error: unknown };

/** Awaits `promise` and captures its value or the reason it rejected with. */
export async function captureAsync<T>(promise: Promise<T>): Promise<Captured<T>> {
  try {
    return { ok: true, value: await promise };
  } catch (error) {
    return { ok: false, error };
  }
}
