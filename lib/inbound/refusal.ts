/**
 * How a pipeline step ends a request: it throws an {@link InboundRefusal}
 * carrying the response status and the reason code, and handleInbound
 * turns it into an outcome with a constant body. Errors of the lower
 * layers are captured (never rethrown from a catch block) and mapped onto
 * refusals by the decision record's status map.
 */
import { EnvelopeError, ReplyHandleError } from '../envelope/errors';
import { KonsulinError } from '../errors';
import { TokenError } from '../tokens/errors';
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

/** Runs `fn` and captures its value or the error it threw. */
export function capture<T>(fn: () => T): Captured<T> {
  try {
    return { ok: true, value: fn() };
  } catch (error) {
    return { ok: false, error };
  }
}

/** Awaits `promise` and captures its value or the reason it rejected with. */
export async function captureAsync<T>(promise: Promise<T>): Promise<Captured<T>> {
  try {
    return { ok: true, value: await promise };
  } catch (error) {
    return { ok: false, error };
  }
}

const UNEXPECTED = (): InboundRefusal => new InboundRefusal(500, 'internal.unexpected');

/**
 * The refusal for a failed delivery or event token: 503 when the gateway
 * keys are unavailable (retryable), else 401 with the token rule.
 */
export function tokenRefusal(error: unknown): InboundRefusal {
  if (!(error instanceof TokenError)) return UNEXPECTED();
  return new InboundRefusal(error.retryable ? 503 : 401, error.code);
}

/**
 * The refusal for a failed result ticket: like a token, with the rule
 * named `ticket.<rule>` (503 `ticket.keys_unavailable`, else 401).
 */
export function ticketRefusal(error: unknown): InboundRefusal {
  if (!(error instanceof TokenError)) return UNEXPECTED();
  const reason = error.code.replace(/^token\./, 'ticket.') as InboundReason;
  return new InboundRefusal(error.retryable ? 503 : 401, reason);
}

/** Envelope codes that are our own configuration or programming errors. */
const ENVELOPE_INTERNAL: ReadonlySet<string> = new Set(['envelope.max_age', 'envelope.seal_input']);

/**
 * The refusal for a failed bound envelope: 413 for oversized data, 409
 * for a wrapper sealed before the replay store started, 500 for our own
 * configuration error, 400 for every other JWE or wrapper failure.
 */
export function envelopeRefusal(error: unknown): InboundRefusal {
  if (!(error instanceof EnvelopeError)) return UNEXPECTED();
  if (error.code === 'envelope.data_size') return new InboundRefusal(413, error.code);
  if (error.code === 'envelope.pre_restart') return new InboundRefusal(409, error.code);
  if (ENVELOPE_INTERNAL.has(error.code)) return new InboundRefusal(500, error.code);
  return new InboundRefusal(400, error.code);
}

/**
 * The refusal for a reply handle that cannot be sealed. Its context is
 * built from verified values, so `reply.context` means the handle would
 * exceed its length limit (a very long verified ticket): 413. Anything
 * else is unexpected (the key was checked up front).
 */
export function replyRefusal(error: unknown): InboundRefusal {
  if (error instanceof ReplyHandleError && error.code === 'reply.context') {
    return new InboundRefusal(413, 'reply.too_large');
  }
  return UNEXPECTED();
}
