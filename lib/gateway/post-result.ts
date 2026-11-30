/**
 * Async result delivery (`Send Result`, async mode): `POST
 * /v1/webhooks/{id}/result` with the single-use result ticket as Bearer
 * and `{"result": <compact JWE>}`. The body bytes are built once from the
 * already-sealed JWE (decision C6) and sent with one Idempotency-Key on
 * every attempt (at most three), so a retry can only replay, never apply
 * a second result.
 *
 * Decision C4: `401 GW-HOOK-007` means "ticket invalid or already used".
 * It counts as `already_reported` only on attempt 2 or later of this
 * send, after one of our own earlier attempts failed in transit (network
 * failure, timeout or 5xx): our lost attempt then most likely spent the
 * ticket. On attempt 1, or after 429s only, it is an error.
 */
import { MAX_COMPACT_JWS_LENGTH } from '../jws/compact';
import {
  GatewayError,
  GatewayRequestError,
  GatewayUnavailableError,
  PaymentRequiredError,
} from './errors';
import { newIdempotencyKey } from './idempotency';
import type { RandomBytes } from './idempotency';
import { positiveIntegerOption } from './options';
import { buildGatewayUrl, isSafePathId } from './request-url';
import { MAX_ATTEMPTS, classifyStatus, parseErrorCode, withRetries } from './retry-policy';
import type { Sleep } from './retry-policy';
import { DEFAULT_TIMEOUT_MS, MAX_RESPONSE_BYTES, sendAttempt } from './transport';
import type { HttpRequest, Transport } from './transport';

/** The gateway code of an invalid or already used result ticket. */
export const TICKET_REJECTED_CODE = 'GW-HOOK-007';

/** What to deliver. */
export interface PostResultInput {
  /** The delivery's webhook id. */
  readonly webhookId: string;
  /** The single-use `ks-result+jwt` from the invocation. */
  readonly ticket: string;
  /** The result, already sealed to the caller (compact JWE, empty encrypted key). */
  readonly jwe: string;
}

/** The seams a result delivery runs with. */
export interface PostResultDeps {
  /** The credential's gateway URL. */
  readonly origin: string;
  readonly transport: Transport;
  /** Waits between attempts. */
  readonly sleep: Sleep;
  /** Per-attempt timeout; default 10 s. */
  readonly timeoutMs?: number;
  /** Random source for the Idempotency-Key (tests only). */
  readonly randomBytes?: RandomBytes;
}

/** How a delivery ended: accepted now, or already reported by our own lost attempt (C4). */
export interface PostResultOutcome {
  readonly status: 'accepted' | 'already_reported';
  /** The attempt that got the final answer. */
  readonly attempts: number;
  /** The Idempotency-Key every attempt carried. */
  readonly idempotencyKey: string;
}

const COMPACT_JWS = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
const COMPACT_JWE = /^[A-Za-z0-9_-]+\.\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

/** Validates the input and builds the one request every attempt sends. */
function buildRequest(input: PostResultInput, deps: PostResultDeps, key: string): HttpRequest {
  const valid =
    isSafePathId(input.webhookId) &&
    input.ticket.length <= MAX_COMPACT_JWS_LENGTH &&
    COMPACT_JWS.test(input.ticket) &&
    COMPACT_JWE.test(input.jwe);
  if (!valid) throw new GatewayError('gateway.input');
  const path = `/v1/webhooks/${encodeURIComponent(input.webhookId)}/result`;
  return Object.freeze({
    method: 'POST',
    url: buildGatewayUrl(deps.origin, path),
    headers: Object.freeze({
      Accept: 'application/json',
      Authorization: `Bearer ${input.ticket}`,
      'Content-Type': 'application/json',
      'Idempotency-Key': key,
    }),
    body: Buffer.from(JSON.stringify({ result: input.jwe }), 'utf8'),
    timeoutMs: positiveIntegerOption(deps.timeoutMs, DEFAULT_TIMEOUT_MS),
    maxResponseBytes: MAX_RESPONSE_BYTES,
  });
}

/**
 * Delivers an async result.
 *
 * @throws GatewayError `gateway.input` or `gateway.origin` before any request;
 *   PaymentRequiredError (402); GatewayRequestError for a refusal (including
 *   401 GW-HOOK-007 outside the C4 rule and 422 GW-HOOK-008);
 *   GatewayUnavailableError when no attempt got a final answer (outcome
 *   unknown); GatewayError `gateway.response_size` or `gateway.transport`
 */
export async function postResult(
  input: PostResultInput,
  deps: PostResultDeps,
): Promise<PostResultOutcome> {
  const idempotencyKey = newIdempotencyKey(deps.randomBytes);
  const request = buildRequest(input, deps, idempotencyKey);
  let failedInTransit = false;
  let lastStatus: number | undefined;
  let attempts = 0;
  const status = await withRetries(deps.sleep, async (attempt) => {
    attempts = attempt;
    const outcome = await sendAttempt(deps.transport, request);
    if (outcome.kind === 'in_transit') {
      failedInTransit = true;
      lastStatus = undefined;
      return undefined;
    }
    const { status: httpStatus, body } = outcome.response;
    lastStatus = httpStatus;
    const statusClass = classifyStatus(httpStatus);
    if (statusClass === 'ok') return 'accepted';
    const code = parseErrorCode(body);
    if (httpStatus === 401 && code === TICKET_REJECTED_CODE && attempt >= 2 && failedInTransit) {
      return 'already_reported';
    }
    if (statusClass === 'retry') {
      if (httpStatus >= 500) failedInTransit = true;
      return undefined;
    }
    if (statusClass === 'payment_required') throw new PaymentRequiredError(code);
    throw new GatewayRequestError(httpStatus, code);
  });
  if (status === undefined) throw new GatewayUnavailableError(MAX_ATTEMPTS, lastStatus);
  return { status, attempts, idempotencyKey };
}
