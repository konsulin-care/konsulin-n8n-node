/**
 * Outcome builders. Every body is one of a few constant JSON texts, so no
 * request content (token, envelope, ticket, nonce or data) can ever reach
 * a response; the reason code is for logs only.
 */
import type { RefusalStatus } from './refusal';
import type { InboundOutcome, InboundReason } from './types';

/** The constant response bodies. */
export const BODIES = Object.freeze({
  accepted: '{"status":"accepted"}',
  duplicate: '{"status":"duplicate"}',
  received: '{"status":"received"}',
  rejected: '{"status":"rejected"}',
  unavailable: '{"status":"unavailable"}',
  error: '{"status":"error"}',
});

/** The settle of an outcome that reserved nothing. */
function settleNothing(): void {
  // Nothing was reserved, so nothing is kept or released.
}

/** The body of a refusal: error (500), unavailable (429, 503) or rejected (other 4xx). */
function refusalBody(status: RefusalStatus): string {
  if (status === 500) return BODIES.error;
  return status === 429 || status === 503 ? BODIES.unavailable : BODIES.rejected;
}

/** The webhookId member, present only once a token has verified. */
function withWebhookId(webhookId: string | undefined): { webhookId?: string } {
  return webhookId === undefined ? {} : { webhookId };
}

/**
 * A refusal answered at once, with nothing emitted and nothing to settle.
 *
 * @param webhookId - the verified webhook id, if the token verified
 */
export function rejection(
  status: RefusalStatus,
  reason: InboundReason,
  webhookId?: string,
): InboundOutcome {
  return Object.freeze({
    status,
    body: refusalBody(status),
    contentType: 'application/json',
    reason,
    ...withWebhookId(webhookId),
    respond: 'now',
    settle: settleNothing,
  });
}
