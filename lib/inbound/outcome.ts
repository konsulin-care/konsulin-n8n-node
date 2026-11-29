/**
 * Outcome builders. Every body is one of a few constant JSON texts, so no
 * request content (token, envelope, ticket, nonce or data) can ever reach
 * a response; the reason code is for logs only.
 */
import type { SettleOutcome } from '../replay/replay-state';
import type { RefusalStatus } from './refusal';
import type { InboundEmit, InboundOutcome, InboundReason } from './types';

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

/** How an accepted request is answered. */
export type Acceptance = 'immediately' | 'deferred' | 'received';

const ACCEPTANCES = {
  immediately: { status: 200, body: BODIES.accepted, respond: 'now', reason: 'accepted' },
  deferred: { status: 500, body: BODIES.error, respond: 'deferred', reason: 'accepted' },
  received: { status: 202, body: BODIES.received, respond: 'now', reason: 'received' },
} as const;

/**
 * An accepted request: an invocation answered at once (200 accepted) or
 * deferred to the workflow with the 500 fallback n8n answers if it never
 * does, or a gateway event (202 received).
 *
 * @param settle - reports the status finally sent, or `aborted`
 */
export function acceptance(
  how: Acceptance,
  webhookId: string,
  emit: InboundEmit,
  settle: (outcome: SettleOutcome) => void,
): InboundOutcome {
  return Object.freeze({
    ...ACCEPTANCES[how],
    contentType: 'application/json',
    webhookId,
    emit,
    settle,
  });
}

/**
 * The answer to a repeated delivery that already completed: the gateway
 * counts it as delivered (200 for async, 202 for events), nothing is
 * emitted and nothing is reserved.
 */
export function duplicate(status: 200 | 202, webhookId: string): InboundOutcome {
  return Object.freeze({
    status,
    body: BODIES.duplicate,
    contentType: 'application/json',
    reason: 'replay.duplicate',
    webhookId,
    respond: 'now',
    settle: settleNothing,
  });
}

/** What may be logged about an outcome (decision record "Inbound status map"). */
export interface InboundLogFields {
  readonly reason: InboundReason;
  readonly status: number;
  /** Only once the token has verified. */
  readonly webhookId?: string;
}

/**
 * The fields an adapter may log for an outcome: its reason code, status
 * and, once verified, the webhook id. Never the body, the item or any
 * request content. The webhook id is gateway-signed but arbitrary text:
 * log it as a quoted (JSON-escaped) value.
 */
export function logFields(outcome: InboundOutcome): InboundLogFields {
  const { reason, status, webhookId } = outcome;
  return Object.freeze({ reason, status, ...withWebhookId(webhookId) });
}
