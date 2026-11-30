/**
 * Send Result. A sync invocation is answered in its own HTTP response
 * through n8n's `sendResponse`: 200, the compact JWE as raw bytes (n8n
 * then writes it unchanged, so the wire Content-Type is exactly
 * `application/jose`, decision C10) and an optional X-Quota-Remaining.
 * The deadline (13 s after arrival) is checked before and after sealing:
 * a late result is never sent, so the trigger's static 500 applies.
 *
 * An async result is posted to the gateway with the invocation's result
 * ticket: sealed once, then sent with one Idempotency-Key and identical
 * bytes on up to three attempts (decision C6). A ticket with less than
 * 60 s left, before or after sealing, is refused locally, so a ticket
 * that expires between retries can never read as `already_reported`
 * (decision C4).
 */
import type { IDataObject } from 'n8n-workflow';

import type { ReplyContext } from '../../../lib/envelope/reply-context';
import { postResult } from '../../../lib/gateway/post-result';
import { ActionError } from '../errors';
import type { OperationInput } from '../execute';
import {
  JOSE_CONTENT_TYPE,
  answerOnce,
  assertUnanswered,
  openReply,
  resultPayload,
  sealReply,
} from './reply';

/** Least ticket lifetime left for an async result to be sent, in milliseconds. */
export const TICKET_MARGIN_MS = 60_000;

/** X-Quota-Remaining values: 1 to 18 digits. */
const QUOTA = /^\d{1,18}$/;

/**
 * The X-Quota-Remaining value: undefined for an empty parameter; digits
 * (or a non-negative safe integer from an expression) as text.
 *
 * @throws ActionError `result.quota` for anything else
 */
function quotaOf(value: unknown): string | undefined {
  if (value === '') return undefined;
  const text =
    typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? String(value) : value;
  if (typeof text !== 'string' || !QUOTA.test(text)) throw new ActionError('result.quota');
  return text;
}

/** @throws ActionError `reply.deadline` once the sync deadline has passed */
function checkDeadline(reply: ReplyContext, nowMs: number): void {
  if (reply.deadline === undefined || nowMs > reply.deadline) {
    throw new ActionError('reply.deadline');
  }
}

/** Seals the result and answers the sync invocation (see the module comment). */
async function sendSync(
  input: OperationInput,
  reply: ReplyContext,
  quota: string | undefined,
): Promise<IDataObject> {
  checkDeadline(reply, input.deps.now());
  assertUnanswered(input, reply.webhookId);
  const jwe = await sealReply(input, reply, await resultPayload(input));
  checkDeadline(reply, input.deps.now());
  await answerOnce(input, reply.webhookId, {
    statusCode: 200,
    headers: {
      'content-type': JOSE_CONTENT_TYPE,
      ...(quota === undefined ? {} : { 'x-quota-remaining': quota }),
    },
    body: Buffer.from(jwe, 'ascii'),
  });
  return { status: 'sent', webhookId: reply.webhookId };
}

/** @throws ActionError `reply.ticket_expiring` with less than 60 s left on the ticket */
function checkTicketLife(expSeconds: number, nowMs: number): void {
  if (expSeconds * 1000 - nowMs < TICKET_MARGIN_MS) throw new ActionError('reply.ticket_expiring');
}

/** Seals the result once and posts it with the result ticket (see the module comment). */
async function sendAsync(
  input: OperationInput,
  reply: ReplyContext,
  quota: string | undefined,
): Promise<IDataObject> {
  const { resultTicket: ticket, resultTicketExp: exp, webhookId } = reply;
  if (quota !== undefined) throw new ActionError('reply.quota_async');
  if (ticket === undefined || exp === undefined) throw new ActionError('reply.no_ticket');
  checkTicketLife(exp, input.deps.now());
  const jwe = await sealReply(input, reply, await resultPayload(input));
  checkTicketLife(exp, input.deps.now());
  const { credential, transport, deps } = input;
  const outcome = await postResult(
    { webhookId, ticket, jwe },
    { origin: credential.origin, transport, sleep: deps.sleep },
  );
  return { status: outcome.status, webhookId };
}

/** Send Result: answers the item's invocation with its sealed result. */
export async function sendResult(input: OperationInput): Promise<IDataObject> {
  const reply = openReply(input);
  const quota = quotaOf(input.context.getNodeParameter('quotaRemaining', input.itemIndex, ''));
  return reply.mode === 'sync'
    ? await sendSync(input, reply, quota)
    : await sendAsync(input, reply, quota);
}
