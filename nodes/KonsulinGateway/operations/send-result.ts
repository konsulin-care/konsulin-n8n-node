/**
 * Send Result. A sync invocation is answered in its own HTTP response
 * through n8n's `sendResponse`: 200, the compact JWE as raw bytes (n8n
 * then writes it unchanged, so the wire Content-Type is exactly
 * `application/jose`, decision C10) and an optional X-Quota-Remaining.
 * The deadline (13 s after arrival) is checked before and after sealing:
 * a late result is never sent, so the trigger's static 500 applies.
 */
import type { IDataObject } from 'n8n-workflow';

import type { ReplyContext } from '../../../lib/envelope/reply-context';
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

/** Send Result: answers the item's invocation with its sealed result. */
export async function sendResult(input: OperationInput): Promise<IDataObject> {
  const reply = openReply(input);
  const quota = quotaOf(input.context.getNodeParameter('quotaRemaining', input.itemIndex, ''));
  if (reply.mode !== 'sync') throw new ActionError('action.operation');
  return await sendSync(input, reply, quota);
}
