/**
 * Respond: a status-only answer to an async invocation the trigger
 * deferred to the workflow (respond mode "From the Konsulin Gateway
 * Node"): 200 acknowledge, 402 payment required, 429 busy or 503
 * unavailable. The body is an empty Buffer with no headers, which n8n
 * writes as is (a string body would get an HTML Content-Type from
 * Express). A sync invocation is refused: only Send Result answers it,
 * so its answer is always the sealed result. So is an invocation the
 * trigger already answered (Respond: Immediately): n8n would drop the
 * answer silently, and the workflow would believe it was sent.
 */
import type { IDataObject } from 'n8n-workflow';

import { ActionError } from '../errors';
import type { OperationInput } from '../execute';
import { answerOnce, openReply } from './reply';

/** The statuses Respond may answer with. */
export const RESPOND_STATUSES: ReadonlySet<number> = new Set([200, 402, 429, 503]);

/** Respond: answers the item's async invocation with the chosen status. */
export async function respond(input: OperationInput): Promise<IDataObject> {
  const reply = openReply(input);
  if (reply.mode !== 'async') throw new ActionError('reply.respond_sync');
  if (reply.respond !== 'node') throw new ActionError('reply.already_answered');
  const status: unknown = input.context.getNodeParameter('status', input.itemIndex, 200);
  if (typeof status !== 'number' || !RESPOND_STATUSES.has(status)) {
    throw new ActionError('respond.status');
  }
  await answerOnce(input, reply.webhookId, {
    statusCode: status,
    headers: {},
    body: Buffer.alloc(0),
  });
  return { responded: status };
}
