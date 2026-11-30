/**
 * What the reply operations share: opening the reply handle with the
 * credential, reading the result bytes from the chosen source, and
 * sealing them in a bound envelope from us to the caller, encrypted to
 * the caller's single X25519 key from the gateway.
 */
import type { IN8nHttpFullResponse } from 'n8n-workflow';

import type { ReplyContext } from '../../../lib/envelope/reply-context';
import { openReplyHandle } from '../../../lib/envelope/reply-handle';
import { sealBound } from '../../../lib/envelope/seal-bound';
import { attempt } from '../../../lib/errors';
import { partyKeyResolver } from '../../shared/gateway-clients';
import { ActionError } from '../errors';
import type { OperationInput } from '../execute';

/** The Content-Type of a sealed result (decision C10). */
export const JOSE_CONTENT_TYPE = 'application/jose';

/**
 * The reply context of the item's handle (`replyHandle`), opened with the
 * credential's X25519 key and party id.
 *
 * @throws ReplyHandleError `reply.invalid` for any handle this credential did not seal
 */
export function openReply(input: OperationInput): ReplyContext {
  const { context, credential, itemIndex } = input;
  const handle: unknown = context.getNodeParameter('replyHandle', itemIndex, '');
  return openReplyHandle(handle, credential.encryptionKey, credential.partyId);
}

/**
 * The value at a dotted path of the item JSON (own members only).
 *
 * @throws ActionError `result.field` for an empty path or no value there
 */
function fieldValue(json: unknown, path: unknown): unknown {
  if (typeof path !== 'string' || path.trim() === '') throw new ActionError('result.field');
  let value = json;
  for (const key of path.trim().split('.')) {
    if (typeof value !== 'object' || value === null || !Object.hasOwn(value, key)) {
      throw new ActionError('result.field');
    }
    value = (value as Record<string, unknown>)[key];
  }
  if (value === undefined) throw new ActionError('result.field');
  return value;
}

/** The JSON bytes of a value. */
function jsonBytes(value: unknown): Buffer {
  const text = attempt(() => JSON.stringify(value));
  if (text === undefined) throw new ActionError('result.json');
  return Buffer.from(text, 'utf8');
}

/**
 * The result bytes from the chosen source: the JSON of an item field,
 * text as UTF-8, or the bytes of a binary property.
 *
 * @throws ActionError for a missing or unusable value; n8n's own error
 *   for a missing binary property
 */
export async function resultPayload(input: OperationInput): Promise<Buffer> {
  const { context, itemIndex, item } = input;
  const source = context.getNodeParameter('dataSource', itemIndex, 'jsonField');
  if (source === 'jsonField') {
    return jsonBytes(fieldValue(item.json, context.getNodeParameter('jsonField', itemIndex, '')));
  }
  if (source === 'text') {
    const text = context.getNodeParameter('text', itemIndex, '');
    if (typeof text !== 'string') throw new ActionError('result.text');
    return Buffer.from(text, 'utf8');
  }
  if (source !== 'binary') throw new ActionError('result.source');
  const name = context.getNodeParameter('binaryProperty', itemIndex, 'data');
  context.helpers.assertBinaryData(itemIndex, name);
  return await context.helpers.getBinaryDataBuffer(itemIndex, name);
}

/**
 * Refuses an invocation this run already answered over HTTP: n8n keeps
 * only the first answer, so a second one would be reported as sent while
 * it never was.
 *
 * @throws ActionError `reply.answered`
 */
export function assertUnanswered(input: OperationInput, webhookId: string): void {
  if (input.answered.has(webhookId)) throw new ActionError('reply.answered');
}

/** Answers the invocation over HTTP, once per run (see {@link assertUnanswered}). */
export async function answerOnce(
  input: OperationInput,
  webhookId: string,
  response: IN8nHttpFullResponse,
): Promise<void> {
  assertUnanswered(input, webhookId);
  input.answered.add(webhookId);
  await input.context.sendResponse(response);
}

/**
 * Seals `payload` for the caller of `reply`: from our party id, to the
 * caller, for the invoked service, with a fresh nonce, encrypted to the
 * caller's single `use:enc` key.
 */
export async function sealReply(
  input: OperationInput,
  reply: ReplyContext,
  payload: Buffer,
): Promise<string> {
  const { credential, transport, deps } = input;
  const recipient = await partyKeyResolver(credential, transport).resolve(reply.to, deps.now());
  return sealBound({
    payload,
    from: credential.partyId,
    to: reply.to,
    service: reply.service,
    recipient: { kid: recipient.kid ?? '', publicKey: recipient.publicKey },
    now: deps.now() / 1000,
  });
}
