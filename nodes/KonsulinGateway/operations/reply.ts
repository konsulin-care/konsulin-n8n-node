/**
 * What the reply operations share: opening the reply handle with the
 * credential, reading the result bytes from the chosen source, and
 * sealing them in a bound envelope from us to the caller, encrypted to
 * the caller's single X25519 key from the gateway.
 */
import type { ReplyContext } from '../../../lib/envelope/reply-context';
import { openReplyHandle } from '../../../lib/envelope/reply-handle';
import { sealBound } from '../../../lib/envelope/seal-bound';
import { partyKeyResolver } from '../../shared/gateway-clients';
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

/** The value at a dotted path of the item JSON. */
function fieldValue(json: unknown, path: string): unknown {
  let value = json;
  for (const key of path.split('.')) {
    value = (value as Record<string, unknown>)[key];
  }
  return value;
}

/** The result bytes from the chosen source. */
export function resultPayload(input: OperationInput): Promise<Buffer> {
  const { context, itemIndex, item } = input;
  const field = context.getNodeParameter('jsonField', itemIndex, '') as string;
  return Promise.resolve(Buffer.from(JSON.stringify(fieldValue(item.json, field)), 'utf8'));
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
