import type { IDataObject } from 'n8n-workflow';

import type { OperationInput } from '../execute';
import { JOSE_CONTENT_TYPE, openReply, resultPayload, sealReply } from './reply';

/**
 * Seal Result: seals the item's result for the caller of its reply
 * handle and outputs the compact JWE with its Content-Type. Nothing is
 * sent; the reply handle and the plaintext are never output.
 */
export async function sealResult(input: OperationInput): Promise<IDataObject> {
  const reply = openReply(input);
  const jwe = await sealReply(input, reply, await resultPayload(input));
  return { jwe, contentType: JOSE_CONTENT_TYPE };
}
