/**
 * The invocation body shapes (gateway "Bound Envelope", transport
 * placement): async is `{"envelope": "<compact JWE>", "result_ticket":
 * "<jwt>"}`.
 */
import { isJsonObject, ownMember, parseJsonValue } from '../encoding/json';
import { attempt } from '../errors';

/** A parsed invocation body. */
export interface InvocationBody {
  readonly mode: 'async';
  /** The compact JWE. */
  readonly envelope: string;
}

/**
 * Parses an async invocation body from the exact request bytes: a JSON
 * object with a string `envelope`. Undefined for any other shape.
 */
export function parseInvocationBody(body: Buffer): InvocationBody | undefined {
  const value = attempt(() => parseJsonValue(body));
  if (!isJsonObject(value)) return undefined;
  const envelope = ownMember(value, 'envelope');
  return typeof envelope === 'string' ? { mode: 'async', envelope } : undefined;
}
