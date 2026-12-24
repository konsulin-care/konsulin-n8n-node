/**
 * The invocation body shapes (gateway "Bound Envelope", transport
 * placement): async is `{"envelope": "<compact JWE>", "result_ticket":
 * "<jwt>"}`, sync is the compact JWE as a JSON string. The verified
 * `mode` claim fixes the expected shape and the body must match it.
 *
 * Unknown members of an async body are ignored, not refused: the body is
 * gateway data covered by the verified `body_sha256`, and the gateway SDK
 * decodes gateway data forward-compatibly (SDK-WIRE-004), so an additive
 * gateway change must not turn every delivery into a terminal 400.
 */
import { isJsonObject, ownMember, parseJsonValue } from '../encoding/json';
import { attempt } from '../errors';

/** A parsed sync body. */
export interface SyncBody {
  readonly mode: 'sync';
  /** The compact JWE. */
  readonly envelope: string;
}

/** A parsed async body. */
export interface AsyncBody {
  readonly mode: 'async';
  /** The compact JWE. */
  readonly envelope: string;
  /** The result ticket, when the body carries one. */
  readonly resultTicket?: string;
}

/** A parsed invocation body. */
export type InvocationBody = SyncBody | AsyncBody;

/**
 * An async body: a string `envelope`, and `result_ticket` a string when
 * present. An empty ticket counts as none: the SDK's `wire.DeliveryBody`
 * marshals an absent ticket as `""` (no omitempty).
 */
function asyncBody(value: unknown): AsyncBody | undefined {
  if (!isJsonObject(value)) return undefined;
  const envelope = ownMember(value, 'envelope');
  const resultTicket = ownMember(value, 'result_ticket');
  if (typeof envelope !== 'string') return undefined;
  if (resultTicket === undefined || resultTicket === '') return { mode: 'async', envelope };
  return typeof resultTicket === 'string' ? { mode: 'async', envelope, resultTicket } : undefined;
}

/**
 * Parses an invocation body from the exact request bytes (strict UTF-8
 * JSON) in the shape of the verified delivery mode. Undefined for
 * anything else.
 *
 * @param mode - the claimed invocation mode
 */
export function parseInvocationBody(
  body: Buffer,
  mode: 'sync' | 'async',
): InvocationBody | undefined {
  const value = attempt(() => parseJsonValue(body));
  if (mode === 'sync') {
    return typeof value === 'string' ? { mode: 'sync', envelope: value } : undefined;
  }
  return asyncBody(value);
}
