/**
 * Signed Request: a party-authenticated call to the gateway of the
 * credential (lib/gateway signedRequest). Only plain `/v1/` paths on the
 * credential origin, the query passed separately, a fresh `ks-party+jwt`
 * per attempt, and for writes one Idempotency-Key reused with identical
 * body bytes on every retry. The token is never output or logged.
 */
import type { IDataObject } from 'n8n-workflow';

import { attempt } from '../../../lib/errors';
import { GatewayError } from '../../../lib/gateway/errors';
import type { QueryParam } from '../../../lib/gateway/request-url';
import { signedRequest } from '../../../lib/gateway/signed-request';
import type { SignedRequestInput } from '../../../lib/gateway/signed-request';
import type { HttpMethod } from '../../../lib/gateway/transport';
import { ActionError } from '../errors';
import type { OperationInput } from '../execute';

const METHODS: ReadonlySet<string> = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** A query value as text: strings as they are, finite numbers and booleans converted. */
function queryText(value: unknown): string | undefined {
  if (typeof value === 'string') return value;
  if (typeof value === 'boolean' || (typeof value === 'number' && Number.isFinite(value))) {
    return String(value);
  }
  return undefined;
}

/**
 * The query parameters, in order, from the fixedCollection value.
 *
 * @throws ActionError `request.query` for a value that is not a collection,
 *   or a row without a name or a text value
 */
function queryOf(collection: unknown): QueryParam[] {
  if (!isRecord(collection)) throw new ActionError('request.query');
  const rows = collection['parameter'];
  if (rows === undefined) return [];
  if (!Array.isArray(rows)) throw new ActionError('request.query');
  return (rows as readonly unknown[]).map((row): QueryParam => {
    if (!isRecord(row)) throw new ActionError('request.query');
    const { name } = row;
    const value = queryText(row['value']);
    if (typeof name !== 'string' || name === '' || value === undefined) {
      throw new ActionError('request.query');
    }
    return [name, value];
  });
}

/**
 * The JSON body: JSON text is parsed, a value from an expression is taken as is.
 *
 * @throws ActionError `request.body` for text that does not parse, or no value
 */
function bodyOf(value: unknown): unknown {
  if (typeof value !== 'string') {
    if (value === undefined) throw new ActionError('request.body');
    return value;
  }
  // JSON.parse never returns undefined, so undefined means it threw.
  const parsed = attempt(() => JSON.parse(value) as unknown);
  if (parsed === undefined) throw new ActionError('request.body');
  return parsed;
}

/** The request to send, from the item's parameters. */
function requestOf(input: OperationInput): SignedRequestInput {
  const { context, itemIndex } = input;
  const method: unknown = context.getNodeParameter('method', itemIndex, 'GET');
  if (typeof method !== 'string' || !METHODS.has(method)) throw new ActionError('request.method');
  const path: unknown = context.getNodeParameter('path', itemIndex, '');
  if (typeof path !== 'string') throw new GatewayError('gateway.path');
  const query = queryOf(context.getNodeParameter('queryParameters', itemIndex, {}));
  // Hidden for GET, so n8n holds none of these then: the fallbacks apply.
  const sendBody = context.getNodeParameter('sendBody', itemIndex, false) === true;
  const key: unknown = context.getNodeParameter('idempotencyKey', itemIndex, '');
  if (typeof key !== 'string') throw new GatewayError('gateway.idempotency_key');
  return {
    method: method as HttpMethod,
    path,
    query,
    ...(sendBody ? { body: bodyOf(context.getNodeParameter('jsonBody', itemIndex, '')) } : {}),
    ...(key === '' ? {} : { idempotencyKey: key }),
  };
}

/** Signed Request: sends the item's request and outputs the status, body and key. */
export async function signedRequestOperation(input: OperationInput): Promise<IDataObject> {
  const { credential, transport, deps } = input;
  const response = await signedRequest(requestOf(input), {
    origin: credential.origin,
    partyId: credential.partyId,
    kid: credential.kid,
    key: credential.signingKey,
    alg: credential.alg,
    transport,
    nowMs: deps.now,
    sleep: deps.sleep,
  });
  const { status, body, idempotencyKey } = response;
  return {
    status,
    body: body as IDataObject[string],
    ...(idempotencyKey === undefined ? {} : { idempotencyKey }),
  };
}
