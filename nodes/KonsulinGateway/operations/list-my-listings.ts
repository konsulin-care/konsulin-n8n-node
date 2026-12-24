/**
 * List My Listings: `GET /v1/listings/mine` as this party, optionally
 * filtered by an exact name. The owner rows of every state are output,
 * one item per listing and none for an empty list.
 */
import type { IDataObject } from 'n8n-workflow';

import type { QueryParam } from '../../../lib/gateway/request-url';
import { signedRequest } from '../../../lib/gateway/signed-request';
import type { SignedRequestInput } from '../../../lib/gateway/signed-request';
import { ActionError } from '../errors';
import type { OperationInput } from '../execute';
import { refusalOf } from './listing-fields';

function isRecord(value: unknown): value is IDataObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** The request: an unfiltered GET, or the exact name query when set. */
function requestOf(input: OperationInput): SignedRequestInput {
  const filter: unknown = input.context.getNodeParameter('listingFilterName', input.itemIndex, '');
  if (typeof filter !== 'string') throw new ActionError('listing.name');
  const query: QueryParam[] = filter === '' ? [] : [['name', filter]];
  return { method: 'GET', path: '/v1/listings/mine', ...(query.length === 0 ? {} : { query }) };
}

/** List My Listings: sends the signed GET and returns one row per listing. */
export async function listMyListingsOperation(input: OperationInput): Promise<IDataObject[]> {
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
  }).catch((error: unknown) => {
    throw refusalOf(error);
  });
  const { body } = response;
  if (!isRecord(body) || !Array.isArray(body['listings'])) {
    throw new ActionError('listing.response');
  }
  return (body['listings'] as readonly unknown[]).map((row): IDataObject => {
    if (!isRecord(row)) throw new ActionError('listing.response');
    return row;
  });
}
