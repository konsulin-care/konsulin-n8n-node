/**
 * Listing lookup shared by Get Listing and Update Listing: by ID through
 * `GET /v1/listings/{id}`, or by exact name through
 * `GET /v1/listings/mine?name=...`. Names are unique only among
 * non-retired listings, so a name lookup prefers the single non-retired
 * match, falls back to the newest retired match (largest listing_id), and
 * otherwise refuses locally with the same sentence as a 404.
 */
import type { IDataObject } from 'n8n-workflow';

import { isSafePathId } from '../../../lib/gateway/request-url';
import { signedRequest } from '../../../lib/gateway/signed-request';
import type { SignedRequestInput } from '../../../lib/gateway/signed-request';
import { ActionError } from '../errors';
import type { ActionErrorCode } from '../errors';
import type { OperationInput } from '../execute';
import { refusalOf } from './listing-fields';

/** Reason codes added for listing lookup. */
type LookupCode = 'listing.id' | 'listing.not_found';

const LOOKUP_MESSAGES: Readonly<Record<LookupCode, string>> = {
  'listing.id': 'Listing ID must be 1 to 128 characters of A-Z a-z 0-9 . _ : -',
  'listing.not_found': 'No listing with this ID belongs to this party',
};

function isRecord(value: unknown): value is IDataObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** A lookup refusal with its reason code and constant sentence. */
function lookupError(code: LookupCode): ActionError {
  const error = new ActionError(code as unknown as ActionErrorCode);
  if (error.message === '') error.message = LOOKUP_MESSAGES[code];
  return error;
}

/** Sends the signed request, mapping listing gateway refusals. */
async function send(input: OperationInput, request: SignedRequestInput): Promise<unknown> {
  const { credential, transport, deps } = input;
  const response = await signedRequest(request, {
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
  return response.body;
}

/** The listing selector: 'id' or 'name'. */
function selectorOf(input: OperationInput): 'id' | 'name' {
  const value = input.context.getNodeParameter('listingSelector', input.itemIndex, 'id');
  if (value === 'id' || value === 'name') return value;
  throw lookupError('listing.id');
}

/** Looks a listing up by ID after validating the ID as a safe path segment. */
async function resolveById(input: OperationInput): Promise<IDataObject> {
  const id = input.context.getNodeParameter('listingId', input.itemIndex, '');
  if (typeof id !== 'string' || !isSafePathId(id)) throw lookupError('listing.id');
  const body = await send(input, { method: 'GET', path: `/v1/listings/${id}` });
  if (!isRecord(body)) throw new ActionError('listing.response');
  return body;
}

/** Looks a listing up by exact name and picks the non-retired or newest retired row. */
async function resolveByName(input: OperationInput): Promise<IDataObject> {
  const name = input.context.getNodeParameter('listingLookupName', input.itemIndex, '');
  if (typeof name !== 'string' || name.trim() === '') throw new ActionError('listing.name');
  const body = await send(input, {
    method: 'GET',
    path: '/v1/listings/mine',
    query: [['name', name]],
  });
  if (!isRecord(body) || !Array.isArray(body['listings'])) {
    throw new ActionError('listing.response');
  }
  const rows = (body['listings'] as readonly unknown[]).map((row): IDataObject => {
    if (!isRecord(row)) throw new ActionError('listing.response');
    return row;
  });
  const active = rows.find((row) => row['state'] !== 'retired');
  if (active !== undefined) return active;
  let newest: IDataObject | undefined;
  for (const row of rows) {
    if (typeof row['listing_id'] !== 'string') continue;
    const current = newest?.['listing_id'];
    if (newest === undefined || (typeof current === 'string' && row['listing_id'] > current)) {
      newest = row;
    }
  }
  if (newest === undefined) throw lookupError('listing.not_found');
  return newest;
}

/**
 * Resolves the listing selected by the item's parameters to its owner row.
 *
 * @param input - the operation input (parameters, credential, transport)
 * @returns the owner row as returned by the gateway
 */
export async function resolveListing(input: OperationInput): Promise<IDataObject> {
  return selectorOf(input) === 'id' ? await resolveById(input) : await resolveByName(input);
}
