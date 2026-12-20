/**
 * Update Listing: `PATCH /v1/listings/{id}` as this party, through the
 * Signed Request path (a fresh `ks-party+jwt` per attempt, one
 * Idempotency-Key and identical body bytes on every retry). The listing is
 * resolved first by ID or exact name; only the fields set in `updateFields`
 * are sent. A retired-only name match is refused locally.
 */
import type { IDataObject } from 'n8n-workflow';

import { GatewayError } from '../../../lib/gateway/errors';
import { isSafePathId } from '../../../lib/gateway/request-url';
import { signedRequest } from '../../../lib/gateway/signed-request';
import type { SignedRequestInput } from '../../../lib/gateway/signed-request';
import { ActionError } from '../errors';
import type { OperationInput } from '../execute';
import { endpointUrlOf, priceOf, quotaOf, refusalOf } from './listing-fields';
import { resolveListing } from './listing-lookup';

const MODES = ['sync', 'async'] as const;
const STATES = ['active', 'paused', 'retired'] as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** A field value and whether the collection explicitly holds it. */
interface Field {
  readonly set: boolean;
  readonly value: unknown;
}

/** Reads a field from the collection, accepting the wire or form name. */
function fieldOf(fields: Record<string, unknown>, names: readonly string[]): Field {
  for (const name of names) {
    if (Object.hasOwn(fields, name) && fields[name] !== undefined) {
      return { set: true, value: fields[name] };
    }
  }
  return { set: false, value: undefined };
}

/** The validated PATCH body holding only the fields that were set. */
function bodyOf(input: OperationInput): Record<string, string | number> {
  const raw: unknown = input.context.getNodeParameter('updateFields', input.itemIndex, {});
  const fields = isRecord(raw) ? raw : {};
  const body: Record<string, string | number> = {};

  const description = fieldOf(fields, ['description', 'listingDescription']);
  if (description.set) {
    if (typeof description.value !== 'string') throw new ActionError('listing.description');
    body['description'] = description.value;
  }
  const endpoint = fieldOf(fields, ['endpointUrl', 'endpoint_url']);
  if (endpoint.set) body['endpoint_url'] = endpointUrlOf(endpoint.value);
  const price = fieldOf(fields, ['price']);
  if (price.set) body['price'] = priceOf(price.value);
  const mode = fieldOf(fields, ['mode']);
  if (mode.set) {
    if (typeof mode.value !== 'string' || !(MODES as readonly string[]).includes(mode.value)) {
      throw new ActionError('listing.mode');
    }
    body['mode'] = mode.value;
  }
  const state = fieldOf(fields, ['state']);
  if (state.set) {
    if (typeof state.value !== 'string' || !(STATES as readonly string[]).includes(state.value)) {
      throw new ActionError('listing.state');
    }
    body['state'] = state.value;
  }
  const quota = fieldOf(fields, ['quota']);
  if (quota.set) {
    const value = quotaOf(quota.value);
    if (value !== undefined) body['quota'] = value;
  }
  if (Object.keys(body).length === 0) throw new ActionError('listing.update_empty');
  return body;
}

/** The caller's Idempotency Key, or none so signedRequest generates one. */
function keyOf(input: OperationInput): string | undefined {
  const key: unknown = input.context.getNodeParameter('updateIdempotencyKey', input.itemIndex, '');
  if (typeof key !== 'string') throw new GatewayError('gateway.idempotency_key');
  return key === '' ? undefined : key;
}

/** The listing ID to patch, from the resolved row or the By-ID parameter. */
function targetIdOf(input: OperationInput, selector: 'id' | 'name', row: IDataObject): string {
  if (selector === 'id') {
    const id = input.context.getNodeParameter('listingId', input.itemIndex, '');
    if (typeof id !== 'string' || !isSafePathId(id)) throw new ActionError('listing.response');
    return id;
  }
  const id = row['listing_id'];
  if (typeof id !== 'string' || !isSafePathId(id)) throw new ActionError('listing.response');
  return id;
}

/** Update Listing: resolves the target, sends the signed PATCH and outputs the updated row. */
export async function updateListingOperation(input: OperationInput): Promise<IDataObject> {
  const { credential, transport, deps } = input;
  const body = bodyOf(input);
  const key = keyOf(input);
  const rawSelector: unknown = input.context.getNodeParameter(
    'listingSelector',
    input.itemIndex,
    'id',
  );
  const selector = rawSelector === 'name' ? 'name' : 'id';
  const row = await resolveListing(input);
  if (selector === 'name' && row['state'] === 'retired') {
    throw new ActionError('listing.retired');
  }
  const id = targetIdOf(input, selector, row);
  const request: SignedRequestInput = {
    method: 'PATCH',
    path: `/v1/listings/${id}`,
    body,
    ...(key === undefined ? {} : { idempotencyKey: key }),
  };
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
  if (!isRecord(response.body)) throw new ActionError('listing.response');
  return response.body as IDataObject;
}
