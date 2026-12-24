/**
 * Create Listing: `POST /v1/listings` as this party, through the Signed
 * Request path (lib/gateway signedRequest: a fresh `ks-party+jwt` per
 * attempt, one Idempotency-Key and identical body bytes on every retry).
 * A listing cannot be deleted, so every value is validated before
 * anything is sent. Gateway refusals keep their status and gateway code;
 * the gateway's own message text is never shown.
 */
import type { IDataObject } from 'n8n-workflow';

import { GatewayError } from '../../../lib/gateway/errors';
import { signedRequest } from '../../../lib/gateway/signed-request';
import type { SignedRequestInput } from '../../../lib/gateway/signed-request';
import { ActionError } from '../errors';
import type { OperationInput } from '../execute';
import {
  endpointUrlOf,
  periodOf,
  priceOf,
  quotaOf,
  readChoices,
  refusalOf,
} from './listing-fields';

const MODES = ['sync', 'async'] as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** The listing body, validated, from the item's parameters. */
function bodyOf(input: OperationInput): Record<string, string | number> {
  const { context, itemIndex } = input;
  const read = (name: string, fallback: unknown): unknown =>
    context.getNodeParameter(name, itemIndex, fallback);
  const name = read('listingName', '');
  if (typeof name !== 'string' || name.trim() === '') throw new ActionError('listing.name');
  const description = read('listingDescription', '');
  if (typeof description !== 'string') throw new ActionError('listing.description');
  const choices = readChoices(read);
  const body: Record<string, string | number> = {
    name,
    ...(description === '' ? {} : { description }),
    endpoint_url: endpointUrlOf(read('endpointUrl', '')),
    price: priceOf(read('price', 0)),
    ...choices,
  };
  if (choices['invocation'] === 'webhook') {
    const mode = read('mode', '');
    if (typeof mode !== 'string' || !(MODES as readonly string[]).includes(mode)) {
      throw new ActionError('listing.mode');
    }
    body['mode'] = mode;
  }
  if (choices['billing'] === 'subscription') {
    body['period'] = periodOf(read('period', ''));
    const quota = quotaOf(read('quota', 0), choices['metering']);
    if (quota !== undefined) body['quota'] = quota;
  }
  return body;
}

/** The request to send: the body and, when set, the caller's key. */
function requestOf(input: OperationInput): SignedRequestInput {
  const body = bodyOf(input);
  const key: unknown = input.context.getNodeParameter('listingIdempotencyKey', input.itemIndex, '');
  if (typeof key !== 'string') throw new GatewayError('gateway.idempotency_key');
  return {
    method: 'POST',
    path: '/v1/listings',
    body,
    ...(key === '' ? {} : { idempotencyKey: key }),
  };
}

/** Create Listing: creates the listing and outputs its listing_id and state. */
export async function createListingOperation(input: OperationInput): Promise<IDataObject> {
  const { credential, transport, deps } = input;
  const request = requestOf(input);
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
  const { body } = response;
  if (!isRecord(body)) throw new ActionError('listing.response');
  const { listing_id: listingId, state } = body;
  if (typeof listingId !== 'string' || listingId === '' || typeof state !== 'string') {
    throw new ActionError('listing.response');
  }
  return { listing_id: listingId, state };
}
