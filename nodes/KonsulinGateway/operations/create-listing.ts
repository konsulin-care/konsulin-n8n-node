/**
 * Create Listing: `POST /v1/listings` as this party, through the Signed
 * Request path (lib/gateway signedRequest: a fresh `ks-party+jwt` per
 * attempt, one Idempotency-Key and identical body bytes on every retry).
 * A listing cannot be deleted, so every value is validated before
 * anything is sent. Gateway refusals keep their status and gateway code;
 * the gateway's own message text is never shown.
 */
import type { IDataObject } from 'n8n-workflow';

import { attempt } from '../../../lib/errors';
import { GatewayError, GatewayRequestError } from '../../../lib/gateway/errors';
import { signedRequest } from '../../../lib/gateway/signed-request';
import type { SignedRequestInput } from '../../../lib/gateway/signed-request';
import { ActionError, ListingRefusedError } from '../errors';
import type { OperationInput } from '../execute';

/** Longest endpoint URL accepted, in characters. */
const MAX_URL_LENGTH = 2048;
const PRINTABLE_ASCII = /^[\x21-\x7e]+$/;
/** A price typed as text: digits only, at most 15 (always a safe integer). */
const PRICE_DIGITS = /^[0-9]{1,15}$/;
/** Statuses with their own Create Listing sentence. */
const LISTING_STATUSES: ReadonlySet<number> = new Set([400, 401, 409]);

/** The choice parameters: parameter name, body member, reason code, allowed values. */
const CHOICES = [
  ['invocation', 'invocation', 'listing.invocation', ['commodity', 'webhook'], 'commodity'],
  ['priceScope', 'price_scope', 'listing.price_scope', ['party', 'user'], 'party'],
  ['metering', 'metering', 'listing.metering', ['gateway', 'provider'], 'gateway'],
] as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * The endpoint URL as given: absolute https with a host, no user info or
 * fragment, printable ASCII, at most 2048 characters.
 */
function endpointUrlOf(value: unknown): string {
  if (typeof value !== 'string' || value.length > MAX_URL_LENGTH || !PRINTABLE_ASCII.test(value)) {
    throw new ActionError('listing.endpoint_url');
  }
  const url = attempt(() => new URL(value));
  const valid =
    url?.protocol === 'https:' &&
    url.hostname !== '' &&
    url.username === '' &&
    url.password === '' &&
    url.hash === '' &&
    !value.includes('#');
  if (!valid) throw new ActionError('listing.endpoint_url');
  return value;
}

/** The price: a safe integer of at least 0, or a string of digits. */
function priceOf(value: unknown): number {
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) return value;
  if (typeof value === 'string' && PRICE_DIGITS.test(value)) return Number(value);
  throw new ActionError('listing.price');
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
  const body: Record<string, string | number> = {
    name,
    ...(description === '' ? {} : { description }),
    endpoint_url: endpointUrlOf(read('endpointUrl', '')),
    price: priceOf(read('price', 0)),
  };
  for (const [parameter, member, code, allowed, fallback] of CHOICES) {
    const value = read(parameter, fallback);
    if (typeof value !== 'string' || !(allowed as readonly string[]).includes(value)) {
      throw new ActionError(code);
    }
    body[member] = value;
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

/** A refusal with its own sentence becomes a ListingRefusedError; others pass. */
function refusalOf(error: unknown): unknown {
  if (error instanceof GatewayRequestError && LISTING_STATUSES.has(error.status)) {
    return new ListingRefusedError(error.status, error.gatewayCode);
  }
  return error;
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
