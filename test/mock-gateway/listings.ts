/**
 * `POST /v1/listings` of the mock gateway, to the published contract: a
 * party creates a listing (name unique among its active listings, an
 * endpoint URL, a price in minor units and the optional invocation,
 * price_scope and metering, with the gateway defaults). An Idempotency-Key
 * replays the stored answer for identical body bytes. Codes other than
 * `GW-PAY-008` are mock-only.
 */
import { errorResponse, jsonResponse, parseJsonBody } from './http';
import type { MockRequest, MockResponse } from './http';

/** A listing the mock created. */
export interface MockListing {
  readonly listingId: string;
  readonly partyId: string;
  readonly name: string;
  readonly description?: string;
  readonly endpointUrl: string;
  readonly price: number;
  readonly invocation: string;
  readonly priceScope: string;
  readonly metering: string;
  readonly state: 'active';
}

/** The body members as given, before defaults. */
type ListingFields = Omit<MockListing, 'listingId' | 'partyId' | 'state'>;

interface Replay {
  readonly body: string;
  readonly response: MockResponse;
}

/** The optional members: wire name, field, allowed values, gateway default. */
const OPTIONAL_CHOICES = [
  ['invocation', 'invocation', ['webhook', 'commodity'], 'commodity'],
  ['price_scope', 'priceScope', ['party', 'user'], 'party'],
  ['metering', 'metering', ['gateway', 'provider'], 'gateway'],
] as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** The listing fields with defaults applied, or undefined for an invalid body. */
function fieldsOf(body: unknown): ListingFields | undefined {
  if (!isRecord(body)) return undefined;
  const { name, description, endpoint_url: endpointUrl, price } = body;
  if (typeof name !== 'string' || name === '' || typeof endpointUrl !== 'string') return undefined;
  if (description !== undefined && typeof description !== 'string') return undefined;
  if (typeof price !== 'number' || !Number.isSafeInteger(price) || price < 0) return undefined;
  const choices: Record<string, string> = {};
  for (const [wire, field, allowed, fallback] of OPTIONAL_CHOICES) {
    const value = body[wire] ?? fallback;
    if (typeof value !== 'string' || !(allowed as readonly string[]).includes(value)) {
      return undefined;
    }
    choices[field] = value;
  }
  return {
    name,
    ...(description === undefined ? {} : { description }),
    endpointUrl,
    price,
    invocation: choices['invocation'] ?? '',
    priceScope: choices['priceScope'] ?? '',
    metering: choices['metering'] ?? '',
  };
}

/** The listings of the mock gateway. */
export class ListingStore {
  readonly #listings: MockListing[] = [];
  readonly #replays = new Map<string, Replay>();

  /** Every listing created, in order. */
  get listings(): readonly MockListing[] {
    return [...this.#listings];
  }

  /** Handles a POST for an authenticated `partyId`. */
  handle(partyId: string, request: MockRequest): MockResponse {
    const key = request.headers['idempotency-key'];
    if (key === undefined || key === '') {
      return errorResponse(400, 'MOCK-IDEMPOTENCY-KEY', 'idempotency key required');
    }
    const replayKey = JSON.stringify([partyId, key]);
    const body = request.body.toString('utf8');
    const replay = this.#replays.get(replayKey);
    if (replay !== undefined) {
      if (replay.body === body) return replay.response;
      return errorResponse(409, 'MOCK-IDEMPOTENCY-MISMATCH', 'idempotency key reused');
    }
    const response = this.#create(partyId, parseJsonBody(request.body));
    if (response.status === 200) this.#replays.set(replayKey, { body, response });
    return response;
  }

  #create(partyId: string, body: unknown): MockResponse {
    const fields = fieldsOf(body);
    if (fields === undefined) return errorResponse(400, 'MOCK-LISTING-INVALID', 'invalid body');
    const taken = this.#listings.some(
      (listing) => listing.partyId === partyId && listing.name === fields.name,
    );
    if (taken) return errorResponse(409, 'GW-PAY-008', 'listing name already exists');
    const listing: MockListing = {
      listingId: `lst-test-${String(this.#listings.length + 1)}`,
      partyId,
      ...fields,
      state: 'active',
    };
    this.#listings.push(listing);
    return jsonResponse(200, { listing_id: listing.listingId, state: listing.state });
  }
}
