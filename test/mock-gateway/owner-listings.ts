/**
 * Owner listing routes of the mock gateway: `GET /v1/listings/mine`,
 * `GET /v1/listings/{id}` and `PATCH /v1/listings/{id}`, to the published
 * v0.2.0 contract. All routes are scoped to the authenticated party; an
 * unknown or foreign listing is 404 `GW-PAY-005`.
 */
import { errorResponse, jsonResponse, parseJsonBody } from './http';
import type { MockRequest, MockResponse } from './http';
import { ownerRowOf } from './listings';
import type { ListingState, ListingStore, MockListing } from './listings';

interface Replay {
  readonly body: string;
  readonly response: MockResponse;
}

interface PatchChanges {
  readonly description?: string;
  readonly endpointUrl?: string;
  readonly price?: number;
  readonly mode?: string;
  readonly quota?: number;
  readonly state?: ListingState;
}

const MUTABLE_FIELDS: ReadonlySet<string> = new Set([
  'description',
  'endpoint_url',
  'price',
  'mode',
  'quota',
  'state',
]);
const MODES = ['sync', 'async'] as const;
const STATES = ['active', 'paused', 'retired'] as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function has(body: Record<string, unknown>, name: string): boolean {
  return Object.prototype.hasOwnProperty.call(body, name);
}

function validEndpoint(value: unknown): value is string {
  if (typeof value !== 'string' || value === '') return false;
  try {
    const url = new URL(value);
    return (
      url.protocol === 'https:' &&
      url.hostname !== '' &&
      url.username === '' &&
      url.password === '' &&
      url.hash === ''
    );
  } catch {
    return false;
  }
}

/** The validated changes of a PATCH body, or undefined when it is refused. */
function changesOf(listing: MockListing, body: unknown): PatchChanges | undefined {
  if (!isRecord(body)) return undefined;
  const keys = Object.keys(body);
  if (keys.length === 0 || keys.some((key) => !MUTABLE_FIELDS.has(key))) return undefined;
  if (listing.state === 'retired') return undefined;
  const changes: {
    description?: string;
    endpointUrl?: string;
    price?: number;
    mode?: string;
    quota?: number;
    state?: ListingState;
  } = {};
  if (has(body, 'description')) {
    const value = body['description'];
    if (typeof value !== 'string') return undefined;
    changes.description = value;
  }
  if (has(body, 'endpoint_url')) {
    const value = body['endpoint_url'];
    if (!validEndpoint(value)) return undefined;
    changes.endpointUrl = value;
  }
  if (has(body, 'price')) {
    const value = body['price'];
    if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) return undefined;
    changes.price = value;
  }
  if (has(body, 'mode')) {
    const value = body['mode'];
    if (
      typeof value !== 'string' ||
      !(MODES as readonly string[]).includes(value) ||
      listing.invocation !== 'webhook' ||
      listing.state !== 'paused'
    ) {
      return undefined;
    }
    changes.mode = value;
  }
  if (has(body, 'quota')) {
    const value = body['quota'];
    if (
      typeof value !== 'number' ||
      !Number.isSafeInteger(value) ||
      value <= 0 ||
      listing.billing !== 'subscription' ||
      listing.metering === 'provider'
    ) {
      return undefined;
    }
    changes.quota = value;
  }
  if (has(body, 'state')) {
    const value = body['state'];
    if (typeof value !== 'string' || !(STATES as readonly string[]).includes(value)) {
      return undefined;
    }
    changes.state = value as ListingState;
  }
  return changes;
}

/** Applies validated changes to a listing, preserving untouched optional fields. */
function updatedListing(listing: MockListing, changes: PatchChanges): MockListing {
  const description = changes.description ?? listing.description;
  const mode = changes.mode ?? listing.mode;
  const quota = changes.quota ?? listing.quota;
  return {
    listingId: listing.listingId,
    partyId: listing.partyId,
    name: listing.name,
    ...(description === undefined ? {} : { description }),
    endpointUrl: changes.endpointUrl ?? listing.endpointUrl,
    price: changes.price ?? listing.price,
    invocation: listing.invocation,
    priceScope: listing.priceScope,
    metering: listing.metering,
    ...(mode === undefined ? {} : { mode }),
    ...(listing.billing === undefined ? {} : { billing: listing.billing }),
    ...(listing.period === undefined ? {} : { period: listing.period }),
    ...(quota === undefined ? {} : { quota }),
    state: changes.state ?? listing.state,
  };
}

/** The owner listing routes of the mock gateway. */
export class OwnerListings {
  readonly #store: ListingStore;
  readonly #replays = new Map<string, Replay>();

  constructor(store: ListingStore) {
    this.#store = store;
  }

  /** Handles GET /v1/listings/mine, optionally filtered by exact name. */
  list(partyId: string, search: string): MockResponse {
    const name = new URLSearchParams(search).get('name') ?? undefined;
    const listings = this.#store.listOwned(partyId, name).map(ownerRowOf);
    return jsonResponse(200, { listings });
  }

  /** Handles GET /v1/listings/{id}. */
  get(partyId: string, listingId: string | undefined): MockResponse {
    const listing = this.#store.findOwned(partyId, listingId);
    if (listing === undefined) return errorResponse(404, 'GW-PAY-005', 'listing not found');
    return jsonResponse(200, ownerRowOf(listing));
  }

  /** Handles PATCH /v1/listings/{id} with idempotency replay. */
  patch(partyId: string, listingId: string | undefined, request: MockRequest): MockResponse {
    const key = request.headers['idempotency-key'];
    if (key === undefined || key === '') {
      return errorResponse(400, 'GW-PAY-006', 'Idempotency-Key is required');
    }
    const listing = this.#store.findOwned(partyId, listingId);
    if (listing === undefined) return errorResponse(404, 'GW-PAY-005', 'listing not found');
    const replayKey = JSON.stringify([partyId, listingId, key]);
    const body = request.body.toString('utf8');
    const replay = this.#replays.get(replayKey);
    if (replay !== undefined) {
      if (replay.body === body) return replay.response;
      return errorResponse(422, 'GW-HOOK-008', 'idempotency key reused');
    }
    const changes = changesOf(listing, parseJsonBody(request.body));
    if (changes === undefined) {
      return errorResponse(400, 'GW-PAY-006', 'listing patch rejected');
    }
    const updated = updatedListing(listing, changes);
    this.#store.replace(updated);
    const response = jsonResponse(200, ownerRowOf(updated));
    this.#replays.set(replayKey, { body, response });
    return response;
  }
}
