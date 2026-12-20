/**
 * `POST /v1/listings` of the mock gateway, to the published contract: a
 * party creates a listing (name unique among its non-retired listings, an
 * endpoint URL, a price in minor units and the optional invocation,
 * price_scope, metering, mode, billing, period and quota). An
 * Idempotency-Key replays the stored answer for identical body bytes.
 * Codes other than `GW-PAY-008` are mock-only.
 */
import { errorResponse, jsonResponse, parseJsonBody } from './http';
import type { MockRequest, MockResponse } from './http';

/** The lifecycle state of a mock listing. */
export type ListingState = 'active' | 'paused' | 'retired';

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
  readonly mode?: string;
  readonly billing?: string;
  readonly period?: string;
  readonly quota?: number;
  readonly state: ListingState;
}

/** The body members as given, before defaults. */
interface ListingFields {
  readonly name: string;
  readonly description?: string;
  readonly endpointUrl: string;
  readonly price: number;
  readonly invocation: string;
  readonly priceScope: string;
  readonly metering: string;
  readonly mode?: string;
  readonly billing?: string;
  readonly period?: string;
  readonly quota?: number;
}

interface Replay {
  readonly body: string;
  readonly response: MockResponse;
}

/** The optional choice members: wire name, field, allowed values, default. */
const OPTIONAL_CHOICES = [
  ['invocation', 'invocation', ['webhook', 'commodity'], 'commodity'],
  ['price_scope', 'priceScope', ['party', 'user'], 'party'],
  ['metering', 'metering', ['gateway', 'provider'], 'gateway'],
] as const;

const MODES = ['sync', 'async'] as const;
const BILLINGS = ['one_time', 'per_use', 'subscription'] as const;
const PERIODS = ['month', 'quarter', 'year'] as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isAbsent(value: unknown): boolean {
  return value === undefined || value === null || value === '';
}

function isChoice(value: unknown, allowed: readonly string[]): value is string {
  return typeof value === 'string' && allowed.includes(value);
}

/** The optional fields of a create body, or undefined when invalid. */
function optionalFieldsOf(
  body: Record<string, unknown>,
  invocation: string,
  metering: string,
): Partial<ListingFields> | undefined {
  const fields: { mode?: string; billing?: string; period?: string; quota?: number } = {};
  const rawMode = body['mode'];
  if (!isAbsent(rawMode)) {
    if (!isChoice(rawMode, MODES) || invocation !== 'webhook') return undefined;
    fields.mode = rawMode;
  } else if (invocation === 'webhook') {
    fields.mode = 'async';
  }
  const rawBilling = body['billing'];
  if (!isAbsent(rawBilling)) {
    if (!isChoice(rawBilling, BILLINGS)) return undefined;
    fields.billing = rawBilling;
  }
  const rawPeriod = body['period'];
  if (!isAbsent(rawPeriod)) {
    if (!isChoice(rawPeriod, PERIODS) || fields.billing !== 'subscription') return undefined;
    fields.period = rawPeriod;
  } else if (fields.billing === 'subscription') {
    return undefined;
  }
  const rawQuota = body['quota'];
  if (rawQuota !== undefined && rawQuota !== null) {
    if (
      typeof rawQuota !== 'number' ||
      !Number.isSafeInteger(rawQuota) ||
      rawQuota <= 0 ||
      fields.billing !== 'subscription' ||
      metering === 'provider'
    ) {
      return undefined;
    }
    fields.quota = rawQuota;
  }
  return fields;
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
    if (!isChoice(value, allowed)) return undefined;
    choices[field] = value;
  }
  const invocation = choices['invocation'] ?? '';
  const metering = choices['metering'] ?? '';
  const optional = optionalFieldsOf(body, invocation, metering);
  if (optional === undefined) return undefined;
  return {
    name,
    ...(description === undefined ? {} : { description }),
    endpointUrl,
    price,
    invocation,
    priceScope: choices['priceScope'] ?? '',
    metering,
    ...optional,
  };
}

/**
 * The owner row of a listing, as GET /v1/listings/{id} and /mine return it.
 *
 * @param listing - the stored listing
 */
export function ownerRowOf(listing: MockListing): Record<string, unknown> {
  return {
    listing_id: listing.listingId,
    provider_party_id: listing.partyId,
    name: listing.name,
    description: listing.description ?? null,
    endpoint_url: listing.endpointUrl,
    price: listing.price,
    currency: 'IDR',
    state: listing.state,
    invocation: listing.invocation,
    price_scope: listing.priceScope,
    metering: listing.metering,
    mode: listing.mode ?? null,
    billing: listing.billing ?? null,
    period: listing.period ?? null,
    quota: listing.quota ?? null,
    pending_deliveries: 0,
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

  /** The listings owned by `partyId`, optionally matching an exact name. */
  listOwned(partyId: string, name?: string): readonly MockListing[] {
    return this.#listings.filter(
      (listing) =>
        listing.partyId === partyId && (name === undefined || name === '' || listing.name === name),
    );
  }

  /** The listing with `listingId` when it belongs to `partyId`, else undefined. */
  findOwned(partyId: string, listingId: string | undefined): MockListing | undefined {
    if (listingId === undefined) return undefined;
    return this.#listings.find(
      (listing) => listing.partyId === partyId && listing.listingId === listingId,
    );
  }

  /** Replaces an owned listing with its updated copy. */
  replace(updated: MockListing): void {
    const index = this.#listings.findIndex(
      (listing) => listing.partyId === updated.partyId && listing.listingId === updated.listingId,
    );
    if (index >= 0) this.#listings[index] = updated;
  }

  #create(partyId: string, body: unknown): MockResponse {
    const fields = fieldsOf(body);
    if (fields === undefined) return errorResponse(400, 'MOCK-LISTING-INVALID', 'invalid body');
    const taken = this.#listings.some(
      (listing) =>
        listing.partyId === partyId && listing.state !== 'retired' && listing.name === fields.name,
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
