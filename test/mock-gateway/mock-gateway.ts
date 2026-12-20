/**
 * Contract-only fake gateway for tests. It implements only the published
 * wire contract: the gateway JWKS, party JWKS, the webhook result endpoint,
 * listing creation and generic party-authenticated `/v1/` routes, with keys generated per
 * instance. Use `mock.transport` in memory, or `startHttpsServer` for a
 * real TLS endpoint over the same handler.
 */
import { TransportError } from '../../lib/gateway/errors';
import type { HttpRequest, HttpResponse, Transport } from '../../lib/gateway/transport';
import { FaultQueue, faultResponse } from './faults';
import type { Fault, RouteMatcher } from './faults';
import { GatewayKeyRing } from './gateway-keys';
import { startHttpsServer } from './https-server';
import type { HttpsServerOptions, MockHttpsServer } from './https-server';
import { bearerToken, errorResponse, jsonResponse, lowerCaseHeaders, parseJsonBody } from './http';
import type { HandleOutcome, MockRequest, MockResponse } from './http';
import { ListingStore } from './listings';
import type { MockListing } from './listings';
import { createMinters } from './minters';
import { OwnerListings } from './owner-listings';
import type { DeliveryInput, EventInput, ResultTicketInput } from './minters';
import { PartyRegistry } from './parties';
import type { PartyAuthFailure, PartyRegistration } from './parties';
import { ResultEndpoint } from './results';
import type { RecordedResult, TicketFailure } from './results';

/** The default origin of the in-memory mock. */
export const MOCK_ORIGIN = 'https://gateway.example.com';

/** Options of {@link createMockGateway}. */
export interface MockGatewayOptions {
  /** The gateway clock, in Unix milliseconds; default the wall clock. */
  readonly nowMs?: () => number;
  /** The origin the in-memory transport answers for; default {@link MOCK_ORIGIN}. */
  readonly origin?: string;
  /** Waits for `delayMs` faults; default a real timer. */
  readonly sleep?: (ms: number) => Promise<void>;
}

function realSleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

const NO_STORE = { 'cache-control': 'no-store' };
const WRITE_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const GENERIC_METHODS: ReadonlySet<string> = new Set(['GET', ...WRITE_METHODS]);
const PARTY_JWKS_PATH = /^\/v1\/parties\/([^/]+)\/jwks$/;
const LISTING_PATH = /^\/v1\/listings\/([^/]+)$/;
const RESULT_PATH = /^\/v1\/webhooks\/([^/]+)\/result$/;
const ECHO_PATH = /^\/v1\/echo(?:\/.*)?$/;

function decodeSegment(segment: string): string | undefined {
  try {
    return decodeURIComponent(segment);
  } catch {
    return undefined;
  }
}

/** The fake gateway. Create it with {@link createMockGateway}. */
export class MockGateway {
  readonly origin: string;
  readonly nowMs: () => number;
  readonly keys = new GatewayKeyRing();
  /** In-memory transport for lib/gateway; only {@link origin} is reachable. */
  readonly transport: Transport;
  readonly #parties = new PartyRegistry();
  readonly #results = new ResultEndpoint(this.keys);
  readonly #listings = new ListingStore();
  readonly #ownerListings = new OwnerListings(this.#listings);
  readonly #minters;
  readonly #faults = new FaultQueue();
  readonly #sleep: (ms: number) => Promise<void>;
  readonly #requests: MockRequest[] = [];
  readonly #authFailures: PartyAuthFailure[] = [];

  constructor(options: MockGatewayOptions = {}) {
    this.origin = options.origin ?? MOCK_ORIGIN;
    this.nowMs = options.nowMs ?? Date.now;
    this.#sleep = options.sleep ?? realSleep;
    this.#minters = createMinters(this.keys, () => this.nowSeconds());
    this.transport = { request: (request) => this.#transportRequest(request) };
  }

  /** The gateway clock in Unix seconds. */
  nowSeconds(): number {
    return Math.floor(this.nowMs() / 1000);
  }

  /** Every request that reached the mock, in order. */
  get requests(): readonly MockRequest[] {
    return [...this.#requests];
  }

  /** Why each refused party token was refused, in order. */
  get authFailures(): readonly PartyAuthFailure[] {
    return [...this.#authFailures];
  }

  /** Results the result endpoint accepted, in order. */
  get results(): readonly RecordedResult[] {
    return [...this.#results.records];
  }

  /** Why each refused result ticket was refused, in order. */
  get resultFailures(): readonly TicketFailure[] {
    return [...this.#results.failures];
  }

  /** Listings created through `POST /v1/listings`, in order. */
  get listings(): readonly MockListing[] {
    return this.#listings.listings;
  }

  /** Forgets the request log. */
  clearRequests(): void {
    this.#requests.length = 0;
  }

  /** Registers a party (public keys only). */
  registerParty(registration: PartyRegistration): void {
    this.#parties.register(registration);
  }

  /** Mints a ks-delivery+jwt on the mock's clock and keys. */
  mintDelivery(input: DeliveryInput): string {
    return this.#minters.mintDelivery(input);
  }

  /** Mints a ks-event+jwt on the mock's clock and keys. */
  mintEvent(input: EventInput): string {
    return this.#minters.mintEvent(input);
  }

  /** Mints a ks-result+jwt on the mock's clock and keys. */
  mintResultTicket(input: ResultTicketInput): string {
    return this.#minters.mintResultTicket(input);
  }

  /** Queues faults for the next requests matching `matcher` (see {@link Fault}). */
  inject(matcher: RouteMatcher, faults: readonly Fault[]): void {
    this.#faults.inject(matcher, faults);
  }

  /** How many injected faults are still queued. */
  pendingFaults(): number {
    return this.#faults.pending();
  }

  /**
   * Logs and handles one request, applying the next injected fault.
   *
   * @param timeoutMs - the client's timeout, which a long delay fault reaches
   */
  async handle(request: MockRequest, timeoutMs?: number): Promise<HandleOutcome> {
    this.#requests.push(request);
    const fault = this.#faults.take(request);
    if (fault === undefined) return this.#respond(request);
    if ('status' in fault) return { kind: 'response', response: faultResponse(fault) };
    if ('networkError' in fault) return { kind: 'network' };
    if ('timeout' in fault) return { kind: 'timeout' };
    if ('dropResponse' in fault) {
      this.#route(request);
      return { kind: 'network' };
    }
    if (timeoutMs !== undefined && fault.delayMs >= timeoutMs) {
      await this.#sleep(timeoutMs);
      return { kind: 'timeout' };
    }
    await this.#sleep(fault.delayMs);
    return this.#respond(request);
  }

  /**
   * Serves this mock over HTTPS on an ephemeral port (same handler, request
   * log and faults as the in-memory transport).
   */
  startHttpsServer(options: HttpsServerOptions): Promise<MockHttpsServer> {
    return startHttpsServer((request) => this.handle(request), options);
  }

  #respond(request: MockRequest): HandleOutcome {
    return { kind: 'response', response: this.#route(request) };
  }

  #route(request: MockRequest): MockResponse {
    const { method, path } = request;
    if (method === 'GET' && path === '/.well-known/jwks') {
      return jsonResponse(200, this.keys.jwks(), NO_STORE);
    }
    const partyJwks = PARTY_JWKS_PATH.exec(path);
    if (method === 'GET' && partyJwks !== null) return this.#partyJwks(partyJwks[1] ?? '');
    const result = RESULT_PATH.exec(path);
    if (method === 'POST' && result !== null) return this.#result(result[1] ?? '', request);
    if (method === 'POST' && path === '/v1/listings') return this.#createListing(request);
    if (path === '/v1/listings/mine') {
      if (method === 'GET') return this.#listMine(request);
      return errorResponse(404, 'MOCK-NOT-FOUND', 'not found');
    }
    const listing = LISTING_PATH.exec(path);
    if (listing !== null && method === 'GET') {
      return this.#getListing(listing[1] ?? '', request);
    }
    if (listing !== null && method === 'PATCH') {
      return this.#patchListing(listing[1] ?? '', request);
    }
    if (GENERIC_METHODS.has(method) && ECHO_PATH.test(path)) return this.#echo(request);
    return errorResponse(404, 'MOCK-NOT-FOUND', 'not found');
  }

  #partyJwks(segment: string): MockResponse {
    const partyId = decodeSegment(segment);
    const document = partyId === undefined ? undefined : this.#parties.jwks(partyId);
    if (document === undefined) return errorResponse(404, 'GW-PARTY-001', 'not found');
    return jsonResponse(200, document, NO_STORE);
  }

  #result(segment: string, request: MockRequest): MockResponse {
    const webhookId = decodeSegment(segment);
    if (webhookId === undefined) return errorResponse(404, 'MOCK-NOT-FOUND', 'not found');
    return this.#results.handle(webhookId, request, this.nowMs());
  }

  /** Verifies the party token; undefined plus a logged reason when refused. */
  #authenticate(request: MockRequest): string | undefined {
    const result = this.#parties.authenticate(bearerToken(request), this.nowSeconds());
    if (result.ok) return result.partyId;
    this.#authFailures.push(result.reason);
    return undefined;
  }

  #createListing(request: MockRequest): MockResponse {
    const party = this.#authenticate(request);
    if (party === undefined) return errorResponse(401, 'MOCK-AUTH', 'unauthorized');
    return this.#listings.handle(party, request);
  }

  #listMine(request: MockRequest): MockResponse {
    const party = this.#authenticate(request);
    if (party === undefined) return errorResponse(401, 'MOCK-AUTH', 'unauthorized');
    return this.#ownerListings.list(party, request.search);
  }

  #getListing(segment: string, request: MockRequest): MockResponse {
    const party = this.#authenticate(request);
    if (party === undefined) return errorResponse(401, 'MOCK-AUTH', 'unauthorized');
    return this.#ownerListings.get(party, decodeSegment(segment));
  }

  #patchListing(segment: string, request: MockRequest): MockResponse {
    const party = this.#authenticate(request);
    if (party === undefined) return errorResponse(401, 'MOCK-AUTH', 'unauthorized');
    return this.#ownerListings.patch(party, decodeSegment(segment), request);
  }

  #echo(request: MockRequest): MockResponse {
    const party = this.#authenticate(request);
    if (party === undefined) return errorResponse(401, 'MOCK-AUTH', 'unauthorized');
    const key = request.headers['idempotency-key'];
    if (WRITE_METHODS.has(request.method) && (key === undefined || key === '')) {
      return errorResponse(400, 'MOCK-IDEMPOTENCY-KEY', 'idempotency key required');
    }
    return jsonResponse(200, {
      party,
      method: request.method,
      path: request.path,
      query: [...new URLSearchParams(request.search)],
      ...(key === undefined ? {} : { idempotencyKey: key }),
      body: request.body.length === 0 ? null : (parseJsonBody(request.body) ?? null),
    });
  }

  async #transportRequest(request: HttpRequest): Promise<HttpResponse> {
    const url = new URL(request.url);
    if (url.origin !== this.origin) throw new TransportError('transport.network');
    const outcome = await this.handle(
      {
        method: request.method,
        path: url.pathname,
        search: url.search,
        headers: lowerCaseHeaders(request.headers),
        body: request.body ?? Buffer.alloc(0),
      },
      request.timeoutMs,
    );
    if (outcome.kind === 'network') throw new TransportError('transport.network');
    if (outcome.kind === 'timeout') throw new TransportError('transport.timeout');
    if (outcome.response.body.length > request.maxResponseBytes) {
      throw new TransportError('transport.too_large');
    }
    return outcome.response;
  }
}

/** Creates a fake gateway with fresh keys. */
export function createMockGateway(options: MockGatewayOptions = {}): MockGateway {
  return new MockGateway(options);
}
