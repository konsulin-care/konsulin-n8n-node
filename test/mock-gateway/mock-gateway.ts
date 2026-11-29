/**
 * Contract-only fake gateway for tests. It implements only the published
 * wire contract: the gateway JWKS, party JWKS, the webhook result endpoint
 * and generic party-authenticated `/v1/` routes, with keys generated per
 * instance. Use `mock.transport` in memory, or `startHttpsServer` for a
 * real TLS endpoint over the same handler.
 */
import { TransportError } from '../../lib/gateway/errors';
import type { HttpRequest, HttpResponse, Transport } from '../../lib/gateway/transport';
import { GatewayKeyRing } from './gateway-keys';
import { bearerToken, errorResponse, jsonResponse, lowerCaseHeaders, parseJsonBody } from './http';
import type { HandleOutcome, MockRequest, MockResponse } from './http';
import { createMinters } from './minters';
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
}

const NO_STORE = { 'cache-control': 'no-store' };
const WRITE_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const GENERIC_METHODS: ReadonlySet<string> = new Set(['GET', ...WRITE_METHODS]);
const PARTY_JWKS_PATH = /^\/v1\/parties\/([^/]+)\/jwks$/;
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
  readonly #minters;
  readonly #requests: MockRequest[] = [];
  readonly #authFailures: PartyAuthFailure[] = [];

  constructor(options: MockGatewayOptions = {}) {
    this.origin = options.origin ?? MOCK_ORIGIN;
    this.nowMs = options.nowMs ?? Date.now;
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

  /** Logs and handles one request. */
  handle(request: MockRequest): Promise<HandleOutcome> {
    this.#requests.push(request);
    return Promise.resolve({ kind: 'response', response: this.#route(request) });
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
    const outcome = await this.handle({
      method: request.method,
      path: url.pathname,
      search: url.search,
      headers: lowerCaseHeaders(request.headers),
      body: request.body ?? Buffer.alloc(0),
    });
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
