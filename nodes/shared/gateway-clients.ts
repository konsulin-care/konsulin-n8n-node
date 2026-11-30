/**
 * Process-wide gateway clients. n8n hands a node fresh request helpers on
 * every execution, but the gateway JWKS cache (its TTL and refetch
 * throttle) and the party encryption-key cache must outlive a single
 * request. So one client is kept per gateway origin and SPKI pin set, and
 * reaches the network through a forwarding transport that each caller
 * points at its own helpers before use. Every transport sharing a client
 * has the same origin and pins, so whichever one a fetch runs on enforces
 * the same TLS rules.
 *
 * Entries are bounded by the configured credentials, not by request
 * input; like the replay registry, they live as long as the process.
 */
import { GatewayJwksCache } from '../../lib/gateway/jwks-cache';
import { PartyEncKeyResolver } from '../../lib/gateway/party-keys';
import type { HttpRequest, HttpResponse, Transport } from '../../lib/gateway/transport';
import type { GatewayKeyResolver } from '../../lib/tokens/verify';
import type { GatewayCredential } from './credential-config';

/** What identifies a shared client: the gateway origin and the pins. */
export type GatewayIdentity = Pick<GatewayCredential, 'origin' | 'pins'>;

/** A transport that sends through whichever transport it was last pointed at. */
class ForwardingTransport implements Transport {
  #current: Transport;

  constructor(initial: Transport) {
    this.#current = initial;
  }

  use(transport: Transport): void {
    this.#current = transport;
  }

  request(request: HttpRequest): Promise<HttpResponse> {
    return this.#current.request(request);
  }
}

interface Entry<T> {
  readonly client: T;
  readonly forward: ForwardingTransport;
}

const JWKS_CACHES = new Map<string, Entry<GatewayJwksCache>>();
const PARTY_KEY_RESOLVERS = new Map<string, Entry<PartyEncKeyResolver>>();

/** The registry key: origin plus the pins in a fixed order. */
function keyOf(identity: GatewayIdentity): string {
  return JSON.stringify([identity.origin, [...identity.pins].sort()]);
}

/** The shared client for `identity`, pointed at `transport`; created on first use. */
function clientFor<T>(
  registry: Map<string, Entry<T>>,
  identity: GatewayIdentity,
  transport: Transport,
  create: (forward: Transport) => T,
): T {
  const key = keyOf(identity);
  const existing = registry.get(key);
  if (existing !== undefined) {
    existing.forward.use(transport);
    return existing.client;
  }
  const forward = new ForwardingTransport(transport);
  const client = create(forward);
  registry.set(key, { client, forward });
  return client;
}

/**
 * The gateway signing-key resolver for a request that arrived at `nowMs`
 * (for lib/tokens), from the shared JWKS cache of the credential's
 * gateway.
 *
 * @param identity - the credential's origin and pins
 * @param transport - this execution's transport (same origin and pins)
 * @param nowMs - when the request arrived, in Unix milliseconds
 */
export function gatewayKeyResolver(
  identity: GatewayIdentity,
  transport: Transport,
  nowMs: number,
): GatewayKeyResolver {
  const cache = clientFor(
    JWKS_CACHES,
    identity,
    transport,
    (forward) => new GatewayJwksCache({ gatewayOrigin: identity.origin, transport: forward }),
  );
  return cache.resolverAt(nowMs);
}

/**
 * The shared resolver of peer parties' encryption keys for the
 * credential's gateway (`GET /v1/parties/{id}/jwks`, 60 s cache).
 *
 * @param identity - the credential's origin and pins
 * @param transport - this execution's transport (same origin and pins)
 */
export function partyKeyResolver(
  identity: GatewayIdentity,
  transport: Transport,
): PartyEncKeyResolver {
  return clientFor(
    PARTY_KEY_RESOLVERS,
    identity,
    transport,
    (forward) => new PartyEncKeyResolver({ gatewayOrigin: identity.origin, transport: forward }),
  );
}
