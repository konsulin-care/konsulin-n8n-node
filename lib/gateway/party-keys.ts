/**
 * Resolution of a peer party's encryption key, to seal a reply to it:
 * `GET /v1/parties/{id}/jwks` must hold exactly one OKP/X25519 key with
 * `use` enc (decision C8). A resolved key is kept for 60 s; a failed
 * fetch always denies, even when an expired key was cached (no
 * stale-on-error). Every failure is a GatewayError: the seal is refused.
 */
import { attempt } from '../errors';
import { MAX_JWKS_BYTES, parseJwks } from '../keys/jwks';
import type { JwksKey } from '../keys/jwks';
import { selectSingleEncKey } from '../keys/select';
import { GatewayError } from './errors';
import { positiveIntegerOption } from './options';
import { buildGatewayUrl, isSafePathId, parseGatewayOrigin } from './request-url';
import { DEFAULT_TIMEOUT_MS, sendAttempt } from './transport';
import type { AttemptResult, Transport } from './transport';

/** How long a resolved key is kept, in milliseconds (60 s). */
export const PARTY_KEYS_TTL_MS = 60_000;

/** Most parties kept in the cache; the least recently used goes first. */
export const PARTY_KEYS_MAX_ENTRIES = 1024;

/** Options of {@link PartyEncKeyResolver}. */
export interface PartyEncKeyResolverOptions {
  /** The credential's gateway URL (https origin). */
  readonly gatewayOrigin: string;
  readonly transport: Transport;
  /** Default {@link PARTY_KEYS_TTL_MS}. */
  readonly ttlMs?: number;
  /** Per-fetch timeout; default 10 s. */
  readonly timeoutMs?: number;
  /** Default {@link PARTY_KEYS_MAX_ENTRIES}. */
  readonly maxEntries?: number;
}

interface Entry {
  readonly key: JwksKey;
  readonly fetchedAtMs: number;
}

/** Resolves and briefly caches the single X25519 encryption key of a party. */
export class PartyEncKeyResolver {
  readonly #origin: string;
  readonly #transport: Transport;
  readonly #ttlMs: number;
  readonly #timeoutMs: number;
  readonly #maxEntries: number;
  readonly #entries = new Map<string, Entry>();

  /** @throws GatewayError `gateway.origin` or `gateway.input` for bad options */
  constructor(options: PartyEncKeyResolverOptions) {
    this.#origin = parseGatewayOrigin(options.gatewayOrigin);
    this.#transport = options.transport;
    this.#ttlMs = positiveIntegerOption(options.ttlMs, PARTY_KEYS_TTL_MS);
    this.#timeoutMs = positiveIntegerOption(options.timeoutMs, DEFAULT_TIMEOUT_MS);
    this.#maxEntries = positiveIntegerOption(options.maxEntries, PARTY_KEYS_MAX_ENTRIES);
  }

  /**
   * The party's encryption key, from the cache or the gateway.
   *
   * @param partyId - the peer party (1 to 128 of `A-Z a-z 0-9 . _ : -`, not `.` or `..`)
   * @param nowMs - the current time, in Unix milliseconds
   * @throws GatewayError `gateway.party_id` (no request is made), `gateway.input`
   *   (bad clock), `gateway.party_unknown` (404), `gateway.enc_key` (not exactly
   *   one X25519 enc key, or a malformed JWKS), `gateway.party_keys_unavailable`
   *   (any other status, failure in transit, oversized response)
   */
  async resolve(partyId: string, nowMs: number): Promise<JwksKey> {
    if (!isSafePathId(partyId)) throw new GatewayError('gateway.party_id');
    if (!Number.isFinite(nowMs)) throw new GatewayError('gateway.input');
    const cached = this.#entries.get(partyId);
    this.#entries.delete(partyId);
    if (cached !== undefined && nowMs - cached.fetchedAtMs < this.#ttlMs) {
      // Re-inserted last, so the least recently used party is dropped first.
      this.#entries.set(partyId, cached);
      return cached.key;
    }
    const key = await this.#fetch(partyId);
    this.#entries.set(partyId, { key, fetchedAtMs: nowMs });
    // Drops the least recently used parties (first in insertion order) beyond the cap.
    for (const name of this.#entries.keys()) {
      if (this.#entries.size <= this.#maxEntries) break;
      this.#entries.delete(name);
    }
    return key;
  }

  async #fetch(partyId: string): Promise<JwksKey> {
    const path = `/v1/parties/${encodeURIComponent(partyId)}/jwks`;
    const outcome: AttemptResult | undefined = await sendAttempt(this.#transport, {
      method: 'GET',
      url: buildGatewayUrl(this.#origin, path),
      headers: { Accept: 'application/json' },
      timeoutMs: this.#timeoutMs,
      maxResponseBytes: MAX_JWKS_BYTES,
    }).catch(() => undefined);
    if (outcome?.kind !== 'response') throw new GatewayError('gateway.party_keys_unavailable');
    const { status, body } = outcome.response;
    if (status === 404) throw new GatewayError('gateway.party_unknown');
    if (status !== 200) throw new GatewayError('gateway.party_keys_unavailable');
    const key = attempt(() => selectSingleEncKey(parseJwks(body)));
    if (key === undefined) throw new GatewayError('gateway.enc_key');
    return key;
  }
}
