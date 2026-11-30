/**
 * The gateway JWKS cache (decision record "JWKS"): gateway signing keys
 * are selected by the token's header kid only. The set is fetched on first
 * use and kept for the TTL (5 min). A kid the fresh set lacks triggers one
 * refetch, at most one fetch attempt per refetch interval (30 s). Results:
 *
 * - `key` when the fresh set holds exactly one signing key with the kid;
 * - `unknown` (401 upstream) only when a fetch started after the request
 *   arrived succeeded and lacks the kid;
 * - `unavailable` (503 upstream) when no such fetch could be had: it
 *   failed, or it was throttled.
 *
 * A failed refetch keeps the cached set until its TTL ends; a set past its
 * TTL is never served (no stale-on-error). Concurrent requests share one
 * fetch. Times are Unix MILLISECONDS, passed in per request.
 */
import { attempt } from '../errors';
import { parseJwks, MAX_JWKS_BYTES } from '../keys/jwks';
import type { Jwks } from '../keys/jwks';
import { selectGatewaySigningKey } from '../keys/select';
import type { GatewayKeyResolver, KeyResolution } from '../tokens/verify';
import { positiveIntegerOption } from './options';
import { parseGatewayOrigin } from './request-url';
import { DEFAULT_TIMEOUT_MS, sendAttempt } from './transport';
import type { HttpRequest, Transport } from './transport';

/** How long a fetched set is served, in milliseconds (5 min). */
export const JWKS_TTL_MS = 300_000;

/** Least time between two fetch attempts after the first, in milliseconds (30 s). */
export const JWKS_REFETCH_INTERVAL_MS = 30_000;

/** Options of {@link GatewayJwksCache}. */
export interface GatewayJwksCacheOptions {
  /** The credential's gateway URL (https origin). */
  readonly gatewayOrigin: string;
  readonly transport: Transport;
  /** Default {@link JWKS_TTL_MS}. */
  readonly ttlMs?: number;
  /** Default {@link JWKS_REFETCH_INTERVAL_MS}. */
  readonly refetchIntervalMs?: number;
  /** Per-fetch timeout; default 10 s. */
  readonly timeoutMs?: number;
}

/** A fetch in progress: its sequence number and its result (never rejects). */
interface Flight {
  readonly generation: number;
  readonly done: Promise<Jwks | undefined>;
}

const UNKNOWN: KeyResolution = Object.freeze({ kind: 'unknown' });
const UNAVAILABLE: KeyResolution = Object.freeze({ kind: 'unavailable' });

/** The resolution a freshly fetched set (or a failed fetch) gives for `kid`. */
function resolutionFrom(jwks: Jwks | undefined, kid: string): KeyResolution {
  if (jwks === undefined) return UNAVAILABLE;
  const key = selectGatewaySigningKey(jwks, kid);
  return key === undefined ? UNKNOWN : { kind: 'key', key };
}

/** Caches the gateway JWKS and resolves header kids to signing keys. */
export class GatewayJwksCache {
  readonly #request: HttpRequest;
  readonly #transport: Transport;
  readonly #ttlMs: number;
  readonly #refetchIntervalMs: number;
  #jwks: Jwks | undefined;
  #fetchedAtMs = 0;
  #lastAttemptMs: number | undefined;
  /** Fetches started so far; a request remembers the count it arrived at. */
  #started = 0;
  #flight: Flight | undefined;

  /** @throws GatewayError `gateway.origin` or `gateway.input` for bad options */
  constructor(options: GatewayJwksCacheOptions) {
    const origin = parseGatewayOrigin(options.gatewayOrigin);
    this.#transport = options.transport;
    this.#ttlMs = positiveIntegerOption(options.ttlMs, JWKS_TTL_MS);
    this.#refetchIntervalMs = positiveIntegerOption(
      options.refetchIntervalMs,
      JWKS_REFETCH_INTERVAL_MS,
    );
    this.#request = Object.freeze({
      method: 'GET',
      url: `${origin}/.well-known/jwks`,
      headers: Object.freeze({ Accept: 'application/json' }),
      timeoutMs: positiveIntegerOption(options.timeoutMs, DEFAULT_TIMEOUT_MS),
      maxResponseBytes: MAX_JWKS_BYTES,
    });
  }

  /** A `GatewayKeyResolver` for lib/tokens, for a request that arrived at `nowMs`. */
  resolverAt(nowMs: number): GatewayKeyResolver {
    return (kid) => this.resolve(kid, nowMs);
  }

  /**
   * Resolves a token header kid for a request that arrived at `nowMs`
   * (see the module comment). Never rejects.
   */
  async resolve(kid: string, nowMs: number): Promise<KeyResolution> {
    if (!Number.isFinite(nowMs)) return UNAVAILABLE;
    if (kid === '') return UNKNOWN;
    const arrival = this.#started;
    for (;;) {
      const cached = this.#freshKey(kid, nowMs);
      if (cached !== undefined) return { kind: 'key', key: cached };
      const flight = this.#flight;
      if (flight !== undefined) {
        const jwks = await flight.done;
        // Only a fetch started after this request arrived can prove the kid unknown.
        if (flight.generation > arrival) return resolutionFrom(jwks, kid);
        continue;
      }
      if (!this.#mayFetch(nowMs)) return UNAVAILABLE;
      return resolutionFrom(await this.#fetch(nowMs), kid);
    }
  }

  /** The signing key for `kid` from a set inside its TTL, else undefined. */
  #freshKey(kid: string, nowMs: number): ReturnType<typeof selectGatewaySigningKey> {
    if (this.#jwks === undefined || !(nowMs - this.#fetchedAtMs < this.#ttlMs)) return undefined;
    return selectGatewaySigningKey(this.#jwks, kid);
  }

  /** True when no fetch was attempted yet or the last attempt is a refetch interval old. */
  #mayFetch(nowMs: number): boolean {
    return (
      this.#lastAttemptMs === undefined || nowMs - this.#lastAttemptMs >= this.#refetchIntervalMs
    );
  }

  /** Starts a fetch that every concurrent request can join. */
  #fetch(nowMs: number): Promise<Jwks | undefined> {
    this.#started += 1;
    this.#lastAttemptMs = nowMs;
    const done = this.#download().then((jwks) => {
      if (jwks !== undefined) {
        this.#jwks = jwks;
        this.#fetchedAtMs = nowMs;
      }
      this.#flight = undefined;
      return jwks;
    });
    this.#flight = { generation: this.#started, done };
    return done;
  }

  /** GETs and parses the JWKS; undefined for any failure (status other than 200 included). */
  async #download(): Promise<Jwks | undefined> {
    const outcome = await sendAttempt(this.#transport, this.#request).catch(() => undefined);
    if (outcome?.kind !== 'response' || outcome.response.status !== 200) return undefined;
    const { body } = outcome.response;
    return attempt(() => parseJwks(body));
  }
}
