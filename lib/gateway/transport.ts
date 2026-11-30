/**
 * The HTTP seam of the gateway client. `lib/` never opens a socket: the
 * n8n nodes adapt their request helper to {@link Transport}, and tests use
 * the in-memory mock gateway. The adapter owns TLS (chain validation, the
 * SPKI pin check), timeouts, redirects (never followed) and the response
 * size limit; this module re-checks the size and classifies failures.
 */
import { GatewayError, TransportError } from './errors';

/** Methods the gateway client sends. */
export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

/** One HTTP request, fully built: nothing is added or followed by the transport. */
export interface HttpRequest {
  readonly method: HttpMethod;
  /** Absolute https URL on the gateway origin. */
  readonly url: string;
  /** Header names are case-insensitive; values never hold line breaks. */
  readonly headers: Readonly<Record<string, string>>;
  /** Exact body bytes, sent as given. */
  readonly body?: Buffer;
  /** Per-attempt timeout, in milliseconds. */
  readonly timeoutMs: number;
  /** Largest response body to read, in bytes; a larger one is a `transport.too_large` failure. */
  readonly maxResponseBytes: number;
}

/** A complete HTTP response. Redirects arrive as is (3xx), never followed. */
export interface HttpResponse {
  readonly status: number;
  /** Header names in lower case. */
  readonly headers: Readonly<Record<string, string>>;
  readonly body: Buffer;
}

/**
 * Sends one request. Resolves with any complete response, whatever its
 * status. Rejects with {@link TransportError} when no complete response
 * arrived: `transport.network` or `transport.timeout` (the request may have
 * reached the gateway) or `transport.too_large` (the body exceeded
 * `maxResponseBytes` and was not read). A TLS pin or host name failure
 * rejects with the GatewayError the pin check produced (terminal).
 */
export interface Transport {
  request(request: HttpRequest): Promise<HttpResponse>;
}

/** Largest gateway response read, in bytes (1 MiB). */
export const MAX_RESPONSE_BYTES = 1_048_576;

/** Default per-attempt timeout, in milliseconds. */
export const DEFAULT_TIMEOUT_MS = 10_000;

/** How one attempt ended: a complete response, or a failure in transit (retryable). */
export type AttemptResult =
  | { readonly kind: 'response'; readonly response: HttpResponse }
  | { readonly kind: 'in_transit'; readonly error: TransportError };

type Settled =
  | { readonly ok: true; readonly response: HttpResponse }
  | { readonly ok: false; readonly error: unknown };

/** Runs the transport; a synchronous throw counts as a rejection. */
function settle(transport: Transport, request: HttpRequest): Promise<Settled> {
  return new Promise<HttpResponse>((resolve) => {
    resolve(transport.request(request));
  }).then(
    (response): Settled => ({ ok: true, response }),
    (error: unknown): Settled => ({ ok: false, error }),
  );
}

/**
 * Sends one attempt and classifies how it ended.
 *
 * @returns the response, or `in_transit` for a network failure or timeout
 * @throws GatewayError `gateway.response_size` for a body over the limit
 *   (whether the transport refused it or returned it); a GatewayError the
 *   transport raised itself (TLS pin or host name failure); otherwise
 *   `gateway.transport`, which is terminal and drops the original error
 *   (it could quote request headers)
 */
export async function sendAttempt(
  transport: Transport,
  request: HttpRequest,
): Promise<AttemptResult> {
  const settled = await settle(transport, request);
  if (settled.ok) {
    if (settled.response.body.length > request.maxResponseBytes) {
      throw new GatewayError('gateway.response_size');
    }
    return { kind: 'response', response: settled.response };
  }
  const { error } = settled;
  // An adapter's own coded refusal (a TLS pin or host name failure) stays as it is.
  if (error instanceof GatewayError) throw error;
  if (!(error instanceof TransportError)) throw new GatewayError('gateway.transport');
  if (!error.inTransit) throw new GatewayError('gateway.response_size');
  return { kind: 'in_transit', error };
}
