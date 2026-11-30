/**
 * Party-authenticated requests to the gateway (`Signed Request`): only the
 * credential's https origin, only plain `/v1/` paths, a fresh
 * `ks-party+jwt` per attempt, and for writes one Idempotency-Key reused on
 * every retry with identical body bytes. The token is never returned,
 * logged or put in an error.
 */
import type { KeyObject } from 'node:crypto';

import { attempt } from '../errors';
import type { JwsAlgorithm } from '../jws/sign';
import { mintPartyToken } from '../tokens/party';
import {
  GatewayError,
  GatewayRequestError,
  GatewayUnavailableError,
  PaymentRequiredError,
} from './errors';
import { newIdempotencyKey, validateIdempotencyKey } from './idempotency';
import type { RandomBytes } from './idempotency';
import { positiveIntegerOption } from './options';
import { buildGatewayUrl } from './request-url';
import type { QueryParam } from './request-url';
import { MAX_ATTEMPTS, classifyStatus, parseErrorCode, withRetries } from './retry-policy';
import type { Sleep } from './retry-policy';
import { DEFAULT_TIMEOUT_MS, MAX_RESPONSE_BYTES, sendAttempt } from './transport';
import type { HttpMethod, HttpResponse, Transport } from './transport';

/** Largest JSON request body sent, in bytes (1 MiB). */
export const MAX_REQUEST_BODY_BYTES = 1_048_576;

/** What to send. */
export interface SignedRequestInput {
  readonly method: HttpMethod;
  /** A plain path under `/v1/` (see `validateGatewayPath`). */
  readonly path: string;
  /** Query parameters, encoded in order. */
  readonly query?: readonly QueryParam[];
  /** A JSON value, serialized once; not allowed on GET. */
  readonly body?: unknown;
  /** Writes only: a caller key (`A-Z a-z 0-9 . _ : -`, 8 to 128); default a fresh UUIDv4. */
  readonly idempotencyKey?: string;
}

/** The credential and the seams a signed request runs with. */
export interface SignedRequestDeps {
  /** The credential's gateway URL. */
  readonly origin: string;
  /** Our party id: the token issuer. */
  readonly partyId: string;
  readonly kid: string;
  /** Private signing key fitting `alg`. */
  readonly key: KeyObject;
  readonly alg: JwsAlgorithm;
  readonly transport: Transport;
  /** The clock, in Unix milliseconds, read once per attempt. */
  readonly nowMs: () => number;
  /** Waits between attempts. */
  readonly sleep: Sleep;
  /** Per-attempt timeout; default 10 s. */
  readonly timeoutMs?: number;
  /** Random source for generated Idempotency-Keys (tests only). */
  readonly randomBytes?: RandomBytes;
}

/** A 2xx answer: its status, its body (parsed JSON, else text) and the key sent. */
export interface SignedResponse {
  readonly status: number;
  readonly body: unknown;
  readonly idempotencyKey?: string;
}

const METHODS: ReadonlySet<string> = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);

/** The JSON bytes of a body, or undefined for none. */
function serializeBody(body: unknown): Buffer | undefined {
  if (body === undefined) return undefined;
  const text = attempt(() => JSON.stringify(body) as string | undefined);
  if (text === undefined) throw new GatewayError('gateway.input');
  const bytes = Buffer.from(text, 'utf8');
  if (bytes.length > MAX_REQUEST_BODY_BYTES) throw new GatewayError('gateway.input');
  return bytes;
}

/** The response body: parsed JSON when it parses, else the text ('' when empty). */
function decodeBody(bytes: Buffer): unknown {
  const text = bytes.toString('utf8');
  const parsed = text === '' ? undefined : attempt(() => JSON.parse(text) as unknown);
  return parsed === undefined ? text : parsed;
}

/**
 * The result of a complete answer: the 2xx response, or undefined to retry
 * (429, 5xx).
 *
 * @throws PaymentRequiredError for 402; GatewayRequestError for any other status
 */
function finalAnswer(response: HttpResponse): SignedResponse | undefined {
  const { status, body } = response;
  switch (classifyStatus(status)) {
    case 'ok':
      return { status, body: decodeBody(body) };
    case 'retry':
      return undefined;
    case 'payment_required':
      throw new PaymentRequiredError(parseErrorCode(body));
    case 'terminal':
      throw new GatewayRequestError(status, parseErrorCode(body));
  }
}

/**
 * Sends a party-authenticated request: at most three attempts, retrying
 * failures in transit, 429 and 5xx after 500 ms and 1500 ms (injected
 * sleep); 2xx is returned, 402 and every other status end it.
 *
 * @throws GatewayError `gateway.origin`, `gateway.path`, `gateway.input` or
 *   `gateway.idempotency_key` before any request; TokenError when the key
 *   does not fit `alg`; PaymentRequiredError (402); GatewayRequestError for
 *   another refusal; GatewayUnavailableError when no attempt got a final
 *   answer; GatewayError `gateway.response_size` or `gateway.transport`
 */
export async function signedRequest(
  input: SignedRequestInput,
  deps: SignedRequestDeps,
): Promise<SignedResponse> {
  const { method } = input;
  if (!METHODS.has(method)) throw new GatewayError('gateway.input');
  const url = buildGatewayUrl(deps.origin, input.path, input.query);
  const isWrite = method !== 'GET';
  if (!isWrite && (input.body !== undefined || input.idempotencyKey !== undefined)) {
    throw new GatewayError('gateway.input');
  }
  const body = serializeBody(input.body);
  const idempotencyKey = !isWrite
    ? undefined
    : input.idempotencyKey === undefined
      ? newIdempotencyKey(deps.randomBytes)
      : validateIdempotencyKey(input.idempotencyKey);
  const timeoutMs = positiveIntegerOption(deps.timeoutMs, DEFAULT_TIMEOUT_MS);

  let lastStatus: number | undefined;
  const response = await withRetries(deps.sleep, async () => {
    // A fresh token (and jti) per attempt; the key and body bytes never change.
    const token = mintPartyToken({
      partyId: deps.partyId,
      kid: deps.kid,
      key: deps.key,
      alg: deps.alg,
      now: deps.nowMs() / 1000,
    });
    const outcome = await sendAttempt(deps.transport, {
      method,
      url,
      headers: {
        Accept: 'application/json',
        Authorization: `Bearer ${token}`,
        ...(idempotencyKey === undefined ? {} : { 'Idempotency-Key': idempotencyKey }),
        ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
      },
      ...(body === undefined ? {} : { body }),
      timeoutMs,
      maxResponseBytes: MAX_RESPONSE_BYTES,
    });
    lastStatus = outcome.kind === 'response' ? outcome.response.status : undefined;
    return outcome.kind === 'response' ? finalAnswer(outcome.response) : undefined;
  });
  if (response === undefined) throw new GatewayUnavailableError(MAX_ATTEMPTS, lastStatus);
  return { ...response, ...(idempotencyKey === undefined ? {} : { idempotencyKey }) };
}
