/**
 * The request checks around the token (decision record pipeline steps 1,
 * 2 and 4): method, media type, no Content-Encoding (the hashed bytes must
 * be the bytes received), body size, the bearer token, and the optional
 * `Webhook-Id` header against the verified claim. Only these headers are
 * ever consulted.
 */
import { timingSafeEqualString } from '../encoding/compare';
import { isSafePathId } from '../gateway/request-url';
import { refuse } from './refusal';
import type { InboundHeaders, InboundRequest } from './types';

/** Largest request body accepted, in bytes (1 MiB). */
export const MAX_BODY_BYTES = 1_048_576;

/** `Bearer`, any case, one space, then a token of printable ASCII without spaces. */
const BEARER = /^bearer ([!-~]+)$/i;

/** An own header value (names are lower case), or undefined. */
export function headerValue(headers: InboundHeaders, name: string): unknown {
  return Object.hasOwn(headers, name) ? headers[name] : undefined;
}

/** True for one `application/json` value, any case, with or without parameters. */
function isJsonMediaType(value: unknown): boolean {
  if (typeof value !== 'string') return false;
  const [mediaType] = value.split(';');
  return mediaType?.trim().toLowerCase() === 'application/json';
}

/** The latest time a Date can hold, in Unix milliseconds. */
const MAX_DATE_MS = 8_640_000_000_000_000;

/**
 * Refuses a receivedAt that is not a whole number of milliseconds a Date
 * can hold, after the epoch (an adapter error, 500).
 */
export function checkReceivedAt(receivedAt: number): void {
  if (!Number.isSafeInteger(receivedAt) || receivedAt <= 0 || receivedAt > MAX_DATE_MS) {
    refuse(500, 'internal.received_at');
  }
}

/**
 * Step 1: POST, `application/json`, no `Content-Encoding` header at all
 * (identity included), a raw body, at most 1 MiB. Returns the raw body.
 *
 * @throws InboundRefusal 400, or 413 for a body over {@link MAX_BODY_BYTES}
 */
export function checkRequest(request: InboundRequest): Buffer {
  const { headers, rawBody } = request;
  if (request.method !== 'POST') refuse(400, 'request.method');
  if (!isJsonMediaType(headerValue(headers, 'content-type'))) refuse(400, 'request.content_type');
  if (headerValue(headers, 'content-encoding') !== undefined) {
    refuse(400, 'request.content_encoding');
  }
  if (!Buffer.isBuffer(rawBody)) refuse(400, 'request.body_missing');
  if (rawBody.length > MAX_BODY_BYTES) refuse(413, 'request.too_large');
  return rawBody;
}

/**
 * Step 2: the token of a single `Authorization: Bearer <token>` header.
 *
 * @throws InboundRefusal 401 `auth.bearer`
 */
export function bearerToken(headers: InboundHeaders): string {
  const value = headerValue(headers, 'authorization');
  const token = typeof value === 'string' ? BEARER.exec(value)?.[1] : undefined;
  if (token === undefined) refuse(401, 'auth.bearer');
  return token;
}

/**
 * Step 3, after the signature: the verified `webhook_id` must be one safe
 * path segment (1 to 128 of `A-Z a-z 0-9 . _ : -`, not a dot segment), or
 * no result could ever be posted for it; gateway ids (ULIDs) always are.
 *
 * @throws InboundRefusal 401 `token.webhook_id_shape`
 */
export function checkWebhookIdShape(webhookId: string): void {
  if (!isSafePathId(webhookId)) refuse(401, 'token.webhook_id_shape');
}

/**
 * Step 4: a `Webhook-Id` header, when present, must be one value equal to
 * the verified `webhook_id` claim (constant time). The claim is the dedupe
 * key either way.
 *
 * @throws InboundRefusal 401 `auth.webhook_id_header`
 */
export function checkWebhookIdHeader(headers: InboundHeaders, webhookId: string): void {
  const value = headerValue(headers, 'webhook-id');
  if (value === undefined) return;
  if (typeof value !== 'string' || !timingSafeEqualString(value, webhookId)) {
    refuse(401, 'auth.webhook_id_header');
  }
}
