/**
 * Shared validators and refusal mapping of the listing operations. Every
 * value a listing operation sends is validated here before anything goes
 * to the gateway; refusals keep their status and gateway code only.
 */
import { GatewayRequestError } from '../../../lib/gateway/errors';
import { ActionError, ListingRefusedError } from '../errors';
import type { ActionErrorCode } from '../errors';

/** Longest endpoint URL accepted, in characters. */
const MAX_URL_LENGTH = 2048;
const PRINTABLE_ASCII = /^[\x21-\x7e]+$/;
/** A price typed as text: digits only, at most 15 (always a safe integer). */
const PRICE_DIGITS = /^[0-9]{1,15}$/;
/** Statuses with their own listing sentence. */
export const LISTING_STATUSES: ReadonlySet<number> = new Set([400, 401, 403, 404, 409, 422]);

/** One choice parameter: parameter name, body member, reason code, allowed values, default. */
type Choice = readonly [string, string, ActionErrorCode, readonly string[], string];

/** The choice parameters, in the order they are read. */
const CHOICES: readonly Choice[] = [
  ['invocation', 'invocation', 'listing.invocation', ['commodity', 'webhook'], 'commodity'],
  ['priceScope', 'price_scope', 'listing.price_scope', ['party', 'user'], 'party'],
  ['metering', 'metering', 'listing.metering', ['gateway', 'provider'], 'gateway'],
  ['billing', 'billing', 'listing.billing', ['one_time', 'per_use', 'subscription'], 'one_time'],
];

/** The period values a subscription listing accepts. */
const PERIODS = ['month', 'quarter', 'year'] as const;
/** A quota typed as text: digits only. */
const QUOTA_DIGITS = /^[0-9]+$/;

/** The subscription period: month, quarter or year. */
export function periodOf(value: unknown): string {
  if (typeof value !== 'string' || !(PERIODS as readonly string[]).includes(value)) {
    throw new ActionError('listing.period');
  }
  return value;
}

/**
 * The subscription quota: unset (0 or empty) omits it; otherwise a positive
 * safe integer, refused when metering is provider.
 */
export function quotaOf(value: unknown, metering?: string): number | undefined {
  if (value === undefined || value === null || value === 0 || value === '') return undefined;
  let quota: number | undefined;
  if (typeof value === 'number' && Number.isSafeInteger(value) && value > 0) quota = value;
  if (typeof value === 'string' && QUOTA_DIGITS.test(value)) {
    const parsed = Number(value);
    if (Number.isSafeInteger(parsed) && parsed > 0) quota = parsed;
  }
  if (quota === undefined || metering === 'provider') throw new ActionError('listing.quota');
  return quota;
}

/**
 * The endpoint URL as given: absolute https with a host, no user info or
 * fragment, printable ASCII, at most 2048 characters.
 */
export function endpointUrlOf(value: unknown): string {
  if (typeof value !== 'string' || value.length > MAX_URL_LENGTH || !PRINTABLE_ASCII.test(value)) {
    throw new ActionError('listing.endpoint_url');
  }
  let url: URL | undefined;
  try {
    url = new URL(value);
  } catch {
    url = undefined;
  }
  const valid =
    url?.protocol === 'https:' &&
    url.hostname !== '' &&
    url.username === '' &&
    url.password === '' &&
    url.hash === '' &&
    !value.includes('#');
  if (!valid) throw new ActionError('listing.endpoint_url');
  return value;
}

/** The price: a safe integer of at least 0, or a string of digits. */
export function priceOf(value: unknown): number {
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) return value;
  if (typeof value === 'string' && PRICE_DIGITS.test(value)) return Number(value);
  throw new ActionError('listing.price');
}

/**
 * Reads the choice parameters through `read` and returns them by body
 * member, refusing any value outside its allowed set with its reason code.
 */
export function readChoices(
  read: (name: string, fallback: unknown) => unknown,
): Record<string, string> {
  const chosen: Record<string, string> = {};
  for (const [parameter, member, code, allowed, fallback] of CHOICES) {
    const value = read(parameter, fallback);
    if (typeof value !== 'string' || !allowed.includes(value)) {
      throw new ActionError(code);
    }
    chosen[member] = value;
  }
  return chosen;
}

/** A refusal with its own sentence becomes a ListingRefusedError; others pass. */
export function refusalOf(error: unknown): unknown {
  if (error instanceof GatewayRequestError && LISTING_STATUSES.has(error.status)) {
    return new ListingRefusedError(error.status, error.gatewayCode);
  }
  return error;
}
