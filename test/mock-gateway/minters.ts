/**
 * Token minters of the mock gateway: ks-delivery+jwt, ks-event+jwt and
 * ks-result+jwt, signed with a gateway key from the ring. Tokens are
 * signed with node:crypto directly (test/helpers/gateway-tokens), not with
 * lib/jws, so the code under test never verifies tokens made by its own
 * signer, and headers lib/jws would refuse (another alg) can be produced.
 * Every field can be overridden for negative tests.
 */
import { randomBytes } from 'node:crypto';

import { bodySha256, encodeJws } from '../helpers/gateway-tokens';
import type { GatewayKeyRing } from './gateway-keys';

type Members = Record<string, unknown>;

/** Overrides shared by every minter. */
export interface TokenOverrides {
  /** Issued-at, Unix seconds; default now. */
  readonly iat?: number;
  /** Expiry, Unix seconds; default per kind. */
  readonly exp?: number;
  /** Header typ; default the kind's. */
  readonly typ?: string;
  /** Kid of the ring key to sign with (published or not); default the active key. */
  readonly kid?: string;
  /** Raw header members applied last; undefined removes a member. */
  readonly header?: Members;
  /** Raw claims applied last; undefined removes a member. */
  readonly claims?: Members;
}

/** Input of `mintDelivery`. */
export interface DeliveryInput extends TokenOverrides {
  readonly aud: string;
  readonly sub: string;
  readonly webhookId: string;
  readonly service?: string;
  readonly listingId?: string;
  readonly userRef?: string;
  readonly paymentId?: string;
  /** Delivery mode claim; when absent derived from body (JSON string -> sync, else async). */
  readonly mode?: 'sync' | 'async';
  /** The exact request body the token binds. */
  readonly body: Uint8Array;
  readonly purpose?: string;
}

/** Input of `mintEvent`. */
export interface EventInput extends TokenOverrides {
  readonly aud: string;
  readonly purpose: string;
  readonly webhookId: string;
  readonly body: Uint8Array;
}

/** Input of `mintResultTicket`. */
export interface ResultTicketInput extends TokenOverrides {
  readonly aud: string;
  readonly sub: string;
  readonly webhookId: string;
  /** Default: 16 fresh random bytes, base64url. */
  readonly jti?: string;
  readonly purpose?: string;
}

/** The minters bound to a key ring and a clock. */
export interface Minters {
  mintDelivery(input: DeliveryInput): string;
  mintEvent(input: EventInput): string;
  mintResultTicket(input: ResultTicketInput): string;
}

/** Lifetime of delivery and event tokens, in seconds. */
export const BODY_TOKEN_LIFETIME_SECONDS = 300;
/** Lifetime of a result ticket (24 h), in seconds. */
export const RESULT_TICKET_LIFETIME_SECONDS = 86_400;

/** Copies `base` then applies `overrides`; an undefined override removes the member. */
function applyOverrides(base: Members, overrides: Members = {}): Members {
  const merged: Members = { ...base };
  for (const [name, value] of Object.entries(overrides)) {
    if (value === undefined) Reflect.deleteProperty(merged, name);
    else merged[name] = value;
  }
  return merged;
}

/** Derives the delivery mode from the body: JSON string -> sync, anything else -> async. */
function deriveMode(body: Uint8Array): 'sync' | 'async' {
  try {
    const parsed: unknown = JSON.parse(new TextDecoder().decode(body));
    return typeof parsed === 'string' ? 'sync' : 'async';
  } catch {
    return 'async';
  }
}

/** Present optional claims only, in the given order. */
function optional(entries: readonly (readonly [string, string | undefined])[]): Members {
  return Object.fromEntries(entries.filter(([, value]) => value !== undefined));
}

/**
 * Creates the minters.
 *
 * @param ring - the gateway keys
 * @param nowSeconds - the clock, in Unix seconds, read at each mint
 */
export function createMinters(ring: GatewayKeyRing, nowSeconds: () => number): Minters {
  const sign = (typ: string, claims: Members, input: TokenOverrides): string => {
    const key = ring.signer(input.kid);
    const header = applyOverrides(
      { alg: 'EdDSA', kid: key.kid, typ: input.typ ?? typ },
      input.header,
    );
    return encodeJws(header, applyOverrides(claims, input.claims), key.privateKey);
  };
  const times = (input: TokenOverrides, lifetime: number): Members => {
    const iat = input.iat ?? nowSeconds();
    return { iat, exp: input.exp ?? iat + lifetime };
  };

  return {
    mintDelivery: (input) =>
      sign(
        'ks-delivery+jwt',
        {
          iss: 'gateway',
          aud: input.aud,
          sub: input.sub,
          purpose: input.purpose ?? 'webhook-delivery',
          webhook_id: input.webhookId,
          mode: input.mode ?? deriveMode(input.body),
          ...optional([
            ['service', input.service],
            ['listing_id', input.listingId],
            ['user_ref', input.userRef],
            ['payment_id', input.paymentId],
          ]),
          body_sha256: bodySha256(input.body),
          ...times(input, BODY_TOKEN_LIFETIME_SECONDS),
        },
        input,
      ),
    mintEvent: (input) =>
      sign(
        'ks-event+jwt',
        {
          iss: 'gateway',
          aud: input.aud,
          sub: 'gateway',
          purpose: input.purpose,
          webhook_id: input.webhookId,
          body_sha256: bodySha256(input.body),
          ...times(input, BODY_TOKEN_LIFETIME_SECONDS),
        },
        input,
      ),
    mintResultTicket: (input) =>
      sign(
        'ks-result+jwt',
        {
          iss: 'gateway',
          aud: input.aud,
          sub: input.sub,
          purpose: input.purpose ?? 'webhook-result',
          jti: input.jti ?? randomBytes(16).toString('base64url'),
          webhook_id: input.webhookId,
          ...times(input, RESULT_TICKET_LIFETIME_SECONDS),
        },
        input,
      ),
  };
}
