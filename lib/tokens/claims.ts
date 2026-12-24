/**
 * Strict claim typing for gateway-signed tokens. Claims are read as own
 * members only. Required string claims must be non-empty strings, `iat`
 * and `exp` safe integers, and `aud` a string or an array of strings;
 * optional claims must be strings when present. Claims the kind does not
 * list are ignored. Values are checked afterwards by the verifier.
 */
import { ownMember } from '../encoding/json';
import type { JsonObject } from '../encoding/json';
import { TokenError } from './errors';
import type { ClaimName, TokenKind } from './kinds';

/** The verified claims of a gateway-signed token. Frozen; never holds the token itself. */
export interface GatewayTokenClaims {
  /** The sender party (delivery, result) or `gateway` (event). */
  readonly sub: string;
  /** The single audience: our own party id. */
  readonly aud: string;
  readonly webhookId: string;
  readonly purpose: string;
  /** Issued-at, Unix seconds. */
  readonly iat: number;
  /** Expiry, Unix seconds. */
  readonly exp: number;
  /** Delivery and event tokens: base64url SHA-256 of the exact body. */
  readonly bodySha256?: string;
  /** Result tickets: the single-use ticket id. */
  readonly jti?: string;
  /** Delivery tokens, when present. */
  readonly service?: string;
  readonly listingId?: string;
  readonly userRef?: string;
  readonly paymentId?: string;
  /** Delivery tokens: the listing's claimed delivery mode. */
  readonly mode?: 'sync' | 'async';
}

/** Typed claims before the value checks: `iss` and every `aud` entry still to check. */
export interface TypedClaims {
  readonly iss: string;
  readonly audiences: readonly string[];
  readonly claims: Omit<GatewayTokenClaims, 'aud'>;
}

type KindSpecificKey = 'bodySha256' | 'jti' | 'service' | 'listingId' | 'userRef' | 'paymentId';

/** The kind-specific members found in a payload. */
type KindSpecificMembers = Partial<Record<KindSpecificKey, string>>;

/** Claims that only some kinds require or allow, and their output names. */
const KIND_SPECIFIC: readonly (readonly [ClaimName, KindSpecificKey])[] = [
  ['body_sha256', 'bodySha256'],
  ['jti', 'jti'],
  ['service', 'service'],
  ['listing_id', 'listingId'],
  ['user_ref', 'userRef'],
  ['payment_id', 'paymentId'],
];

function fail(): never {
  throw new TokenError('token.claims');
}

function requiredString(payload: JsonObject, name: ClaimName): string {
  const value = ownMember(payload, name);
  if (typeof value !== 'string' || value === '') fail();
  return value;
}

function requiredInteger(payload: JsonObject, name: ClaimName): number {
  const value = ownMember(payload, name);
  if (typeof value !== 'number' || !Number.isSafeInteger(value)) fail();
  return value;
}

/** `aud` as a list: a string, or an array of strings (RFC 7519 section 4.1.3). */
function audiences(payload: JsonObject): readonly string[] {
  const value = ownMember(payload, 'aud');
  if (typeof value === 'string') return [value];
  if (!Array.isArray(value)) fail();
  const items = value as readonly unknown[];
  if (!items.every((item): item is string => typeof item === 'string')) fail();
  return [...items];
}

function kindSpecific(payload: JsonObject, kind: TokenKind): KindSpecificMembers {
  const members: KindSpecificMembers = {};
  for (const [name, key] of KIND_SPECIFIC) {
    if (kind.required.includes(name)) {
      members[key] = requiredString(payload, name);
    } else if (kind.optional.includes(name)) {
      const value = ownMember(payload, name);
      if (value === undefined) continue;
      if (typeof value !== 'string') fail();
      members[key] = value;
    }
  }
  return members;
}

/**
 * Reads the claims of a gateway-signed kind with strict types. `iss`,
 * `aud`, `sub`, `purpose`, `webhook_id`, `iat` and `exp` are required by
 * every gateway kind; the kind's table row adds `body_sha256` or `jti` and
 * its optional claims.
 *
 * @throws TokenError `token.claims` for a missing or mistyped claim
 */
export function readGatewayClaims(payload: JsonObject, kind: TokenKind): TypedClaims {
  return {
    iss: requiredString(payload, 'iss'),
    audiences: audiences(payload),
    claims: {
      sub: requiredString(payload, 'sub'),
      webhookId: requiredString(payload, 'webhook_id'),
      purpose: requiredString(payload, 'purpose'),
      iat: requiredInteger(payload, 'iat'),
      exp: requiredInteger(payload, 'exp'),
      ...kindSpecific(payload, kind),
    },
  };
}
