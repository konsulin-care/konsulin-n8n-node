/**
 * The token kinds this package handles, after the gateway's normative
 * Token Kinds table: the exact `typ`, who signs it, the claims it must and
 * may carry, its allowed purposes and whether it binds a request body.
 * Unknown claims are ignored; a claim listed here is checked strictly.
 */

/** The `typ` values handled: three gateway-signed kinds and the party kind. */
export type TokenTyp = 'ks-delivery+jwt' | 'ks-event+jwt' | 'ks-result+jwt' | 'ks-party+jwt';

/** The gateway-signed kinds a party verifies. */
export type GatewayTokenTyp = Exclude<TokenTyp, 'ks-party+jwt'>;

/** Every claim name a handled kind reads. */
export type ClaimName =
  | 'iss'
  | 'aud'
  | 'sub'
  | 'purpose'
  | 'webhook_id'
  | 'body_sha256'
  | 'jti'
  | 'iat'
  | 'exp'
  | 'service'
  | 'listing_id'
  | 'user_ref'
  | 'payment_id';

/** One row of the token-kind table. */
export interface TokenKind {
  readonly typ: TokenTyp;
  readonly signer: 'gateway' | 'party';
  /** Claims that must be present with their strict type. */
  readonly required: readonly ClaimName[];
  /** Claims that may be absent but, when present, must be strings. */
  readonly optional: readonly ClaimName[];
  /** Allowed `purpose` values (empty: the kind has no purpose claim). */
  readonly purposes: readonly string[];
  /** The only allowed `sub`, when the kind fixes it. */
  readonly subject?: string;
  /** True when `body_sha256` covers the exact request body. */
  readonly bodyBound: boolean;
}

/** `iss` of every gateway-signed token, `aud` of every party token. */
export const GATEWAY_ISSUER = 'gateway';

/** Clock skew tolerated on `exp` and `iat`, in seconds. */
export const CLOCK_SKEW_SECONDS = 60;

/** The four `ks-event+jwt` purposes. */
export const EVENT_PURPOSES: readonly string[] = Object.freeze([
  'settlement-notification',
  'service-result',
  'payment-required',
  'service-receipt',
]);

const BODY_TOKEN_CLAIMS: readonly ClaimName[] = Object.freeze([
  'iss',
  'aud',
  'sub',
  'purpose',
  'webhook_id',
  'body_sha256',
  'iat',
  'exp',
]);

const NONE: readonly never[] = Object.freeze([]);

function kind(row: TokenKind): TokenKind {
  Object.freeze(row.required);
  Object.freeze(row.optional);
  Object.freeze(row.purposes);
  return Object.freeze(row);
}

/** The token-kind table, keyed by exact `typ`. Deeply frozen. */
export const TOKEN_KINDS: Readonly<Record<TokenTyp, TokenKind>> = Object.freeze({
  'ks-delivery+jwt': kind({
    typ: 'ks-delivery+jwt',
    signer: 'gateway',
    required: BODY_TOKEN_CLAIMS,
    optional: ['service', 'listing_id', 'user_ref', 'payment_id'],
    purposes: ['webhook-delivery'],
    bodyBound: true,
  }),
  'ks-event+jwt': kind({
    typ: 'ks-event+jwt',
    signer: 'gateway',
    required: BODY_TOKEN_CLAIMS,
    optional: NONE,
    purposes: EVENT_PURPOSES,
    subject: GATEWAY_ISSUER,
    bodyBound: true,
  }),
  'ks-result+jwt': kind({
    typ: 'ks-result+jwt',
    signer: 'gateway',
    required: ['iss', 'aud', 'sub', 'purpose', 'jti', 'webhook_id', 'iat', 'exp'],
    optional: NONE,
    purposes: ['webhook-result'],
    bodyBound: false,
  }),
  'ks-party+jwt': kind({
    typ: 'ks-party+jwt',
    signer: 'party',
    required: ['aud', 'exp', 'iat', 'iss', 'jti'],
    optional: NONE,
    purposes: NONE,
    bodyBound: false,
  }),
});

/**
 * The gateway-signed kind with exactly this `typ`, or undefined for the
 * party kind and any other value (no case folding, no inherited names).
 */
export function gatewayTokenKind(typ: string): TokenKind | undefined {
  if (!Object.hasOwn(TOKEN_KINDS, typ)) return undefined;
  const found = TOKEN_KINDS[typ as TokenTyp];
  return found.signer === 'gateway' ? found : undefined;
}
