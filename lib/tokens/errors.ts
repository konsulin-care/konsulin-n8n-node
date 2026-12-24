import { KonsulinError } from '../errors';

/** Reason codes of {@link TokenError}. */
export type TokenErrorCode =
  | 'token.malformed'
  | 'token.alg'
  | 'token.typ'
  | 'token.kid'
  | 'token.kid_unknown'
  | 'token.keys_unavailable'
  | 'token.signature'
  | 'token.claims'
  | 'token.iss'
  | 'token.aud'
  | 'token.expired'
  | 'token.iat_future'
  | 'token.purpose'
  | 'token.sub'
  | 'token.body_hash'
  | 'token.mode'
  | 'token.webhook_id'
  | 'token.lifetime'
  | 'token.mint_input';

const MESSAGES: Readonly<Record<TokenErrorCode, string>> = {
  'token.malformed': 'token is not a well-formed compact JWS',
  'token.alg': 'token algorithm is not allowed',
  'token.typ': 'token typ is not the expected kind',
  'token.kid': 'token header has no kid',
  'token.kid_unknown': 'token kid is not a known gateway signing key',
  'token.keys_unavailable': 'gateway signing keys are unavailable',
  'token.signature': 'token signature does not verify',
  'token.claims': 'token claims are missing or have the wrong type',
  'token.iss': 'token issuer is not the gateway',
  'token.aud': 'token audience is not this party',
  'token.expired': 'token is expired',
  'token.iat_future': 'token is issued in the future',
  'token.purpose': 'token purpose is not allowed for its kind',
  'token.sub': 'token subject is not the expected one',
  'token.body_hash': 'token body hash does not match the body',
  'token.mode': 'token mode is missing or not sync or async',
  'token.webhook_id': 'token webhook id is not the expected one',
  'token.lifetime': 'token lifetime must be an integer from 1 to 300 seconds',
  'token.mint_input': 'token cannot be minted from these inputs',
};

/**
 * A token verification or minting failure. Only `token.keys_unavailable`
 * is retryable (the gateway JWKS could not be fetched); every other code
 * is a terminal rejection. Never carries token content or claim values.
 */
export class TokenError extends KonsulinError {
  declare readonly code: TokenErrorCode;
  /** True when the same token may verify later (keys unavailable). */
  readonly retryable: boolean;

  /** @param code - which token rule failed */
  constructor(code: TokenErrorCode) {
    super(code, MESSAGES[code]);
    this.retryable = code === 'token.keys_unavailable';
  }
}
