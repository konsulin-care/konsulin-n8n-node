/**
 * Minting of `ks-party+jwt` tokens: our requests to the gateway, signed
 * with the credential's signing key. One token per request attempt; every
 * token carries a fresh random jti, so a retry never replays one.
 */
import { randomBytes } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

import { encodeBase64Url } from '../encoding/base64';
import { attempt } from '../errors';
import { signCompactJws } from '../jws/sign';
import type { JwsAlgorithm } from '../jws/sign';
import { TokenError } from './errors';
import { GATEWAY_ISSUER, TOKEN_KINDS } from './kinds';

/** Lifetime of a party token unless the caller sets one, in seconds. */
export const PARTY_TOKEN_DEFAULT_LIFETIME_SECONDS = 60;

/** Longest lifetime the gateway accepts (exp - iat), in seconds. */
export const PARTY_TOKEN_MAX_LIFETIME_SECONDS = 300;

/** Random bytes behind a minted jti (128 bits, 22 base64url characters). */
const JTI_BYTES = 16;

/** Input of {@link mintPartyToken}. */
export interface MintPartyTokenInput {
  /** Our party id: the token issuer. */
  readonly partyId: string;
  /** Header kid: the credential override, or the RFC 7638 thumbprint. */
  readonly kid: string;
  /** Private signing key: Ed25519 for EdDSA, P-256 for ES256. */
  readonly key: KeyObject;
  readonly alg: JwsAlgorithm;
  /** Current time in Unix seconds; truncated to whole seconds for iat. */
  readonly now: number;
  /** Integer from 1 to 300; default 60. */
  readonly lifetimeSeconds?: number;
  /**
   * Fixed jti, only for reproducing published conformance vectors.
   * Production callers omit it and get a fresh random jti per token.
   */
  readonly jti?: string;
}

/**
 * Mints a `ks-party+jwt`: header members alg, kid, typ and claims aud
 * (gateway), exp, iat, iss, jti, in exactly that order, so the same inputs
 * give byte-identical tokens (EdDSA is deterministic).
 *
 * @throws TokenError `token.lifetime` for a lifetime outside 1..300 s;
 *   `token.mint_input` for an empty party id, kid or jti, a clock that is
 *   not a positive time, or a key that does not fit `alg`
 */
export function mintPartyToken(input: MintPartyTokenInput): string {
  const lifetime = input.lifetimeSeconds ?? PARTY_TOKEN_DEFAULT_LIFETIME_SECONDS;
  if (
    !Number.isSafeInteger(lifetime) ||
    lifetime < 1 ||
    lifetime > PARTY_TOKEN_MAX_LIFETIME_SECONDS
  ) {
    throw new TokenError('token.lifetime');
  }
  const iat = Math.floor(input.now);
  const jti = input.jti ?? encodeBase64Url(randomBytes(JTI_BYTES));
  const validClock = Number.isSafeInteger(iat) && iat > 0;
  if (input.partyId === '' || input.kid === '' || jti === '' || !validClock) {
    throw new TokenError('token.mint_input');
  }
  const header = { alg: input.alg, kid: input.kid, typ: TOKEN_KINDS['ks-party+jwt'].typ };
  const claims = { aud: GATEWAY_ISSUER, exp: iat + lifetime, iat, iss: input.partyId, jti };
  // signCompactJws only fails for a key that does not fit alg.
  const token = attempt(() => signCompactJws(header, claims, input.key));
  if (token === undefined) throw new TokenError('token.mint_input');
  return token;
}
