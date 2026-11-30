/**
 * Key selection from a parsed JWKS. Selection never looks at anything a
 * token could choose besides the kid: no algorithm negotiation, no
 * fallback to "the only key", no first-match on duplicates.
 */
import type { KeyObject } from 'node:crypto';

import { timingSafeEqualString } from '../encoding/compare';
import { KeyError } from './errors';
import type { Jwks, JwksKey } from './jwks';

/**
 * The gateway signing key for a token header `kid`: exactly one key in the
 * set must carry that kid, and it must be OKP/Ed25519 with `use` absent or
 * `sig` (parsing already requires `alg`, when present, to be EdDSA). An
 * empty kid, an unknown kid, a kid shared by several keys, or a key of any
 * other kind yields undefined, which the caller maps to "unknown kid".
 */
export function selectGatewaySigningKey(jwks: Jwks, kid: string): KeyObject | undefined {
  if (kid === '') return undefined;
  // Every kid is compared, so the scan does not stop at the first match.
  const matches = jwks.keys.filter(
    (key) => key.kid !== undefined && timingSafeEqualString(key.kid, kid),
  );
  const [key] = matches;
  if (matches.length !== 1 || key === undefined) return undefined;
  const signing = key.jwk.crv === 'Ed25519' && (key.use === undefined || key.use === 'sig');
  return signing ? key.publicKey : undefined;
}

/**
 * The single encryption key of a party: exactly one OKP/X25519 key with
 * `use` enc (decision C8), whatever its kid.
 *
 * @throws KeyError `keys.enc_key_count` for none or several
 */
export function selectSingleEncKey(jwks: Jwks): JwksKey {
  const candidates = jwks.keys.filter((key) => key.jwk.crv === 'X25519' && key.use === 'enc');
  const [key] = candidates;
  if (candidates.length !== 1 || key === undefined) throw new KeyError('keys.enc_key_count');
  return key;
}
