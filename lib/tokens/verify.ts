/**
 * Verification of gateway-signed tokens (delivery, event, result ticket).
 * Every check fails closed with a coded TokenError, in a fixed order: the
 * header (alg, typ, kid) before any key is resolved, the signature before
 * any claim is trusted.
 */
import { createHash } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

import { encodeBase64Url } from '../encoding/base64';
import { timingSafeEqualString } from '../encoding/compare';
import { ownMember } from '../encoding/json';
import type { JsonObject } from '../encoding/json';
import { attempt } from '../errors';
import { parseCompactJws } from '../jws/compact';
import { verifyEd25519 } from '../jws/verify';
import { readGatewayClaims } from './claims';
import type { GatewayTokenClaims, TypedClaims } from './claims';
import { TokenError } from './errors';
import { CLOCK_SKEW_SECONDS, GATEWAY_ISSUER, gatewayTokenKind } from './kinds';
import type { GatewayTokenTyp, TokenKind } from './kinds';

export type { GatewayTokenClaims } from './claims';

/** What a key resolver found for a header kid. */
export type KeyResolution =
  | { readonly kind: 'key'; readonly key: KeyObject }
  | { readonly kind: 'unknown' }
  | { readonly kind: 'unavailable' };

/**
 * Resolves a header kid to a gateway signing key, for example from a JWKS
 * cache: `unknown` when a fresh key set lacks the kid, `unavailable` when
 * no fresh key set could be had.
 */
export type GatewayKeyResolver = (kid: string) => Promise<KeyResolution>;

/** Input of {@link verifyGatewayToken}. */
export interface VerifyGatewayTokenInput {
  /** The compact JWS from the Authorization header. */
  readonly token: string;
  /** The kind the caller expects; the header typ must equal it exactly. */
  readonly typ: GatewayTokenTyp;
  /** Our own party id: the only accepted audience. */
  readonly self: string;
  /** Exact request body bytes; required for delivery and event tokens. */
  readonly body?: Uint8Array;
  readonly resolveKey: GatewayKeyResolver;
  /** Current time in Unix seconds. */
  readonly now: number;
}

const UNAVAILABLE: KeyResolution = Object.freeze({ kind: 'unavailable' });

/** Runs the resolver; a throw or rejection counts as unavailable and its error is dropped. */
async function resolve(resolver: GatewayKeyResolver, kid: string): Promise<KeyResolution> {
  try {
    return await resolver(kid);
  } catch {
    return UNAVAILABLE;
  }
}

/** True when `aud` holds exactly one entry and it equals a non-empty `self` (constant time). */
function isOwnAudience(audiences: readonly string[], self: string): boolean {
  const [audience] = audiences;
  return (
    self !== '' &&
    audiences.length === 1 &&
    audience !== undefined &&
    timingSafeEqualString(audience, self)
  );
}

/** True when `expected` is the base64url SHA-256 of the body (constant time). */
function bodyMatches(expected: string, body: Uint8Array | undefined): boolean {
  if (body === undefined) return false;
  return timingSafeEqualString(
    encodeBase64Url(createHash('sha256').update(body).digest()),
    expected,
  );
}

/** Reads the required `mode` claim of a delivery token; other kinds ignore it. */
function deliveryMode(payload: JsonObject, kind: TokenKind): 'sync' | 'async' | undefined {
  if (kind.typ !== 'ks-delivery+jwt') return undefined;
  const value = ownMember(payload, 'mode');
  if (value !== 'sync' && value !== 'async') throw new TokenError('token.mode');
  return value;
}

/** The value checks, in order, on claims that already have their strict types. */
function checkClaimValues(
  { iss, audiences, claims }: TypedClaims,
  kind: TokenKind,
  input: VerifyGatewayTokenInput,
): void {
  if (iss !== GATEWAY_ISSUER) throw new TokenError('token.iss');
  if (!isOwnAudience(audiences, input.self)) throw new TokenError('token.aud');
  // Positive comparisons, so that a NaN clock fails closed.
  if (!(input.now <= claims.exp + CLOCK_SKEW_SECONDS)) throw new TokenError('token.expired');
  if (!(claims.iat <= input.now + CLOCK_SKEW_SECONDS)) throw new TokenError('token.iat_future');
  if (!kind.purposes.includes(claims.purpose)) throw new TokenError('token.purpose');
  if (kind.subject !== undefined && claims.sub !== kind.subject) throw new TokenError('token.sub');
  if (claims.bodySha256 !== undefined && !bodyMatches(claims.bodySha256, input.body)) {
    throw new TokenError('token.body_hash');
  }
}

/**
 * Verifies a gateway-signed token of the expected kind and returns its
 * claims, frozen. Checks, in order: compact form, `alg` exactly EdDSA,
 * exact `typ`, non-empty `kid`, key by kid through the resolver, Ed25519
 * signature, claim types, then `iss` = gateway, a single `aud` equal to
 * `self`, `exp` + 60 s >= now, `iat` <= now + 60 s, the kind's purpose and
 * fixed subject, and `body_sha256` over the exact body bytes.
 *
 * @throws TokenError with the code of the first failed check; only
 *   `token.keys_unavailable` is retryable
 */
export async function verifyGatewayToken(
  input: VerifyGatewayTokenInput,
): Promise<GatewayTokenClaims> {
  const kind = gatewayTokenKind(input.typ);
  if (kind === undefined) throw new TokenError('token.typ');
  const jws = attempt(() => parseCompactJws(input.token));
  if (jws === undefined) throw new TokenError('token.malformed');
  if (jws.alg !== 'EdDSA') throw new TokenError('token.alg');
  if (ownMember(jws.header, 'typ') !== kind.typ) throw new TokenError('token.typ');
  const kid = ownMember(jws.header, 'kid');
  if (typeof kid !== 'string' || kid === '') throw new TokenError('token.kid');

  const resolution = await resolve(input.resolveKey, kid);
  if (resolution.kind === 'unknown') throw new TokenError('token.kid_unknown');
  if (resolution.kind === 'unavailable') throw new TokenError('token.keys_unavailable');
  if (!verifyEd25519(jws.signingInput, jws.signature, resolution.key)) {
    throw new TokenError('token.signature');
  }

  const typed = readGatewayClaims(jws.payload, kind);
  checkClaimValues(typed, kind, input);
  const mode = deliveryMode(jws.payload, kind);
  return Object.freeze({
    ...typed.claims,
    aud: input.self,
    ...(mode === undefined ? {} : { mode }),
  });
}
