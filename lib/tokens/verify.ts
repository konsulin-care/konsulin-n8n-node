/**
 * Verification of gateway-signed tokens (delivery, event, result ticket).
 * Every check fails closed with a coded TokenError, in a fixed order: the
 * header (alg, typ, kid) before any key is resolved, the signature before
 * any claim is trusted.
 */
import type { KeyObject } from 'node:crypto';

import { ownMember } from '../encoding/json';
import { attempt } from '../errors';
import { parseCompactJws } from '../jws/compact';
import { verifyEd25519 } from '../jws/verify';
import { readGatewayClaims } from './claims';
import type { GatewayTokenClaims } from './claims';
import { TokenError } from './errors';
import { gatewayTokenKind } from './kinds';
import type { GatewayTokenTyp } from './kinds';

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

/**
 * Verifies a gateway-signed token of the expected kind and returns its
 * claims, frozen. Checks, in order: compact form, `alg` exactly EdDSA,
 * exact `typ`, non-empty `kid`, key by kid through the resolver, Ed25519
 * signature, then the claims with strict types.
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

  const { claims } = readGatewayClaims(jws.payload, kind);
  return Object.freeze({ ...claims, aud: input.self });
}
