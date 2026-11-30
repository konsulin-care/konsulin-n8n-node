/**
 * Party registry of the mock gateway: registered public keys, the party
 * JWKS it serves, and verification of `ks-party+jwt` per the gateway's
 * Token Kinds row: exact typ, kid resolved to a registered party key, alg
 * fitting that key (EdDSA or ES256), signature, iss = party, aud =
 * gateway, iat <= now + 60, 0 < exp - iat <= 300, unexpired (60 s skew),
 * and a jti accepted once per party.
 */
import { verify } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

import { attempt } from '../../lib/errors';
import { parseCompactJws } from '../../lib/jws/compact';
import { verifyEd25519 } from '../../lib/jws/verify';
import { exportPublicJwk, jwkThumbprint, keyCurve } from '../../lib/keys/jwk';

/** What `registerParty` needs: public keys only. */
export interface PartyRegistration {
  readonly partyId: string;
  readonly signingPublicKey: KeyObject;
  readonly alg: 'EdDSA' | 'ES256';
  readonly kid: string;
  /** None, one, or (for negative tests) several X25519 keys. */
  readonly encPublicKey?: KeyObject | readonly KeyObject[];
}

/** Why a party token was refused (recorded for assertions, never sent). */
export type PartyAuthFailure =
  | 'bearer'
  | 'malformed'
  | 'typ'
  | 'kid'
  | 'alg'
  | 'signature'
  | 'claims'
  | 'iss'
  | 'aud'
  | 'iat'
  | 'lifetime'
  | 'expired'
  | 'jti_reused';

/** Result of verifying a party token. */
export type PartyAuthResult =
  | { readonly ok: true; readonly partyId: string }
  | { readonly ok: false; readonly reason: PartyAuthFailure };

interface Party {
  readonly registration: PartyRegistration;
  readonly encKeys: readonly KeyObject[];
}

const SKEW_SECONDS = 60;
const MAX_LIFETIME_SECONDS = 300;
const CURVE_FOR_ALG = { EdDSA: 'Ed25519', ES256: 'P-256' } as const;

function signatureValid(party: Party, signingInput: Buffer, signature: Buffer): boolean {
  const key = party.registration.signingPublicKey;
  if (party.registration.alg === 'EdDSA') return verifyEd25519(signingInput, signature, key);
  return (
    signature.length === 64 &&
    verify('sha256', signingInput, { key, dsaEncoding: 'ieee-p1363' }, signature)
  );
}

function isKeyList(keys: KeyObject | readonly KeyObject[]): keys is readonly KeyObject[] {
  return Array.isArray(keys);
}

function isSafeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value);
}

/** The registered parties and the jtis they have spent. */
export class PartyRegistry {
  readonly #parties = new Map<string, Party>();
  readonly #byKid = new Map<string, Party>();
  readonly #spentJtis = new Set<string>();

  /** Registers a party; throws on a key/alg mismatch, a duplicate, or a non-X25519 enc key. */
  register(registration: PartyRegistration): void {
    if (keyCurve(registration.signingPublicKey) !== CURVE_FOR_ALG[registration.alg]) {
      throw new Error('mock gateway: signing key does not fit the algorithm');
    }
    if (this.#parties.has(registration.partyId) || this.#byKid.has(registration.kid)) {
      throw new Error('mock gateway: party id or kid already registered');
    }
    const enc = registration.encPublicKey;
    const encKeys = enc === undefined ? [] : isKeyList(enc) ? enc : [enc];
    if (encKeys.some((key) => keyCurve(key) !== 'X25519')) {
      throw new Error('mock gateway: encryption keys must be X25519');
    }
    const party = { registration, encKeys };
    this.#parties.set(registration.partyId, party);
    this.#byKid.set(registration.kid, party);
  }

  /** The party's JWKS document (signing key, then enc keys), or undefined when unknown. */
  jwks(partyId: string): { keys: Record<string, unknown>[] } | undefined {
    const party = this.#parties.get(partyId);
    if (party === undefined) return undefined;
    const { registration } = party;
    const signing = {
      ...exportPublicJwk(registration.signingPublicKey),
      kid: registration.kid,
      alg: registration.alg,
      use: 'sig',
    };
    const enc = party.encKeys.map((key) => {
      const jwk = exportPublicJwk(key);
      return { kty: 'OKP', crv: 'X25519', kid: jwkThumbprint(jwk), x: jwk.x, use: 'enc' };
    });
    return { keys: [signing, ...enc] };
  }

  /**
   * Verifies a party token (from `Authorization: Bearer`) and spends its jti.
   *
   * @param token - the bearer token, or undefined when there was none
   * @param nowSeconds - the gateway clock, in Unix seconds
   */
  authenticate(token: string | undefined, nowSeconds: number): PartyAuthResult {
    const fail = (reason: PartyAuthFailure): PartyAuthResult => ({ ok: false, reason });
    if (token === undefined) return fail('bearer');
    const jws = attempt(() => parseCompactJws(token));
    if (jws === undefined) return fail('malformed');
    if (jws.header['typ'] !== 'ks-party+jwt') return fail('typ');
    const kid = jws.header['kid'];
    const party = typeof kid === 'string' ? this.#byKid.get(kid) : undefined;
    if (party === undefined) return fail('kid');
    if (jws.alg !== party.registration.alg) return fail('alg');
    if (!signatureValid(party, jws.signingInput, jws.signature)) return fail('signature');
    const { iss, aud, iat, exp, jti } = jws.payload;
    if (!isSafeInteger(iat) || !isSafeInteger(exp) || typeof jti !== 'string' || jti === '') {
      return fail('claims');
    }
    if (iss !== party.registration.partyId) return fail('iss');
    if (aud !== 'gateway') return fail('aud');
    if (iat > nowSeconds + SKEW_SECONDS) return fail('iat');
    if (exp - iat <= 0 || exp - iat > MAX_LIFETIME_SECONDS) return fail('lifetime');
    if (nowSeconds > exp + SKEW_SECONDS) return fail('expired');
    const spent = JSON.stringify([party.registration.partyId, jti]);
    if (this.#spentJtis.has(spent)) return fail('jti_reused');
    this.#spentJtis.add(spent);
    return { ok: true, partyId: party.registration.partyId };
  }
}
