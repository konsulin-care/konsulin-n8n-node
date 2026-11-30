/**
 * Compact JWS signing for the two algorithms a party may sign with:
 * EdDSA (Ed25519, the default) and ES256 (P-256, opt-in). The header alg
 * selects the algorithm and the key must fit it; nothing is ever adjusted
 * to make a mismatched key work.
 */
import { sign } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

import { encodeBase64Url } from '../encoding/base64';
import { keyCurve } from '../keys/jwk';
import { JwsError } from './errors';

/** JWS algorithms this package signs with. */
export type JwsAlgorithm = 'EdDSA' | 'ES256';

/** A protected header to sign: `alg` plus any members, serialized in insertion order. */
export interface JwsHeaderInput {
  readonly alg: JwsAlgorithm;
  readonly [member: string]: unknown;
}

/** A payload to sign: a JSON object (serialized in insertion order) or raw bytes. */
export type JwsPayloadInput = Readonly<Record<string, unknown>> | Uint8Array;

/** The private-key curve each algorithm requires. */
const CURVE_FOR_ALG: Readonly<Record<JwsAlgorithm, string>> = {
  EdDSA: 'Ed25519',
  ES256: 'P-256',
};

function signatureOf(alg: JwsAlgorithm, input: Buffer, key: KeyObject): Buffer {
  return alg === 'EdDSA'
    ? sign(null, input, key)
    : sign('sha256', input, { key, dsaEncoding: 'ieee-p1363' });
}

/**
 * Signs a compact JWS. The header and an object payload are serialized
 * with `JSON.stringify`, which keeps the insertion order of their members
 * (integer-like names would come first; no JOSE member name is one), so
 * identical inputs give byte-identical signing inputs. EdDSA signatures are
 * deterministic (RFC 8032); ES256 signatures are 64-byte IEEE P1363 `r || s`
 * (RFC 7518 section 3.4) and randomized.
 *
 * @param header - protected header; `alg` must be EdDSA or ES256
 * @param payload - claims object, or raw payload bytes
 * @param key - private key of the curve `alg` requires (Ed25519 or P-256)
 * @throws JwsError `jws.key` when the key or algorithm does not fit
 */
export function signCompactJws(
  header: JwsHeaderInput,
  payload: JwsPayloadInput,
  key: KeyObject,
): string {
  const { alg } = header;
  const curve = Object.hasOwn(CURVE_FOR_ALG, alg) ? CURVE_FOR_ALG[alg] : undefined;
  if (curve === undefined || key.type !== 'private' || keyCurve(key) !== curve) {
    throw new JwsError('jws.key');
  }
  const payloadBytes =
    payload instanceof Uint8Array ? payload : Buffer.from(JSON.stringify(payload), 'utf8');
  const signingInput = `${encodeBase64Url(Buffer.from(JSON.stringify(header), 'utf8'))}.${encodeBase64Url(payloadBytes)}`;
  const signature = signatureOf(alg, Buffer.from(signingInput, 'ascii'), key);
  return `${signingInput}.${encodeBase64Url(signature)}`;
}
