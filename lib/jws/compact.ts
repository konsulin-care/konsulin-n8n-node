/**
 * Strict compact JWS framing (RFC 7515 section 7.1). Parsing never
 * verifies: callers check the algorithm, kind and signature themselves,
 * over the exact signing input returned here.
 */
import { decodeBase64Url } from '../encoding/base64';
import { ownMember, parseJsonObject } from '../encoding/json';
import type { JsonObject } from '../encoding/json';
import { attempt } from '../errors';
import { JwsError } from './errors';

/** Largest compact JWS accepted, in characters. */
export const MAX_COMPACT_JWS_LENGTH = 8192;

/** A structurally valid compact JWS, not yet verified. */
export interface ParsedJws {
  /** Protected header; read members with `ownMember`. */
  readonly header: JsonObject;
  /** The header `alg`, a non-empty string (not yet checked against any allowlist). */
  readonly alg: string;
  /** Payload; read members with `ownMember`. */
  readonly payload: JsonObject;
  /** ASCII bytes of `<header>.<payload>` exactly as received: what the signature covers. */
  readonly signingInput: Buffer;
  /** Decoded signature bytes, of any non-zero length. */
  readonly signature: Buffer;
}

function segmentBytes(segment: string): Buffer {
  const bytes = segment === '' ? undefined : attempt(() => decodeBase64Url(segment));
  if (bytes === undefined) throw new JwsError('jws.format');
  return bytes;
}

/**
 * Parses a compact JWS: at most {@link MAX_COMPACT_JWS_LENGTH} characters,
 * exactly three non-empty segments of unpadded canonical base64url, a
 * protected header that is a JSON object with a non-empty string `alg` and
 * no `crit` member (no extension is understood, RFC 7515 section 4.1.11),
 * and a payload that is a JSON object.
 *
 * @throws JwsError `jws.size`, `jws.format`, `jws.header`, `jws.crit` or
 *   `jws.payload`; never with token content
 */
export function parseCompactJws(token: string): ParsedJws {
  if (token.length > MAX_COMPACT_JWS_LENGTH) throw new JwsError('jws.size');
  const segments = token.split('.');
  if (segments.length !== 3) throw new JwsError('jws.format');
  const [encodedHeader = '', encodedPayload = '', encodedSignature = ''] = segments;
  const headerBytes = segmentBytes(encodedHeader);
  const payloadBytes = segmentBytes(encodedPayload);
  const signature = segmentBytes(encodedSignature);

  const header = attempt(() => parseJsonObject(headerBytes));
  if (header === undefined) throw new JwsError('jws.header');
  if (Object.hasOwn(header, 'crit')) throw new JwsError('jws.crit');
  const alg = ownMember(header, 'alg');
  if (typeof alg !== 'string' || alg === '') throw new JwsError('jws.header');
  const payload = attempt(() => parseJsonObject(payloadBytes));
  if (payload === undefined) throw new JwsError('jws.payload');

  return Object.freeze({
    header,
    alg,
    payload,
    signingInput: Buffer.from(`${encodedHeader}.${encodedPayload}`, 'ascii'),
    signature,
  });
}
