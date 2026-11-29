/**
 * Gateway URLs. The origin comes from the credential (https only); request
 * paths are plain paths under `/v1/` that no URL parser would rewrite: no
 * dot segments (literal or percent-encoded), no empty segments, no
 * backslash, query, fragment, whitespace, control or non-ASCII character.
 * The query is passed separately and encoded here. Every URL is built with
 * `new URL` and checked to still point at the credential origin and path.
 */
import { attempt } from '../errors';
import { GatewayError } from './errors';

/** One query parameter: name and value, in the order they are sent. */
export type QueryParam = readonly [name: string, value: string];

/** Longest request path accepted, in characters. */
export const MAX_PATH_LENGTH = 2048;

/** Longest encoded query accepted, in characters. */
export const MAX_QUERY_LENGTH = 4096;

const PRINTABLE_ASCII = /^[\x21-\x7e]+$/;
/** `https://` then an authority without userinfo, then at most one `/`. */
const ORIGIN_SHAPE = /^https:\/\/[^/?#\\@]+\/?$/i;
const PATH_ID = /^[A-Za-z0-9._:-]{1,128}$/;
const PATH_PREFIX = '/v1/';
/** RFC 3986 path characters (pchar and `/`); no `?`, `#`, `\`, space or quote. */
const PATH_CHARS = /^[A-Za-z0-9\-._~!$&'()*+,;=:@%/]+$/;
/** A `%` that does not start a two-digit hex escape. */
const BROKEN_ESCAPE = /%(?![0-9A-Fa-f]{2})/;
/** Escapes of controls, `%`, `.`, `/`, `\` and DEL: servers may decode them into structure. */
const FORBIDDEN_ESCAPE = /%(?:[01][0-9A-Fa-f]|2[5EeFf]|5[Cc]|7[Ff])/;

/**
 * Parses the credential's gateway URL: the https scheme, a host, an
 * optional port and at most a trailing `/`, nothing else (no path, query,
 * fragment, userinfo or whitespace), as in `https://gateway.example.com`.
 * Returns the canonical origin (lower-case host, no default port).
 *
 * @throws GatewayError `gateway.origin`
 */
export function parseGatewayOrigin(input: string): string {
  if (!PRINTABLE_ASCII.test(input) || !ORIGIN_SHAPE.test(input)) {
    throw new GatewayError('gateway.origin');
  }
  const url = attempt(() => new URL(input));
  if (url?.protocol !== 'https:') throw new GatewayError('gateway.origin');
  return url.origin;
}

/**
 * True for an id that is safe as one path segment: 1 to 128 characters of
 * `A-Z a-z 0-9 . _ : -`, and not a dot segment (`.` or `..`).
 */
export function isSafePathId(id: string): boolean {
  return PATH_ID.test(id) && id !== '.' && id !== '..';
}

/**
 * Validates a gateway request path (see the module comment) and returns it
 * unchanged.
 *
 * @throws GatewayError `gateway.path`
 */
export function validateGatewayPath(path: string): string {
  const valid =
    path.length > PATH_PREFIX.length &&
    path.length <= MAX_PATH_LENGTH &&
    path.startsWith(PATH_PREFIX) &&
    PATH_CHARS.test(path) &&
    !BROKEN_ESCAPE.test(path) &&
    !FORBIDDEN_ESCAPE.test(path);
  if (!valid) throw new GatewayError('gateway.path');
  const segments = path.slice(1).split('/');
  const last = segments.length - 1;
  segments.forEach((segment, index) => {
    const empty = segment === '' && index !== last;
    if (empty || segment === '.' || segment === '..') throw new GatewayError('gateway.path');
  });
  return path;
}

/** Encodes the query (order and repeats kept); '' for none. */
function encodeQuery(query: unknown): string {
  if (!Array.isArray(query)) throw new GatewayError('gateway.input');
  const params = new URLSearchParams();
  for (const pair of query as readonly unknown[]) {
    if (!Array.isArray(pair) || pair.length !== 2) throw new GatewayError('gateway.input');
    const [name, value] = pair as readonly unknown[];
    if (typeof name !== 'string' || name === '' || typeof value !== 'string') {
      throw new GatewayError('gateway.input');
    }
    params.append(name, value);
  }
  const encoded = params.toString();
  if (encoded.length > MAX_QUERY_LENGTH) throw new GatewayError('gateway.input');
  return encoded;
}

/**
 * Defense in depth: a built URL must still have exactly the credential
 * origin and the validated path.
 *
 * @throws GatewayError `gateway.origin` or `gateway.path`
 */
export function assertSameTarget(url: URL, origin: string, path: string): void {
  if (url.origin !== origin) throw new GatewayError('gateway.origin');
  if (url.pathname !== path) throw new GatewayError('gateway.path');
}

/**
 * Builds the absolute URL of a gateway request.
 *
 * @param origin - the credential's gateway URL (see {@link parseGatewayOrigin})
 * @param path - a path under `/v1/` (see {@link validateGatewayPath})
 * @param query - parameters, encoded in order; default none
 * @throws GatewayError `gateway.origin`, `gateway.path`, or `gateway.input`
 *   for a malformed or oversized query
 */
export function buildGatewayUrl(
  origin: string,
  path: string,
  query: readonly QueryParam[] = [],
): string {
  const canonical = parseGatewayOrigin(origin);
  validateGatewayPath(path);
  const search = encodeQuery(query);
  const url = new URL(path, canonical);
  url.search = search;
  assertSameTarget(url, canonical, path);
  return url.href;
}
