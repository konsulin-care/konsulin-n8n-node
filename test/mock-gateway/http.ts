/**
 * Request and response shapes of the mock gateway, shared by the
 * in-memory transport and the HTTPS server, plus response builders. Error
 * bodies always use the gateway envelope `{"error":{"code","message",
 * "request_id"}}` with neutral messages.
 */
import { randomBytes } from 'node:crypto';

/** A request as the mock sees it (and logs it). */
export interface MockRequest {
  readonly method: string;
  /** The URL path, still percent-encoded. */
  readonly path: string;
  /** The URL search part including `?`, or ''. */
  readonly search: string;
  /** Header names in lower case. */
  readonly headers: Readonly<Record<string, string>>;
  readonly body: Buffer;
}

/** A complete mock response. */
export interface MockResponse {
  readonly status: number;
  /** Header names in lower case. */
  readonly headers: Readonly<Record<string, string>>;
  readonly body: Buffer;
}

/** What handling a request produced: a response, or a transport failure to simulate. */
export type HandleOutcome =
  | { readonly kind: 'response'; readonly response: MockResponse }
  | { readonly kind: 'network' }
  | { readonly kind: 'timeout' };

/** A JSON response. */
export function jsonResponse(
  status: number,
  value: unknown,
  headers: Readonly<Record<string, string>> = {},
): MockResponse {
  return {
    status,
    headers: { 'content-type': 'application/json', ...headers },
    body: Buffer.from(JSON.stringify(value), 'utf8'),
  };
}

/** A gateway error envelope with a fresh request id. */
export function errorResponse(status: number, code: string, message: string): MockResponse {
  return jsonResponse(status, {
    error: { code, message, request_id: randomBytes(8).toString('hex') },
  });
}

/** Header names lower-cased (later duplicates win). */
export function lowerCaseHeaders(
  headers: Readonly<Record<string, string>>,
): Record<string, string> {
  return Object.fromEntries(
    Object.entries(headers).map(([name, value]) => [name.toLowerCase(), value]),
  );
}

/** The token of an `Authorization: Bearer <token>` header, else undefined. */
export function bearerToken(request: MockRequest): string | undefined {
  const match = /^Bearer ([A-Za-z0-9_.-]+)$/.exec(request.headers['authorization'] ?? '');
  return match?.[1];
}

/** The body parsed as JSON, or undefined when it is not JSON. */
export function parseJsonBody(body: Buffer): unknown {
  try {
    return JSON.parse(body.toString('utf8')) as unknown;
  } catch {
    return undefined;
  }
}
