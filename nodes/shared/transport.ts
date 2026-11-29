/**
 * The lib/gateway Transport over n8n's request helpers: `httpRequest` in
 * webhook and execute contexts, and the legacy `request` helper, the only
 * one n8n gives a credential test. Every request asks for the raw bytes
 * and the full response whatever its status, follows no redirect, has an
 * explicit timeout and a response size cap, and uses a fresh agent
 * without keep-alive. With pins, a fresh SPKI pin check is hooked into
 * the TLS handshake and must positively confirm the server key before a
 * response is returned.
 *
 * Failures are classified for lib/gateway: network and timeout codes are
 * in transit (retried), an oversized body is `transport.too_large`, a pin
 * or host name refusal is rethrown as the check's GatewayError, and a TLS
 * certificate failure or anything unrecognized is terminal
 * (`gateway.transport`). The helper's own error, which may quote request
 * headers, is never passed on.
 */
import type { IHttpRequestOptions } from 'n8n-workflow';

import { GatewayError, TransportError } from '../../lib/gateway/errors';
import { createPinCheck } from '../../lib/gateway/spki-pin';
import type { PinCheck } from '../../lib/gateway/spki-pin';
import type { HttpRequest, HttpResponse, Transport } from '../../lib/gateway/transport';

/** The part of n8n's request helpers the modern adapter uses. */
export interface HttpRequestHelpers {
  httpRequest(options: IHttpRequestOptions): Promise<unknown>;
}

/** The part of a credential test's helpers the legacy adapter uses. */
export interface LegacyRequestHelpers {
  request(options: object): Promise<unknown>;
}

/** Agent options the adapter sets: no keep-alive, and the pin hook when pinned. */
type PinAgentOptions = Pick<
  NonNullable<IHttpRequestOptions['agentOptions']>,
  'keepAlive' | 'checkServerIdentity'
>;

/** Sends one request through an n8n helper with the given agent options. */
type Send = (request: HttpRequest, agentOptions: PinAgentOptions) => Promise<unknown>;

const NETWORK_CODES: ReadonlySet<string> = new Set([
  'ECONNRESET',
  'ECONNREFUSED',
  'EHOSTUNREACH',
  'ENETDOWN',
  'ENETUNREACH',
  'EPIPE',
  'ENOTFOUND',
  'EAI_AGAIN',
  'UND_ERR_SOCKET',
]);
const TIMEOUT_CODES: ReadonlySet<string> = new Set([
  'ETIMEDOUT',
  'ECONNABORTED',
  'UND_ERR_CONNECT_TIMEOUT',
  'UND_ERR_HEADERS_TIMEOUT',
  'UND_ERR_BODY_TIMEOUT',
]);
const TOO_LARGE_CODE = 'ERR_RESPONSE_TOO_LARGE';
/** OpenSSL and Node TLS failures: certificate, host name and protocol errors. */
const TLS_CODE = /CERT|^ERR_TLS_|^ERR_SSL_/;
/** How deep a `cause` chain is searched for error codes. */
const MAX_CAUSE_DEPTH = 8;

/** A pin check that remembers the first refusal it returned to the TLS layer. */
interface RecordingPinCheck {
  readonly checkServerIdentity: PinCheck['checkServerIdentity'];
  readonly refusal: () => Error | undefined;
  readonly assertConfirmed: () => void;
}

function recordingPinCheck(pins: readonly string[]): RecordingPinCheck {
  const check = createPinCheck(pins);
  let refusal: Error | undefined;
  return {
    checkServerIdentity: (host, cert) => {
      const error = check.checkServerIdentity(host, cert);
      refusal ??= error;
      return error;
    },
    refusal: () => refusal,
    assertConfirmed: check.assertConfirmed,
  };
}

/** The string `code`s along an error's `cause` chain. */
function errorCodes(error: unknown): string[] {
  const codes: string[] = [];
  const seen = new Set<unknown>();
  let current = error;
  for (let depth = 0; depth < MAX_CAUSE_DEPTH; depth += 1) {
    if (typeof current !== 'object' || current === null || seen.has(current)) break;
    seen.add(current);
    const { code, cause } = current as { code?: unknown; cause?: unknown };
    if (typeof code === 'string') codes.push(code);
    current = cause;
  }
  return codes;
}

/** The error to throw for a failed helper call (see the module comment). */
function failureOf(error: unknown, refusal: Error | undefined): Error {
  if (refusal instanceof GatewayError) return refusal;
  const codes = errorCodes(error);
  if (codes.includes(TOO_LARGE_CODE)) return new TransportError('transport.too_large');
  if (codes.some((code) => TLS_CODE.test(code))) return new GatewayError('gateway.transport');
  if (codes.some((code) => TIMEOUT_CODES.has(code))) return new TransportError('transport.timeout');
  if (codes.some((code) => NETWORK_CODES.has(code))) return new TransportError('transport.network');
  return new GatewayError('gateway.transport');
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** A header value as text: strings, numbers and booleans, arrays joined; else undefined. */
function headerText(value: unknown): string | undefined {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  if (!Array.isArray(value)) return undefined;
  const parts = (value as readonly unknown[]).map(headerText);
  return parts.every((part) => part !== undefined) ? parts.join(', ') : undefined;
}

/** Header names in lower case, values as text; values of any other type are dropped. */
function flattenHeaders(headers: Record<string, unknown>): Record<string, string> {
  const flat: Record<string, string> = {};
  for (const [name, value] of Object.entries(headers)) {
    const text = headerText(value);
    if (text !== undefined) flat[name.toLowerCase()] = text;
  }
  return flat;
}

/** The body bytes, or undefined for a body that is not bytes or text. */
function bodyBytes(body: unknown): Buffer | undefined {
  if (body === undefined || body === null) return Buffer.alloc(0);
  if (Buffer.isBuffer(body)) return body;
  if (body instanceof ArrayBuffer) return Buffer.from(body);
  if (ArrayBuffer.isView(body)) return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
  return typeof body === 'string' ? Buffer.from(body, 'utf8') : undefined;
}

/** The full response a helper resolved with, or undefined when it is malformed. */
function toResponse(value: unknown): HttpResponse | undefined {
  if (!isRecord(value)) return undefined;
  const { statusCode, headers } = value;
  const validStatus =
    typeof statusCode === 'number' &&
    Number.isSafeInteger(statusCode) &&
    statusCode >= 100 &&
    statusCode <= 599;
  const validHeaders = headers === undefined || headers === null || isRecord(headers);
  const body = bodyBytes(value['body']);
  if (!validStatus || !validHeaders || body === undefined) return undefined;
  return { status: statusCode, headers: isRecord(headers) ? flattenHeaders(headers) : {}, body };
}

type Settled =
  { readonly ok: true; readonly value: unknown } | { readonly ok: false; readonly error: unknown };

/** Runs the helper; a synchronous throw counts as a rejection. */
function settle(run: () => Promise<unknown>): Promise<Settled> {
  return new Promise<unknown>((resolve) => {
    resolve(run());
  }).then(
    (value): Settled => ({ ok: true, value }),
    (error: unknown): Settled => ({ ok: false, error }),
  );
}

function createTransport(send: Send, pins: readonly string[]): Transport {
  return {
    request: async (request) => {
      const pin = pins.length === 0 ? undefined : recordingPinCheck(pins);
      const agentOptions: PinAgentOptions =
        pin === undefined
          ? { keepAlive: false }
          : { keepAlive: false, checkServerIdentity: pin.checkServerIdentity };
      const settled = await settle(() => send(request, agentOptions));
      if (!settled.ok) throw failureOf(settled.error, pin?.refusal());
      const response = toResponse(settled.value);
      if (response === undefined) throw new GatewayError('gateway.transport');
      if (response.body.length > request.maxResponseBytes) {
        throw new TransportError('transport.too_large');
      }
      pin?.assertConfirmed();
      return response;
    },
  };
}

/**
 * A Transport over `helpers.httpRequest` (webhook and execute contexts).
 *
 * @param helpers - the context's helpers
 * @param pins - the credential's SPKI pins; empty for none
 */
export function httpRequestTransport(
  helpers: HttpRequestHelpers,
  pins: readonly string[],
): Transport {
  return createTransport(
    (request, agentOptions) =>
      helpers.httpRequest({
        url: request.url,
        method: request.method,
        headers: { ...request.headers },
        ...(request.body === undefined ? {} : { body: request.body }),
        encoding: 'arraybuffer',
        json: false,
        returnFullResponse: true,
        ignoreHttpStatusErrors: true,
        disableFollowRedirect: true,
        skipSslCertificateValidation: false,
        timeout: request.timeoutMs,
        maxResponseBodyBytes: request.maxResponseBytes,
        agentOptions,
      }),
    pins,
  );
}

/**
 * A Transport over the legacy `helpers.request`, for credential tests
 * only: n8n gives an `ICredentialTestFunctions` context no other request
 * helper. It has no response size option; the cap is enforced on the
 * bytes read.
 *
 * @param helpers - the credential test's helpers
 * @param pins - the credential's SPKI pins; empty for none
 */
export function legacyRequestTransport(
  helpers: LegacyRequestHelpers,
  pins: readonly string[],
): Transport {
  return createTransport(
    (request, agentOptions) =>
      helpers.request({
        uri: request.url,
        method: request.method,
        headers: { ...request.headers },
        ...(request.body === undefined ? {} : { body: request.body }),
        encoding: null,
        json: false,
        resolveWithFullResponse: true,
        simple: false,
        followRedirect: false,
        followAllRedirects: false,
        timeout: request.timeoutMs,
        agentOptions,
      }),
    pins,
  );
}
