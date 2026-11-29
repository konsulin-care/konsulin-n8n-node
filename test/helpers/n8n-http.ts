/**
 * Stand-ins for n8n's request helpers, for the node transport adapter:
 * `httpRequest` (webhook and execute contexts) and the legacy `request`
 * (credential tests). They route to the mock gateway's in-memory
 * transport, or over real node:https the way n8n's network layer does
 * (a fresh https.Agent built from `agentOptions`), and fail the way n8n's
 * helpers fail: errors carrying Node or axios error codes.
 */
import { Agent, request as httpsRequest } from 'node:https';
import type { OutgoingHttpHeaders } from 'node:http';
import type { PeerCertificate } from 'node:tls';

import type { IHttpRequestOptions } from 'n8n-workflow';

import { TransportError } from '../../lib/gateway/errors';
import type { HttpMethod, HttpRequest } from '../../lib/gateway/transport';
import { MOCK_ORIGIN } from '../mock-gateway/mock-gateway';
import type { MockGateway } from '../mock-gateway/mock-gateway';

/** What both n8n helpers resolve with when asked for the full response. */
export interface FullResponse {
  readonly statusCode: number;
  readonly headers: Record<string, string | string[] | undefined>;
  readonly body: Buffer;
}

/** An error the way Node and axios report one: a message and a `code`. */
export function codedError(code: string, message = 'request failed'): Error & { code: string } {
  return Object.assign(new Error(message), { code });
}

const CODES_FOR: Readonly<Record<string, string>> = {
  'transport.network': 'ECONNRESET',
  'transport.timeout': 'ECONNABORTED',
  'transport.too_large': 'ERR_RESPONSE_TOO_LARGE',
};

/** Sends through the mock gateway, translating its TransportErrors into coded errors. */
async function viaMock(mock: MockGateway, request: HttpRequest): Promise<FullResponse> {
  const outcome = await mock.transport.request(request).then(
    (response) => ({ ok: true as const, response }),
    (error: unknown) => ({ ok: false as const, error }),
  );
  if (!outcome.ok) {
    const code =
      outcome.error instanceof TransportError ? CODES_FOR[outcome.error.code] : 'EUNKNOWN';
    throw codedError(code ?? 'EUNKNOWN');
  }
  const { response } = outcome;
  return { statusCode: response.status, headers: response.headers, body: response.body };
}

function headersOf(value: unknown): Record<string, string> {
  return { ...(value as Record<string, string>) };
}

/** `helpers.httpRequest` over the mock gateway; records every options object it got. */
export function mockHttpRequestHelpers(mock: MockGateway): {
  helpers: { httpRequest: (options: IHttpRequestOptions) => Promise<FullResponse> };
  calls: IHttpRequestOptions[];
} {
  const calls: IHttpRequestOptions[] = [];
  return {
    calls,
    helpers: {
      httpRequest: (options) => {
        calls.push(options);
        return viaMock(mock, {
          method: (options.method ?? 'GET') as HttpMethod,
          url: options.url,
          headers: headersOf(options.headers),
          ...(Buffer.isBuffer(options.body) ? { body: options.body } : {}),
          timeoutMs: options.timeout ?? 0,
          maxResponseBytes: options.maxResponseBodyBytes ?? Number.MAX_SAFE_INTEGER,
        });
      },
    },
  };
}

/** The legacy request options the adapter sends (the fields it uses). */
export interface LegacyOptions {
  readonly uri: string;
  readonly method: string;
  readonly headers: Record<string, string>;
  readonly body?: Buffer;
  readonly timeout: number;
  readonly [option: string]: unknown;
}

/** Legacy `helpers.request` over the mock gateway; records every options object it got. */
export function mockLegacyRequestHelpers(mock: MockGateway): {
  helpers: { request: (options: object) => Promise<FullResponse> };
  calls: LegacyOptions[];
} {
  const calls: LegacyOptions[] = [];
  return {
    calls,
    helpers: {
      request: (options) => {
        const legacy = options as LegacyOptions;
        calls.push(legacy);
        return viaMock(mock, {
          method: legacy.method as HttpMethod,
          url: legacy.uri,
          headers: legacy.headers,
          ...(legacy.body === undefined ? {} : { body: legacy.body }),
          timeoutMs: legacy.timeout,
          maxResponseBytes: Number.MAX_SAFE_INTEGER,
        });
      },
    },
  };
}

/**
 * `helpers.httpRequest` over real node:https, as n8n sends it: a fresh
 * https.Agent from `agentOptions` per request (plus the test CA), no
 * redirects followed, the full response resolved whatever its status.
 */
export function nodeHttpsHelpers(ca: string): {
  httpRequest: (options: IHttpRequestOptions) => Promise<FullResponse>;
} {
  return {
    httpRequest: (options) =>
      new Promise((resolve, reject) => {
        const agent = new Agent({ ...options.agentOptions, ca });
        const client = httpsRequest(options.url, {
          method: options.method ?? 'GET',
          headers: (options.headers ?? {}) as OutgoingHttpHeaders,
          agent,
          ...(options.timeout === undefined ? {} : { timeout: options.timeout }),
        });
        client.on('timeout', () => {
          client.destroy(codedError('ECONNABORTED', 'timeout'));
        });
        client.on('error', (error) => {
          agent.destroy();
          reject(error);
        });
        client.on('response', (response) => {
          const chunks: Buffer[] = [];
          response.on('data', (chunk: Buffer) => chunks.push(chunk));
          response.on('end', () => {
            agent.destroy();
            resolve({
              statusCode: response.statusCode ?? 0,
              headers: response.headers,
              body: Buffer.concat(chunks),
            });
          });
        });
        client.end(Buffer.isBuffer(options.body) ? options.body : undefined);
      }),
  };
}

/** A request every transport test sends (a POST with a body, small size cap). */
export const TEST_REQUEST: HttpRequest = {
  method: 'POST',
  url: `${MOCK_ORIGIN}/v1/echo`,
  headers: { 'Content-Type': 'application/json', Authorization: 'Bearer t' },
  body: Buffer.from('{"a":1}'),
  timeoutMs: 1234,
  maxResponseBytes: 64,
};

/** The same request as a GET without a body. */
export const TEST_GET: HttpRequest = {
  method: 'GET',
  url: TEST_REQUEST.url,
  headers: TEST_REQUEST.headers,
  timeoutMs: 1234,
  maxResponseBytes: 64,
};

/** A 200 full response with a JSON content type and `body` (default `{}`). */
export function okResponse(
  body: unknown = Buffer.from('{}'),
  extra: Readonly<Record<string, unknown>> = {},
): unknown {
  return { statusCode: 200, headers: { 'content-type': 'application/json' }, body, ...extra };
}

/** A fake `helpers.httpRequest` answering with `respond`, recording the options. */
export function stubHttpRequest(respond: (options: IHttpRequestOptions) => unknown): {
  helpers: { httpRequest: (options: IHttpRequestOptions) => Promise<unknown> };
  calls: IHttpRequestOptions[];
} {
  const calls: IHttpRequestOptions[] = [];
  return {
    calls,
    helpers: {
      httpRequest: (options) => {
        calls.push(options);
        return Promise.resolve().then(() => respond(options));
      },
    },
  };
}

/** Runs the TLS identity hook of `agentOptions` the way Node does in a handshake. */
export function runHandshake(
  agentOptions: IHttpRequestOptions['agentOptions'],
  der: Buffer,
  host = 'gateway.example.com',
): Error | undefined {
  const check = agentOptions?.checkServerIdentity;
  if (check === undefined) throw new Error('no checkServerIdentity hook');
  return check(host, { raw: der } as unknown as PeerCertificate);
}
