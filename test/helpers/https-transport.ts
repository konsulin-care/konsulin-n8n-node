/**
 * A lib/gateway Transport over node:https, for tests against the mock
 * gateway's HTTPS server. It shows what the node adapter must do: trust
 * only the given CA, never reuse a connection (so every request runs the
 * pin check), cap the response, map failures to TransportError, and fail
 * a pinned request unless the pin was positively confirmed.
 */
import { request as httpsRequest } from 'node:https';
import type { IncomingHttpHeaders } from 'node:http';

import { KonsulinError } from '../../lib/errors';
import { GatewayError, TransportError } from '../../lib/gateway/errors';
import { createPinCheck } from '../../lib/gateway/spki-pin';
import type { HttpRequest, HttpResponse, Transport } from '../../lib/gateway/transport';

/** Options of {@link httpsTransport}. */
export interface HttpsTransportOptions {
  /** PEM of the only trusted CA (the test certificate). */
  readonly ca: string;
  /** SPKI pins to enforce, if any. */
  readonly pins?: readonly string[];
}

function flatten(headers: IncomingHttpHeaders): Record<string, string> {
  return Object.fromEntries(
    Object.entries(headers).map(([name, value]) => [
      name,
      Array.isArray(value) ? value.join(', ') : (value ?? ''),
    ]),
  );
}

function send(request: HttpRequest, options: HttpsTransportOptions): Promise<HttpResponse> {
  const check = options.pins === undefined ? undefined : createPinCheck(options.pins);
  return new Promise((resolve, reject) => {
    let settled = false;
    const fail = (error: unknown): void => {
      if (settled) return;
      settled = true;
      reject(error instanceof KonsulinError ? error : new TransportError('transport.network'));
    };
    const client = httpsRequest(request.url, {
      method: request.method,
      headers: request.headers,
      ca: options.ca,
      agent: false,
      timeout: request.timeoutMs,
      ...(check === undefined ? {} : { checkServerIdentity: check.checkServerIdentity }),
    });
    client.on('timeout', () => {
      fail(new TransportError('transport.timeout'));
      client.destroy();
    });
    client.on('error', fail);
    client.on('response', (response) => {
      const chunks: Buffer[] = [];
      let size = 0;
      response.on('data', (chunk: Buffer) => {
        size += chunk.length;
        if (size > request.maxResponseBytes) {
          fail(new TransportError('transport.too_large'));
          client.destroy();
          return;
        }
        chunks.push(chunk);
      });
      response.on('error', fail);
      response.on('end', () => {
        if (check !== undefined && !check.wasConfirmed()) {
          fail(new GatewayError('gateway.pin_unconfirmed'));
          return;
        }
        if (settled) return;
        settled = true;
        resolve({
          status: response.statusCode ?? 0,
          headers: flatten(response.headers),
          body: Buffer.concat(chunks),
        });
      });
    });
    client.end(request.body);
  });
}

/** A Transport over node:https that trusts only `options.ca`. */
export function httpsTransport(options: HttpsTransportOptions): Transport {
  return { request: (request) => send(request, options) };
}
