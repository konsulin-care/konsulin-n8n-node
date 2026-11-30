/**
 * A real HTTPS endpoint over the mock gateway's handler (for TLS, pin and
 * real-n8n tests). Certificates come from the caller, generated at runtime
 * (test/helpers/x509): nothing is read from or written to disk. Injected
 * network failures and timeouts drop the connection.
 */
import { createServer } from 'node:https';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';

import type { HandleOutcome, MockRequest } from './http';

/** Options of {@link startHttpsServer}. */
export interface HttpsServerOptions {
  /** PEM certificate (must name the URL host, `localhost` by default). */
  readonly cert: string;
  /** PEM private key, in memory only. */
  readonly key: string;
  /** Address to listen on; default 127.0.0.1. */
  readonly listenHost?: string;
  /** Port to listen on; default an ephemeral one. */
  readonly port?: number;
  /** Host name in the returned URL; default localhost. */
  readonly urlHost?: string;
}

/** A running server. */
export interface MockHttpsServer {
  /** `https://<urlHost>:<port>`, no trailing slash. */
  readonly url: string;
  readonly port: number;
  close(): Promise<void>;
}

/** Largest request body the server reads, in bytes. */
export const MAX_SERVER_BODY_BYTES = 2_097_152;

type Handler = (request: MockRequest) => Promise<HandleOutcome>;

function headersOf(message: IncomingMessage): Record<string, string> {
  return Object.fromEntries(
    Object.entries(message.headers).map(([name, value]) => [
      name,
      Array.isArray(value) ? value.join(', ') : (value ?? ''),
    ]),
  );
}

function readBody(message: IncomingMessage): Promise<Buffer | undefined> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    message.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size <= MAX_SERVER_BODY_BYTES) chunks.push(chunk);
    });
    message.on('end', () => {
      resolve(size > MAX_SERVER_BODY_BYTES ? undefined : Buffer.concat(chunks));
    });
    message.on('error', reject);
  });
}

async function serve(
  handler: Handler,
  message: IncomingMessage,
  reply: ServerResponse,
): Promise<void> {
  const body = await readBody(message);
  if (body === undefined) {
    reply.writeHead(413, { 'content-type': 'application/json' });
    reply.end('{"error":{"code":"MOCK-TOO-LARGE","message":"too large","request_id":"-"}}');
    return;
  }
  const target = message.url ?? '/';
  const queryAt = target.indexOf('?');
  const outcome = await handler({
    method: message.method ?? 'GET',
    path: queryAt === -1 ? target : target.slice(0, queryAt),
    search: queryAt === -1 ? '' : target.slice(queryAt),
    headers: headersOf(message),
    body,
  });
  if (outcome.kind !== 'response') {
    reply.socket?.destroy();
    return;
  }
  const { status, headers, body: responseBody } = outcome.response;
  reply.writeHead(status, { ...headers, 'content-length': String(responseBody.length) });
  reply.end(responseBody);
}

/** Starts an HTTPS server (an ephemeral port unless one is given) that answers with `handler`. */
export function startHttpsServer(
  handler: Handler,
  options: HttpsServerOptions,
): Promise<MockHttpsServer> {
  const server = createServer({ cert: options.cert, key: options.key }, (message, reply) => {
    serve(handler, message, reply).catch(() => {
      reply.socket?.destroy();
    });
  });
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(options.port ?? 0, options.listenHost ?? '127.0.0.1', () => {
      const { port } = server.address() as AddressInfo;
      resolve({
        url: `https://${options.urlHost ?? 'localhost'}:${String(port)}`,
        port,
        close: () =>
          new Promise<void>((done) => {
            server.closeAllConnections();
            server.close(() => {
              done();
            });
          }),
      });
    });
  });
}
