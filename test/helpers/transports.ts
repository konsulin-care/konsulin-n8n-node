/**
 * Test transports for lib/gateway: one that records what passes through
 * another, and one whose responses the test releases one by one (to
 * interleave concurrent requests deterministically).
 */
import type { HttpRequest, HttpResponse, Transport } from '../../lib/gateway/transport';

/** A transport that records each request and forwards it to `inner`. */
export function recordingTransport(inner: Transport): {
  transport: Transport;
  seen: HttpRequest[];
} {
  const seen: HttpRequest[] = [];
  return {
    seen,
    transport: {
      request: (request) => {
        seen.push(request);
        return inner.request(request);
      },
    },
  };
}

/** A transport whose pending requests the test answers in order with `release`. */
export function deferredTransport(): {
  transport: Transport;
  release: (response: HttpResponse) => void;
} {
  const waiting: ((response: HttpResponse) => void)[] = [];
  return {
    transport: {
      request: () =>
        new Promise<HttpResponse>((resolve) => {
          waiting.push(resolve);
        }),
    },
    release: (response) => {
      const next = waiting.shift();
      if (next === undefined) throw new Error('no request is waiting');
      next(response);
    },
  };
}

/** A transport that fails every request outside the Transport contract. */
export function brokenTransport(): Transport {
  return { request: () => Promise.reject(new Error('transport bug')) };
}

/** A 200 response with a JSON body. */
export function jsonOk(value: unknown): HttpResponse {
  return { status: 200, headers: {}, body: Buffer.from(JSON.stringify(value)) };
}
