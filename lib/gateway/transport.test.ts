import { describe, expect, it } from 'vitest';

import { rejectionOf } from '../../test/helpers/errors';
import { GatewayError, TransportError } from './errors';
import { DEFAULT_TIMEOUT_MS, MAX_RESPONSE_BYTES, sendAttempt } from './transport';
import type { HttpRequest, HttpResponse, Transport } from './transport';

const REQUEST: HttpRequest = {
  method: 'GET',
  url: 'https://gateway.example.com/.well-known/jwks',
  headers: { Accept: 'application/json' },
  timeoutMs: DEFAULT_TIMEOUT_MS,
  maxResponseBytes: 16,
};

function answering(response: HttpResponse): Transport {
  return { request: () => Promise.resolve(response) };
}

function failingWith(error: unknown): Transport {
  return {
    request: () =>
      Promise.resolve().then(() => {
        throw error;
      }),
  };
}

describe('transport limits', () => {
  it('caps responses at 1 MiB and times out after 10 s by default', () => {
    expect(MAX_RESPONSE_BYTES).toBe(1_048_576);
    expect(DEFAULT_TIMEOUT_MS).toBe(10_000);
  });
});

describe('sendAttempt', () => {
  it('passes the request through and returns the response', async () => {
    const seen: HttpRequest[] = [];
    const response = { status: 200, headers: {}, body: Buffer.from('{}') };
    const transport: Transport = {
      request: (request) => {
        seen.push(request);
        return Promise.resolve(response);
      },
    };
    await expect(sendAttempt(transport, REQUEST)).resolves.toEqual({ kind: 'response', response });
    expect(seen).toEqual([REQUEST]);
  });

  it('accepts a body of exactly the response limit', async () => {
    const response = { status: 200, headers: {}, body: Buffer.alloc(16) };
    await expect(sendAttempt(answering(response), REQUEST)).resolves.toEqual({
      kind: 'response',
      response,
    });
  });

  it('refuses a body over the limit even when the transport returned it', async () => {
    const response = { status: 200, headers: {}, body: Buffer.alloc(17) };
    const error = await rejectionOf(sendAttempt(answering(response), REQUEST), GatewayError);
    expect(error.code).toBe('gateway.response_size');
  });

  it.each(['transport.network', 'transport.timeout'] as const)(
    'reports %s as a failure in transit',
    async (code) => {
      const failure = new TransportError(code);
      await expect(sendAttempt(failingWith(failure), REQUEST)).resolves.toEqual({
        kind: 'in_transit',
        error: failure,
      });
    },
  );

  it('maps an oversized response the transport refused to read to a size error', async () => {
    const transport = failingWith(new TransportError('transport.too_large'));
    const error = await rejectionOf(sendAttempt(transport, REQUEST), GatewayError);
    expect(error.code).toBe('gateway.response_size');
  });

  it.each(['gateway.pin_mismatch', 'gateway.hostname', 'gateway.pin_unconfirmed'] as const)(
    'passes a coded %s from the transport through as a terminal error',
    async (code) => {
      const failure = new GatewayError(code);
      const error = await rejectionOf(sendAttempt(failingWith(failure), REQUEST), GatewayError);
      expect(error).toBe(failure);
    },
  );

  it.each([
    ['a plain Error', new Error('Authorization: Bearer secret-token')],
    ['a string', 'boom'],
    ['undefined', undefined],
  ])('replaces %s by a terminal coded error that drops it', async (_label, thrown) => {
    const error = await rejectionOf(sendAttempt(failingWith(thrown), REQUEST), GatewayError);
    expect(error.code).toBe('gateway.transport');
    expect(error.message).not.toContain('secret');
    expect(error.cause).toBeUndefined();
  });

  it('turns a synchronous throw from the transport into the same terminal error', async () => {
    const transport: Transport = {
      request: () => {
        throw new Error('sync');
      },
    };
    const error = await rejectionOf(sendAttempt(transport, REQUEST), GatewayError);
    expect(error.code).toBe('gateway.transport');
  });
});
