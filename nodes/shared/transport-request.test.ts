import { describe, expect, it } from 'vitest';

import { GatewayError, TransportError } from '../../lib/gateway/errors';
import { rejectionOf } from '../../test/helpers/errors';
import { TEST_GET, TEST_REQUEST, okResponse, stubHttpRequest } from '../../test/helpers/n8n-http';
import { httpRequestTransport } from './transport';

describe('httpRequestTransport: what it asks n8n for', () => {
  it('sends the exact request, raw bytes back, no redirects, its timeout and size cap', async () => {
    const { helpers, calls } = stubHttpRequest(() => okResponse());
    await httpRequestTransport(helpers, []).request(TEST_REQUEST);
    expect(calls).toHaveLength(1);
    const [options] = calls;
    expect(options).toEqual({
      url: TEST_REQUEST.url,
      method: 'POST',
      headers: TEST_REQUEST.headers,
      body: TEST_REQUEST.body,
      encoding: 'arraybuffer',
      json: false,
      returnFullResponse: true,
      ignoreHttpStatusErrors: true,
      disableFollowRedirect: true,
      skipSslCertificateValidation: false,
      timeout: 1234,
      maxResponseBodyBytes: 64,
      agentOptions: { keepAlive: false },
    });
    expect(options?.headers).not.toBe(TEST_REQUEST.headers);
  });

  it('sends no body member for a request without one', async () => {
    const { helpers, calls } = stubHttpRequest(() => okResponse());
    await httpRequestTransport(helpers, []).request(TEST_GET);
    expect(calls[0]).not.toHaveProperty('body');
    expect(calls[0]?.method).toBe('GET');
  });
});

describe('httpRequestTransport: responses', () => {
  it('returns status, lower-case flattened headers and the body bytes', async () => {
    const { helpers } = stubHttpRequest(() => ({
      statusCode: 201,
      headers: {
        'Content-Type': 'application/json',
        'set-cookie': ['a=1', 'b=2'],
        'x-n': 5,
        'x-b': true,
        'x-u': undefined,
        'x-null': null,
        'x-object': { a: 1 },
        'x-mixed': ['a', { b: 2 }],
      },
      body: Buffer.from('{"ok":true}'),
    }));
    const response = await httpRequestTransport(helpers, []).request(TEST_REQUEST);
    expect(response).toEqual({
      status: 201,
      headers: {
        'content-type': 'application/json',
        'set-cookie': 'a=1, b=2',
        'x-n': '5',
        'x-b': 'true',
      },
      body: Buffer.from('{"ok":true}'),
    });
  });

  it.each([
    ['an ArrayBuffer', new Uint8Array([1, 2, 3]).buffer, Buffer.from([1, 2, 3])],
    ['a typed array view', new Uint8Array([9, 1, 2, 3]).subarray(1), Buffer.from([1, 2, 3])],
    ['a string', 'text', Buffer.from('text')],
    ['undefined', undefined, Buffer.alloc(0)],
    ['null', null, Buffer.alloc(0)],
  ])('reads a body given as %s', async (_label, body, expected) => {
    const { helpers } = stubHttpRequest(() => ({ statusCode: 200, headers: {}, body }));
    expect((await httpRequestTransport(helpers, []).request(TEST_REQUEST)).body).toEqual(expected);
  });

  it('returns redirects and error statuses as they are', async () => {
    for (const statusCode of [302, 404, 503]) {
      const { helpers } = stubHttpRequest(() =>
        okResponse(Buffer.alloc(0), { statusCode, headers: { location: '/x' } }),
      );
      const response = await httpRequestTransport(helpers, []).request(TEST_REQUEST);
      expect({ status: response.status, location: response.headers['location'] }).toEqual({
        status: statusCode,
        location: '/x',
      });
    }
  });

  it('accepts a response with no headers', async () => {
    const { helpers } = stubHttpRequest(() => okResponse(Buffer.alloc(0), { headers: undefined }));
    expect((await httpRequestTransport(helpers, []).request(TEST_REQUEST)).headers).toEqual({});
  });

  it('refuses a body over the size cap as transport.too_large', async () => {
    const { helpers } = stubHttpRequest(() => okResponse(Buffer.alloc(65)));
    const error = await rejectionOf(
      httpRequestTransport(helpers, []).request(TEST_REQUEST),
      TransportError,
    );
    expect(error.code).toBe('transport.too_large');
  });

  it.each([
    ['not an object', 'text'],
    ['no status', { headers: {}, body: Buffer.alloc(0) }],
    ['a fractional status', { statusCode: 200.5, headers: {}, body: Buffer.alloc(0) }],
    ['a status out of range', { statusCode: 600, headers: {}, body: Buffer.alloc(0) }],
    ['headers that are not an object', { statusCode: 200, headers: 'x', body: Buffer.alloc(0) }],
    ['a parsed JSON body', { statusCode: 200, headers: {}, body: { a: 1 } }],
  ])('refuses a full response with %s as gateway.transport', async (_label, value) => {
    const { helpers } = stubHttpRequest(() => value);
    const error = await rejectionOf(
      httpRequestTransport(helpers, []).request(TEST_REQUEST),
      GatewayError,
    );
    expect(error.code).toBe('gateway.transport');
  });
});
