import type { IHttpRequestOptions } from 'n8n-workflow';
import { describe, expect, it } from 'vitest';

import { GatewayError, TransportError } from '../../lib/gateway/errors';
import { rejectionOf } from '../../test/helpers/errors';
import {
  TEST_GET,
  TEST_REQUEST,
  codedError,
  okResponse,
  runHandshake,
  stubHttpRequest,
} from '../../test/helpers/n8n-http';
import { createTestCertificate } from '../../test/helpers/x509';
import { httpRequestTransport, legacyRequestTransport } from './transport';

const cert = createTestCertificate({ dnsNames: ['gateway.example.com'] });
const stranger = createTestCertificate({ dnsNames: ['gateway.example.com'] });

describe('httpRequestTransport: failures', () => {
  it.each([
    ['ECONNRESET', 'transport.network'],
    ['ECONNREFUSED', 'transport.network'],
    ['ENOTFOUND', 'transport.network'],
    ['EAI_AGAIN', 'transport.network'],
    ['EPIPE', 'transport.network'],
    ['UND_ERR_SOCKET', 'transport.network'],
    ['ETIMEDOUT', 'transport.timeout'],
    ['ECONNABORTED', 'transport.timeout'],
    ['UND_ERR_HEADERS_TIMEOUT', 'transport.timeout'],
    ['ERR_RESPONSE_TOO_LARGE', 'transport.too_large'],
  ])('maps a failure coded %s to %s', async (code, expected) => {
    const { helpers } = stubHttpRequest(() => {
      throw codedError(code);
    });
    const error = await rejectionOf(
      httpRequestTransport(helpers, []).request(TEST_REQUEST),
      TransportError,
    );
    expect(error.code).toBe(expected);
  });

  it('finds the code on a wrapped cause', async () => {
    const { helpers } = stubHttpRequest(() => {
      throw Object.assign(new Error('wrapped'), { cause: codedError('ECONNREFUSED') });
    });
    const error = await rejectionOf(
      httpRequestTransport(helpers, []).request(TEST_REQUEST),
      TransportError,
    );
    expect(error.code).toBe('transport.network');
  });

  it.each([
    ['DEPTH_ZERO_SELF_SIGNED_CERT'],
    ['UNABLE_TO_VERIFY_LEAF_SIGNATURE'],
    ['ERR_TLS_CERT_ALTNAME_INVALID'],
    ['ERR_SSL_WRONG_VERSION_NUMBER'],
  ])('treats a TLS failure coded %s as terminal gateway.transport', async (code) => {
    const { helpers } = stubHttpRequest(() => {
      throw codedError(code);
    });
    const error = await rejectionOf(
      httpRequestTransport(helpers, []).request(TEST_REQUEST),
      GatewayError,
    );
    expect(error.code).toBe('gateway.transport');
  });

  it.each([
    ['an unknown code', codedError('EWHATEVER')],
    ['no code', new Error('boom')],
    ['a numeric code', Object.assign(new Error('x'), { code: 7 })],
  ])('treats a failure with %s as terminal gateway.transport', async (_label, thrown) => {
    const { helpers } = stubHttpRequest(() => Promise.reject(thrown));
    const error = await rejectionOf(
      httpRequestTransport(helpers, []).request(TEST_REQUEST),
      GatewayError,
    );
    expect(error.code).toBe('gateway.transport');
    expect(error.message).not.toContain('Bearer');
  });

  it('handles a helper that throws synchronously', async () => {
    const helpers = {
      httpRequest: (): Promise<unknown> => {
        throw codedError('ECONNRESET');
      },
    };
    const error = await rejectionOf(
      httpRequestTransport(helpers, []).request(TEST_REQUEST),
      TransportError,
    );
    expect(error.code).toBe('transport.network');
  });

  it('stops walking a cause chain that loops', async () => {
    const looped: Error & { cause?: unknown } = new Error('loop');
    looped.cause = looped;
    const { helpers } = stubHttpRequest(() => {
      throw looped;
    });
    const error = await rejectionOf(
      httpRequestTransport(helpers, []).request(TEST_REQUEST),
      GatewayError,
    );
    expect(error.code).toBe('gateway.transport');
  });
});

describe('httpRequestTransport: SPKI pins', () => {
  it('hooks a fresh pin check into each request and needs it confirmed', async () => {
    const { helpers, calls } = stubHttpRequest((options) => {
      expect(runHandshake(options.agentOptions, cert.der)).toBeUndefined();
      return okResponse();
    });
    const transport = httpRequestTransport(helpers, [cert.spkiPin]);
    await transport.request(TEST_REQUEST);
    await transport.request(TEST_REQUEST);
    expect(calls[0]?.agentOptions?.checkServerIdentity).not.toBe(
      calls[1]?.agentOptions?.checkServerIdentity,
    );
    expect(calls[0]?.agentOptions?.keepAlive).toBe(false);
  });

  it('fails a pinned request whose handshake never reached the check', async () => {
    const { helpers } = stubHttpRequest(() => okResponse());
    const error = await rejectionOf(
      httpRequestTransport(helpers, [cert.spkiPin]).request(TEST_REQUEST),
      GatewayError,
    );
    expect(error.code).toBe('gateway.pin_unconfirmed');
  });

  it('rethrows the pin mismatch the check produced, however the helper wrapped it', async () => {
    const { helpers } = stubHttpRequest((options) => {
      const refusal = runHandshake(options.agentOptions, stranger.der);
      throw Object.assign(new Error('socket hang up'), { code: 'ECONNRESET', cause: refusal });
    });
    const error = await rejectionOf(
      httpRequestTransport(helpers, [cert.spkiPin]).request(TEST_REQUEST),
      GatewayError,
    );
    expect(error.code).toBe('gateway.pin_mismatch');
  });

  it('rethrows a host name mismatch', async () => {
    const { helpers } = stubHttpRequest((options) => {
      runHandshake(options.agentOptions, cert.der, 'other.example.com');
      throw codedError('ECONNRESET');
    });
    const error = await rejectionOf(
      httpRequestTransport(helpers, [cert.spkiPin]).request(TEST_REQUEST),
      GatewayError,
    );
    expect(error.code).toBe('gateway.hostname');
  });

  it('fails a response delivered after a refused handshake', async () => {
    const { helpers } = stubHttpRequest((options) => {
      runHandshake(options.agentOptions, stranger.der);
      return okResponse();
    });
    const error = await rejectionOf(
      httpRequestTransport(helpers, [cert.spkiPin]).request(TEST_REQUEST),
      GatewayError,
    );
    expect(error.code).toBe('gateway.pin_unconfirmed');
  });

  it('sets no identity hook without pins', async () => {
    const { helpers, calls } = stubHttpRequest(() => okResponse());
    await httpRequestTransport(helpers, []).request(TEST_REQUEST);
    expect(calls[0]?.agentOptions).toEqual({ keepAlive: false });
  });
});

describe('legacyRequestTransport', () => {
  function legacyStub(respond: (options: Record<string, unknown>) => unknown) {
    const calls: Record<string, unknown>[] = [];
    const helpers = {
      request: (options: object): Promise<unknown> => {
        calls.push(options as Record<string, unknown>);
        return Promise.resolve().then(() => respond(options as Record<string, unknown>));
      },
    };
    return { helpers, calls };
  }

  it('asks the legacy helper for raw bytes, the full response, any status, no redirects', async () => {
    const { helpers, calls } = legacyStub(() => okResponse());
    const response = await legacyRequestTransport(helpers, []).request(TEST_REQUEST);
    expect(response.status).toBe(200);
    expect(calls[0]).toEqual({
      uri: TEST_REQUEST.url,
      method: 'POST',
      headers: TEST_REQUEST.headers,
      body: TEST_REQUEST.body,
      encoding: null,
      json: false,
      resolveWithFullResponse: true,
      simple: false,
      followRedirect: false,
      followAllRedirects: false,
      timeout: 1234,
      agentOptions: { keepAlive: false },
    });
  });

  it('omits the body of a GET and enforces pins the same way', async () => {
    const { helpers, calls } = legacyStub((options) => {
      const agentOptions = options['agentOptions'] as IHttpRequestOptions['agentOptions'];
      expect(runHandshake(agentOptions, cert.der)).toBeUndefined();
      return okResponse('a string body');
    });
    const response = await legacyRequestTransport(helpers, [cert.spkiPin]).request(TEST_GET);
    expect(calls[0]).not.toHaveProperty('body');
    expect(response.body).toEqual(Buffer.from('a string body'));
  });

  it('classifies legacy failures like httpRequest ones', async () => {
    const { helpers } = legacyStub(() => {
      throw codedError('ETIMEDOUT');
    });
    const error = await rejectionOf(
      legacyRequestTransport(helpers, []).request(TEST_REQUEST),
      TransportError,
    );
    expect(error.code).toBe('transport.timeout');
  });
});
