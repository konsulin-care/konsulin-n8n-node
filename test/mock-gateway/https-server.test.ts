import { request as httpsRequest } from 'node:https';

import { afterEach, describe, expect, it } from 'vitest';

import { GatewayError, TransportError } from '../../lib/gateway/errors';
import { GatewayJwksCache } from '../../lib/gateway/jwks-cache';
import { signedRequest } from '../../lib/gateway/signed-request';
import { createPinCheck } from '../../lib/gateway/spki-pin';
import { parseJwks } from '../../lib/keys/jwks';
import { rejectionOf } from '../helpers/errors';
import { CALLER, SELF } from '../helpers/gateway-tokens';
import { httpsTransport } from '../helpers/https-transport';
import { createTestCertificate } from '../helpers/x509';
import { createMockGateway } from './mock-gateway';
import type { MockGateway } from './mock-gateway';
import type { MockHttpsServer } from './https-server';
import { createTestParty, registrationOf } from './test-party';

const cert = createTestCertificate({ dnsNames: ['localhost'], ipAddresses: ['127.0.0.1'] });
const stranger = createTestCertificate({ dnsNames: ['localhost'] });
const servers: MockHttpsServer[] = [];

afterEach(async () => {
  await Promise.all(servers.splice(0).map((server) => server.close()));
});

async function start(): Promise<{ mock: MockGateway; server: MockHttpsServer }> {
  const mock = createMockGateway();
  const server = await mock.startHttpsServer({ cert: cert.certPem, key: cert.keyPem });
  servers.push(server);
  return { mock, server };
}

/** One raw HTTPS GET trusting the test certificate; resolves the status or rejects. */
function rawGet(
  url: string,
  checkServerIdentity?: (host: string, peer: { raw: Buffer }) => Error | undefined,
): Promise<number> {
  return new Promise((resolve, reject) => {
    const req = httpsRequest(url, {
      ca: cert.certPem,
      agent: false,
      ...(checkServerIdentity === undefined ? {} : { checkServerIdentity }),
    });
    req.on('response', (response) => {
      response.resume();
      response.on('end', () => {
        resolve(response.statusCode ?? 0);
      });
    });
    req.on('error', reject);
    req.end();
  });
}

describe('mock gateway over HTTPS', () => {
  it('listens on a chosen port when asked to (the e2e origin names it in advance)', async () => {
    const probe = await start();
    const { port } = probe.server;
    await probe.server.close();
    servers.splice(0);
    const mock = createMockGateway();
    const server = await mock.startHttpsServer({ cert: cert.certPem, key: cert.keyPem, port });
    servers.push(server);
    expect(server.port).toBe(port);
    expect(server.url).toBe(`https://localhost:${String(port)}`);
    expect(await rawGet(`${server.url}/.well-known/jwks`)).toBe(200);
  });

  it('serves the gateway JWKS on a localhost TLS endpoint', async () => {
    const { mock, server } = await start();
    expect(server.url).toMatch(/^https:\/\/localhost:\d+$/);
    const transport = httpsTransport({ ca: cert.certPem });
    const response = await transport.request({
      method: 'GET',
      url: `${server.url}/.well-known/jwks`,
      headers: { Accept: 'application/json' },
      timeoutMs: 5000,
      maxResponseBytes: 1_048_576,
    });
    expect(response.status).toBe(200);
    expect(response.headers['cache-control']).toBe('no-store');
    expect(parseJwks(response.body).keys.map((key) => key.kid)).toEqual([mock.keys.activeKid]);
    expect(mock.requests[0]).toMatchObject({
      method: 'GET',
      path: '/.well-known/jwks',
      search: '',
    });
  });

  it('runs lib/gateway end to end: JWKS cache and a signed, retried POST', async () => {
    const { mock, server } = await start();
    const party = createTestParty(CALLER);
    mock.registerParty(registrationOf(party));
    mock.inject({ path: '/v1/echo' }, [{ status: 503 }]);
    const transport = httpsTransport({ ca: cert.certPem });
    const cache = new GatewayJwksCache({ gatewayOrigin: server.url, transport });
    expect((await cache.resolve(mock.keys.activeKid, mock.nowMs())).kind).toBe('key');
    const response = await signedRequest(
      { method: 'POST', path: '/v1/echo', query: [['a', '1']], body: { to: SELF } },
      {
        origin: server.url,
        partyId: CALLER,
        kid: party.kid,
        key: party.signingPrivateKey,
        alg: 'EdDSA',
        transport,
        nowMs: () => mock.nowMs(),
        sleep: () => Promise.resolve(),
      },
    );
    expect(response.body).toMatchObject({ party: CALLER, query: [['a', '1']], body: { to: SELF } });
    const echo = mock.requests.filter((r) => r.path === '/v1/echo');
    expect(echo).toHaveLength(2);
    expect(echo[1]?.search).toBe('?a=1');
    expect(echo[1]?.headers['idempotency-key']).toBe(echo[0]?.headers['idempotency-key']);
  });

  it('drops the connection for an injected network failure', async () => {
    const { mock, server } = await start();
    mock.inject({}, [{ networkError: true }]);
    const transport = httpsTransport({ ca: cert.certPem });
    const error = await rejectionOf(
      transport.request({
        method: 'GET',
        url: `${server.url}/.well-known/jwks`,
        headers: {},
        timeoutMs: 5000,
        maxResponseBytes: 1_048_576,
      }),
      TransportError,
    );
    expect(error.code).toBe('transport.network');
  });

  it('refuses a request body over its cap', async () => {
    const { mock, server } = await start();
    const transport = httpsTransport({ ca: cert.certPem });
    const outcome = await transport
      .request({
        method: 'POST',
        url: `${server.url}/v1/echo`,
        headers: {},
        body: Buffer.alloc(2_097_153),
        timeoutMs: 5000,
        maxResponseBytes: 1_048_576,
      })
      .then(
        (response) => response.status,
        (error: unknown) => (error instanceof TransportError ? error.code : 'other'),
      );
    expect([413, 'transport.network']).toContain(outcome);
    expect(mock.requests).toEqual([]);
  });
});

describe('SPKI pin check over a real TLS handshake', () => {
  it('confirms the pinned key and lets the request through', async () => {
    const { server } = await start();
    const check = createPinCheck([cert.spkiPin]);
    expect(await rawGet(`${server.url}/.well-known/jwks`, check.checkServerIdentity)).toBe(200);
    expect(check.wasConfirmed()).toBe(true);
  });

  it('aborts the handshake before any HTTP exchange for another key', async () => {
    const { mock, server } = await start();
    const check = createPinCheck([stranger.spkiPin]);
    const error = await rawGet(`${server.url}/.well-known/jwks`, check.checkServerIdentity).then(
      () => undefined,
      (failure: unknown) => failure,
    );
    expect(error).toBeInstanceOf(GatewayError);
    expect((error as GatewayError).code).toBe('gateway.pin_mismatch');
    expect(check.wasConfirmed()).toBe(false);
    expect(mock.requests).toEqual([]);
  });

  it('works through the pinned test transport, which asserts confirmation', async () => {
    const { server } = await start();
    const transport = httpsTransport({ ca: cert.certPem, pins: [cert.spkiPin] });
    const response = await transport.request({
      method: 'GET',
      url: `${server.url}/.well-known/jwks`,
      headers: {},
      timeoutMs: 5000,
      maxResponseBytes: 1_048_576,
    });
    expect(response.status).toBe(200);
  });

  it('surfaces a pin mismatch through lib/gateway as a terminal coded error', async () => {
    const { mock, server } = await start();
    const transport = httpsTransport({ ca: cert.certPem, pins: [stranger.spkiPin] });
    const cache = new GatewayJwksCache({ gatewayOrigin: server.url, transport });
    expect((await cache.resolve(mock.keys.activeKid, mock.nowMs())).kind).toBe('unavailable');
    const party = createTestParty(CALLER);
    mock.registerParty(registrationOf(party));
    const error = await rejectionOf(
      signedRequest(
        { method: 'GET', path: '/v1/echo' },
        {
          origin: server.url,
          partyId: CALLER,
          kid: party.kid,
          key: party.signingPrivateKey,
          alg: 'EdDSA',
          transport,
          nowMs: () => mock.nowMs(),
          sleep: () => Promise.resolve(),
        },
      ),
      GatewayError,
    );
    expect(error.code).toBe('gateway.pin_mismatch');
    expect(mock.requests).toEqual([]);
  });
});
