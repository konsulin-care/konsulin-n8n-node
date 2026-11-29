import { afterEach, describe, expect, it } from 'vitest';

import { GatewayError } from '../../lib/gateway/errors';
import { GatewayJwksCache } from '../../lib/gateway/jwks-cache';
import { parseJwks } from '../../lib/keys/jwks';
import { rejectionOf } from '../../test/helpers/errors';
import { nodeHttpsHelpers } from '../../test/helpers/n8n-http';
import { createTestCertificate } from '../../test/helpers/x509';
import { createMockGateway } from '../../test/mock-gateway/mock-gateway';
import type { MockHttpsServer } from '../../test/mock-gateway/https-server';
import { httpRequestTransport } from './transport';

// The adapter over a helper that sends like n8n's network layer (a fresh
// https.Agent from agentOptions), against the mock gateway on real TLS.

const cert = createTestCertificate({ dnsNames: ['localhost'], ipAddresses: ['127.0.0.1'] });
const stranger = createTestCertificate({ dnsNames: ['localhost'] });
const servers: MockHttpsServer[] = [];

afterEach(async () => {
  await Promise.all(servers.splice(0).map((server) => server.close()));
});

async function start(): Promise<{ jwksUrl: string; origin: string }> {
  const mock = createMockGateway();
  const server = await mock.startHttpsServer({ cert: cert.certPem, key: cert.keyPem });
  servers.push(server);
  return { jwksUrl: `${server.url}/.well-known/jwks`, origin: server.url };
}

function get(url: string) {
  return { method: 'GET', url, headers: {}, timeoutMs: 5000, maxResponseBytes: 1_048_576 } as const;
}

describe('httpRequestTransport over real TLS', () => {
  it('fetches the gateway JWKS with a confirmed pin', async () => {
    const { jwksUrl } = await start();
    const transport = httpRequestTransport(nodeHttpsHelpers(cert.certPem), [cert.spkiPin]);
    const response = await transport.request(get(jwksUrl));
    expect(response.status).toBe(200);
    expect(parseJwks(response.body).keys.length).toBeGreaterThan(0);
  });

  it('confirms the pin on every request (no connection is reused)', async () => {
    const { jwksUrl } = await start();
    const transport = httpRequestTransport(nodeHttpsHelpers(cert.certPem), [cert.spkiPin]);
    for (let attempt = 0; attempt < 3; attempt += 1) {
      expect((await transport.request(get(jwksUrl))).status).toBe(200);
    }
  });

  it('refuses a server whose key matches no pin', async () => {
    const { jwksUrl } = await start();
    const transport = httpRequestTransport(nodeHttpsHelpers(cert.certPem), [stranger.spkiPin]);
    const error = await rejectionOf(transport.request(get(jwksUrl)), GatewayError);
    expect(error.code).toBe('gateway.pin_mismatch');
  });

  it('refuses an untrusted certificate as terminal, pins or not', async () => {
    const { jwksUrl } = await start();
    const transport = httpRequestTransport(nodeHttpsHelpers(stranger.certPem), []);
    const error = await rejectionOf(transport.request(get(jwksUrl)), GatewayError);
    expect(error.code).toBe('gateway.transport');
  });

  it('serves a GatewayJwksCache end to end', async () => {
    const { origin } = await start();
    const transport = httpRequestTransport(nodeHttpsHelpers(cert.certPem), [cert.spkiPin]);
    const cache = new GatewayJwksCache({ gatewayOrigin: origin, transport });
    const resolution = await cache.resolve('no-such-kid', Date.now());
    expect(resolution.kind).toBe('unknown');
  });
});
