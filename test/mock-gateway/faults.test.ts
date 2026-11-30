import { describe, expect, it } from 'vitest';

import { TransportError } from '../../lib/gateway/errors';
import type { HttpRequest } from '../../lib/gateway/transport';
import { rejectionOf } from '../helpers/errors';
import { CALLER, NOW, SELF } from '../helpers/gateway-tokens';
import { gatewayErrorFault } from './faults';
import { MOCK_ORIGIN, createMockGateway } from './mock-gateway';
import type { MockGateway } from './mock-gateway';

const WEBHOOK = 'wh-fault';
/** A low-entropy idempotency key (not secret). */
const IDEM_KEY = 'f'.repeat(12);

function request(
  method: 'GET' | 'POST',
  path: string,
  extra: Partial<HttpRequest> = {},
): HttpRequest {
  return {
    method,
    url: `${MOCK_ORIGIN}${path}`,
    headers: {},
    timeoutMs: 1000,
    maxResponseBytes: 1_048_576,
    ...extra,
  };
}

const JWKS = request('GET', '/.well-known/jwks');

function setup(): { mock: MockGateway; slept: number[] } {
  const slept: number[] = [];
  const mock = createMockGateway({
    nowMs: () => NOW * 1000,
    sleep: (ms) => {
      slept.push(ms);
      return Promise.resolve();
    },
  });
  return { mock, slept };
}

function resultPost(mock: MockGateway): HttpRequest {
  const ticket = mock.mintResultTicket({ aud: SELF, sub: CALLER, webhookId: WEBHOOK, jti: 'j-1' });
  return request('POST', `/v1/webhooks/${WEBHOOK}/result`, {
    headers: { Authorization: `Bearer ${ticket}`, 'Idempotency-Key': IDEM_KEY },
    body: Buffer.from('{"result":"x"}'),
  });
}

describe('mock gateway: fault injection', () => {
  it('answers injected statuses in order, then behaves normally', async () => {
    const { mock } = setup();
    mock.inject({ path: '/.well-known/jwks' }, [
      gatewayErrorFault(503, 'GW-API-503'),
      { status: 429, headers: { 'Retry-After': '1' } },
    ]);
    expect(mock.pendingFaults()).toBe(2);
    const first = await mock.transport.request(JWKS);
    expect(first.status).toBe(503);
    expect(JSON.parse(first.body.toString('utf8'))).toMatchObject({
      error: { code: 'GW-API-503', message: 'injected fault' },
    });
    const second = await mock.transport.request(JWKS);
    expect(second.status).toBe(429);
    expect(second.headers['retry-after']).toBe('1');
    expect(second.body).toEqual(Buffer.alloc(0));
    expect((await mock.transport.request(JWKS)).status).toBe(200);
    expect(mock.pendingFaults()).toBe(0);
    expect(mock.requests).toHaveLength(3);
  });

  it('sends string, byte and JSON fault bodies as given', async () => {
    const { mock } = setup();
    mock.inject({}, [
      { status: 502, body: '<html>bad gateway</html>' },
      { status: 200, body: Buffer.from([1, 2, 3]) },
      { status: 200, body: { keys: [] } },
    ]);
    expect((await mock.transport.request(JWKS)).body.toString('utf8')).toBe(
      '<html>bad gateway</html>',
    );
    expect((await mock.transport.request(JWKS)).body).toEqual(Buffer.from([1, 2, 3]));
    const json = await mock.transport.request(JWKS);
    expect(json.headers['content-type']).toBe('application/json');
    expect(json.body.toString('utf8')).toBe('{"keys":[]}');
  });

  it('simulates a network failure before the gateway handled the request', async () => {
    const { mock } = setup();
    mock.inject({ method: 'POST' }, [{ networkError: true }]);
    const error = await rejectionOf(mock.transport.request(resultPost(mock)), TransportError);
    expect(error.code).toBe('transport.network');
    expect(mock.requests).toHaveLength(1);
    expect(mock.results).toEqual([]);
  });

  it('simulates a lost response after the gateway handled the request', async () => {
    const { mock } = setup();
    const post = resultPost(mock);
    mock.inject({ method: 'POST' }, [{ dropResponse: true }]);
    const error = await rejectionOf(mock.transport.request(post), TransportError);
    expect(error.code).toBe('transport.network');
    expect(mock.results).toHaveLength(1);
    const retry = await mock.transport.request(post);
    expect(retry.status).toBe(202);
    expect(retry.headers['idempotent-replay']).toBe('true');
  });

  it('simulates a timeout', async () => {
    const { mock } = setup();
    mock.inject({}, [{ timeout: true }]);
    const error = await rejectionOf(mock.transport.request(JWKS), TransportError);
    expect(error.code).toBe('transport.timeout');
  });

  it('delays a request, then answers it normally', async () => {
    const { mock, slept } = setup();
    mock.inject({}, [{ delayMs: 250 }]);
    expect((await mock.transport.request(JWKS)).status).toBe(200);
    expect(slept).toEqual([250]);
  });

  it('times a request out when the delay reaches its timeout', async () => {
    const { mock, slept } = setup();
    mock.inject({}, [{ delayMs: 5000 }]);
    const error = await rejectionOf(
      mock.transport.request({ ...JWKS, timeoutMs: 300 }),
      TransportError,
    );
    expect(error.code).toBe('transport.timeout');
    expect(slept).toEqual([300]);
  });

  it('matches by method and by path string or pattern, leaving other requests alone', async () => {
    const { mock } = setup();
    mock.inject({ method: 'POST', path: /^\/v1\/webhooks\/[^/]+\/result$/ }, [{ status: 503 }]);
    mock.inject({ method: 'GET', path: '/v1/parties/x/jwks' }, [{ status: 500 }]);
    expect((await mock.transport.request(JWKS)).status).toBe(200);
    expect((await mock.transport.request(request('GET', '/v1/parties/x/jwks'))).status).toBe(500);
    expect((await mock.transport.request(resultPost(mock))).status).toBe(503);
    expect((await mock.transport.request(resultPost(mock))).status).toBe(202);
  });

  it('uses the first matching rule that still has faults', async () => {
    const { mock } = setup();
    mock.inject({}, [{ status: 500 }]);
    mock.inject({ path: '/.well-known/jwks' }, [{ status: 502 }]);
    expect((await mock.transport.request(JWKS)).status).toBe(500);
    expect((await mock.transport.request(JWKS)).status).toBe(502);
    expect((await mock.transport.request(JWKS)).status).toBe(200);
  });

  it('waits on the real clock by default', async () => {
    const mock = createMockGateway({ nowMs: () => NOW * 1000 });
    mock.inject({}, [{ delayMs: 5 }]);
    const started = Date.now();
    expect((await mock.transport.request(JWKS)).status).toBe(200);
    expect(Date.now() - started).toBeGreaterThanOrEqual(4);
  });
});
