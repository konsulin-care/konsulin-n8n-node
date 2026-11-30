import { NodeApiError, NodeOperationError } from 'n8n-workflow';
import type { IHttpRequestOptions } from 'n8n-workflow';
import { beforeEach, describe, expect, it } from 'vitest';

import { ActionHarness, onlyJson } from '../../test/helpers/action';
import { rejectionOf } from '../../test/helpers/errors';
import { SELF } from '../../test/helpers/gateway-tokens';
import { gatewayErrorFault } from '../../test/mock-gateway/faults';

let harness: ActionHarness;

beforeEach(() => {
  harness = new ActionHarness();
  harness.parameters = { operation: 'signedRequest', method: 'GET', path: '/v1/echo' };
  harness.items = [{ json: {} }];
});

function header(call: IHttpRequestOptions | undefined, name: string): string | undefined {
  return (call?.headers as Record<string, string> | undefined)?.[name];
}

/** The bearer token of a request the node sent. */
function tokenOf(call: IHttpRequestOptions | undefined): string {
  return String(header(call, 'Authorization')).slice('Bearer '.length);
}

/** The claims of a party token. */
function claimsOf(token: string): Record<string, unknown> {
  const [, payload = ''] = token.split('.');
  return JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as Record<string, unknown>;
}

const WRITE = { operation: 'signedRequest', method: 'POST', path: '/v1/echo/items' };

describe('Signed Request', () => {
  it('sends a party-signed GET with its query and outputs the status and body', async () => {
    harness.parameters['queryParameters'] = {
      parameter: [
        { name: 'page', value: '2' },
        { name: 'q', value: 'a b&c' },
      ],
    };
    const json = onlyJson(await harness.run());
    expect(json).toEqual({
      status: 200,
      body: {
        party: SELF,
        method: 'GET',
        path: '/v1/echo',
        query: [
          ['page', '2'],
          ['q', 'a b&c'],
        ],
        body: null,
      },
    });
    const [call] = harness.gatewayCalls.calls;
    expect(call?.url).toBe(`${harness.mock.origin}/v1/echo?page=2&q=a+b%26c`);
    expect(header(call, 'Idempotency-Key')).toBeUndefined();
    expect(call?.body).toBeUndefined();
  });

  it('sends a JSON body with one Idempotency-Key on writes and outputs the key', async () => {
    harness.parameters = { ...WRITE, sendBody: true, jsonBody: '{"name":"x","n":[1,2]}' };
    const json = onlyJson(await harness.run());
    const [call] = harness.gatewayCalls.calls;
    const key = header(call, 'Idempotency-Key');
    expect(key).toMatch(/^[0-9a-f-]{36}$/);
    expect(json).toEqual({
      status: 200,
      body: {
        party: SELF,
        method: 'POST',
        path: '/v1/echo/items',
        query: [],
        idempotencyKey: key,
        body: { name: 'x', n: [1, 2] },
      },
      idempotencyKey: key,
    });
    expect(header(call, 'Content-Type')).toBe('application/json');
  });

  it('takes the body from an expression and a caller Idempotency-Key', async () => {
    const key = 'order-0001:retry';
    harness.parameters = {
      ...WRITE,
      method: 'PUT',
      sendBody: true,
      jsonBody: '={{ $json.payload }}',
      idempotencyKey: key,
    };
    harness.items = [{ json: { payload: { amount: 5 } } }];
    const json = onlyJson(await harness.run());
    expect(json['idempotencyKey']).toBe(key);
    expect((json['body'] as Record<string, unknown>)['body']).toEqual({ amount: 5 });
  });

  it('sends no body and no key on GET, whatever hidden parameters hold', async () => {
    harness.parameters = {
      ...harness.parameters,
      sendBody: true,
      jsonBody: '{"a":1}',
      idempotencyKey: 'k'.repeat(12),
    };
    expect(onlyJson(await harness.run())['status']).toBe(200);
    const [call] = harness.gatewayCalls.calls;
    expect(call?.body).toBeUndefined();
    expect(header(call, 'Idempotency-Key')).toBeUndefined();
  });

  it('sends a write without a body when Send Body is off', async () => {
    harness.parameters = { ...WRITE, method: 'DELETE' };
    const body = onlyJson(await harness.run())['body'] as Record<string, unknown>;
    expect(body['body']).toBeNull();
    expect(body['idempotencyKey']).toMatch(/^[0-9a-f-]{36}$/);
  });

  it('never outputs the party token', async () => {
    const text = JSON.stringify(await harness.run());
    const token = tokenOf(harness.gatewayCalls.calls[0]);
    expect(token.split('.')).toHaveLength(3);
    expect(text).not.toContain(token);
  });
});

describe('Signed Request: retries', () => {
  it('mints a fresh token per attempt and keeps the Idempotency-Key across a 503', async () => {
    harness.parameters = { ...WRITE, sendBody: true, jsonBody: '{"a":1}' };
    harness.mock.inject({ path: '/v1/echo/items' }, [{ status: 503 }]);
    expect(onlyJson(await harness.run())['status']).toBe(200);
    const calls = harness.gatewayCalls.calls;
    expect(calls).toHaveLength(2);
    const [first, second] = calls.map((call) => claimsOf(tokenOf(call)));
    expect(first?.['jti']).not.toBe(second?.['jti']);
    expect(header(calls[0], 'Idempotency-Key')).toBe(header(calls[1], 'Idempotency-Key'));
    expect(calls[0]?.body).toEqual(calls[1]?.body);
    expect(harness.sleeps).toEqual([500]);
  });

  it('retries 429 and 5xx, then reports an unknown outcome', async () => {
    harness.mock.inject({ path: '/v1/echo' }, [{ status: 429 }, { status: 500 }, { status: 503 }]);
    const error = await rejectionOf(harness.run(), NodeApiError);
    expect(error.message).toMatch(/no final answer after 3 attempts; the outcome is unknown/);
    expect(error.httpCode).toBe('503');
    expect(harness.gatewayCalls.calls).toHaveLength(3);
    expect(harness.sleeps).toEqual([500, 1500]);
  });

  it('has the mock refuse a party token that is replayed', async () => {
    await harness.run();
    const [call] = harness.gatewayCalls.calls;
    const replay = await harness.mock.transport.request({
      method: 'GET',
      url: String(call?.url),
      headers: { Authorization: `Bearer ${tokenOf(call)}` },
      timeoutMs: 1000,
      maxResponseBytes: 65_536,
    });
    expect(replay.status).toBe(401);
    expect(harness.mock.authFailures).toEqual(['jti_reused']);
  });
});

describe('Signed Request: refusals', () => {
  it('refuses a terminal 4xx with its status and gateway code', async () => {
    harness.parameters['path'] = '/v1/nothing-here';
    const error = await rejectionOf(harness.run(), NodeApiError);
    expect(error.message).toBe('The gateway refused the request with status 404');
    expect(error.httpCode).toBe('404');
    expect(error.description).toBe('Reason: gateway.request; gateway code MOCK-NOT-FOUND');
    expect(harness.gatewayCalls.calls).toHaveLength(1);
  });

  it('refuses 402 as payment required, without retrying', async () => {
    harness.mock.inject({ path: '/v1/echo' }, [gatewayErrorFault(402, 'GW-PAY-001')]);
    const error = await rejectionOf(harness.run(), NodeApiError);
    expect(error.message).toBe('The gateway answered 402 Payment Required');
    expect(error.description).toBe('Reason: gateway.payment_required; gateway code GW-PAY-001');
    expect(harness.gatewayCalls.calls).toHaveLength(1);
  });

  it.each([
    '/v1/../admin',
    '/v1/%2e%2e/admin',
    '/v1/a/./b',
    '/v1//x',
    '/v1/a\\b',
    '/v1/a?b=c',
    '/v1/a#b',
    '/v2/x',
    'v1/x',
    'https://other.example.com/v1/x',
  ])('refuses the path %j before any request', async (path) => {
    harness.parameters['path'] = path;
    const error = await rejectionOf(harness.run(), NodeOperationError);
    expect(error.message).toBe('Request path must be a plain path under /v1/');
    expect(harness.gatewayCalls.calls).toEqual([]);
  });

  it('refuses a path that is not text', async () => {
    harness.parameters['path'] = '={{ 5 }}';
    expect((await rejectionOf(harness.run(), NodeOperationError)).description).toBe(
      'Reason: gateway.path',
    );
  });

  it('refuses a method it does not offer', async () => {
    harness.parameters['method'] = '={{ "TRACE" }}';
    const error = await rejectionOf(harness.run(), NodeOperationError);
    expect(error.message).toBe('Method must be GET, POST, PUT, PATCH or DELETE');
    expect(harness.gatewayCalls.calls).toEqual([]);
  });

  it('refuses a query parameter without a name', async () => {
    harness.parameters['queryParameters'] = { parameter: [{ name: '', value: 'x' }] };
    const error = await rejectionOf(harness.run(), NodeOperationError);
    expect(error.message).toBe('Query parameters need a name and a text value');
  });

  it('sends numbers and booleans from expressions as query text', async () => {
    harness.parameters['queryParameters'] = {
      parameter: [
        { name: 'n', value: '={{ 3 }}' },
        { name: 'b', value: '={{ true }}' },
      ],
    };
    await harness.run();
    expect(harness.gatewayCalls.calls[0]?.url).toBe(`${harness.mock.origin}/v1/echo?n=3&b=true`);
  });

  it.each([
    { parameter: [{ name: 'x', value: '={{ { a: 1 } }}' }] },
    { parameter: [{ name: 'x', value: '={{ 1 / 0 }}' }] },
    { parameter: 'not rows' },
  ])('refuses query rows %j', async (collection) => {
    harness.parameters['queryParameters'] = collection;
    const error = await rejectionOf(harness.run(), NodeOperationError);
    expect(error.description).toBe('Reason: request.query');
  });

  it.each(['not a collection', { parameter: 'not rows' }, { parameter: ['not a row'] }])(
    'refuses the raw query value %j',
    async (raw) => {
      // n8n itself replaces such values; the node refuses them all the same.
      const run = harness.run((context) => ({
        ...context,
        getNodeParameter: ((name: string, itemIndex: number, fallback?: unknown) =>
          name === 'queryParameters'
            ? raw
            : context.getNodeParameter(
                name,
                itemIndex,
                fallback,
              )) as typeof context.getNodeParameter,
      }));
      const error = await rejectionOf(run, NodeOperationError);
      expect(error.description).toBe('Reason: request.query');
      expect(harness.gatewayCalls.calls).toEqual([]);
    },
  );

  it('refuses an Idempotency-Key that is not text', async () => {
    harness.parameters = { ...WRITE, idempotencyKey: '={{ 123456789 }}' };
    const error = await rejectionOf(harness.run(), NodeOperationError);
    expect(error.description).toBe('Reason: gateway.idempotency_key');
  });

  it('sends JSON null from an expression, and refuses no value', async () => {
    harness.parameters = { ...WRITE, sendBody: true, jsonBody: '={{ null }}' };
    expect(onlyJson(await harness.run())['status']).toBe(200);
    expect((harness.gatewayCalls.calls[0]?.body as Buffer).toString('utf8')).toBe('null');
    harness.parameters['jsonBody'] = '={{ undefined }}';
    const error = await rejectionOf(harness.run(), NodeOperationError);
    expect(error.description).toBe('Reason: request.body');
  });

  it('refuses a JSON body that does not parse', async () => {
    harness.parameters = { ...WRITE, sendBody: true, jsonBody: '{"a":' };
    const error = await rejectionOf(harness.run(), NodeOperationError);
    expect(error.message).toBe('JSON Body must be valid JSON');
    expect(harness.gatewayCalls.calls).toEqual([]);
  });

  it('refuses a malformed Idempotency-Key', async () => {
    harness.parameters = { ...WRITE, idempotencyKey: 'short' };
    const error = await rejectionOf(harness.run(), NodeOperationError);
    expect(error.description).toBe('Reason: gateway.idempotency_key');
    expect(harness.gatewayCalls.calls).toEqual([]);
  });
});
