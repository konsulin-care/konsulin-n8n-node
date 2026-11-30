import { NodeOperationError } from 'n8n-workflow';
import type { IWorkflowSettings } from 'n8n-workflow';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { resetReplayRegistryForTests } from '../../lib/replay/registry';
import { rejectionOf } from '../../test/helpers/errors';
import { NOW, segment } from '../../test/helpers/gateway-tokens';
import { FakeResponse, TriggerHarness } from '../../test/helpers/trigger';
import type { FakeRequest, TriggerRun } from '../../test/helpers/trigger';
import { runTriggerWebhook } from './webhook';

let harness: TriggerHarness;

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(NOW * 1000);
  resetReplayRegistryForTests();
  harness = new TriggerHarness();
});

afterEach(() => {
  vi.useRealTimers();
});

/** The run answered `status` with `body` itself, started no workflow, and logged `reason`. */
function expectRefused(run: TriggerRun, status: number, body: string, reason: string): void {
  expect(run.response.statusCode).toBe(status);
  expect(run.response.headers['content-type']).toBe('application/json');
  expect(run.response.text).toBe(body);
  expect(run.result).toEqual({ noWebhookResponse: true });
  const last = harness.logs.at(-1);
  expect(last?.level).toBe('warn');
  expect(last?.message).toBe('Konsulin Trigger refused a request');
  expect((last?.meta as { reason: string }).reason).toBe(reason);
}

const REJECTED = '{"status":"rejected"}';
const UNAVAILABLE = '{"status":"unavailable"}';
const ERROR = '{"status":"error"}';

function withHeader(request: FakeRequest, name: string, value: string): FakeRequest {
  return { ...request, headers: { ...request.headers, [name]: value } };
}

describe('Konsulin Trigger webhook: refusals are answered by the node', () => {
  it('refuses a forged token signature with 401', async () => {
    const request = harness.delivery();
    const [header, payload] = String(request.headers['authorization']).slice(7).split('.');
    const forged = `Bearer ${String(header)}.${String(payload)}.${segment('forged')}`;
    expectRefused(
      await harness.run(withHeader(request, 'authorization', forged)),
      401,
      REJECTED,
      'token.signature',
    );
  });

  it('refuses a body that differs from the signed bytes with 401', async () => {
    const request = harness.delivery();
    const tampered = Buffer.from(String(request.rawBody).replace('{', '{ '));
    expectRefused(
      await harness.run({ ...request, rawBody: tampered }),
      401,
      REJECTED,
      'token.body_hash',
    );
  });

  it('refuses another service and a sender outside the allowlist with 403', async () => {
    harness.parameters['service'] = 'svc-other';
    expectRefused(await harness.run(harness.delivery()), 403, REJECTED, 'authz.service');
    harness.parameters['service'] = 'svc-test';
    harness.parameters['senders'] = 'pty-test-other, pty-test-provider';
    expectRefused(
      await harness.run(harness.delivery({ webhookId: 'wh-2' })),
      403,
      REJECTED,
      'authz.sender',
    );
  });

  it('accepts a sender anywhere in a comma or newline separated allowlist', async () => {
    harness.parameters['senders'] = 'pty-test-other,\n pty-test-caller';
    const run = await harness.run(harness.delivery());
    expect(run.response.statusCode).toBe(200);
  });

  it('accepts an allowlist given as a list (an expression result)', async () => {
    harness.parameters['senders'] = ['pty-test-caller'];
    expect((await harness.run(harness.delivery())).response.statusCode).toBe(200);
  });

  it('accepts any sender under the any-sender policy, even with no allowlist', async () => {
    harness.parameters['senderPolicy'] = 'any';
    harness.parameters['senders'] = '';
    expect((await harness.run(harness.delivery())).response.statusCode).toBe(200);
  });

  it('rate limits a sender with 429', async () => {
    harness.parameters['maxPerSenderPerMinute'] = 1;
    await harness.run(harness.delivery({ webhookId: 'wh-1' }));
    expectRefused(
      await harness.run(harness.delivery({ webhookId: 'wh-2' })),
      429,
      UNAVAILABLE,
      'authz.rate_limited',
    );
  });

  it('answers 503 when the gateway JWKS cannot be fetched', async () => {
    harness.mock.inject({ path: '/.well-known/jwks' }, [{ status: 502 }]);
    expectRefused(
      await harness.run(harness.delivery()),
      503,
      UNAVAILABLE,
      'token.keys_unavailable',
    );
  });

  it('refuses another method and a Content-Encoding with 400', async () => {
    expectRefused(
      await harness.run({ ...harness.delivery(), method: 'PUT' }),
      400,
      REJECTED,
      'request.method',
    );
    const encoded = withHeader(harness.delivery(), 'content-encoding', 'gzip');
    expectRefused(await harness.run(encoded), 400, REJECTED, 'request.content_encoding');
  });

  it('refuses an event purpose the trigger does not accept with 403', async () => {
    harness.parameters['accept'] = 'event';
    harness.parameters['eventPurposes'] = ['payment-required'];
    expectRefused(await harness.run(harness.event()), 403, REJECTED, 'authz.purpose');
  });
});

describe('Konsulin Trigger webhook: setup refusals (500)', () => {
  it.each([
    [
      'successful executions',
      (settings: IWorkflowSettings): IWorkflowSettings => ({
        ...settings,
        saveDataSuccessExecution: 'all',
      }),
    ],
    [
      'failed executions',
      (settings: IWorkflowSettings): IWorkflowSettings => ({
        ...settings,
        saveDataErrorExecution: 'all',
      }),
    ],
    [
      'manual executions',
      (settings: IWorkflowSettings): IWorkflowSettings => ({
        ...settings,
        saveManualExecutions: true,
      }),
    ],
    [
      'the instance default',
      (settings: IWorkflowSettings): IWorkflowSettings => ({
        ...settings,
        saveDataSuccessExecution: 'DEFAULT',
      }),
    ],
    [
      'an unset manual setting',
      (settings: IWorkflowSettings): IWorkflowSettings => {
        const copy = { ...settings };
        Reflect.deleteProperty(copy, 'saveManualExecutions');
        return copy;
      },
    ],
  ] as const)('refuses while the workflow may save %s', async (_label, change) => {
    harness.settings = change(harness.settings);
    expectRefused(await harness.run(harness.delivery()), 500, ERROR, 'executions.saving_enabled');
  });

  it('refuses with the field code of an invalid credential', async () => {
    harness.credential = { ...harness.credential, gatewayUrl: 'http://gateway.example.com' };
    expectRefused(await harness.run(harness.delivery()), 500, ERROR, 'credential.gateway_url');
  });

  it('refuses when n8n cannot provide the credential', async () => {
    const response = new FakeResponse();
    const context = harness.context(harness.delivery(), response);
    const result = await runTriggerWebhook({
      ...context,
      getCredentials: () => Promise.reject(new Error('no credential set')),
    });
    expect(result).toEqual({ noWebhookResponse: true });
    expect({ status: response.statusCode, body: response.text }).toEqual({
      status: 500,
      body: ERROR,
    });
    expect(harness.logs.at(-1)?.meta).toEqual({ reason: 'credential.unavailable' });
  });

  it('refuses an allowlist without senders as an invalid configuration', async () => {
    harness.parameters['senders'] = ' , ';
    expectRefused(await harness.run(harness.delivery()), 500, ERROR, 'config.invalid');
  });

  it('refuses a parameter n8n does not hold as an invalid configuration', async () => {
    Reflect.deleteProperty(harness.parameters, 'service');
    expectRefused(await harness.run(harness.delivery()), 500, ERROR, 'config.invalid');
  });

  it('answers 500 for an unexpected failure, naming nothing', async () => {
    const response = new FakeResponse();
    const context = harness.context(harness.delivery(), response);
    const result = await runTriggerWebhook({
      ...context,
      getWorkflowSettings: () => {
        throw new Error('settings exploded');
      },
    });
    expect(result).toEqual({ noWebhookResponse: true });
    expect(response.text).toBe(ERROR);
    expect(harness.logs.at(-1)?.meta).toEqual({ reason: 'internal.unexpected' });
  });
});

describe('Konsulin Trigger webhook: the response object', () => {
  it('fails with a NodeOperationError when n8n provides no usable response', async () => {
    const context = harness.context(harness.delivery(), {});
    const error = await rejectionOf(runTriggerWebhook(context), NodeOperationError);
    expect(error.message).toBe('The HTTP response is not available');
  });

  it('writes nothing over headers already sent', async () => {
    const response = new FakeResponse();
    response.headersSent = true;
    response.statusCode = 299;
    await runTriggerWebhook(harness.context({ ...harness.delivery(), method: 'GET' }, response));
    expect({ status: response.statusCode, body: response.body }).toEqual({
      status: 299,
      body: undefined,
    });
  });
});
