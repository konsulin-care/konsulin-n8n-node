import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { resetReplayRegistryForTests } from '../../lib/replay/registry';
import { NOW } from '../../test/helpers/gateway-tokens';
import { FakeResponse, TriggerHarness, emittedItem } from '../../test/helpers/trigger';
import type { FakeRequest } from '../../test/helpers/trigger';
import { readTriggerConfig } from './trigger-config';
import { runTriggerWebhook } from './webhook';

// The replay state follows the real HTTP outcome (decision record
// "Dedupe"): a delivery answered 2xx or a terminal 4xx is done; 429, 5xx
// or a response that never completed releases it for the gateway's retry.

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

/** The same delivery again, as the gateway retries it (same bytes, same token). */
function again(request: FakeRequest): FakeRequest {
  return { ...request, headers: { ...request.headers } };
}

describe('Konsulin Trigger configuration', () => {
  it('reads the kind only and ignores a legacy accept parameter', () => {
    const values: Record<string, unknown> = {
      kind: 'invocation',
      accept: 'event',
      service: 'svc-test',
      senderPolicy: 'any',
      respond: 'node',
      dataFormat: 'json',
      eventPurposes: ['service-result'],
    };
    const context = {
      getNodeParameter: (name: string) => values[name] ?? null,
    } as unknown as Parameters<typeof readTriggerConfig>[0];
    const config = readTriggerConfig(context, 'pty-test-self', false);
    expect(config.accept).toBe('invocation');
    expect(config.respond).toBe('node');
  });
});

describe('Konsulin Trigger webhook: settle on the response', () => {
  it('treats a delivered 200 accepted as done: a retry is a 200 duplicate with no workflow', async () => {
    const request = harness.delivery();
    const first = await harness.run(request);
    first.response.deliver();
    const retry = await harness.run(again(request));
    expect({ status: retry.response.statusCode, body: retry.response.text }).toEqual({
      status: 200,
      body: '{"status":"duplicate"}',
    });
    expect(retry.result).toEqual({ noWebhookResponse: true });
    expect(harness.logs.at(-1)).toMatchObject({
      level: 'info',
      meta: { reason: 'replay.duplicate' },
    });
  });

  it('answers 503 in flight while the first response has not completed', async () => {
    const request = harness.delivery();
    await harness.run(request);
    const retry = await harness.run(again(request));
    expect(retry.response.statusCode).toBe(503);
  });

  it('releases a deferred delivery the workflow never answered (n8n sends the static 500)', async () => {
    harness.parameters['respond'] = 'node';
    const request = harness.delivery();
    const first = await harness.run(request);
    first.response.answer(500);
    const retry = await harness.run(again(request));
    expect(retry.result.workflowData).toHaveLength(1);
  });

  it.each([[429], [502], [503]])('releases a delivery answered %i', async (status) => {
    harness.parameters['respond'] = 'node';
    const request = harness.delivery();
    (await harness.run(request)).response.answer(status);
    expect((await harness.run(again(request))).result.workflowData).toHaveLength(1);
  });

  it('keeps a delivery answered with a terminal 4xx (402) as done', async () => {
    harness.parameters['respond'] = 'node';
    const request = harness.delivery();
    (await harness.run(request)).response.answer(402);
    const retry = await harness.run(again(request));
    expect(retry.response.text).toBe('{"status":"duplicate"}');
  });

  it('releases a delivery whose connection dropped before the response completed', async () => {
    const request = harness.delivery();
    (await harness.run(request)).response.drop();
    expect((await harness.run(again(request))).result.workflowData).toHaveLength(1);
  });

  it('keeps a delivery done when close follows finish', async () => {
    const request = harness.delivery();
    const first = await harness.run(request);
    first.response.deliver();
    first.response.emit('close');
    expect((await harness.run(again(request))).response.text).toBe('{"status":"duplicate"}');
  });

  it('releases a delivery whose client left while the pipeline was still running', async () => {
    const request = harness.delivery();
    const response = new FakeResponse();
    const pending = runTriggerWebhook(harness.context(request, response));
    response.drop();
    // Released for the gateway's retry, so this attempt starts no workflow.
    expect(await pending).toEqual({ noWebhookResponse: true });
    expect(response.body).toBeUndefined();
    expect((await harness.run(again(request))).result.workflowData).toHaveLength(1);
  });

  it('answers a completed sync delivery again with 409', async () => {
    const request = harness.delivery({ mode: 'sync' });
    (await harness.run(request)).response.answer(200);
    const retry = await harness.run(again(request));
    expect({ status: retry.response.statusCode, workflow: retry.result.workflowData }).toEqual({
      status: 409,
      workflow: undefined,
    });
  });

  it('answers 500 and releases the delivery when n8n cannot store binary data', async () => {
    harness.parameters['dataFormat'] = 'binary';
    harness.binaryFailure = new Error('disk full');
    const request = harness.delivery();
    const first = await harness.run(request);
    expect({ status: first.response.statusCode, body: first.response.text }).toEqual({
      status: 500,
      body: '{"status":"error"}',
    });
    expect(first.result).toEqual({ noWebhookResponse: true });
    expect(harness.logs.at(-1)).toMatchObject({
      level: 'warn',
      meta: { reason: 'internal.unexpected', webhookId: 'wh-trigger-delivery' },
    });
    first.response.deliver();
    harness.binaryFailure = undefined;
    expect(emittedItem(await harness.run(again(request))).binary).toBeDefined();
  });
});
