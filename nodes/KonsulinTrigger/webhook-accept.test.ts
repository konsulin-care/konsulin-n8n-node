import type { IWebhookFunctions } from 'n8n-workflow';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { resetReplayRegistryForTests } from '../../lib/replay/registry';
import { openReplyHandle } from '../../lib/envelope/reply-handle';
import { CALLER, NOW, SELF, SERVICE } from '../../test/helpers/gateway-tokens';
import {
  FakeResponse,
  TRIGGER_WEBHOOK_ID,
  TriggerHarness,
  emittedItem,
} from '../../test/helpers/trigger';
import { KonsulinTrigger } from './KonsulinTrigger.node';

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

describe('Konsulin Trigger webhook: async, answered immediately', () => {
  it('answers 200 accepted itself and starts the workflow with one item', async () => {
    const run = await harness.run(harness.delivery());
    expect(run.response.statusCode).toBe(200);
    expect(run.response.headers['content-type']).toBe('application/json');
    expect(run.response.text).toBe('{"status":"accepted"}');
    expect(run.result.noWebhookResponse).toBe(true);
    const { json } = emittedItem(run);
    expect(json['data']).toEqual({ question: 'ping' });
    expect(json['konsulin']).toMatchObject({
      kind: 'invocation',
      mode: 'async',
      webhookId: TRIGGER_WEBHOOK_ID,
      from: CALLER,
      service: SERVICE,
      receivedAt: new Date(NOW * 1000).toISOString(),
    });
  });

  it('emits an opaque reply handle that opens with our key, and nothing of the request', async () => {
    const request = harness.delivery();
    const run = await harness.run(request);
    const { json } = emittedItem(run);
    const reply = (json['konsulin'] as Record<string, unknown>)['reply'];
    const context = openReplyHandle(reply, harness.encPrivateKey, SELF);
    // Answered immediately: the handle tells Respond the trigger already answered.
    expect(context).toMatchObject({ to: CALLER, service: SERVICE, mode: 'async', respond: 'now' });
    const text = JSON.stringify(run.result);
    const token = String(request.headers['authorization']).slice('Bearer '.length);
    expect(text).not.toContain(token);
    expect(text).not.toContain((request.body as { envelope: string }).envelope);
  });

  it('logs the reason and the webhook id only', async () => {
    await harness.run(harness.delivery());
    expect(harness.logs).toEqual([
      {
        level: 'info',
        message: 'Konsulin Trigger accepted a request',
        meta: { reason: 'accepted', webhookId: TRIGGER_WEBHOOK_ID },
      },
    ]);
  });

  it('fetches the gateway JWKS through the n8n request helper', async () => {
    await harness.run(harness.delivery());
    const [call] = harness.gatewayCalls.calls;
    expect(call?.url).toBe(`${harness.origin}/.well-known/jwks`);
    expect(call?.disableFollowRedirect).toBe(true);
  });
});

describe('KonsulinTrigger.webhook', () => {
  it('runs the trigger adapter on the n8n webhook context', async () => {
    const response = new FakeResponse();
    const context = harness.context(harness.delivery(), response);
    const result = await new KonsulinTrigger().webhook.call(
      context as unknown as IWebhookFunctions,
    );
    expect(result.noWebhookResponse).toBe(true);
    expect(response.text).toBe('{"status":"accepted"}');
  });
});

describe('Konsulin Trigger webhook: answered by the workflow', () => {
  it('defers an async invocation in node mode: workflow data, nothing written', async () => {
    harness.parameters['respond'] = 'node';
    const run = await harness.run(harness.delivery());
    expect(run.result.noWebhookResponse).toBeUndefined();
    expect(run.response.headersSent).toBe(false);
    expect(emittedItem(run).json['konsulin']).toMatchObject({ mode: 'async' });
  });

  it('defers a sync invocation with a reply deadline 13 s after arrival', async () => {
    harness.parameters['kind'] = 'invocation';
    const run = await harness.run(harness.delivery({ mode: 'sync' }));
    expect(run.result.noWebhookResponse).toBeUndefined();
    expect(run.response.headersSent).toBe(false);
    const meta = emittedItem(run).json['konsulin'] as Record<string, unknown>;
    expect(meta['mode']).toBe('sync');
    const context = openReplyHandle(meta['reply'], harness.encPrivateKey, SELF);
    expect(context.deadline).toBe(NOW * 1000 + 13_000);
    expect(context.respond).toBe('node');
  });

  it('defers async and sync invocations in node mode', async () => {
    harness.parameters['kind'] = 'invocation';
    harness.parameters['respond'] = 'node';
    const async = await harness.run(harness.delivery({ webhookId: 'wh-both-async' }));
    expect(async.result.noWebhookResponse).toBeUndefined();
    expect(async.response.headersSent).toBe(false);
    expect(emittedItem(async).json['konsulin']).toMatchObject({ mode: 'async' });
    const sync = await harness.run(harness.delivery({ mode: 'sync', webhookId: 'wh-both-sync' }));
    expect(sync.result.noWebhookResponse).toBeUndefined();
    expect(sync.response.headersSent).toBe(false);
    expect(emittedItem(sync).json['konsulin']).toMatchObject({ mode: 'sync' });
  });
});

describe('Konsulin Trigger webhook: data formats', () => {
  it('attaches binary data through n8n and keeps it out of the JSON', async () => {
    harness.parameters['dataFormat'] = 'binary';
    const payload = Buffer.from([0, 1, 2, 250]);
    const run = await harness.run(harness.delivery({ payload }));
    const item = emittedItem(run);
    expect(item.json).not.toHaveProperty('data');
    expect(item.binary).toEqual({
      data: { data: payload.toString('base64'), mimeType: 'application/octet-stream' },
    });
    expect(harness.binaries).toEqual([payload]);
  });

  it('emits text as a string', async () => {
    harness.parameters['dataFormat'] = 'text';
    const run = await harness.run(harness.delivery({ payload: Buffer.from('hello') }));
    expect(emittedItem(run).json['data']).toBe('hello');
  });
});

describe('Konsulin Trigger webhook: gateway events', () => {
  it('answers 202 received and emits the verified event', async () => {
    harness.parameters['kind'] = 'event';
    const run = await harness.run(harness.event());
    expect(run.response.statusCode).toBe(202);
    expect(run.response.text).toBe('{"status":"received"}');
    expect(run.result.noWebhookResponse).toBe(true);
    expect(emittedItem(run).json).toEqual({
      event: { webhook_id: 'wh-x', status: 200 },
      konsulin: { kind: 'event', purpose: 'service-result', eventId: 'wh-trigger-event' },
    });
  });
});
