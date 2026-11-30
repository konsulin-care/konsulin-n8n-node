import type { IN8nHttpFullResponse, INodeExecutionData } from 'n8n-workflow';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { resetReplayRegistryForTests } from '../../lib/replay/registry';
import { ActionHarness, onlyJson } from '../../test/helpers/action';
import { CALLER, NOW, SELF, SERVICE } from '../../test/helpers/gateway-tokens';
import { TriggerHarness, emittedItem } from '../../test/helpers/trigger';
import type { FakeRequest, FakeResponse } from '../../test/helpers/trigger';
import type { GatewayContext } from './execute';

let trigger: TriggerHarness;
let action: ActionHarness;

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(NOW * 1000);
  resetReplayRegistryForTests();
  trigger = new TriggerHarness();
  action = new ActionHarness(trigger);
  action.nowMs = () => Date.now();
});

afterEach(() => {
  vi.useRealTimers();
});

/**
 * Routes the action's sendResponse into the response the trigger
 * watches, as n8n 2.49 writes a Buffer body: status, headers, the bytes
 * as they are, then the response completes.
 */
function answeringInto(response: FakeResponse): (context: GatewayContext) => GatewayContext {
  return (context) => ({
    ...context,
    sendResponse: (answer) => {
      const { statusCode, headers, body } = answer as IN8nHttpFullResponse;
      response.statusCode = statusCode;
      for (const [name, value] of Object.entries(headers))
        response.setHeader(name, value as string);
      response.end(body as Buffer);
      response.deliver();
      return Promise.resolve();
    },
  });
}

/** The trigger's item with a computed result added, as the workflow would pass it on. */
function withResult(item: INodeExecutionData): INodeExecutionData {
  return { json: { ...item.json, result: { answer: 'pong' } } };
}

/** An async delivery from CALLER whose body carries a result ticket. */
function asyncDeliveryWithTicket(webhookId: string): FakeRequest {
  const envelope = trigger.envelope({
    data: Buffer.from('{"question":"ping"}').toString('base64'),
  });
  const ticket = trigger.mock.mintResultTicket({ aud: SELF, sub: CALLER, webhookId });
  const rawBody = Buffer.from(JSON.stringify({ envelope, result_ticket: ticket }), 'utf8');
  const token = trigger.mock.mintDelivery({
    aud: SELF,
    sub: CALLER,
    webhookId,
    service: SERVICE,
    body: rawBody,
  });
  const headers = {
    'content-type': 'application/json',
    authorization: `Bearer ${token}`,
    'webhook-id': webhookId,
  };
  return { method: 'POST', headers, rawBody };
}

/** The application data of a result, opened at the caller. */
function dataAtCaller(jwe: string): unknown {
  const wrapper = action.openAtCaller(jwe);
  expect(wrapper).toMatchObject({ v: 1, from: SELF, to: CALLER, service: SERVICE });
  return JSON.parse(Buffer.from(wrapper['data'] as string, 'base64').toString('utf8'));
}

describe('Konsulin Trigger to Send Result: sync', () => {
  it('answers the deferred sync delivery with a result only the caller opens', async () => {
    trigger.parameters['accept'] = 'sync';
    const run = await trigger.run(trigger.delivery({ mode: 'sync', webhookId: 'wh-e2e-sync' }));
    expect(run.response.headersSent).toBe(false);
    action.parameters = { operation: 'sendResult' };
    action.items = [withResult(emittedItem(run))];
    const output = await action.run(answeringInto(run.response));
    expect(onlyJson(output)).toEqual({ status: 'sent', webhookId: 'wh-e2e-sync' });
    expect(run.response.statusCode).toBe(200);
    expect(run.response.headers['content-type']).toBe('application/jose');
    expect(dataAtCaller(run.response.text)).toEqual({ answer: 'pong' });
  });

  it('settles the delivery as done, so a retry is refused as a completed sync call', async () => {
    trigger.parameters['accept'] = 'sync';
    const first = await trigger.run(trigger.delivery({ mode: 'sync', webhookId: 'wh-e2e-done' }));
    action.parameters = { operation: 'sendResult' };
    action.items = [withResult(emittedItem(first))];
    await action.run(answeringInto(first.response));
    const retry = await trigger.run(trigger.delivery({ mode: 'sync', webhookId: 'wh-e2e-done' }));
    expect(retry.response.statusCode).toBe(409);
  });
});

describe('Konsulin Trigger to Send Result: a missed deadline', () => {
  it("sends nothing, so n8n's static 500 releases the delivery for the retry", async () => {
    trigger.parameters['accept'] = 'sync';
    const run = await trigger.run(trigger.delivery({ mode: 'sync', webhookId: 'wh-e2e-late' }));
    vi.setSystemTime(NOW * 1000 + 13_001);
    action.parameters = { operation: 'sendResult' };
    action.items = [withResult(emittedItem(run))];
    action.continueOnFail = true;
    const output = await action.run(answeringInto(run.response));
    expect(onlyJson(output)['reason']).toBe('reply.deadline');
    expect(run.response.headersSent).toBe(false);
    // The workflow ends without an answer: n8n answers the static 500.
    run.response.answer(500);
    const retry = await trigger.run(trigger.delivery({ mode: 'sync', webhookId: 'wh-e2e-late' }));
    expect(retry.response.headersSent).toBe(false);
    expect(emittedItem(retry).json['konsulin']).toMatchObject({ webhookId: 'wh-e2e-late' });
  });
});

describe('Konsulin Trigger to Send Result: async', () => {
  it('acknowledges with Respond, then posts the result the caller opens', async () => {
    trigger.parameters['respond'] = 'node';
    const run = await trigger.run(asyncDeliveryWithTicket('wh-e2e-async'));
    const item = withResult(emittedItem(run));
    action.parameters = { operation: 'respond' };
    action.items = [item];
    expect(onlyJson(await action.run(answeringInto(run.response)))).toEqual({ responded: 200 });
    expect(run.response.statusCode).toBe(200);
    action.parameters = { operation: 'sendResult' };
    expect(onlyJson(await action.run())).toEqual({
      status: 'accepted',
      webhookId: 'wh-e2e-async',
    });
    const [recorded] = trigger.mock.results;
    expect(recorded?.webhookId).toBe('wh-e2e-async');
    expect(dataAtCaller(recorded?.result ?? '')).toEqual({ answer: 'pong' });
  });

  it('refuses Respond after a trigger that acknowledged immediately', async () => {
    const run = await trigger.run(asyncDeliveryWithTicket('wh-e2e-respond-late'));
    expect(run.response.text).toBe('{"status":"accepted"}');
    action.parameters = { operation: 'respond' };
    action.items = [emittedItem(run)];
    action.continueOnFail = true;
    expect(onlyJson(await action.run())['reason']).toBe('reply.already_answered');
    expect(action.responses).toEqual([]);
  });

  it('posts the result of a delivery the trigger acknowledged immediately', async () => {
    const run = await trigger.run(asyncDeliveryWithTicket('wh-e2e-immediate'));
    expect(run.response.text).toBe('{"status":"accepted"}');
    action.parameters = { operation: 'sendResult', jsonField: 'data' };
    action.items = [emittedItem(run)];
    expect(onlyJson(await action.run())['status']).toBe('accepted');
    expect(dataAtCaller(trigger.mock.results[0]?.result ?? '')).toEqual({ question: 'ping' });
  });
});
