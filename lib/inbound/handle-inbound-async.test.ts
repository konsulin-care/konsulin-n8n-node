import { beforeEach, describe, expect, it } from 'vitest';

import { CALLER, SELF, SERVICE } from '../../test/helpers/gateway-tokens';
import { InboundHarness, T0, WEBHOOK_ID } from '../../test/helpers/inbound';
import { openReplyHandle } from '../envelope/reply-handle';
import type { InboundOutcome, InvocationItem } from './types';

let harness: InboundHarness;

beforeEach(() => {
  harness = new InboundHarness();
});

function itemOf(outcome: InboundOutcome): InvocationItem {
  expect(outcome.emit).toBeDefined();
  return outcome.emit?.json as InvocationItem;
}

describe('handleInbound: accepted async invocation', () => {
  it('answers 200 accepted at once and emits data with gateway-asserted metadata', async () => {
    const outcome = await harness.run(harness.invocation({ ticket: false }));
    expect(outcome).toMatchObject({
      status: 200,
      body: '{"status":"accepted"}',
      contentType: 'application/json',
      reason: 'accepted',
      webhookId: WEBHOOK_ID,
      respond: 'now',
    });
    const item = itemOf(outcome);
    expect(item.data).toEqual({ question: 'ping' });
    expect(item.konsulin).toEqual({
      kind: 'invocation',
      mode: 'async',
      webhookId: WEBHOOK_ID,
      from: CALLER,
      service: SERVICE,
      receivedAt: new Date(T0).toISOString(),
      reply: item.konsulin.reply,
    });
    expect(Object.keys(item.konsulin)).not.toContain('listingId');
    expect(outcome.emit?.binary).toBeUndefined();
  });

  it('passes listing, user and payment claims through in a fixed member order', async () => {
    const token = { listingId: 'lst-test', userRef: 'usr-test', paymentId: 'pay-test' };
    const item = itemOf(await harness.run(harness.invocation({ ticket: false, token })));
    expect(Object.entries(item.konsulin).map(([name]) => name)).toEqual([
      'kind',
      'mode',
      'webhookId',
      'from',
      'service',
      'listingId',
      'userRef',
      'paymentId',
      'receivedAt',
      'reply',
    ]);
    expect(item.konsulin).toMatchObject(token);
  });

  it('emits a reply handle that only our key and party id open', async () => {
    const item = itemOf(await harness.run(harness.invocation({ ticket: false })));
    expect(item.konsulin.reply).toMatch(/^krh1\./);
    expect(openReplyHandle(item.konsulin.reply, harness.encPrivateKey, SELF)).toEqual({
      v: 1,
      to: CALLER,
      service: SERVICE,
      webhookId: WEBHOOK_ID,
      mode: 'async',
      respond: 'now',
    });
    expect(() => openReplyHandle(item.konsulin.reply, harness.encPrivateKey, CALLER)).toThrow();
  });

  it('defers the answer to the workflow in respond-node mode, with a 500 fallback', async () => {
    const outcome = await harness.run(harness.invocation({ ticket: false }), { respond: 'node' });
    expect(outcome).toMatchObject({
      status: 500,
      body: '{"status":"error"}',
      reason: 'accepted',
      respond: 'deferred',
      webhookId: WEBHOOK_ID,
    });
    const { konsulin } = itemOf(outcome);
    expect(konsulin.mode).toBe('async');
    // The handle tells Respond that the workflow, not the trigger, answers.
    expect(openReplyHandle(konsulin.reply, harness.encPrivateKey, SELF).respond).toBe('node');
  });

  it('keeps the delivery in flight until settled, then done with the status sent', async () => {
    const outcome = await harness.run(harness.invocation({ ticket: false }));
    expect(harness.replay.lookup(WEBHOOK_ID, T0)).toEqual({ state: 'in-flight' });
    outcome.settle(200);
    expect(harness.replay.lookup(WEBHOOK_ID, T0)).toEqual({ state: 'done', status: 200 });
  });

  it('settles on the dependency clock and never throws', async () => {
    let clock = (): number => T0;
    const request = harness.invocation({ ticket: false });
    const outcome = await harness.run(request, {}, { now: () => clock() });
    expect(outcome.reason).toBe('accepted');
    clock = () => {
      throw new Error('clock failure');
    };
    expect(() => {
      outcome.settle(503);
    }).not.toThrow();
    expect(harness.replay.lookup(WEBHOOK_ID, T0)).toEqual({ state: 'in-flight' });
    clock = () => T0 + 1;
    outcome.settle(503);
    expect(harness.replay.lookup(WEBHOOK_ID, T0 + 1)).toEqual({ state: 'fresh' });
  });

  it('accepts a lower-case bearer scheme, a charset parameter and no Webhook-Id header', async () => {
    const request = harness.invocation({ ticket: false, headers: { 'webhook-id': undefined } });
    const authorization = String(request.headers['authorization']).replace('Bearer', 'bearer');
    const headers = {
      'content-type': 'application/json; charset=utf-8',
      authorization,
    };
    const outcome = await harness.run({ ...request, headers });
    expect(outcome.reason).toBe('accepted');
  });

  it('accepts standard base64 and base64url data alike (decision C1)', async () => {
    const data = Buffer.from('{"q":"??>"}').toString('base64url');
    const outcome = await harness.run(harness.invocation({ ticket: false, wrapper: { data } }));
    expect(itemOf(outcome).data).toEqual({ q: '??>' });
  });
});
