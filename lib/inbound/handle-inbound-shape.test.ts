import { beforeEach, describe, expect, it } from 'vitest';

import { CALLER, SELF, SERVICE } from '../../test/helpers/gateway-tokens';
import { InboundHarness, T0, WEBHOOK_ID } from '../../test/helpers/inbound';
import { openReplyHandle } from '../envelope/reply-handle';
import { SYNC_REPLY_WINDOW_MS } from './invocation';
import type { InboundOutcome, InvocationItem } from './types';

let harness: InboundHarness;

beforeEach(() => {
  harness = new InboundHarness();
});

function itemOf(outcome: InboundOutcome): InvocationItem {
  expect(outcome.reason).toBe('accepted');
  return outcome.emit?.json as InvocationItem;
}

function expectShapeRefused(outcome: InboundOutcome): void {
  expect({ status: outcome.status, reason: outcome.reason }).toEqual({
    status: 400,
    reason: 'body.shape',
  });
  expect(outcome.emit).toBeUndefined();
  expect(outcome.webhookId).toBe(WEBHOOK_ID);
}

describe('handleInbound: sync invocation', () => {
  it('defers to the workflow and seals a deadline 13 s after arrival', async () => {
    expect(SYNC_REPLY_WINDOW_MS).toBe(13_000);
    const request = { ...harness.invocation({ mode: 'sync' }), receivedAt: T0 - 2_000 };
    const outcome = await harness.run(request);
    expect(outcome).toMatchObject({ status: 500, respond: 'deferred', webhookId: WEBHOOK_ID });
    const item = itemOf(outcome);
    expect(item.data).toEqual({ question: 'ping' });
    expect(item.konsulin).toMatchObject({
      kind: 'invocation',
      mode: 'sync',
      receivedAt: new Date(T0 - 2_000).toISOString(),
    });
    expect(openReplyHandle(item.konsulin.reply, harness.encPrivateKey, SELF)).toEqual({
      v: 1,
      to: CALLER,
      service: SERVICE,
      webhookId: WEBHOOK_ID,
      mode: 'sync',
      respond: 'node',
      deadline: T0 - 2_000 + 13_000,
    });
  });

  it('always defers a sync reply, whatever the respond setting', async () => {
    const outcome = await harness.run(harness.invocation({ mode: 'sync' }), {
      respond: 'immediately',
    });
    expect(outcome.respond).toBe('deferred');
    const reply = itemOf(outcome).konsulin.reply;
    expect(openReplyHandle(reply, harness.encPrivateKey, SELF).respond).toBe('node');
  });
});

describe('handleInbound: mode comes from the verified claim', () => {
  it('treats a JSON string body as a sync invocation', async () => {
    const outcome = await harness.run(harness.invocation({ mode: 'sync' }));
    expect(itemOf(outcome).konsulin.mode).toBe('sync');
    expect(outcome.respond).toBe('deferred');
  });

  it('treats an envelope object as an async invocation, answered by the workflow', async () => {
    const outcome = await harness.run(
      harness.invocation({ ticket: false, token: { claims: { mode: 'async' } } }),
      { respond: 'node' },
    );
    const { konsulin } = itemOf(outcome);
    expect(konsulin.mode).toBe('async');
    expect(outcome.respond).toBe('deferred');
    expect(openReplyHandle(konsulin.reply, harness.encPrivateKey, SELF).respond).toBe('node');
  });
});

describe('handleInbound: body shape (400)', () => {
  it('refuses an envelope object body with a sync claim', async () => {
    const request = harness.invocation({
      ticket: false,
      token: { claims: { mode: 'sync' } },
    });
    expectShapeRefused(await harness.run(request));
  });

  it('refuses a JSON string body with an async claim', async () => {
    const request = harness.invocation({ mode: 'sync', token: { claims: { mode: 'async' } } });
    expectShapeRefused(await harness.run(request));
  });

  it.each([
    ['an array', []],
    ['a number', 42],
    ['null', null],
    ['an object without envelope', { result_ticket: 'x' }],
    ['a non-string envelope', { envelope: 1 }],
    ['a non-string ticket', { envelope: 'x', result_ticket: 7 }],
    ['a null ticket', { envelope: 'x', result_ticket: null }],
    ['text that is not JSON', Buffer.from('envelope', 'utf8')],
    ['an empty body', Buffer.alloc(0)],
    ['a byte order mark', Buffer.from('\u{feff}"x"', 'utf8')],
    ['invalid UTF-8', Buffer.from([0x22, 0xff, 0x22])],
  ])('refuses %s for either claimed mode', async (_label, body) => {
    for (const mode of ['async', 'sync'] as const) {
      const request = harness.invocation({ body, token: { claims: { mode } } });
      expectShapeRefused(await harness.run(request));
    }
  });

  it('ignores unknown members of an async body (gateway data is forward compatible)', async () => {
    const envelope = harness.envelope();
    const outcome = await harness.run(harness.invocation({ body: { envelope, extra: [1] } }));
    expect(outcome.reason).toBe('accepted');
  });
});
