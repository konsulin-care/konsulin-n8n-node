import { beforeEach, describe, expect, it } from 'vitest';

import { InboundHarness, STARTED, T0 } from '../../test/helpers/inbound';
import { ReplayState } from '../replay/replay-state';
import type { AcceptInput } from '../replay/replay-state';
import { webhookIdRetention } from '../replay/retention';
import { EVENT_PURPOSES } from '../tokens/kinds';
import type { InboundOutcome, InboundReplay } from './types';

const EVENT_ID = 'wh-test-event';
/** An event trigger: no service and no sender policy are needed. */
const EVENTS = {
  accept: 'event',
  service: undefined,
  senderPolicy: undefined,
  eventPurposes: ['service-result', 'service-receipt'],
};

let harness: InboundHarness;

beforeEach(() => {
  harness = new InboundHarness();
});

function expectRefused(outcome: InboundOutcome, status: number, reason: string): void {
  expect({ status: outcome.status, reason: outcome.reason }).toEqual({ status, reason });
  expect(outcome.emit).toBeUndefined();
  expect(outcome.webhookId).toBe(EVENT_ID);
}

describe('handleInbound: accepted gateway event', () => {
  it('answers 202 received and emits the verified body with its purpose and id', async () => {
    const body = { webhook_id: 'wh-test-delivery', status: 200, quota_remaining: null };
    const outcome = await harness.run(harness.event({ body, purpose: 'service-receipt' }), EVENTS);
    expect(outcome).toMatchObject({
      status: 202,
      body: '{"status":"received"}',
      contentType: 'application/json',
      reason: 'received',
      respond: 'now',
      webhookId: EVENT_ID,
    });
    expect(outcome.emit).toEqual({
      json: {
        event: body,
        konsulin: { kind: 'event', purpose: 'service-receipt', eventId: EVENT_ID },
      },
    });
  });

  it.each(EVENT_PURPOSES)('accepts the %s purpose when configured', async (purpose) => {
    const config = { ...EVENTS, eventPurposes: [...EVENT_PURPOSES] };
    expect((await harness.run(harness.event({ purpose }), config)).reason).toBe('received');
  });

  it('reserves the event id without a nonce, kept 24 h past arrival', async () => {
    const inputs: AcceptInput[] = [];
    const replay = harness.replay;
    const stub: InboundReplay = {
      createdAt: replay.createdAt,
      lookup: (id, now) => replay.lookup(id, now),
      seen: () => {
        throw new Error('events carry no nonce');
      },
      accept: (input, now) => {
        inputs.push(input);
        return replay.accept(input, now);
      },
      settle: (reservation, outcome, now) => {
        replay.settle(reservation, outcome, now);
      },
    };
    const outcome = await harness.run(harness.event(), EVENTS, { replay: stub });
    expect(outcome.reason).toBe('received');
    expect(inputs).toEqual([
      { webhookId: EVENT_ID, idUntil: webhookIdRetention(1_767_225_900, T0) },
    ]);
  });
});

describe('handleInbound: refused gateway event', () => {
  it('refuses a purpose the trigger does not accept with 403', async () => {
    const request = harness.event({ purpose: 'payment-required' });
    expectRefused(await harness.run(request, EVENTS), 403, 'authz.purpose');
  });

  it('refuses a purpose that is no event purpose with 401', async () => {
    const outcome = await harness.run(harness.event({ purpose: 'webhook-delivery' }), EVENTS);
    expect({ status: outcome.status, reason: outcome.reason }).toEqual({
      status: 401,
      reason: 'token.purpose',
    });
    expect(outcome.webhookId).toBeUndefined();
  });

  it.each([
    ['an array', []],
    ['a string', 'event'],
    ['invalid JSON', Buffer.from('{"a":', 'utf8')],
  ])('refuses a body that is %s with 400', async (_label, body) => {
    expectRefused(await harness.run(harness.event({ body }), EVENTS), 400, 'body.shape');
  });
});

describe('handleInbound: repeated gateway event', () => {
  it('answers 503 in flight, then 202 duplicate once completed', async () => {
    const first = await harness.run(harness.event(), EVENTS);
    expectRefused(await harness.run(harness.event(), EVENTS), 503, 'replay.in_flight');
    first.settle(202);
    const repeat = await harness.run(harness.event({ body: [] }), EVENTS);
    expect(repeat).toMatchObject({
      status: 202,
      body: '{"status":"duplicate"}',
      reason: 'replay.duplicate',
      webhookId: EVENT_ID,
    });
    expect(repeat.emit).toBeUndefined();
  });

  it('processes the gateway retry after our own 500', async () => {
    (await harness.run(harness.event(), EVENTS)).settle(500);
    expect((await harness.run(harness.event(), EVENTS)).reason).toBe('received');
  });

  it('answers 503 when the replay store is full', async () => {
    harness.replay = new ReplayState({ createdAt: STARTED, capacity: 1 });
    await harness.run(harness.event({ webhookId: 'wh-event-1' }), EVENTS);
    expectRefused(await harness.run(harness.event(), EVENTS), 503, 'replay.full');
  });
});
