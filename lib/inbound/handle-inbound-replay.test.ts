import { beforeEach, describe, expect, it } from 'vitest';

import { InboundHarness, STARTED, T0, WEBHOOK_ID, freshNonce } from '../../test/helpers/inbound';
import { ReplayState } from '../replay/replay-state';
import type { AcceptInput, AcceptResult } from '../replay/replay-state';
import type { InboundOutcome, InboundReplay } from './types';

let harness: InboundHarness;

beforeEach(() => {
  harness = new InboundHarness();
});

function expectRefused(outcome: InboundOutcome, status: number, reason: string): void {
  expect({ status: outcome.status, reason: outcome.reason }).toEqual({ status, reason });
  expect(outcome.emit).toBeUndefined();
  expect(outcome.webhookId).toBe(WEBHOOK_ID);
}

function expectDuplicate(outcome: InboundOutcome): void {
  expect(outcome).toMatchObject({
    status: 200,
    body: '{"status":"duplicate"}',
    reason: 'replay.duplicate',
    respond: 'now',
    webhookId: WEBHOOK_ID,
  });
  expect(outcome.emit).toBeUndefined();
}

describe('handleInbound: replayed Webhook-Id', () => {
  it('answers 503 while the same webhook id is still in flight', async () => {
    const request = harness.invocation();
    const first = await harness.run(request);
    const second = await harness.run(request);
    expectRefused(second, 503, 'replay.in_flight');
    expect(second.body).toBe('{"status":"unavailable"}');
    second.settle(200);
    expect(harness.replay.lookup(WEBHOOK_ID, T0)).toEqual({ state: 'in-flight' });
    first.settle(200);
  });

  it('answers 200 duplicate for a completed async delivery, before any body check', async () => {
    (await harness.run(harness.invocation())).settle(200);
    expectDuplicate(await harness.run(harness.invocation()));
    expectDuplicate(await harness.run(harness.invocation({ envelope: 'x.y.z' })));
    expectDuplicate(await harness.run(harness.invocation({ body: [] })));
  });

  it('answers 409 for a completed sync call', async () => {
    const config = { accept: 'sync' };
    (await harness.run(harness.invocation({ mode: 'sync' }), config)).settle(200);
    const outcome = await harness.run(harness.invocation({ mode: 'sync' }), config);
    expectRefused(outcome, 409, 'replay.duplicate');
    expect(outcome.body).toBe('{"status":"rejected"}');
  });

  it('takes the duplicate answer from the body shape on a both trigger', async () => {
    const config = { accept: 'both' };
    (await harness.run(harness.invocation(), config)).settle(200);
    expectDuplicate(await harness.run(harness.invocation(), config));
    const sync = await harness.run(harness.invocation({ mode: 'sync' }), config);
    expectRefused(sync, 409, 'replay.duplicate');
    expectRefused(await harness.run(harness.invocation({ body: 7 }), config), 400, 'body.shape');
  });

  it.each([503, 500, 429, 'aborted'] as const)(
    'processes the gateway retry after our own %s (the id and nonce are released)',
    async (status) => {
      const request = harness.invocation();
      (await harness.run(request)).settle(status);
      const retry = await harness.run(request);
      expect(retry.reason).toBe('accepted');
      expect(retry.emit?.json).toMatchObject({ data: { question: 'ping' } });
    },
  );

  it('keeps a delivery answered with a final 4xx done', async () => {
    const request = harness.invocation();
    (await harness.run(request)).settle(402);
    expectDuplicate(await harness.run(request));
  });

  it('accepts only one of two concurrent identical deliveries', async () => {
    const request = harness.invocation();
    const outcomes = await Promise.all([harness.run(request), harness.run(request)]);
    expect(outcomes.map((outcome) => outcome.reason).sort()).toEqual([
      'accepted',
      'replay.in_flight',
    ]);
  });
});

describe('handleInbound: replayed nonce and full store', () => {
  it('refuses a nonce replayed under a new webhook id with 400', async () => {
    const envelope = harness.envelope();
    expect((await harness.run(harness.invocation({ envelope }))).reason).toBe('accepted');
    const replayed = harness.invocation({ envelope, webhookId: 'wh-test-other' });
    const outcome = await harness.run(replayed);
    expect(outcome).toMatchObject({ status: 400, reason: 'envelope.nonce_replay' });
    expect(outcome.webhookId).toBe('wh-test-other');
  });

  it('checks the nonce before decoding data', async () => {
    const nonce = freshNonce();
    await harness.run(harness.invocation({ wrapper: { nonce } }));
    const data = Buffer.from('not json').toString('base64');
    const request = harness.invocation({ webhookId: 'wh-2', wrapper: { nonce, data } });
    expect((await harness.run(request)).reason).toBe('envelope.nonce_replay');
  });

  it('answers 503 when the replay store is full, and never evicts', async () => {
    harness.replay = new ReplayState({ createdAt: STARTED, capacity: 1 });
    expect((await harness.run(harness.invocation({ webhookId: 'wh-1' }))).reason).toBe('accepted');
    const full = await harness.run(harness.invocation());
    expectRefused(full, 503, 'replay.full');
    expect(harness.replay.lookup('wh-1', T0)).toEqual({ state: 'in-flight' });
  });

  it.each([
    [{ kind: 'duplicate', of: 'webhook-id' }, 503, 'replay.in_flight'],
    [{ kind: 'duplicate', of: 'nonce' }, 400, 'envelope.nonce_replay'],
  ] as const)('maps an accept answer %j to %i', async (answer, status, reason) => {
    const replay = harness.replay;
    const stub: InboundReplay = {
      createdAt: replay.createdAt,
      lookup: (id, now) => replay.lookup(id, now),
      seen: (key, now) => replay.seen(key, now),
      accept: (): AcceptResult => answer,
      settle: (reservation, outcome, now) => {
        replay.settle(reservation, outcome, now);
      },
    };
    expectRefused(await harness.run(harness.invocation(), {}, { replay: stub }), status, reason);
  });
});

describe('handleInbound: one synchronous block from lookup to reservation', () => {
  it('lets no other task run between the duplicate lookup and the reservation', async () => {
    const replay = harness.replay;
    const calls: string[] = [];
    let open = false;
    let interleaved = false;
    const stub: InboundReplay = {
      createdAt: replay.createdAt,
      lookup: (id, now) => {
        calls.push('lookup');
        open = true;
        queueMicrotask(() => {
          interleaved ||= open;
        });
        return replay.lookup(id, now);
      },
      seen: (key, now) => {
        calls.push('seen');
        return replay.seen(key, now);
      },
      accept: (input: AcceptInput, now) => {
        calls.push('accept');
        open = false;
        return replay.accept(input, now);
      },
      settle: (reservation, outcome, now) => {
        replay.settle(reservation, outcome, now);
      },
    };
    const outcome = await harness.run(harness.invocation(), {}, { replay: stub });
    expect(outcome.reason).toBe('accepted');
    expect(calls).toEqual(['lookup', 'seen', 'accept']);
    expect(interleaved).toBe(false);
  });
});
