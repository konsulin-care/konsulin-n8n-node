import { beforeEach, describe, expect, it } from 'vitest';

import { CALLER, OTHER, SERVICE } from '../../test/helpers/gateway-tokens';
import { InboundHarness, T0, WEBHOOK_ID } from '../../test/helpers/inbound';
import type { InboundOutcome } from './types';

let harness: InboundHarness;

beforeEach(() => {
  harness = new InboundHarness();
});

function expectRefused(outcome: InboundOutcome, status: number, reason: string): void {
  expect({ status: outcome.status, reason: outcome.reason }).toEqual({ status, reason });
  expect(outcome.emit).toBeUndefined();
  expect(outcome.webhookId).toBe(WEBHOOK_ID);
}

/** An invocation from `sender` (token sub and wrapper from) with a fresh webhook id. */
function from(sender: string, webhookId = WEBHOOK_ID): ReturnType<InboundHarness['invocation']> {
  return harness.invocation({
    webhookId,
    ticket: false,
    token: { sub: sender },
    wrapper: { from: sender },
  });
}

describe('handleInbound: service (403)', () => {
  it('refuses a delivery without a service claim (decision C3)', async () => {
    const outcome = await harness.run(
      harness.invocation({ token: { claims: { service: undefined } } }),
    );
    expectRefused(outcome, 403, 'authz.service');
    expect(outcome.body).toBe('{"status":"rejected"}');
  });

  it.each(['svc-test-other', `${SERVICE} `, SERVICE.toUpperCase()])(
    'refuses service %j',
    async (service) => {
      const outcome = await harness.run(harness.invocation({ token: { service } }));
      expectRefused(outcome, 403, 'authz.service');
    },
  );

  it('checks the service before the body', async () => {
    const outcome = await harness.run(harness.invocation({ body: [], token: { service: 'x' } }));
    expectRefused(outcome, 403, 'authz.service');
  });
});

describe('handleInbound: sender policy (403)', () => {
  it('refuses a sender outside the allowlist', async () => {
    expectRefused(await harness.run(from(OTHER)), 403, 'authz.sender');
  });

  it('accepts any listed sender', async () => {
    const senderPolicy = { mode: 'allowlist', senders: [OTHER, CALLER] };
    expect((await harness.run(from(CALLER), { senderPolicy })).reason).toBe('accepted');
  });

  it('accepts any sender under the explicit any-sender policy', async () => {
    const outcome = await harness.run(from(OTHER), { senderPolicy: { mode: 'any' } });
    expect(outcome.reason).toBe('accepted');
  });

  it('checks the service before the sender', async () => {
    const request = harness.invocation({ token: { sub: OTHER, service: 'x' } });
    expectRefused(await harness.run(request), 403, 'authz.service');
  });
});

describe('handleInbound: per-sender rate limit (429)', () => {
  it('refuses the request over the per-minute limit until the next minute', async () => {
    const config = { maxPerSenderPerMinute: 2 };
    expect((await harness.run(from(CALLER, 'wh-1'), config)).reason).toBe('accepted');
    expect((await harness.run(from(CALLER, 'wh-2'), config)).reason).toBe('accepted');
    const limited = await harness.run(from(CALLER, 'wh-3'), config);
    expect(limited).toMatchObject({ status: 429, reason: 'authz.rate_limited' });
    expect(limited.body).toBe('{"status":"unavailable"}');
    harness.clock.now = T0 + 60_000;
    expect((await harness.run(from(CALLER, 'wh-3'), config)).reason).toBe('accepted');
  });

  it('counts each sender separately', async () => {
    const config = { maxPerSenderPerMinute: 1, senderPolicy: { mode: 'any' } };
    expect((await harness.run(from(CALLER, 'wh-1'), config)).reason).toBe('accepted');
    expect((await harness.run(from(OTHER, 'wh-2'), config)).reason).toBe('accepted');
    expect((await harness.run(from(OTHER, 'wh-3'), config)).reason).toBe('authz.rate_limited');
  });

  it('asks the limiter per service and sender on the dependency clock', async () => {
    const calls: unknown[][] = [];
    const rateLimiter = {
      allow: (...args: unknown[]): boolean => {
        calls.push(args);
        return false;
      },
    };
    const outcome = await harness.run(
      from(CALLER),
      { maxPerSenderPerMinute: 7 },
      { rateLimiter, now: () => T0 + 5 },
    );
    expectRefused(outcome, 429, 'authz.rate_limited');
    expect(calls).toEqual([[JSON.stringify([SERVICE, CALLER]), 7, T0 + 5]]);
  });

  it('never counts a refused sender', async () => {
    const calls: unknown[] = [];
    const rateLimiter = { allow: (): boolean => calls.push(1) > 0 };
    expectRefused(await harness.run(from(OTHER), {}, { rateLimiter }), 403, 'authz.sender');
    expect(calls).toEqual([]);
  });

  it.each([0, undefined])('does not limit when the limit is %s', async (maxPerSenderPerMinute) => {
    for (const webhookId of ['wh-1', 'wh-2', 'wh-3']) {
      const outcome = await harness.run(from(CALLER, webhookId), { maxPerSenderPerMinute });
      expect(outcome.reason).toBe('accepted');
    }
  });
});
