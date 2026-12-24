import { beforeEach, describe, expect, it } from 'vitest';

import { NOW, OTHER } from '../../test/helpers/gateway-tokens';
import { InboundHarness, WEBHOOK_ID, freshNonce, inboundConfig } from '../../test/helpers/inbound';
import type { InvocationOptions } from '../../test/helpers/inbound';
import { MAX_DATA_CHARS } from '../envelope/wrapper';
import { ReplayError } from '../replay/errors';
import { handleInbound } from './handle-inbound';
import { BODIES, logFields } from './outcome';
import type { InboundDeps, InboundOutcome, InboundReplay, InboundRequest } from './types';

let harness: InboundHarness;

beforeEach(() => {
  harness = new InboundHarness();
});

/** Parts of a request that must never reach an outcome body, reason or log line. */
function secretsOf(request: InboundRequest, extra: readonly string[]): string[] {
  const token = String(request.headers['authorization']).slice('Bearer '.length);
  return [token, ...token.split('.').slice(1), String(request.rawBody), ...extra];
}

/** Every negative case: its request options, config, and the secrets in it. */
function negativeCases(): [string, InvocationOptions, Record<string, unknown>][] {
  return [
    ['wrong service', { token: { service: 'svc-test-other' } }, {}],
    ['sender not allowed', { token: { sub: OTHER } }, {}],
    ['rate limited', {}, { maxPerSenderPerMinute: 1 }],
    ['wrong shape', { mode: 'sync', token: { claims: { mode: 'async' } } }, {}],
    ['ticket of another webhook', { ticket: { webhookId: 'wh-test-other' } }, {}],
    ['unknown version', { wrapper: { v: 2 } }, {}],
    ['wrong sender in wrapper', { wrapper: { from: OTHER } }, {}],
    ['stale wrapper', { wrapper: { iat: NOW - 301 } }, {}],
    ['oversized data', { wrapper: { data: 'A'.repeat(MAX_DATA_CHARS + 4) } }, {}],
    ['undecodable data', { wrapper: { data: Buffer.from('{').toString('base64') } }, {}],
    ['expired token', { token: { iat: NOW - 400, exp: NOW - 61 } }, {}],
    ['tampered header', { headers: { 'webhook-id': 'wh-test-other' } }, {}],
    ['content encoding', { headers: { 'content-encoding': 'gzip' } }, {}],
  ];
}

const CONSTANT_BODIES: readonly string[] = Object.values(BODIES);

function expectClean(outcome: InboundOutcome, secrets: readonly string[]): void {
  const visible = JSON.stringify({ ...outcome, emit: undefined, log: logFields(outcome) });
  for (const secret of secrets) expect(visible).not.toContain(secret);
  expect(CONSTANT_BODIES).toContain(outcome.body);
  expect(outcome.reason).toMatch(/^[a-z_]+(\.[a-z_]+)*$/);
}

describe('handleInbound: nothing from the request reaches an outcome or a log line', () => {
  it('keeps token, envelope, ticket, nonce and data out of every refusal', async () => {
    const reasons: string[] = [];
    // The rate-limited case needs one accepted request first.
    await harness.run(harness.invocation({ webhookId: 'wh-warm-up' }), {
      maxPerSenderPerMinute: 1,
    });
    for (const [label, options, config] of negativeCases()) {
      const nonce = freshNonce();
      const envelope = harness.envelope({ nonce, ...options.wrapper });
      const ticket = harness.ticket(typeof options.ticket === 'object' ? options.ticket : {});
      const request = harness.invocation({ ...options, envelope, ticket });
      const outcome = await harness.run(request, config);
      expect(outcome.emit, label).toBeUndefined();
      expectClean(outcome, secretsOf(request, [envelope, ticket, nonce, 'ping']));
      reasons.push(outcome.reason);
    }
    expect(new Set(reasons).size).toBe(negativeCases().length);
  });

  it('emits no token, envelope, ticket or nonce with an accepted item', async () => {
    const nonce = freshNonce();
    const envelope = harness.envelope({ nonce });
    const ticket = harness.ticket();
    const request = harness.invocation({ envelope, ticket });
    const outcome = await harness.run(request);
    expect(outcome.reason).toBe('accepted');
    const emitted = JSON.stringify(outcome.emit);
    for (const secret of secretsOf(request, [envelope, ticket, nonce])) {
      expect(emitted).not.toContain(secret);
    }
  });
});

describe('logFields', () => {
  it('gives the reason, the status and the verified webhook id only', async () => {
    const refused = await harness.run(harness.invocation({ token: { sub: OTHER } }));
    expect(logFields(refused)).toEqual({
      reason: 'authz.sender',
      status: 403,
      webhookId: WEBHOOK_ID,
    });
    const accepted = await harness.run(harness.invocation());
    expect(logFields(accepted)).toEqual({ reason: 'accepted', status: 200, webhookId: WEBHOOK_ID });
  });

  it('leaves the webhook id out before the token has verified', async () => {
    const outcome = await harness.run(harness.invocation({ token: { aud: OTHER } }));
    expect(logFields(outcome)).toEqual({ reason: 'token.aud', status: 401 });
    expect(Object.isFrozen(logFields(outcome))).toBe(true);
  });
});

describe('handleInbound: unexpected errors (500)', () => {
  function failing(overrides: Partial<InboundDeps>): Promise<InboundOutcome> {
    return harness.run(harness.invocation(), {}, overrides);
  }

  it('answers 500 for a replay state that throws, after verification with the id', async () => {
    const replay: InboundReplay = {
      createdAt: harness.replay.createdAt,
      lookup: () => {
        throw new Error('replay bug');
      },
      seen: () => false,
      accept: () => ({ kind: 'full' }),
      settle: () => undefined,
    };
    const outcome = await failing({ replay });
    expect(outcome).toMatchObject({
      status: 500,
      reason: 'internal.unexpected',
      body: '{"status":"error"}',
      webhookId: WEBHOOK_ID,
    });
    expect(outcome.emit).toBeUndefined();
  });

  it('answers 500 for a rate limiter that throws', async () => {
    const rateLimiter = {
      allow: (): boolean => {
        throw new ReplayError('replay.rate_limit');
      },
    };
    expect((await failing({ rateLimiter })).reason).toBe('internal.unexpected');
  });

  it('answers 500 for a clock that throws, without a webhook id', async () => {
    const outcome = await failing({
      now: () => {
        throw new Error('clock bug');
      },
    });
    expect(outcome).toMatchObject({ status: 500, reason: 'internal.unexpected' });
    expect(outcome.webhookId).toBeUndefined();
  });

  it('never rejects, even for a request that is not one', async () => {
    const outcome = await handleInbound(
      null as unknown as InboundRequest,
      inboundConfig(),
      harness.deps(),
    );
    expect(outcome).toMatchObject({ status: 500, reason: 'internal.unexpected' });
  });
});
