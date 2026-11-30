import { beforeEach, describe, expect, it } from 'vitest';

import { CALLER, NOW, OTHER, SELF, SERVICE } from '../../test/helpers/gateway-tokens';
import { InboundHarness, WEBHOOK_ID } from '../../test/helpers/inbound';
import { RESULT_TICKET_LIFETIME_SECONDS } from '../../test/mock-gateway/minters';
import { openReplyHandle } from '../envelope/reply-handle';
import { JWKS_REFETCH_INTERVAL_MS } from '../gateway/jwks-cache';
import { MAX_COMPACT_JWS_LENGTH } from '../jws/compact';
import type { InboundOutcome, InvocationItem } from './types';

let harness: InboundHarness;

beforeEach(() => {
  harness = new InboundHarness();
});

function replyOf(outcome: InboundOutcome): unknown {
  expect(outcome.reason).toBe('accepted');
  const item = outcome.emit?.json as InvocationItem;
  return openReplyHandle(item.konsulin.reply, harness.encPrivateKey, SELF);
}

function expectRefused(outcome: InboundOutcome, status: number, reason: string): void {
  expect({ status: outcome.status, reason: outcome.reason }).toEqual({ status, reason });
  expect(outcome.emit).toBeUndefined();
  expect(outcome.webhookId).toBe(WEBHOOK_ID);
}

/** A ticket signed by a key the gateway JWKS does not publish. */
function unpublishedKid(): string {
  const kid = harness.mock.keys.add({ activate: false });
  harness.mock.keys.remove(kid);
  return kid;
}

describe('handleInbound: result ticket accepted', () => {
  it('seals the verified ticket and its expiry into the reply handle', async () => {
    const ticket = harness.ticket();
    expect(replyOf(await harness.run(harness.invocation({ ticket })))).toEqual({
      v: 1,
      to: CALLER,
      service: SERVICE,
      webhookId: WEBHOOK_ID,
      mode: 'async',
      respond: 'now',
      resultTicket: ticket,
      resultTicketExp: NOW + RESULT_TICKET_LIFETIME_SECONDS,
    });
  });

  it('keeps the ticket out of the item in plain form', async () => {
    const ticket = harness.ticket();
    const outcome = await harness.run(harness.invocation({ ticket }));
    expect(JSON.stringify(outcome.emit)).not.toContain(ticket);
  });

  it('reads an empty result_ticket as no ticket (Go marshals an absent one as "")', async () => {
    const outcome = await harness.run(harness.invocation({ ticket: '' }));
    expect(replyOf(outcome)).not.toHaveProperty('resultTicket');
  });

  it('carries the ticket of an async body on a both trigger', async () => {
    const ticket = harness.ticket();
    const outcome = await harness.run(harness.invocation({ ticket }), { accept: 'both' });
    expect(replyOf(outcome)).toMatchObject({ resultTicket: ticket });
  });
});

describe('handleInbound: result ticket refused', () => {
  it.each([
    ['another webhook', { webhookId: 'wh-test-other' }, 'ticket.webhook_id'],
    ['another sender', { sub: OTHER }, 'ticket.sub'],
    ['another audience', { aud: OTHER }, 'ticket.aud'],
    ['an expiry past the skew', { iat: NOW - 900, exp: NOW - 61 }, 'ticket.expired'],
    ['another purpose', { purpose: 'webhook-delivery' }, 'ticket.purpose'],
    ['a delivery typ', { typ: 'ks-delivery+jwt' }, 'ticket.typ'],
    ['no jti', { claims: { jti: undefined } }, 'ticket.claims'],
  ])('refuses a ticket for %s with 401', async (_label, ticket, reason) => {
    expectRefused(await harness.run(harness.invocation({ ticket })), 401, reason);
  });

  it('refuses a ticket that is not a compact JWS with 401', async () => {
    const outcome = await harness.run(harness.invocation({ ticket: 'not-a-ticket' }));
    expectRefused(outcome, 401, 'ticket.malformed');
    expect(outcome.body).toBe('{"status":"rejected"}');
  });

  it('answers 503 when the ticket kid needs a refetch that is throttled', async () => {
    const request = harness.invocation({ ticket: { kid: unpublishedKid() } });
    const outcome = await harness.run(request);
    expectRefused(outcome, 503, 'ticket.keys_unavailable');
    expect(outcome.body).toBe('{"status":"unavailable"}');
  });

  it('refuses an unknown ticket kid with 401 once a fresh fetch lacks it', async () => {
    await harness.run(harness.invocation({ webhookId: 'wh-warm-up' }));
    harness.clock.now += JWKS_REFETCH_INTERVAL_MS;
    const request = harness.invocation({ ticket: { kid: unpublishedKid() } });
    expectRefused(await harness.run(request), 401, 'ticket.kid_unknown');
  });

  it('checks the ticket before opening the envelope', async () => {
    const request = harness.invocation({ envelope: 'x.y.z', ticket: 'not-a-ticket' });
    expectRefused(await harness.run(request), 401, 'ticket.malformed');
  });

  it('refuses with 413 a verified ticket too long to fit the reply handle', async () => {
    const pad = 'p'.repeat(5_500);
    const ticket = harness.ticket({ claims: { pad } });
    expect(ticket.length).toBeLessThanOrEqual(MAX_COMPACT_JWS_LENGTH);
    expectRefused(await harness.run(harness.invocation({ ticket })), 413, 'reply.too_large');
  });
});
