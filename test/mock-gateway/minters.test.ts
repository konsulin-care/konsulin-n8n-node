import { describe, expect, it } from 'vitest';

import { parseCompactJws } from '../../lib/jws/compact';
import { TokenError } from '../../lib/tokens/errors';
import { verifyGatewayToken } from '../../lib/tokens/verify';
import type { GatewayKeyResolver } from '../../lib/tokens/verify';
import { rejectionOf } from '../helpers/errors';
import { CALLER, NOW, SELF, SERVICE } from '../helpers/gateway-tokens';
import { GatewayKeyRing } from './gateway-keys';
import { createMinters } from './minters';

const BODY = Buffer.from('{"envelope":"x","result_ticket":"y"}');

function setup(): { ring: GatewayKeyRing; minters: ReturnType<typeof createMinters> } {
  const ring = new GatewayKeyRing();
  return { ring, minters: createMinters(ring, () => NOW) };
}

/** Resolves published kids of the ring, anything else to unknown. */
function resolverOf(ring: GatewayKeyRing): GatewayKeyResolver {
  return (kid) => {
    const key = ring.publicKeyFor(kid);
    return Promise.resolve(key === undefined ? { kind: 'unknown' } : { kind: 'key', key });
  };
}

const partsOf = (token: string): { header: object; payload: object } => {
  const { header, payload } = parseCompactJws(token);
  return { header, payload };
};

describe('mintDelivery', () => {
  it('mints a ks-delivery+jwt that lib/tokens verifies, claims in a fixed order', async () => {
    const { ring, minters } = setup();
    const token = minters.mintDelivery({
      aud: SELF,
      sub: CALLER,
      webhookId: 'wh-1',
      service: SERVICE,
      listingId: 'lst-1',
      userRef: 'usr-1',
      paymentId: 'pay-1',
      body: BODY,
    });
    const { header, payload } = partsOf(token);
    expect(header).toEqual({ alg: 'EdDSA', kid: ring.activeKid, typ: 'ks-delivery+jwt' });
    expect(Object.keys(payload)).toEqual([
      'iss',
      'aud',
      'sub',
      'purpose',
      'webhook_id',
      'mode',
      'service',
      'listing_id',
      'user_ref',
      'payment_id',
      'body_sha256',
      'iat',
      'exp',
    ]);
    const claims = await verifyGatewayToken({
      token,
      typ: 'ks-delivery+jwt',
      self: SELF,
      body: BODY,
      resolveKey: resolverOf(ring),
      now: NOW,
    });
    expect(claims).toMatchObject({
      sub: CALLER,
      webhookId: 'wh-1',
      purpose: 'webhook-delivery',
      service: SERVICE,
      listingId: 'lst-1',
      userRef: 'usr-1',
      paymentId: 'pay-1',
      iat: NOW,
      exp: NOW + 300,
    });
  });

  it('leaves optional claims out when not given', () => {
    const { minters } = setup();
    const token = minters.mintDelivery({ aud: SELF, sub: CALLER, webhookId: 'wh-1', body: BODY });
    expect(Object.keys(partsOf(token).payload)).toEqual([
      'iss',
      'aud',
      'sub',
      'purpose',
      'webhook_id',
      'mode',
      'body_sha256',
      'iat',
      'exp',
    ]);
  });

  it.each([
    ['typ', { typ: 'ks-event+jwt' }, 'token.typ'],
    ['aud', { aud: 'pty-test-other' }, 'token.aud'],
    ['expired', { iat: NOW - 1000, exp: NOW - 100 }, 'token.expired'],
    ['iat in the future', { iat: NOW + 120, exp: NOW + 400 }, 'token.iat_future'],
    ['purpose', { purpose: 'webhook-result' }, 'token.purpose'],
    ['body hash', { body: Buffer.from('other') }, 'token.body_hash'],
  ])('can produce a wrong %s for negative tests', async (_label, overrides, code) => {
    const { ring, minters } = setup();
    const token = minters.mintDelivery({
      aud: SELF,
      sub: CALLER,
      webhookId: 'wh-1',
      body: BODY,
      ...overrides,
    });
    const error = await rejectionOf(
      verifyGatewayToken({
        token,
        typ: 'ks-delivery+jwt',
        self: SELF,
        body: BODY,
        resolveKey: resolverOf(ring),
        now: NOW,
      }),
      TokenError,
    );
    expect(error.code).toBe(code);
  });

  it('applies raw header and claim overrides last; undefined removes a member', () => {
    const { minters } = setup();
    const token = minters.mintDelivery({
      aud: SELF,
      sub: CALLER,
      webhookId: 'wh-1',
      body: BODY,
      header: { alg: 'HS256', kid: undefined },
      claims: { iat: '1', exp: undefined, extra: true },
    });
    const { header, payload } = partsOf(token);
    expect(header).toEqual({ alg: 'HS256', typ: 'ks-delivery+jwt' });
    expect(payload).toMatchObject({ iat: '1', extra: true });
    expect(payload).not.toHaveProperty('exp');
  });

  it('derives mode sync for a JSON-string body and async for any other body', () => {
    const { minters } = setup();
    const base = { aud: SELF, sub: CALLER, webhookId: 'wh-1' };
    const sync = minters.mintDelivery({ ...base, body: Buffer.from('"hello"') });
    const asyncObject = minters.mintDelivery({ ...base, body: Buffer.from('{"a":1}') });
    const asyncNumber = minters.mintDelivery({ ...base, body: Buffer.from('42') });
    const asyncGarbage = minters.mintDelivery({ ...base, body: Buffer.from('not json') });
    expect(partsOf(sync).payload).toMatchObject({ mode: 'sync' });
    expect(partsOf(asyncObject).payload).toMatchObject({ mode: 'async' });
    expect(partsOf(asyncNumber).payload).toMatchObject({ mode: 'async' });
    expect(partsOf(asyncGarbage).payload).toMatchObject({ mode: 'async' });
  });

  it('lets an explicit mode override the derived mode and a claims override remove it', () => {
    const { minters } = setup();
    const base = { aud: SELF, sub: CALLER, webhookId: 'wh-1' };
    const overridden = minters.mintDelivery({
      ...base,
      body: Buffer.from('"hello"'),
      mode: 'async',
    });
    expect(partsOf(overridden).payload).toMatchObject({ mode: 'async' });
    const removed = minters.mintDelivery({
      ...base,
      body: Buffer.from('{"a":1}'),
      claims: { mode: undefined },
    });
    expect(partsOf(removed).payload).not.toHaveProperty('mode');
  });

  it('signs with a chosen kid, also a key no longer published', async () => {
    const { ring, minters } = setup();
    const old = ring.activeKid;
    ring.add();
    ring.remove(old);
    const token = minters.mintDelivery({
      aud: SELF,
      sub: CALLER,
      webhookId: 'wh-1',
      body: BODY,
      kid: old,
    });
    expect(partsOf(token).header).toMatchObject({ kid: old });
    const error = await rejectionOf(
      verifyGatewayToken({
        token,
        typ: 'ks-delivery+jwt',
        self: SELF,
        body: BODY,
        resolveKey: resolverOf(ring),
        now: NOW,
      }),
      TokenError,
    );
    expect(error.code).toBe('token.kid_unknown');
  });
});

describe('mintEvent', () => {
  it('mints a ks-event+jwt from the gateway that lib/tokens verifies', async () => {
    const { ring, minters } = setup();
    const token = minters.mintEvent({
      aud: SELF,
      purpose: 'settlement-notification',
      webhookId: 'wh-ev',
      body: BODY,
    });
    expect(partsOf(token).header).toEqual({
      alg: 'EdDSA',
      kid: ring.activeKid,
      typ: 'ks-event+jwt',
    });
    const claims = await verifyGatewayToken({
      token,
      typ: 'ks-event+jwt',
      self: SELF,
      body: BODY,
      resolveKey: resolverOf(ring),
      now: NOW,
    });
    expect(claims).toMatchObject({
      sub: 'gateway',
      purpose: 'settlement-notification',
      webhookId: 'wh-ev',
    });
  });
});

describe('mintResultTicket', () => {
  it('mints a ks-result+jwt with a fresh jti and a 24 h lifetime', async () => {
    const { ring, minters } = setup();
    const first = minters.mintResultTicket({ aud: SELF, sub: CALLER, webhookId: 'wh-1' });
    const second = minters.mintResultTicket({ aud: SELF, sub: CALLER, webhookId: 'wh-1' });
    const claims = await verifyGatewayToken({
      token: first,
      typ: 'ks-result+jwt',
      self: SELF,
      resolveKey: resolverOf(ring),
      now: NOW,
    });
    expect(claims).toMatchObject({
      sub: CALLER,
      purpose: 'webhook-result',
      webhookId: 'wh-1',
      iat: NOW,
      exp: NOW + 86_400,
    });
    expect(claims.jti).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(partsOf(second).payload).not.toMatchObject({ jti: claims.jti });
  });

  it('takes a fixed jti and expiry', () => {
    const { minters } = setup();
    const token = minters.mintResultTicket({
      aud: SELF,
      sub: CALLER,
      webhookId: 'wh-1',
      jti: 'jti-fixed',
      exp: NOW + 5,
    });
    expect(partsOf(token).payload).toMatchObject({ jti: 'jti-fixed', exp: NOW + 5 });
  });

  it('reads the clock at mint time', () => {
    const ring = new GatewayKeyRing();
    let now = NOW;
    const minters = createMinters(ring, () => now);
    now += 10;
    const token = minters.mintResultTicket({ aud: SELF, sub: CALLER, webhookId: 'wh-1' });
    expect(partsOf(token).payload).toMatchObject({ iat: NOW + 10 });
  });
});
