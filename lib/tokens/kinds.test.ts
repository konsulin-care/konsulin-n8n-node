import { describe, expect, it } from 'vitest';

import { KonsulinError } from '../errors';
import { TokenError } from './errors';
import type { TokenErrorCode } from './errors';
import {
  CLOCK_SKEW_SECONDS,
  EVENT_PURPOSES,
  GATEWAY_ISSUER,
  gatewayTokenKind,
  TOKEN_KINDS,
} from './kinds';

describe('TOKEN_KINDS', () => {
  it('describes ks-delivery+jwt', () => {
    const kind = TOKEN_KINDS['ks-delivery+jwt'];
    expect(kind.typ).toBe('ks-delivery+jwt');
    expect(kind.signer).toBe('gateway');
    expect([...kind.required].sort()).toEqual(
      ['iss', 'aud', 'sub', 'purpose', 'webhook_id', 'body_sha256', 'iat', 'exp'].sort(),
    );
    expect([...kind.optional].sort()).toEqual(
      ['service', 'listing_id', 'user_ref', 'payment_id'].sort(),
    );
    expect(kind.purposes).toEqual(['webhook-delivery']);
    expect(kind.subject).toBeUndefined();
    expect(kind.bodyBound).toBe(true);
  });

  it('describes ks-event+jwt with its four purposes and the gateway as subject', () => {
    const kind = TOKEN_KINDS['ks-event+jwt'];
    expect(kind.signer).toBe('gateway');
    expect([...kind.required].sort()).toEqual(
      ['iss', 'aud', 'sub', 'purpose', 'webhook_id', 'body_sha256', 'iat', 'exp'].sort(),
    );
    expect(kind.optional).toEqual([]);
    expect(kind.purposes).toEqual(EVENT_PURPOSES);
    expect([...EVENT_PURPOSES].sort()).toEqual(
      ['settlement-notification', 'service-result', 'payment-required', 'service-receipt'].sort(),
    );
    expect(kind.subject).toBe('gateway');
    expect(kind.bodyBound).toBe(true);
  });

  it('describes ks-result+jwt', () => {
    const kind = TOKEN_KINDS['ks-result+jwt'];
    expect(kind.signer).toBe('gateway');
    expect([...kind.required].sort()).toEqual(
      ['iss', 'aud', 'sub', 'purpose', 'jti', 'webhook_id', 'iat', 'exp'].sort(),
    );
    expect(kind.optional).toEqual([]);
    expect(kind.purposes).toEqual(['webhook-result']);
    expect(kind.bodyBound).toBe(false);
  });

  it('describes ks-party+jwt as party-signed with no purpose', () => {
    const kind = TOKEN_KINDS['ks-party+jwt'];
    expect(kind.signer).toBe('party');
    expect(kind.required).toEqual(['aud', 'exp', 'iat', 'iss', 'jti']);
    expect(kind.purposes).toEqual([]);
    expect(kind.bodyBound).toBe(false);
  });

  it('is deeply frozen', () => {
    expect(Object.isFrozen(TOKEN_KINDS)).toBe(true);
    for (const kind of Object.values(TOKEN_KINDS)) {
      expect(Object.isFrozen(kind), kind.typ).toBe(true);
      expect(Object.isFrozen(kind.required), kind.typ).toBe(true);
      expect(Object.isFrozen(kind.optional), kind.typ).toBe(true);
      expect(Object.isFrozen(kind.purposes), kind.typ).toBe(true);
    }
    expect(Object.isFrozen(EVENT_PURPOSES)).toBe(true);
  });

  it('fixes the issuer and the clock skew', () => {
    expect(GATEWAY_ISSUER).toBe('gateway');
    expect(CLOCK_SKEW_SECONDS).toBe(60);
  });
});

describe('gatewayTokenKind', () => {
  it.each(['ks-delivery+jwt', 'ks-event+jwt', 'ks-result+jwt'] as const)(
    'finds the gateway-signed kind %s',
    (typ) => {
      expect(gatewayTokenKind(typ)).toBe(TOKEN_KINDS[typ]);
    },
  );

  it.each([
    'ks-party+jwt',
    'ks-approval+jwt',
    'ks-access+jwt',
    'JWT',
    '',
    'KS-DELIVERY+JWT',
    'ks-delivery+jwt ',
    'constructor',
    '__proto__',
    'toString',
  ])('has no gateway kind for %j', (typ) => {
    expect(gatewayTokenKind(typ)).toBeUndefined();
  });
});

describe('TokenError', () => {
  const codes: TokenErrorCode[] = [
    'token.malformed',
    'token.alg',
    'token.typ',
    'token.kid',
    'token.kid_unknown',
    'token.keys_unavailable',
    'token.signature',
    'token.claims',
    'token.iss',
    'token.aud',
    'token.expired',
    'token.iat_future',
    'token.purpose',
    'token.sub',
    'token.body_hash',
    'token.mode',
    'token.webhook_id',
    'token.lifetime',
    'token.mint_input',
  ];

  it.each(codes)('%s carries its code and a constant message', (code) => {
    const error = new TokenError(code);
    expect(error).toBeInstanceOf(KonsulinError);
    expect(error.name).toBe('TokenError');
    expect(error.code).toBe(code);
    expect(error.message).not.toBe('');
    expect(error.message).toBe(new TokenError(code).message);
  });

  it('is retryable only when the gateway keys are unavailable', () => {
    for (const code of codes) {
      expect(new TokenError(code).retryable, code).toBe(code === 'token.keys_unavailable');
    }
  });
});
