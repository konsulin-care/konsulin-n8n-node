import { describe, expect, it } from 'vitest';

import {
  createTestGateway,
  deliveryClaims,
  eventClaims,
  NOW,
  resultClaims,
  SELF,
} from '../../test/helpers/gateway-tokens';
import { TokenError } from './errors';
import { TOKEN_KINDS } from './kinds';
import type { GatewayTokenTyp } from './kinds';
import { verifyGatewayToken } from './verify';
import type { GatewayTokenClaims } from './verify';

const body = Buffer.from('{"envelope":"x","result_ticket":"t"}');
const gateway = createTestGateway();

type Members = Record<string, unknown>;

const CLAIMS: Readonly<Record<GatewayTokenTyp, (overrides?: Members) => Members>> = {
  'ks-delivery+jwt': (overrides) => deliveryClaims(body, overrides),
  'ks-event+jwt': (overrides) => eventClaims(body, overrides),
  'ks-result+jwt': (overrides) => resultClaims(overrides),
};

function verify(typ: GatewayTokenTyp, claims: Members | string): Promise<GatewayTokenClaims> {
  return verifyGatewayToken({
    token: gateway.mint(typ, claims),
    typ,
    self: SELF,
    ...(typ === 'ks-result+jwt' ? {} : { body }),
    resolveKey: gateway.resolveKey,
    now: NOW,
  });
}

async function code(typ: GatewayTokenTyp, claims: Members | string): Promise<string> {
  const error: unknown = await verify(typ, claims).then(
    () => undefined,
    (reason: unknown) => reason,
  );
  if (!(error instanceof TokenError)) throw new Error(`expected TokenError, got ${String(error)}`);
  return error.code;
}

const TYPS = Object.keys(CLAIMS) as GatewayTokenTyp[];
const STRING_CLAIMS = ['iss', 'sub', 'purpose', 'webhook_id', 'body_sha256', 'jti'];
const NOT_A_STRING: unknown[] = ['', 7, null, true, {}, ['gateway']];

describe('verifyGatewayToken: required claims', () => {
  it.each(TYPS)('accepts the valid %s claims', async (typ) => {
    await expect(verify(typ, CLAIMS[typ]())).resolves.toBeDefined();
  });

  it.each(TYPS)('rejects %s without each required claim', async (typ) => {
    for (const name of TOKEN_KINDS[typ].required) {
      expect(await code(typ, CLAIMS[typ]({ [name]: undefined })), name).toBe('token.claims');
    }
  });

  it.each(TYPS)('rejects %s string claims that are empty or not strings', async (typ) => {
    const required = TOKEN_KINDS[typ].required.filter((name) => STRING_CLAIMS.includes(name));
    for (const name of required) {
      for (const value of NOT_A_STRING) {
        const label = `${name}=${JSON.stringify(value)}`;
        expect(await code(typ, CLAIMS[typ]({ [name]: value })), label).toBe('token.claims');
      }
    }
  });

  it.each([
    ['a float', NOW + 0.5],
    ['a numeric string', String(NOW)],
    ['null', null],
    ['a boolean', true],
    ['an array', [NOW]],
    ['beyond the safe integer range', 2 ** 53],
  ])('rejects iat and exp that are %s', async (_label, value) => {
    for (const name of ['iat', 'exp']) {
      expect(await code('ks-delivery+jwt', deliveryClaims(body, { [name]: value })), name).toBe(
        'token.claims',
      );
    }
  });

  it('rejects iat and exp beyond the double range', async () => {
    for (const name of ['iat', 'exp']) {
      const raw = JSON.stringify(deliveryClaims(body)).replace(
        new RegExp(`"${name}":\\d+`),
        `"${name}":1e400`,
      );
      expect(await code('ks-delivery+jwt', raw), name).toBe('token.claims');
    }
  });

  it('accepts an integer written with an exponent', async () => {
    const claims = deliveryClaims(body, { exp: 1.7672259e9 });
    expect((await verify('ks-delivery+jwt', claims)).exp).toBe(1_767_225_900);
  });

  it.each([
    ['a number', 7],
    ['null', null],
    ['an object', { aud: SELF }],
    ['an array with a non-string', [SELF, 7]],
    ['an array of arrays', [[SELF]]],
  ])('rejects an aud that is %s', async (_label, aud) => {
    expect(await code('ks-delivery+jwt', deliveryClaims(body, { aud }))).toBe('token.claims');
  });

  it('accepts aud as a one-element array', async () => {
    expect((await verify('ks-delivery+jwt', deliveryClaims(body, { aud: [SELF] }))).aud).toBe(SELF);
  });

  it('never takes a claim from an inherited name', async () => {
    const claims = JSON.stringify({ ...deliveryClaims(body), iss: undefined });
    const raw = claims.replace(/^\{/, '{"__proto__":{"iss":"gateway"},');
    expect(await code('ks-delivery+jwt', raw)).toBe('token.claims');
  });
});

describe('verifyGatewayToken: optional and unknown claims', () => {
  const OPTIONAL: Readonly<Record<string, keyof GatewayTokenClaims>> = {
    service: 'service',
    listing_id: 'listingId',
    user_ref: 'userRef',
    payment_id: 'paymentId',
  };

  it.each(Object.keys(OPTIONAL))('rejects a delivery %s that is not a string', async (name) => {
    for (const value of [7, null, true, {}, ['x']]) {
      const label = JSON.stringify(value);
      expect(await code('ks-delivery+jwt', deliveryClaims(body, { [name]: value })), label).toBe(
        'token.claims',
      );
    }
  });

  it.each(Object.entries(OPTIONAL))(
    'passes a delivery %s through when present',
    async (name, key) => {
      const verified = await verify('ks-delivery+jwt', deliveryClaims(body, { [name]: 'value-1' }));
      expect(verified[key]).toBe('value-1');
      const absent = await verify('ks-delivery+jwt', deliveryClaims(body, { [name]: undefined }));
      expect(Object.hasOwn(absent, key)).toBe(false);
    },
  );

  it('keeps an empty optional string as given', async () => {
    const verified = await verify('ks-delivery+jwt', deliveryClaims(body, { user_ref: '' }));
    expect(verified.userRef).toBe('');
  });

  it('ignores unknown claims and delivery-only claims on other kinds', async () => {
    const extra = { nbf: 'soon', scope: 7, service: 7, listing_id: null };
    const event = await verify('ks-event+jwt', eventClaims(body, extra));
    expect(Object.hasOwn(event, 'service')).toBe(false);
    const result = await verify('ks-result+jwt', resultClaims(extra));
    expect(Object.hasOwn(result, 'listingId')).toBe(false);
    expect(Object.hasOwn(result, 'bodySha256')).toBe(false);
    const delivery = await verify('ks-delivery+jwt', deliveryClaims(body, { jti: 7, nbf: [] }));
    expect(Object.hasOwn(delivery, 'jti')).toBe(false);
  });
});
