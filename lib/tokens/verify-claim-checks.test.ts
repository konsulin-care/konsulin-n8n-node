import { describe, expect, it } from 'vitest';

import {
  CALLER,
  createTestGateway,
  deliveryClaims,
  eventClaims,
  NOW,
  OTHER,
  resultClaims,
  SELF,
} from '../../test/helpers/gateway-tokens';
import { TokenError } from './errors';
import { EVENT_PURPOSES } from './kinds';
import type { GatewayTokenTyp } from './kinds';
import { verifyGatewayToken } from './verify';
import type { GatewayTokenClaims, VerifyGatewayTokenInput } from './verify';

const body = Buffer.from('{"envelope":"x","result_ticket":"t"}');
const gateway = createTestGateway();

type Members = Record<string, unknown>;

interface Options {
  readonly self?: string;
  readonly now?: number;
  readonly body?: Uint8Array | undefined;
}

function verify(
  typ: GatewayTokenTyp,
  claims: Members,
  options: Options = {},
): Promise<GatewayTokenClaims> {
  const requestBody = Object.hasOwn(options, 'body') ? options.body : body;
  const input: VerifyGatewayTokenInput = {
    token: gateway.mint(typ, claims),
    typ,
    self: options.self ?? SELF,
    ...(requestBody === undefined ? {} : { body: requestBody }),
    resolveKey: gateway.resolveKey,
    now: options.now ?? NOW,
  };
  return verifyGatewayToken(input);
}

async function code(typ: GatewayTokenTyp, claims: Members, options?: Options): Promise<string> {
  const error: unknown = await verify(typ, claims, options).then(
    () => undefined,
    (reason: unknown) => reason,
  );
  if (!(error instanceof TokenError)) throw new Error(`expected TokenError, got ${String(error)}`);
  return error.code;
}

const delivery = (overrides: Members = {}): Members => deliveryClaims(body, overrides);

describe('verifyGatewayToken: issuer', () => {
  it.each(['Gateway', 'gateway ', CALLER, 'gateway.example.com'])('rejects iss %j', async (iss) => {
    expect(await code('ks-delivery+jwt', delivery({ iss }))).toBe('token.iss');
  });
});

describe('verifyGatewayToken: audience', () => {
  it.each([
    ['another party', OTHER],
    ['two audiences', [SELF, OTHER]],
    ['two audiences, ours second', [OTHER, SELF]],
    ['ours twice', [SELF, SELF]],
    ['an empty array', []],
    ['an empty string', ''],
    ['another party in an array', [OTHER]],
    ['a differently cased id', SELF.toUpperCase()],
    ['a prefix of ours', SELF.slice(0, -1)],
    ['ours with a trailing space', `${SELF} `],
  ])('rejects %s', async (_label, aud) => {
    expect(await code('ks-delivery+jwt', delivery({ aud }))).toBe('token.aud');
  });

  it('refuses to verify for an empty self, even against an empty aud', async () => {
    expect(await code('ks-delivery+jwt', delivery({ aud: '' }), { self: '' })).toBe('token.aud');
    expect(await code('ks-delivery+jwt', delivery({ aud: [''] }), { self: '' })).toBe('token.aud');
  });
});

describe('verifyGatewayToken: expiry and issued-at with 60 s skew', () => {
  it('accepts exp up to 60 s in the past and rejects 61 s', async () => {
    await expect(verify('ks-delivery+jwt', delivery({ exp: NOW - 60 }))).resolves.toBeDefined();
    expect(await code('ks-delivery+jwt', delivery({ exp: NOW - 61 }))).toBe('token.expired');
    expect(await code('ks-delivery+jwt', delivery({ exp: NOW - 60 }), { now: NOW + 0.5 })).toBe(
      'token.expired',
    );
  });

  it('accepts iat up to 60 s in the future and rejects 61 s', async () => {
    await expect(verify('ks-delivery+jwt', delivery({ iat: NOW + 60 }))).resolves.toBeDefined();
    expect(await code('ks-delivery+jwt', delivery({ iat: NOW + 61 }))).toBe('token.iat_future');
  });

  it('applies the same window to result tickets', async () => {
    expect(await code('ks-result+jwt', resultClaims({ exp: NOW - 61 }))).toBe('token.expired');
    expect(await code('ks-result+jwt', resultClaims({ iat: NOW + 61 }))).toBe('token.iat_future');
  });

  it.each([Number.NaN, Number.POSITIVE_INFINITY])('fails closed for a clock of %s', async (now) => {
    expect(await code('ks-delivery+jwt', delivery(), { now })).toBe('token.expired');
  });

  it('fails closed for a clock of -Infinity', async () => {
    const now = Number.NEGATIVE_INFINITY;
    expect(await code('ks-delivery+jwt', delivery(), { now })).toBe('token.iat_future');
  });

  it('rejects a clock passed in milliseconds as expired', async () => {
    expect(await code('ks-delivery+jwt', delivery(), { now: NOW * 1000 })).toBe('token.expired');
  });
});

describe('verifyGatewayToken: purpose and subject', () => {
  it.each(['service-result', 'webhook-result', 'Webhook-Delivery', 'admin-auth'])(
    'rejects a delivery with purpose %j',
    async (purpose) => {
      expect(await code('ks-delivery+jwt', delivery({ purpose }))).toBe('token.purpose');
    },
  );

  it.each(EVENT_PURPOSES)('accepts an event with purpose %s', async (purpose) => {
    const verified = await verify('ks-event+jwt', eventClaims(body, { purpose }));
    expect(verified.purpose).toBe(purpose);
    expect(verified.sub).toBe('gateway');
  });

  it.each(['webhook-delivery', 'webhook-result', 'admin-auth', 'Service-Result'])(
    'rejects an event with purpose %j',
    async (purpose) => {
      expect(await code('ks-event+jwt', eventClaims(body, { purpose }))).toBe('token.purpose');
    },
  );

  it.each(['webhook-delivery', 'service-result'])(
    'rejects a result ticket with purpose %j',
    async (purpose) => {
      expect(await code('ks-result+jwt', resultClaims({ purpose }))).toBe('token.purpose');
    },
  );

  it.each([CALLER, 'Gateway', 'gateway '])('rejects an event whose sub is %j', async (sub) => {
    expect(await code('ks-event+jwt', eventClaims(body, { sub }))).toBe('token.sub');
  });
});

describe('verifyGatewayToken: body hash', () => {
  it('rejects a tampered body', async () => {
    const tampered = Buffer.from(body);
    tampered[2] = (tampered[2] ?? 0) ^ 0x01;
    for (const typ of ['ks-delivery+jwt', 'ks-event+jwt'] as const) {
      const claims = typ === 'ks-delivery+jwt' ? delivery() : eventClaims(body);
      expect(await code(typ, claims, { body: tampered }), typ).toBe('token.body_hash');
      expect(await code(typ, claims, { body: Buffer.concat([body, Buffer.from(' ')]) })).toBe(
        'token.body_hash',
      );
      expect(await code(typ, claims, { body: Buffer.alloc(0) })).toBe('token.body_hash');
    }
  });

  it('rejects a body hash in another encoding', async () => {
    const digest = Buffer.from(String(delivery()['body_sha256']), 'base64url');
    for (const encoded of [digest.toString('hex'), digest.toString('base64')]) {
      expect(await code('ks-delivery+jwt', delivery({ body_sha256: encoded }))).toBe(
        'token.body_hash',
      );
    }
  });

  it('fails closed when a delivery or event body is not supplied', async () => {
    expect(await code('ks-delivery+jwt', delivery(), { body: undefined })).toBe('token.body_hash');
    expect(await code('ks-event+jwt', eventClaims(body), { body: undefined })).toBe(
      'token.body_hash',
    );
  });

  it('hashes an empty body', async () => {
    const empty = Buffer.alloc(0);
    await expect(
      verify('ks-delivery+jwt', deliveryClaims(empty), { body: empty }),
    ).resolves.toBeDefined();
  });

  it('never checks a body for a result ticket', async () => {
    await expect(verify('ks-result+jwt', resultClaims(), { body: undefined })).resolves.toEqual(
      expect.objectContaining({ jti: 'jti-test-result' }),
    );
    await expect(
      verify('ks-result+jwt', resultClaims(), { body: Buffer.from('other') }),
    ).resolves.toBeDefined();
  });
});

describe('verifyGatewayToken: check order', () => {
  it('checks iss, aud, exp, iat, purpose, subject and body hash in that order', async () => {
    const tampered = { body: Buffer.from('tampered') };
    const steps: [Members, string][] = [
      [delivery({ iss: 'x', aud: OTHER, exp: NOW - 61 }), 'token.iss'],
      [delivery({ aud: OTHER, exp: NOW - 61, iat: NOW + 61 }), 'token.aud'],
      [delivery({ exp: NOW - 61, iat: NOW + 61, purpose: 'x' }), 'token.expired'],
      [delivery({ iat: NOW + 61, purpose: 'x' }), 'token.iat_future'],
      [delivery({ purpose: 'x' }), 'token.purpose'],
    ];
    for (const [claims, expected] of steps) {
      expect(await code('ks-delivery+jwt', claims, tampered)).toBe(expected);
    }
    const event = (overrides: Members): Promise<string> =>
      code('ks-event+jwt', eventClaims(body, overrides), tampered);
    expect(await event({ purpose: 'x', sub: CALLER })).toBe('token.purpose');
    expect(await event({ sub: CALLER })).toBe('token.sub');
    expect(await event({})).toBe('token.body_hash');
  });

  it('checks claim types before any value', async () => {
    expect(await code('ks-delivery+jwt', delivery({ iss: 'x', iat: 'x' }))).toBe('token.claims');
  });
});
