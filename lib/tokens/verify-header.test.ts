import { generateKeyPairSync, randomBytes } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { rejectionOf } from '../../test/helpers/errors';
import {
  CALLER,
  createTestGateway,
  deliveryClaims,
  encodeJws,
  fixedResolver,
  NOW,
  resultClaims,
  segment,
  SELF,
  SERVICE,
} from '../../test/helpers/gateway-tokens';
import {
  readVectorJson,
  readVectorText,
  vectorObject,
  vectorString,
} from '../../test/helpers/vectors';
import { parseJwks } from '../keys/jwks';
import { selectGatewaySigningKey } from '../keys/select';
import { TokenError } from './errors';
import type { GatewayTokenTyp } from './kinds';
import { verifyGatewayToken } from './verify';
import type { GatewayKeyResolver, KeyResolution } from './verify';

const body = Buffer.from('{"envelope":"x"}');

/** The TokenError a verification rejected with. */
const rejection = (promise: Promise<unknown>): Promise<TokenError> =>
  rejectionOf(promise, TokenError);

describe('verifyGatewayToken: golden SDK tokens', () => {
  const jwks = parseJwks(readVectorText('sdk-v0.1.1/gateway-jwks.json'));
  const resolveKey: GatewayKeyResolver = (kid) => {
    const key = selectGatewaySigningKey(jwks, kid);
    return Promise.resolve(key === undefined ? { kind: 'unknown' } : { kind: 'key', key });
  };

  it.each([
    ['sdk-v0.2.0/ks-delivery.json', 'ks-delivery+jwt'],
    ['sdk-v0.1.1/ks-event-service-result.json', 'ks-event+jwt'],
    ['sdk-v0.1.1/ks-result.json', 'ks-result+jwt'],
  ] as const)('verifies %s', async (file, typ) => {
    const vector = readVectorJson(file);
    const claims = vectorObject(vector, 'claims');
    if (file === 'sdk-v0.2.0/ks-delivery.json') expect(claims['mode']).toBe('async');
    const iat = Number(claims['iat']);
    const verified = await verifyGatewayToken({
      token: vectorString(vector, 'jwt'),
      typ,
      self: String(claims['aud']),
      ...(typ === 'ks-result+jwt' ? {} : { body: Buffer.from(vectorString(vector, 'body')) }),
      resolveKey,
      now: iat + 1,
    });
    expect(verified.sub).toBe(claims['sub']);
    expect(verified.aud).toBe(claims['aud']);
    expect(verified.webhookId).toBe(claims['webhook_id']);
    expect(verified.purpose).toBe(claims['purpose']);
    expect(verified.iat).toBe(iat);
    expect(verified.exp).toBe(claims['exp']);
    expect(verified.bodySha256).toBe(claims['body_sha256']);
    expect(verified.jti).toBe(claims['jti']);
    expect(verified.service).toBe(claims['service']);
    expect(verified.listingId).toBe(claims['listing_id']);
    expect(verified.userRef).toBe(claims['user_ref']);
    expect(verified.paymentId).toBe(claims['payment_id']);
    if (typ === 'ks-delivery+jwt') expect(verified.mode).toBe(claims['mode']);
    expect(Object.isFrozen(verified)).toBe(true);
  });
});

describe('verifyGatewayToken: header, key and signature', () => {
  const gateway = createTestGateway();
  const verify = (
    token: string,
    overrides: { typ?: GatewayTokenTyp; resolveKey?: GatewayKeyResolver } = {},
  ): Promise<unknown> =>
    verifyGatewayToken({
      token,
      typ: overrides.typ ?? 'ks-delivery+jwt',
      self: SELF,
      body,
      resolveKey: overrides.resolveKey ?? gateway.resolveKey,
      now: NOW,
    });
  const code = async (token: string, overrides = {}): Promise<string> =>
    (await rejection(verify(token, overrides))).code;
  const delivery = (header: Record<string, unknown> = {}): string =>
    gateway.mint('ks-delivery+jwt', deliveryClaims(body), header);

  it('returns the verified delivery claims without absent optional members', async () => {
    const verified = await verifyGatewayToken({
      token: gateway.mint(
        'ks-delivery+jwt',
        deliveryClaims(body, { listing_id: undefined, user_ref: undefined, payment_id: undefined }),
      ),
      typ: 'ks-delivery+jwt',
      self: SELF,
      body,
      resolveKey: gateway.resolveKey,
      now: NOW,
    });
    expect(verified).toEqual({
      sub: CALLER,
      aud: SELF,
      webhookId: 'wh-test-delivery',
      purpose: 'webhook-delivery',
      iat: NOW,
      exp: NOW + 300,
      bodySha256: deliveryClaims(body)['body_sha256'],
      service: SERVICE,
      mode: 'async',
    });
    expect(Object.keys(verified)).not.toContain('listingId');
    expect(gateway.asked.at(-1)).toBe(gateway.kid);
  });

  it.each(['none', 'HS256', 'ES256', 'RS256', 'eddsa', 'EdDSA '])('rejects alg %j', async (alg) => {
    expect(await code(delivery({ alg }))).toBe('token.alg');
  });

  it('rejects alg none with an empty signature as malformed', async () => {
    const unsigned = `${segment({ alg: 'none', typ: 'ks-delivery+jwt' })}.${segment(deliveryClaims(body))}.`;
    expect(await code(unsigned)).toBe('token.malformed');
  });

  it.each([
    ['missing', undefined],
    ['generic', 'JWT'],
    ['another kind', 'ks-result+jwt'],
    ['the party kind', 'ks-party+jwt'],
    ['differently cased', 'KS-DELIVERY+JWT'],
    ['not a string', 7],
  ])('rejects a typ that is %s', async (_label, typ) => {
    expect(await code(delivery({ typ }))).toBe('token.typ');
  });

  it('rejects a delivery token presented as a result ticket', async () => {
    expect(await code(delivery(), { typ: 'ks-result+jwt' })).toBe('token.typ');
  });

  it('rejects an expected typ that is not a gateway kind', async () => {
    const party = 'ks-party+jwt' as GatewayTokenTyp;
    expect(await code(gateway.mint('ks-party+jwt', resultClaims()), { typ: party })).toBe(
      'token.typ',
    );
  });

  it.each([
    ['missing', undefined],
    ['empty', ''],
    ['not a string', 12],
  ])('rejects a kid that is %s, before resolving any key', async (_label, kid) => {
    const before = gateway.asked.length;
    expect(await code(delivery({ kid }))).toBe('token.kid');
    expect(gateway.asked).toHaveLength(before);
  });

  it('rejects an unknown kid', async () => {
    expect(await code(delivery({ kid: 'not-the-gateway-kid' }))).toBe('token.kid_unknown');
    expect(gateway.asked.at(-1)).toBe('not-the-gateway-kid');
  });

  it('reports unavailable keys as retryable', async () => {
    const error = await rejection(
      verify(delivery(), { resolveKey: fixedResolver({ kind: 'unavailable' }) }),
    );
    expect(error.code).toBe('token.keys_unavailable');
    expect(error.retryable).toBe(true);
  });

  it('treats a resolver that rejects or throws as unavailable, dropping its error', async () => {
    const rejecting: GatewayKeyResolver = () => Promise.reject(new Error('fetch secret detail'));
    const throwing: GatewayKeyResolver = () => {
      throw new Error('fetch secret detail');
    };
    for (const resolveKey of [rejecting, throwing]) {
      const error = await rejection(verify(delivery(), { resolveKey }));
      expect(error.code).toBe('token.keys_unavailable');
      expect(error.message).not.toContain('secret');
    }
  });

  it('rejects a signature by another key and a non-Ed25519 resolved key', async () => {
    const other = generateKeyPairSync('ed25519');
    const forged = encodeJws(
      { alg: 'EdDSA', kid: gateway.kid, typ: 'ks-delivery+jwt' },
      deliveryClaims(body),
      other.privateKey,
    );
    expect(await code(forged)).toBe('token.signature');
    const p256: KeyResolution = {
      kind: 'key',
      key: generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey,
    };
    expect(await code(delivery(), { resolveKey: fixedResolver(p256) })).toBe('token.signature');
  });

  it('rejects a tampered signature, payload or header', async () => {
    const [head = '', payload = '', sig = ''] = delivery().split('.');
    const flip = (text: string): string =>
      `${text.slice(0, 4)}${text[4] === 'A' ? 'B' : 'A'}${text.slice(5)}`;
    expect(await code(`${head}.${payload}.${flip(sig)}`)).toBe('token.signature');
    const otherClaims = segment(deliveryClaims(body, { sub: 'pty-test-other' }));
    expect(await code(`${head}.${otherClaims}.${sig}`)).toBe('token.signature');
    const otherHeader = segment({ alg: 'EdDSA', kid: gateway.kid, typ: 'ks-delivery+jwt', x: 1 });
    expect(await code(`${otherHeader}.${payload}.${sig}`)).toBe('token.signature');
  });

  it('checks the signature before any claim', async () => {
    const other = generateKeyPairSync('ed25519');
    const header = { alg: 'EdDSA', kid: gateway.kid, typ: 'ks-delivery+jwt' };
    expect(await code(encodeJws(header, { iss: 'not-gateway' }, other.privateKey))).toBe(
      'token.signature',
    );
  });

  it.each([
    ['a crit header', () => delivery({ crit: ['exp'] })],
    ['an oversize token', () => delivery({ pad: 'x'.repeat(8192) })],
    ['malformed base64url', () => `${delivery()}=`],
    ['four segments', () => `${delivery()}.AA`],
    ['a non-object payload', () => encodeJws({ alg: 'EdDSA' }, [1], gateway.privateKey)],
    ['random text', () => randomBytes(24).toString('hex')],
  ])('rejects %s as malformed, before resolving any key', async (_label, make) => {
    const before = gateway.asked.length;
    expect(await code(make())).toBe('token.malformed');
    expect(gateway.asked).toHaveLength(before);
  });

  it('checks alg before typ and typ before kid', async () => {
    expect(await code(delivery({ alg: 'none', typ: 'JWT', kid: '' }))).toBe('token.alg');
    expect(await code(delivery({ typ: 'JWT', kid: '' }))).toBe('token.typ');
  });

  it('never puts token content in an error', async () => {
    const token = delivery({ kid: 'kid-with-detail' });
    const error = await rejection(verify(token));
    expect(error.message).not.toContain('kid-with-detail');
    expect(error.message).not.toContain(token.slice(0, 16));
    expect(Object.keys(error)).not.toContain('cause');
  });
});
