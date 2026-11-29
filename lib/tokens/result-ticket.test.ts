import { generateKeyPairSync } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import {
  CALLER,
  createTestGateway,
  deliveryClaims,
  encodeJws,
  fixedResolver,
  NOW,
  OTHER,
  resultClaims,
  SELF,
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
import { verifyResultTicket } from './result-ticket';
import type { VerifyResultTicketInput } from './result-ticket';
import type { GatewayKeyResolver } from './verify';

const gateway = createTestGateway();
const WEBHOOK_ID = 'wh-test-delivery';

function input(overrides: Partial<VerifyResultTicketInput> = {}): VerifyResultTicketInput {
  return {
    token: gateway.mint('ks-result+jwt', resultClaims()),
    self: SELF,
    webhookId: WEBHOOK_ID,
    sender: CALLER,
    resolveKey: gateway.resolveKey,
    now: NOW,
    ...overrides,
  };
}

async function rejection(overrides: Partial<VerifyResultTicketInput>): Promise<TokenError> {
  const error: unknown = await verifyResultTicket(input(overrides)).then(
    () => undefined,
    (reason: unknown) => reason,
  );
  if (!(error instanceof TokenError)) throw new Error(`expected TokenError, got ${String(error)}`);
  return error;
}

const code = async (overrides: Partial<VerifyResultTicketInput>): Promise<string> =>
  (await rejection(overrides)).code;

const ticket = (overrides: Record<string, unknown>): string =>
  gateway.mint('ks-result+jwt', resultClaims(overrides));

describe('verifyResultTicket', () => {
  it('verifies the SDK ks-result vector for its webhook and sender', async () => {
    const vector = readVectorJson('sdk-v0.1.1/ks-result.json');
    const claims = vectorObject(vector, 'claims');
    const jwks = parseJwks(readVectorText('sdk-v0.1.1/gateway-jwks.json'));
    const resolveKey: GatewayKeyResolver = (kid) => {
      const key = selectGatewaySigningKey(jwks, kid);
      return Promise.resolve(key === undefined ? { kind: 'unknown' } : { kind: 'key', key });
    };
    const verified = await verifyResultTicket({
      token: vectorString(vector, 'jwt'),
      self: String(claims['aud']),
      webhookId: String(claims['webhook_id']),
      sender: String(claims['sub']),
      resolveKey,
      now: Number(claims['iat']) + 1,
    });
    expect(verified.jti).toBe(claims['jti']);
    expect(verified.purpose).toBe('webhook-result');
    expect(verified.exp).toBe(claims['exp']);
  });

  it('returns the frozen claims of a valid ticket', async () => {
    const verified = await verifyResultTicket(input());
    expect(verified).toEqual({
      sub: CALLER,
      aud: SELF,
      webhookId: WEBHOOK_ID,
      purpose: 'webhook-result',
      iat: NOW,
      exp: NOW + 900,
      jti: 'jti-test-result',
    });
    expect(Object.isFrozen(verified)).toBe(true);
  });

  it.each(['wh-test-other', 'wh-test-deliver', 'WH-TEST-DELIVERY', `${WEBHOOK_ID} `, ''])(
    'rejects a ticket for webhook %j',
    async (webhookId) => {
      expect(await code({ webhookId })).toBe('token.webhook_id');
    },
  );

  it.each([OTHER, 'gateway', CALLER.toUpperCase(), ''])(
    'rejects a ticket whose sender is not %j',
    async (sender) => {
      expect(await code({ sender })).toBe('token.sub');
    },
  );

  it('rejects a ticket minted for another party', async () => {
    expect(await code({ token: ticket({ aud: OTHER }) })).toBe('token.aud');
    expect(await code({ self: OTHER })).toBe('token.aud');
  });

  it('rejects a delivery token presented as a ticket', async () => {
    const body = Buffer.from('{}');
    const token = gateway.mint('ks-delivery+jwt', deliveryClaims(body));
    expect(await code({ token })).toBe('token.typ');
    const relabelled = gateway.mint('ks-result+jwt', deliveryClaims(body));
    expect(await code({ token: relabelled })).toBe('token.claims');
  });

  it('rejects a ticket without a jti or with an empty one', async () => {
    expect(await code({ token: ticket({ jti: undefined }) })).toBe('token.claims');
    expect(await code({ token: ticket({ jti: '' }) })).toBe('token.claims');
  });

  it('rejects a ticket with another purpose, or expired beyond the skew', async () => {
    expect(await code({ token: ticket({ purpose: 'webhook-delivery' }) })).toBe('token.purpose');
    expect(await code({ token: ticket({ exp: NOW - 61 }) })).toBe('token.expired');
  });

  it('maps unknown and unavailable keys like any gateway token', async () => {
    expect(await code({ resolveKey: fixedResolver({ kind: 'unknown' }) })).toBe(
      'token.kid_unknown',
    );
    const unavailable = await rejection({ resolveKey: fixedResolver({ kind: 'unavailable' }) });
    expect(unavailable.code).toBe('token.keys_unavailable');
    expect(unavailable.retryable).toBe(true);
  });

  it('verifies the signature before comparing webhook and sender', async () => {
    const forged = encodeJws(
      { alg: 'EdDSA', kid: gateway.kid, typ: 'ks-result+jwt' },
      resultClaims({ webhook_id: 'wh-test-other', sub: OTHER }),
      generateKeyPairSync('ed25519').privateKey,
    );
    expect(await code({ token: forged })).toBe('token.signature');
  });

  it('compares the webhook before the sender', async () => {
    expect(await code({ webhookId: 'wh-test-other', sender: OTHER })).toBe('token.webhook_id');
  });
});
