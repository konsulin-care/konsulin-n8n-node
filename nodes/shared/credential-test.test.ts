import { generateKeyPairSync } from 'node:crypto';

import type { ICredentialTestFunctions } from 'n8n-workflow';
import { describe, expect, it } from 'vitest';

import { GatewayError } from '../../lib/gateway/errors';
import { exportPublicJwk } from '../../lib/keys/jwk';
import type { Transport } from '../../lib/gateway/transport';
import { credentialDataOf, uniqueOrigin } from '../../test/helpers/credential';
import { mockLegacyRequestHelpers } from '../../test/helpers/n8n-http';
import { createMockGateway } from '../../test/mock-gateway/mock-gateway';
import type { MockGateway } from '../../test/mock-gateway/mock-gateway';
import { createTestParty, registrationOf } from '../../test/mock-gateway/test-party';
import type { TestParty } from '../../test/mock-gateway/test-party';
import { checkGatewayCredential, konsulinGatewayApiTest } from './credential-test';

const OK = {
  status: 'OK',
  message: "Connection successful: the gateway publishes this party's signing and encryption keys",
};

interface Setup {
  readonly mock: MockGateway;
  readonly data: Record<string, unknown>;
  readonly party: TestParty;
}

/** A mock gateway at a fresh origin with `party` registered (unless `register` is false). */
function setup(party: TestParty = createTestParty('pty-test-provider'), register = true): Setup {
  const origin = uniqueOrigin();
  const mock = createMockGateway({ origin });
  if (register) mock.registerParty(registrationOf(party));
  return { mock, party, data: credentialDataOf(party, {}, origin) };
}

function run(context: Setup, data: unknown = context.data) {
  return checkGatewayCredential(data, () => context.mock.transport);
}

function failure(message: string) {
  return { status: 'Error', message };
}

describe('checkGatewayCredential: success', () => {
  it('passes when both JWKS publish our signing kid and encryption key', async () => {
    const context = setup();
    expect(await run(context)).toEqual(OK);
    expect(context.mock.requests.map((request) => request.path)).toEqual([
      '/.well-known/jwks',
      '/v1/parties/pty-test-provider/jwks',
    ]);
  });

  it('passes for an ES256 party and for a kid override', async () => {
    expect(await run(setup(createTestParty('pty-test-provider', { alg: 'ES256' })))).toEqual(OK);
    const custom = setup(createTestParty('pty-test-provider', { kid: 'kid-custom' }));
    expect(await run(custom, { ...custom.data, kid: 'kid-custom' })).toEqual(OK);
  });

  it.each([['EdDSA'], ['ES256']] as const)(
    'passes for a %s party whose encryption key shares the signing kid (enrollment contract)',
    async (alg) => {
      const party = createTestParty('pty-test-provider', { alg });
      const context = setup(party);
      if (party.encPublicKey === undefined) throw new Error('test party has no encryption key');
      const sig = { ...exportPublicJwk(party.signingPublicKey), kid: party.kid, alg, use: 'sig' };
      const enc = { ...exportPublicJwk(party.encPublicKey), kid: party.kid, use: 'enc' };
      context.mock.inject({ path: '/v1/parties/pty-test-provider/jwks' }, [
        { status: 200, body: { keys: [sig, enc] } },
      ]);
      expect(await run(context)).toEqual(OK);
    },
  );
});

describe('checkGatewayCredential: refusals', () => {
  it('reports an invalid credential without sending anything', async () => {
    const context = setup();
    const result = await run(context, { ...context.data, signingAlgorithm: 'RS256' });
    expect(result).toEqual(failure('Signing algorithm must be EdDSA or ES256'));
    expect(context.mock.requests).toEqual([]);
  });

  it('reports a party the gateway does not know', async () => {
    expect(await run(setup(undefined, false))).toEqual(
      failure('The gateway does not know this party ID'),
    );
  });

  it('reports a signing kid that is not published', async () => {
    const context = setup();
    expect(await run(context, { ...context.data, kid: 'kid-other' })).toEqual(
      failure("The party JWKS does not publish the credential's signing key ID"),
    );
  });

  it('reports two signing keys under our kid, even beside an encryption key with that kid', async () => {
    const party = createTestParty('pty-test-provider');
    const context = setup(party);
    if (party.encPublicKey === undefined) throw new Error('test party has no encryption key');
    const sig = { ...exportPublicJwk(party.signingPublicKey), kid: party.kid, use: 'sig' };
    const twin = { ...exportPublicJwk(generateKeyPairSync('ed25519').publicKey), kid: party.kid };
    const enc = { ...exportPublicJwk(party.encPublicKey), kid: party.kid, use: 'enc' };
    context.mock.inject({ path: '/v1/parties/pty-test-provider/jwks' }, [
      { status: 200, body: { keys: [sig, twin, enc] } },
    ]);
    expect(await run(context)).toEqual(
      failure("The party JWKS does not publish the credential's signing key ID"),
    );
  });

  it('reports a published signing key that differs from the credential', async () => {
    const party = createTestParty('pty-test-provider');
    const context = setup(party, false);
    const impostor = generateKeyPairSync('ed25519');
    context.mock.registerParty({ ...registrationOf(party), signingPublicKey: impostor.publicKey });
    expect(await run(context)).toEqual(
      failure('The signing key published under this key ID does not match the credential'),
    );
  });

  it.each([
    ['none', []],
    ['two', [generateKeyPairSync('x25519').publicKey, generateKeyPairSync('x25519').publicKey]],
  ])('reports a party JWKS with %s encryption keys', async (_label, encPublicKey) => {
    const party = createTestParty('pty-test-provider');
    const context = setup(party, false);
    context.mock.registerParty({ ...registrationOf(party), encPublicKey });
    expect(await run(context)).toEqual(
      failure('The party JWKS does not hold exactly one X25519 encryption key'),
    );
  });

  it('reports a published encryption key that differs from the credential', async () => {
    const party = createTestParty('pty-test-provider');
    const context = setup(party, false);
    const other = generateKeyPairSync('x25519');
    context.mock.registerParty({ ...registrationOf(party), encPublicKey: other.publicKey });
    expect(await run(context)).toEqual(
      failure('The published encryption key does not match the credential'),
    );
  });

  it('reports an unreachable gateway', async () => {
    const context = setup();
    context.mock.inject({ path: '/.well-known/jwks' }, [{ networkError: true }]);
    expect(await run(context)).toEqual(failure('The gateway could not be reached'));
  });

  it.each([
    ['gateway', '/.well-known/jwks'],
    ['party', '/v1/parties/pty-test-provider/jwks'],
  ])('reports a %s JWKS answered with an error status', async (what, path) => {
    const context = setup();
    context.mock.inject({ path }, [{ status: 503 }]);
    expect(await run(context)).toEqual(failure(`The ${what} JWKS request failed with status 503`));
  });

  it.each([
    ['gateway', '/.well-known/jwks'],
    ['party', '/v1/parties/pty-test-provider/jwks'],
  ])('reports a malformed %s JWKS', async (what, path) => {
    const context = setup();
    context.mock.inject({ path }, [{ status: 200, body: 'not json' }]);
    expect(await run(context)).toEqual(failure(`The ${what} JWKS is malformed`));
  });

  it('reports a gateway JWKS without a signing key', async () => {
    const context = setup();
    context.mock.inject({ path: '/.well-known/jwks' }, [{ status: 200, body: { keys: [] } }]);
    expect(await run(context)).toEqual(failure('The gateway JWKS holds no signing key'));
  });

  it('reports an oversized JWKS', async () => {
    const context = setup();
    const huge = Buffer.alloc(1_048_577, 0x20);
    context.mock.inject({ path: '/.well-known/jwks' }, [{ status: 200, body: huge }]);
    expect(await run(context)).toEqual(failure('The gateway JWKS exceeds the size limit'));
  });

  it.each([
    ['gateway.pin_mismatch', 'The gateway TLS key matches no configured pin'],
    ['gateway.hostname', 'The gateway TLS certificate does not match its host name'],
    ['gateway.pin_unconfirmed', 'The gateway TLS key could not be confirmed against the pins'],
    ['gateway.transport', 'The gateway could not be reached'],
  ] as const)('reports a TLS refusal %s neutrally', async (code, message) => {
    const context = setup();
    const refusing: Transport = { request: () => Promise.reject(new GatewayError(code)) };
    expect(await checkGatewayCredential(context.data, () => refusing)).toEqual(failure(message));
  });

  it('never throws, even when building the transport fails', async () => {
    const context = setup();
    const result = await checkGatewayCredential(context.data, () => {
      throw new Error('unexpected');
    });
    expect(result).toEqual(failure('The credential test failed unexpectedly'));
  });
});

describe('konsulinGatewayApiTest (the node credentialTest method)', () => {
  it('runs the check over the credential test context legacy request helper', async () => {
    const context = setup();
    const { helpers, calls } = mockLegacyRequestHelpers(context.mock);
    const testContext = { helpers } as unknown as ICredentialTestFunctions;
    const result = await konsulinGatewayApiTest.call(testContext, {
      id: 'cred-1',
      name: 'Konsulin',
      type: 'konsulinGatewayApi',
      data: context.data as never,
    });
    expect(result).toEqual(OK);
    expect(calls.map((call) => call['followRedirect'])).toEqual([false, false]);
  });

  it('reports missing credential data', async () => {
    const testContext = { helpers: {} } as unknown as ICredentialTestFunctions;
    const result = await konsulinGatewayApiTest.call(testContext, {
      id: 'cred-1',
      name: 'Konsulin',
      type: 'konsulinGatewayApi',
    });
    expect(result).toEqual(failure('Konsulin Gateway API credential data is missing'));
  });
});
