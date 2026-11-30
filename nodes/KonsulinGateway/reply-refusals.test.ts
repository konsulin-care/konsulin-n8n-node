import { generateKeyPairSync } from 'node:crypto';

import { NodeOperationError } from 'n8n-workflow';
import { beforeEach, describe, expect, it } from 'vitest';

import { sealReplyHandle } from '../../lib/envelope/reply-handle';
import type { ReplyContext } from '../../lib/envelope/reply-context';
import { exportPublicJwk } from '../../lib/keys/jwk';
import { ActionHarness } from '../../test/helpers/action';
import { rejectionOf } from '../../test/helpers/errors';
import { CALLER, OTHER, SELF, SERVICE } from '../../test/helpers/gateway-tokens';
import { createTestParty, registrationOf } from '../../test/mock-gateway/test-party';

let harness: ActionHarness;

beforeEach(() => {
  harness = new ActionHarness();
  harness.parameters = { operation: 'sealResult' };
});

/** Items with these reply handles and a result. */
function itemsWith(...handles: unknown[]) {
  return handles.map((reply) => ({ json: { result: 'secret-result', konsulin: { reply } } }));
}

async function refusal(): Promise<NodeOperationError> {
  return await rejectionOf(harness.run(), NodeOperationError);
}

const CONTEXT: ReplyContext = {
  v: 1,
  to: CALLER,
  service: SERVICE,
  webhookId: 'wh-foreign',
  mode: 'sync',
  respond: 'node',
  deadline: Date.now() + 13_000,
};

describe('reply handle refusals', () => {
  it('refuses a tampered handle before any gateway request', async () => {
    const handle = harness.handle();
    const tampered = `${handle.slice(0, -2)}${handle.endsWith('AA') ? 'BB' : 'AA'}`;
    harness.items = itemsWith(tampered);
    const error = await refusal();
    expect(error.message).toBe('The reply handle is not valid for this credential');
    expect(error.description).toBe('Reason: reply.invalid');
    expect(harness.gatewayCalls.calls).toEqual([]);
  });

  it('refuses a handle sealed for another party or under another key', async () => {
    const otherKey = generateKeyPairSync('x25519').privateKey;
    for (const handle of [
      sealReplyHandle(CONTEXT, harness.encPrivateKey, OTHER),
      sealReplyHandle(CONTEXT, otherKey, SELF),
    ]) {
      harness.items = itemsWith(handle);
      expect((await refusal()).message).toBe('The reply handle is not valid for this credential');
    }
  });

  it('refuses a handle that is not a string', async () => {
    harness.items = itemsWith({ forged: true });
    expect((await refusal()).description).toBe('Reason: reply.invalid');
  });

  it('never puts the handle or the result in the error', async () => {
    const handle = harness.handle({ to: 'pty-test-unknown' });
    harness.items = itemsWith(handle);
    const error = await refusal();
    const text = JSON.stringify(error, Object.getOwnPropertyNames(error));
    expect(text).not.toContain(handle);
    expect(text).not.toContain('secret-result');
  });
});

describe('caller encryption key refusals', () => {
  it('refuses a caller that publishes no X25519 key', async () => {
    harness.mock.registerParty(registrationOf(createTestParty(OTHER, { withEncKey: false })));
    harness.items = itemsWith(harness.handle({ to: OTHER }));
    const error = await refusal();
    expect(error.message).toBe('The caller does not publish exactly one X25519 encryption key');
    expect(error.description).toBe('Reason: gateway.enc_key');
  });

  it('refuses a caller that publishes two X25519 keys', async () => {
    const keys = [generateKeyPairSync('x25519').publicKey, generateKeyPairSync('x25519').publicKey];
    const other = createTestParty(OTHER, { withEncKey: false });
    harness.mock.registerParty({ ...registrationOf(other), encPublicKey: keys });
    harness.items = itemsWith(harness.handle({ to: OTHER }));
    expect((await refusal()).description).toBe('Reason: gateway.enc_key');
  });

  it('refuses a caller key without a key ID', async () => {
    const x = exportPublicJwk(harness.callerEncPublicKey).x;
    const keys = [{ kty: 'OKP', crv: 'X25519', x, use: 'enc' }];
    harness.mock.inject({ path: `/v1/parties/${CALLER}/jwks` }, [{ status: 200, body: { keys } }]);
    harness.items = itemsWith(harness.handle());
    const error = await refusal();
    expect(error.message).toBe("The caller's encryption key has no key ID");
    expect(error.description).toBe('Reason: jwe.kid');
  });

  it('refuses a caller the gateway does not know', async () => {
    harness.items = itemsWith(harness.handle({ to: 'pty-test-unknown' }));
    expect((await refusal()).message).toBe('The gateway does not know the caller party');
  });

  it('refuses when the caller keys cannot be fetched', async () => {
    harness.mock.inject({ path: `/v1/parties/${CALLER}/jwks` }, [{ status: 503 }]);
    harness.items = itemsWith(harness.handle());
    expect((await refusal()).message).toBe(
      "The caller's encryption key could not be fetched from the gateway",
    );
  });
});

describe('continueOnFail', () => {
  it('outputs a neutral error item for the failed item and goes on', async () => {
    harness.continueOnFail = true;
    harness.items = itemsWith('krh1.forged', harness.handle());
    const output = await harness.run();
    expect(output[0]).toEqual({
      json: { error: 'The reply handle is not valid for this credential', reason: 'reply.invalid' },
      pairedItem: { item: 0 },
    });
    expect(output[1]?.json['contentType']).toBe('application/jose');
    expect(output[1]?.pairedItem).toEqual({ item: 1 });
  });

  it('turns an invalid credential into an error item per input item', async () => {
    harness.continueOnFail = true;
    harness.credential = { ...harness.credential, gatewayUrl: 'not a url' };
    harness.items = itemsWith(harness.handle(), harness.handle());
    const output = await harness.run();
    expect(output.map((item) => item.json['reason'])).toEqual([
      'credential.gateway_url',
      'credential.gateway_url',
    ]);
    expect(output[0]?.json['error']).toMatch(/^Gateway URL must be an https origin/);
  });

  it('throws the neutral credential error without continueOnFail', async () => {
    harness.credential = { ...harness.credential, gatewayUrl: 'not a url' };
    harness.items = itemsWith(harness.handle());
    expect((await refusal()).message).toMatch(/^Gateway URL must be an https origin/);
  });

  it.each(['constructor', 'toString', 'hasOwnProperty', '__proto__'])(
    'refuses the inherited name %j as an operation',
    async (name) => {
      harness.parameters = { operation: name };
      harness.continueOnFail = true;
      harness.items = itemsWith(harness.handle());
      expect((await harness.run())[0]?.json).toEqual({
        error: 'The operation is not supported',
        reason: 'action.operation',
      });
    },
  );

  it('refuses an operation the node does not offer', async () => {
    harness.parameters = { operation: 'bogus' };
    harness.continueOnFail = true;
    harness.items = itemsWith(harness.handle());
    expect((await harness.run())[0]?.json).toEqual({
      error: 'The operation is not supported',
      reason: 'action.operation',
    });
  });
});
