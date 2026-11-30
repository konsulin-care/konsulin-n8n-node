import { NodeApiError, NodeOperationError } from 'n8n-workflow';
import { beforeEach, describe, expect, it } from 'vitest';

import { ActionHarness } from '../../test/helpers/action';
import { rejectionOf } from '../../test/helpers/errors';

let harness: ActionHarness;

beforeEach(() => {
  harness = new ActionHarness();
  harness.parameters = { operation: 'signedRequest', method: 'GET', path: '/v1/echo' };
});

/** Configures one SPKI pin (built at run time) on the credential. */
function pinned(): void {
  const pin = `sha256/${Buffer.alloc(32, 7).toString('base64')}`;
  harness.credential = { ...harness.credential, tlsSpkiPins: pin };
}

describe('gateway requests of the action node', () => {
  it('follow no redirect, never skip TLS validation and read the full raw response', async () => {
    await harness.run();
    const [call] = harness.gatewayCalls.calls;
    expect(call).toMatchObject({
      disableFollowRedirect: true,
      skipSslCertificateValidation: false,
      returnFullResponse: true,
      encoding: 'arraybuffer',
    });
  });

  it('treat a redirect as a terminal answer', async () => {
    harness.mock.inject({ path: '/v1/echo' }, [
      { status: 302, headers: { location: 'https://other.example.com/v1/echo' } },
    ]);
    const error = await rejectionOf(harness.run(), NodeApiError);
    expect(error.message).toBe('The gateway refused the request with status 302');
    expect(harness.gatewayCalls.calls).toHaveLength(1);
  });

  it('hook the pin check into every request when the credential has pins', async () => {
    pinned();
    await rejectionOf(harness.run(), NodeOperationError);
    const [call] = harness.gatewayCalls.calls;
    expect(call?.agentOptions?.checkServerIdentity).toBeTypeOf('function');
  });

  it('refuse an answer whose TLS key the pins never confirmed', async () => {
    pinned();
    const error = await rejectionOf(harness.run(), NodeOperationError);
    expect(error.message).toBe('Gateway TLS public key was not confirmed against the pins');
    expect(error.description).toBe('Reason: gateway.pin_unconfirmed');
  });

  it('refuse to seal to a caller key fetched without a pin confirmation', async () => {
    pinned();
    harness.parameters = { operation: 'sealResult' };
    harness.items = [{ json: { result: 1, konsulin: { reply: harness.handle() } } }];
    const error = await rejectionOf(harness.run(), NodeOperationError);
    expect(error.description).toBe('Reason: gateway.party_keys_unavailable');
  });
});
