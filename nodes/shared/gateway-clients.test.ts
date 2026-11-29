import { describe, expect, it } from 'vitest';

import { exportPublicJwk } from '../../lib/keys/jwk';
import type { Transport } from '../../lib/gateway/transport';
import { uniqueOrigin } from '../../test/helpers/credential';
import { createTestCertificate } from '../../test/helpers/x509';
import { createMockGateway } from '../../test/mock-gateway/mock-gateway';
import type { MockGateway } from '../../test/mock-gateway/mock-gateway';
import { createTestParty, registrationOf } from '../../test/mock-gateway/test-party';
import { gatewayKeyResolver, partyKeyResolver } from './gateway-clients';

const pinA = createTestCertificate().spkiPin;
const pinB = createTestCertificate().spkiPin;

/** A transport over the mock that counts the requests it carried. */
function counting(mock: MockGateway): { transport: Transport; count: () => number } {
  let count = 0;
  return {
    count: () => count,
    transport: {
      request: (request) => {
        count += 1;
        return mock.transport.request(request);
      },
    },
  };
}

function setup(pins: readonly string[] = []) {
  const origin = uniqueOrigin();
  const mock = createMockGateway({ origin });
  const kid = mock.keys.add();
  return { credential: { origin, pins }, mock, kid };
}

describe('gatewayKeyResolver', () => {
  it('shares one JWKS cache per gateway origin and pin set', async () => {
    const { credential, mock, kid } = setup([pinA]);
    const first = counting(mock);
    const second = counting(mock);
    const now = Date.now();
    expect((await gatewayKeyResolver(credential, first.transport, now)(kid)).kind).toBe('key');
    expect((await gatewayKeyResolver({ ...credential }, second.transport, now)(kid)).kind).toBe(
      'key',
    );
    expect(first.count() + second.count()).toBe(1);
  });

  it('fetches through the transport of the latest caller', async () => {
    const { credential, mock, kid } = setup();
    const first = counting(mock);
    const second = counting(mock);
    const now = Date.now();
    await gatewayKeyResolver(credential, first.transport, now)(kid);
    const resolution = await gatewayKeyResolver(
      credential,
      second.transport,
      now + 31_000,
    )('new-kid');
    expect(resolution.kind).toBe('unknown');
    expect({ first: first.count(), second: second.count() }).toEqual({ first: 1, second: 1 });
  });

  it('keeps separate caches for different pins, whatever their order', async () => {
    const { credential, mock, kid } = setup([pinA, pinB]);
    const counter = counting(mock);
    const now = Date.now();
    await gatewayKeyResolver(credential, counter.transport, now)(kid);
    await gatewayKeyResolver({ ...credential, pins: [pinB, pinA] }, counter.transport, now)(kid);
    expect(counter.count()).toBe(1);
    await gatewayKeyResolver({ ...credential, pins: [pinA] }, counter.transport, now)(kid);
    await gatewayKeyResolver({ ...credential, pins: [] }, counter.transport, now)(kid);
    expect(counter.count()).toBe(3);
  });

  it('keeps separate caches for different origins', async () => {
    const one = setup();
    const two = setup();
    const now = Date.now();
    expect((await gatewayKeyResolver(one.credential, one.mock.transport, now)(one.kid)).kind).toBe(
      'key',
    );
    expect((await gatewayKeyResolver(two.credential, two.mock.transport, now)(one.kid)).kind).toBe(
      'unknown',
    );
  });
});

describe('partyKeyResolver', () => {
  it('resolves and caches a party encryption key per gateway origin and pin set', async () => {
    const { credential, mock } = setup();
    const caller = createTestParty('pty-test-caller');
    mock.registerParty(registrationOf(caller));
    const counter = counting(mock);
    const now = Date.now();
    const key = await partyKeyResolver(credential, counter.transport).resolve(
      'pty-test-caller',
      now,
    );
    expect(key.jwk).toEqual(exportPublicJwk(caller.encPublicKey ?? caller.signingPublicKey));
    await partyKeyResolver({ ...credential }, counter.transport).resolve('pty-test-caller', now);
    expect(counter.count()).toBe(1);
  });

  it('fetches through the transport of the latest caller', async () => {
    const { credential, mock } = setup([pinA]);
    mock.registerParty(registrationOf(createTestParty('pty-test-caller')));
    const first = counting(mock);
    const second = counting(mock);
    const now = Date.now();
    await partyKeyResolver(credential, first.transport).resolve('pty-test-caller', now);
    await partyKeyResolver(credential, second.transport).resolve('pty-test-caller', now + 61_000);
    expect({ first: first.count(), second: second.count() }).toEqual({ first: 1, second: 1 });
  });
});
