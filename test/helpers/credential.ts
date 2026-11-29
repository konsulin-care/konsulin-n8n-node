/**
 * Konsulin Gateway API credential data for node tests. Keys come from a
 * generated test party and are exported as PKCS#8 PEM at run time, so no
 * key text is ever committed.
 */
import type { KeyObject } from 'node:crypto';

import { MOCK_ORIGIN } from '../mock-gateway/mock-gateway';
import type { TestParty } from '../mock-gateway/test-party';

/** The credential type name the nodes request. */
export const CREDENTIAL_TYPE = 'konsulinGatewayApi';

/** PKCS#8 PEM text of a private key (built at run time). */
export function pemOf(key: KeyObject | undefined): string {
  if (key === undefined) throw new Error('the test party has no such key');
  return key.export({ format: 'pem', type: 'pkcs8' }).toString();
}

/**
 * The decrypted credential data n8n would hand a node for `party`: its
 * signing and encryption keys as PEM, the default kid (empty), no pins.
 * Overrides replace members; undefined removes one.
 */
export function credentialDataOf(
  party: TestParty,
  overrides: Readonly<Record<string, unknown>> = {},
  origin: string = MOCK_ORIGIN,
): Record<string, unknown> {
  const data: Record<string, unknown> = {
    gatewayUrl: origin,
    partyId: party.partyId,
    signingAlgorithm: party.alg,
    signingPrivateKey: pemOf(party.signingPrivateKey),
    kid: '',
    encryptionPrivateKey: pemOf(party.encPrivateKey),
    tlsSpkiPins: '',
    ...overrides,
  };
  for (const name of Object.keys(data)) {
    if (data[name] === undefined) Reflect.deleteProperty(data, name);
  }
  return data;
}

let originCounter = 0;

/**
 * A gateway origin no other test has used, so the process-wide gateway
 * caches (keyed by origin) never carry keys from one test into another.
 */
export function uniqueOrigin(): string {
  originCounter += 1;
  const url = new URL(MOCK_ORIGIN);
  url.hostname = `gateway-${String(originCounter)}.example.com`;
  return url.origin;
}
