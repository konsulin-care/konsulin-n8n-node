import { generateKeyPairSync, sign, verify } from 'node:crypto';

import { NodeOperationError } from 'n8n-workflow';
import type { INode } from 'n8n-workflow';
import { describe, expect, it } from 'vitest';

import { exportPublicJwk, jwkThumbprint } from '../../lib/keys/jwk';
import { CREDENTIAL_TYPE, credentialDataOf, pemOf } from '../../test/helpers/credential';
import { errorCode, rejectionOf, thrownBy } from '../../test/helpers/errors';
import { createTestParty } from '../../test/mock-gateway/test-party';
import { createTestCertificate } from '../../test/helpers/x509';
import {
  CREDENTIAL_CACHE_SIZE,
  CredentialConfigError,
  loadGatewayCredential,
  parseGatewayCredential,
} from './credential-config';

const party = createTestParty('pty-test-provider');
const esParty = createTestParty('pty-test-provider', { alg: 'ES256' });
const pinA = createTestCertificate({ dnsNames: ['gateway.example.com'] }).spkiPin;
const pinB = createTestCertificate({ dnsNames: ['gateway.example.com'] }).spkiPin;

function codeOf(overrides: Record<string, unknown>, source = party): string {
  return errorCode(
    () => parseGatewayCredential(credentialDataOf(source, overrides)),
    CredentialConfigError,
  );
}

describe('parseGatewayCredential: valid credentials', () => {
  it('parses an EdDSA credential with the thumbprint as default kid', () => {
    const config = parseGatewayCredential(credentialDataOf(party));
    expect(config).toMatchObject({
      origin: 'https://gateway.example.com',
      partyId: 'pty-test-provider',
      alg: 'EdDSA',
      kid: party.kid,
      pins: [],
    });
    expect(config.signingPublicJwk).toEqual(exportPublicJwk(party.signingPublicKey));
    expect(config.encryptionPublicJwk).toEqual(
      exportPublicJwk(party.encPublicKey ?? party.signingPublicKey),
    );
    const message = Buffer.from('signed');
    const signature = sign(null, message, config.signingKey);
    expect(verify(null, message, party.signingPublicKey, signature)).toBe(true);
    expect(config.encryptionKey.asymmetricKeyType).toBe('x25519');
    expect(Object.isFrozen(config)).toBe(true);
  });

  it('parses an ES256 credential with a P-256 key', () => {
    const config = parseGatewayCredential(credentialDataOf(esParty));
    expect(config.alg).toBe('ES256');
    expect(config.kid).toBe(jwkThumbprint(exportPublicJwk(esParty.signingPublicKey)));
    expect(config.signingKey.asymmetricKeyDetails?.namedCurve).toBe('prime256v1');
  });

  it('normalizes the origin: trailing slash, host case, default port', () => {
    const data = credentialDataOf(party, { gatewayUrl: 'https://Gateway.Example.com:443/' });
    expect(parseGatewayCredential(data).origin).toBe('https://gateway.example.com');
  });

  it('keeps a kid override, trimmed', () => {
    expect(parseGatewayCredential(credentialDataOf(party, { kid: ' kid-1\n' })).kid).toBe('kid-1');
  });

  it('parses pins separated by commas or line breaks and drops duplicates', () => {
    const data = credentialDataOf(party, { tlsSpkiPins: `${pinA},\n${pinB}\n${pinA}` });
    const { pins } = parseGatewayCredential(data);
    expect(pins).toEqual([pinA, pinB]);
    expect(Object.isFrozen(pins)).toBe(true);
  });

  it('treats an absent kid and absent pins like empty ones', () => {
    const config = parseGatewayCredential(
      credentialDataOf(party, { kid: undefined, tlsSpkiPins: undefined }),
    );
    expect({ kid: config.kid, pins: config.pins }).toEqual({ kid: party.kid, pins: [] });
  });

  it('accepts keys generated with any supported encoding (SDK raw X25519)', () => {
    const x = generateKeyPairSync('x25519');
    const raw = x.privateKey
      .export({ format: 'der', type: 'pkcs8' })
      .subarray(-32)
      .toString('base64');
    const config = parseGatewayCredential(credentialDataOf(party, { encryptionPrivateKey: raw }));
    expect(config.encryptionPublicJwk).toEqual(exportPublicJwk(x.publicKey));
  });
});

describe('parseGatewayCredential: refusals', () => {
  it.each([
    ['plain http', 'http://gateway.example.com'],
    ['a path', 'https://gateway.example.com/v1'],
    ['a query', 'https://gateway.example.com?x=1'],
    ['a fragment', 'https://gateway.example.com#x'],
    ['userinfo', 'https://user@gateway.example.com'],
    ['no host', 'https://'],
    ['a number', 443],
    ['nothing', undefined],
  ])('refuses a gateway URL with %s', (_label, gatewayUrl) => {
    expect(codeOf({ gatewayUrl })).toBe('credential.gateway_url');
  });

  it.each([
    ['a space', 'pty test'],
    ['a slash', 'pty/test'],
    ['a dot segment', '..'],
    ['129 characters', 'p'.repeat(129)],
    ['nothing', ''],
    ['a number', 7],
  ])('refuses a party ID with %s', (_label, partyId) => {
    expect(codeOf({ partyId })).toBe('credential.party_id');
  });

  it.each([['RS256'], ['eddsa'], [''], [undefined]])('refuses signing algorithm %j', (alg) => {
    expect(codeOf({ signingAlgorithm: alg })).toBe('credential.signing_algorithm');
  });

  it('refuses a signing key of the wrong type for the algorithm', () => {
    expect(codeOf({ signingAlgorithm: 'ES256' })).toBe('credential.signing_key');
    expect(codeOf({ signingAlgorithm: 'EdDSA' }, esParty)).toBe('credential.signing_key');
    expect(codeOf({ signingPrivateKey: pemOf(party.encPrivateKey) })).toBe(
      'credential.signing_key',
    );
  });

  it.each([['garbage'], [''], [undefined], [42]])('refuses signing key %j', (key) => {
    expect(codeOf({ signingPrivateKey: key })).toBe('credential.signing_key');
  });

  it('refuses an encryption key that is not X25519', () => {
    expect(codeOf({ encryptionPrivateKey: pemOf(party.signingPrivateKey) })).toBe(
      'credential.encryption_key',
    );
    expect(codeOf({ encryptionPrivateKey: 'garbage' })).toBe('credential.encryption_key');
    expect(codeOf({ encryptionPrivateKey: undefined })).toBe('credential.encryption_key');
  });

  it.each([
    ['a space', 'kid 1'],
    ['257 characters', 'k'.repeat(257)],
    ['non-ASCII', 'kid-é'],
    ['a number', 1],
  ])('refuses a kid with %s', (_label, kid) => {
    expect(codeOf({ kid })).toBe('credential.kid');
  });

  it.each([
    ['a malformed pin', 'sha256/not-base64!'],
    ['a short digest', `sha256/${Buffer.alloc(31).toString('base64')}`],
    ['another hash', `sha1/${Buffer.alloc(32).toString('base64')}`],
    ['17 pins', Array.from({ length: 17 }, () => createTestCertificate().spkiPin).join(',')],
    ['a number', 5],
  ])('refuses TLS pins with %s', (_label, tlsSpkiPins) => {
    expect(codeOf({ tlsSpkiPins })).toBe('credential.tls_pins');
  });

  it.each([[null], ['text'], [[]]])('refuses credential data %j', (data) => {
    expect(errorCode(() => parseGatewayCredential(data), CredentialConfigError)).toBe(
      'credential.data',
    );
  });

  it('names no key material in its errors', () => {
    const pem = pemOf(party.signingPrivateKey);
    const error = thrownBy(() =>
      parseGatewayCredential(credentialDataOf(party, { signingAlgorithm: 'ES256' })),
    ) as Error;
    const body = pem.split('\n')[1] ?? '';
    expect(body.length).toBeGreaterThan(20);
    expect(error.message).not.toContain(body.slice(0, 20));
    expect(error.message).toMatch(/^Signing private key /);
  });
});

describe('parseGatewayCredential: cache', () => {
  it('returns the same parsed config for the same content', () => {
    const data = credentialDataOf(party);
    expect(parseGatewayCredential(data)).toBe(parseGatewayCredential({ ...data }));
  });

  it('parses again when any field changes', () => {
    const first = parseGatewayCredential(credentialDataOf(party));
    const second = parseGatewayCredential(credentialDataOf(party, { kid: 'kid-2' }));
    expect(second).not.toBe(first);
    expect(second.kid).toBe('kid-2');
  });

  it('keeps at most CREDENTIAL_CACHE_SIZE configs, dropping the oldest first', () => {
    const data = credentialDataOf(party, { kid: 'kid-cache-0' });
    const first = parseGatewayCredential(data);
    for (let index = 1; index <= CREDENTIAL_CACHE_SIZE; index += 1) {
      parseGatewayCredential(credentialDataOf(party, { kid: `kid-cache-${String(index)}` }));
    }
    expect(parseGatewayCredential(data)).not.toBe(first);
  });

  it('never caches a refusal', () => {
    const data = credentialDataOf(party, { partyId: 'pty test' });
    expect(errorCode(() => parseGatewayCredential(data), CredentialConfigError)).toBe(
      'credential.party_id',
    );
    expect(errorCode(() => parseGatewayCredential(data), CredentialConfigError)).toBe(
      'credential.party_id',
    );
  });
});

describe('loadGatewayCredential', () => {
  const node: INode = {
    id: 'node-1',
    name: 'Konsulin',
    type: 'n8n-nodes-konsulin.konsulinTrigger',
    typeVersion: 1,
    position: [0, 0],
    parameters: {},
  };

  function contextWith(data: Record<string, unknown>) {
    const requested: string[] = [];
    return {
      requested,
      context: {
        getNode: () => node,
        getCredentials: <T extends object>(type: string): Promise<T> => {
          requested.push(type);
          return Promise.resolve(data as T);
        },
      },
    };
  }

  it('reads the Konsulin Gateway API credential and parses it', async () => {
    const { context, requested } = contextWith(credentialDataOf(party));
    const config = await loadGatewayCredential(context);
    expect(config.partyId).toBe('pty-test-provider');
    expect(requested).toEqual([CREDENTIAL_TYPE]);
  });

  it('turns a refusal into a NodeOperationError with the neutral message', async () => {
    const { context } = contextWith(
      credentialDataOf(party, { gatewayUrl: 'http://x.example.com' }),
    );
    const error = await rejectionOf(loadGatewayCredential(context), NodeOperationError);
    expect(error.message).toMatch(/^Gateway URL must be an https origin/);
    expect(error.node).toBe(node);
  });
});
