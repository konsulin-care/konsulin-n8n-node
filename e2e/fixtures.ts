/**
 * What the smoke test generates for its run, all at run time and only in
 * the run's temp directory (removed afterwards): a self-signed TLS
 * certificate for gateway.example.com made by openssl (it doubles as the
 * test CA n8n trusts), the parties' keys, and the n8n credentials file.
 */
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

import { spkiPinOfCertificate } from '../lib/gateway/spki-pin';
import { createTestParty } from '../test/mock-gateway/test-party';
import type { TestParty } from '../test/mock-gateway/test-party';
import { CALLER, SELF } from '../test/helpers/gateway-tokens';
import { CREDENTIALS } from './workflows';

/** The host name of the gateway, as the credential and the certificate name it. */
export const GATEWAY_HOST = 'gateway.example.com';

/** The gateway's TLS material. */
export interface Tls {
  readonly certPem: string;
  readonly keyPem: string;
  /** The `sha256/<base64>` SPKI pin of the certificate's key. */
  readonly pin: string;
}

/**
 * Creates a P-256 self-signed CA certificate for {@link GATEWAY_HOST} with
 * openssl: the key stays in `keyDir` (owner only), the certificate goes to
 * `caDir/cert.pem` (world-readable, for the n8n container).
 */
export function createTls(keyDir: string, caDir: string): Tls {
  mkdirSync(keyDir, { recursive: true, mode: 0o700 });
  mkdirSync(caDir, { recursive: true, mode: 0o755 });
  chmodSync(caDir, 0o755);
  const keyFile = join(keyDir, 'gateway-key.pem');
  const certFile = join(caDir, 'cert.pem');
  execFileSync(
    'openssl',
    [
      ...['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1'],
      ...['-nodes', '-keyout', keyFile, '-out', certFile, '-days', '1'],
      ...['-subj', `/CN=${GATEWAY_HOST}`, '-addext', `subjectAltName=DNS:${GATEWAY_HOST}`],
      ...['-addext', 'basicConstraints=critical,CA:TRUE'],
    ],
    { stdio: 'ignore' },
  );
  chmodSync(keyFile, 0o600);
  chmodSync(certFile, 0o644);
  const certPem = readFileSync(certFile, 'utf8');
  return { certPem, keyPem: readFileSync(keyFile, 'utf8'), pin: spkiPinOfCertificate(certPem) };
}

/** Our party (the n8n credential) and the caller, with fresh keys. */
export interface Parties {
  readonly provider: TestParty;
  readonly caller: TestParty;
}

/** Generates both parties. */
export function createParties(): Parties {
  return { provider: createTestParty(SELF), caller: createTestParty(CALLER) };
}

function pem(party: TestParty, which: 'signing' | 'enc'): string {
  const key = which === 'signing' ? party.signingPrivateKey : party.encPrivateKey;
  if (key === undefined) throw new Error(`${party.partyId} has no ${which} key`);
  return key.export({ format: 'pem', type: 'pkcs8' }).toString();
}

/**
 * Writes the n8n credentials file: our party's credential with the right
 * pin, and the same keys with a pin that matches no key (for the TLS
 * check). Readable by the n8n container, deleted once imported.
 */
export function writeCredentials(
  filesDir: string,
  provider: TestParty,
  origin: string,
  pin: string,
): string {
  const wrongPin = `sha256/${randomBytes(32).toString('base64')}`;
  const data = (pins: string): Record<string, string> => ({
    gatewayUrl: origin,
    partyId: provider.partyId,
    signingAlgorithm: provider.alg,
    signingPrivateKey: pem(provider, 'signing'),
    kid: '',
    encryptionPrivateKey: pem(provider, 'enc'),
    tlsSpkiPins: pins,
  });
  const credentials = [
    { id: CREDENTIALS.pinned, name: 'Konsulin E2E', type: 'konsulinGatewayApi', data: data(pin) },
    {
      id: CREDENTIALS.wrongPin,
      name: 'Konsulin E2E wrong pin',
      type: 'konsulinGatewayApi',
      data: data(wrongPin),
    },
  ];
  const file = join(filesDir, 'credentials.json');
  writeFileSync(file, JSON.stringify(credentials), { mode: 0o644 });
  chmodSync(file, 0o644);
  return file;
}
