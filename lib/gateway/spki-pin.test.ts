import { X509Certificate, createHash } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { errorCode, thrownBy } from '../../test/helpers/errors';
import { createTestCertificate } from '../../test/helpers/x509';
import { GatewayError } from './errors';
import { MAX_PINS, createPinCheck, parsePins, spkiPinOfCertificate } from './spki-pin';

const cert = createTestCertificate({ dnsNames: ['gateway.example.com', 'localhost'] });
const other = createTestCertificate({ dnsNames: ['gateway.example.com'] });
const pinOf = (bytes: number, fill = 7): string =>
  `sha256/${Buffer.alloc(bytes, fill).toString('base64')}`;

describe('test certificates (helper)', () => {
  it('parse as X.509 with the requested names and the advertised SPKI pin', () => {
    const x509 = new X509Certificate(cert.der);
    expect(x509.checkHost('gateway.example.com')).toBe('gateway.example.com');
    expect(x509.checkHost('localhost')).toBe('localhost');
    expect(x509.ca).toBe(true);
    expect(x509.verify(cert.publicKey)).toBe(true);
    const spki = x509.publicKey.export({ type: 'spki', format: 'der' });
    expect(cert.spkiPin).toBe(`sha256/${createHash('sha256').update(spki).digest('base64')}`);
    expect(new X509Certificate(cert.certPem).fingerprint256).toBe(x509.fingerprint256);
  });
});

describe('parsePins', () => {
  it('accepts sha256/<base64 of 32 bytes>, from a list or a separated string', () => {
    expect(parsePins([cert.spkiPin])).toEqual([cert.spkiPin]);
    expect(parsePins(`${cert.spkiPin}, ${other.spkiPin}\n${pinOf(32)}`)).toEqual([
      cert.spkiPin,
      other.spkiPin,
      pinOf(32),
    ]);
    expect(Object.isFrozen(parsePins([cert.spkiPin]))).toBe(true);
  });

  it('drops duplicates and treats an empty input as no pins', () => {
    expect(parsePins([cert.spkiPin, cert.spkiPin])).toEqual([cert.spkiPin]);
    expect(parsePins('')).toEqual([]);
    expect(parsePins(' ,\n ')).toEqual([]);
    expect(parsePins([])).toEqual([]);
  });

  it(`accepts up to ${String(MAX_PINS)} pins`, () => {
    const pins = Array.from({ length: MAX_PINS }, (_, index) => pinOf(32, index));
    expect(parsePins(pins)).toHaveLength(16);
    expect(errorCode(() => parsePins([...pins, pinOf(32, 99)]), GatewayError)).toBe(
      'gateway.pin_config',
    );
  });

  it.each([
    ['another prefix', `SHA256/${Buffer.alloc(32).toString('base64')}`],
    ['sha1', `sha1/${Buffer.alloc(20).toString('base64')}`],
    ['no prefix', Buffer.alloc(32).toString('base64')],
    ['31 bytes', pinOf(31)],
    ['33 bytes', pinOf(33)],
    ['base64url', `sha256/${Buffer.alloc(32, 0xfb).toString('base64url')}`],
    ['missing padding', `sha256/${Buffer.alloc(32).toString('base64').replace('=', '')}`],
    ['inner whitespace in the value', `sha256/ ${Buffer.alloc(32).toString('base64')}`],
  ])('refuses %s', (_label, pin) => {
    expect(errorCode(() => parsePins([pin]), GatewayError)).toBe('gateway.pin_config');
  });

  it('refuses non-string entries and other input types', () => {
    expect(errorCode(() => parsePins([7] as never), GatewayError)).toBe('gateway.pin_config');
    expect(errorCode(() => parsePins({} as never), GatewayError)).toBe('gateway.pin_config');
  });
});

describe('spkiPinOfCertificate', () => {
  it('computes the pin of a DER or PEM certificate', () => {
    expect(spkiPinOfCertificate(cert.der)).toBe(cert.spkiPin);
    expect(spkiPinOfCertificate(cert.certPem)).toBe(cert.spkiPin);
  });

  it('refuses something that is not a certificate', () => {
    expect(errorCode(() => spkiPinOfCertificate(Buffer.from('nope')), GatewayError)).toBe(
      'gateway.pin_config',
    );
  });
});

describe('createPinCheck', () => {
  it('refuses an empty or invalid pin list', () => {
    expect(errorCode(() => createPinCheck([]), GatewayError)).toBe('gateway.pin_config');
    expect(errorCode(() => createPinCheck([pinOf(31)]), GatewayError)).toBe('gateway.pin_config');
  });

  it('confirms a certificate for the host whose public key matches a pin', () => {
    const check = createPinCheck([pinOf(32), cert.spkiPin]);
    expect(check.wasConfirmed()).toBe(false);
    expect(check.checkServerIdentity('gateway.example.com', { raw: cert.der })).toBeUndefined();
    expect(check.wasConfirmed()).toBe(true);
    expect(() => {
      check.assertConfirmed();
    }).not.toThrow();
  });

  it('returns a mismatch error for a certificate matching no pin', () => {
    const check = createPinCheck([cert.spkiPin]);
    const error = check.checkServerIdentity('gateway.example.com', { raw: other.der });
    expect(error).toBeInstanceOf(GatewayError);
    expect((error as GatewayError).code).toBe('gateway.pin_mismatch');
    expect(check.wasConfirmed()).toBe(false);
  });

  it('detects an unconfirmed request: no handshake reached the check', () => {
    const check = createPinCheck([cert.spkiPin]);
    const error = thrownBy(() => {
      check.assertConfirmed();
    });
    expect(error).toBeInstanceOf(GatewayError);
    expect((error as GatewayError).code).toBe('gateway.pin_unconfirmed');
  });

  it('still checks the host name: a pinned key for another host is refused', () => {
    const check = createPinCheck([cert.spkiPin]);
    const error = check.checkServerIdentity('evil.example.com', { raw: cert.der });
    expect((error as GatewayError).code).toBe('gateway.hostname');
    expect(check.wasConfirmed()).toBe(false);
  });

  it('stays unconfirmed once any check failed, even after a match', () => {
    const check = createPinCheck([cert.spkiPin]);
    check.checkServerIdentity('gateway.example.com', { raw: cert.der });
    check.checkServerIdentity('gateway.example.com', { raw: other.der });
    expect(check.wasConfirmed()).toBe(false);
    check.checkServerIdentity('gateway.example.com', { raw: cert.der });
    expect(check.wasConfirmed()).toBe(false);
  });

  it('refuses a peer certificate that does not parse', () => {
    const check = createPinCheck([cert.spkiPin]);
    const error = check.checkServerIdentity('gateway.example.com', { raw: Buffer.from('x') });
    expect((error as GatewayError).code).toBe('gateway.pin_mismatch');
  });

  it('matches IP hosts against IP address names only', () => {
    const ipCert = createTestCertificate({ dnsNames: [], ipAddresses: ['127.0.0.1', '::1'] });
    const check = (): ReturnType<typeof createPinCheck> => createPinCheck([ipCert.spkiPin]);
    expect(check().checkServerIdentity('127.0.0.1', { raw: ipCert.der })).toBeUndefined();
    expect(check().checkServerIdentity('::1', { raw: ipCert.der })).toBeUndefined();
    for (const host of ['127.0.0.2', '::2', '999.0.0.1']) {
      const error = check().checkServerIdentity(host, { raw: ipCert.der });
      expect((error as GatewayError).code).toBe('gateway.hostname');
    }
  });

  it('allows a whole-label wildcard but not a partial or multi-label one', () => {
    const wildcard = createTestCertificate({ dnsNames: ['*.example.com', 'g*.example.org'] });
    const check = (): ReturnType<typeof createPinCheck> => createPinCheck([wildcard.spkiPin]);
    expect(
      check().checkServerIdentity('gateway.example.com', { raw: wildcard.der }),
    ).toBeUndefined();
    for (const host of ['a.b.example.com', 'gateway.example.org', '']) {
      const error = check().checkServerIdentity(host, { raw: wildcard.der });
      expect((error as GatewayError).code).toBe('gateway.hostname');
    }
  });
});
