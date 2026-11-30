/**
 * Optional TLS public-key pinning for gateway requests (`tlsSpkiPins`):
 * pins are `sha256/<base64>` of the server certificate's
 * SubjectPublicKeyInfo DER (the HPKP pin-sha256 form). Pins are additive:
 * the transport keeps full chain validation, and the check below replaces
 * Node's `checkServerIdentity`, so it verifies the host name itself before
 * comparing the pin.
 *
 * Host names are matched with `X509Certificate.checkHost` / `checkIP`
 * from node:crypto (OpenSSL's RFC 6125 matcher; whole-label wildcards
 * only), not `tls.checkServerIdentity`: `lib/` may import node:crypto
 * only (n8n strict lint), and the pin already binds the expected key.
 *
 * Confirmation is positive: a pinned request is only good when a handshake
 * reached the check and matched (`assertConfirmed` after the response), so
 * a reused session or a proxy that skipped the hook fails closed.
 */
import { X509Certificate, createHash } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

import { decodeBase64 } from '../encoding/base64';
import { timingSafeEqualString } from '../encoding/compare';
import { attempt } from '../errors';
import { GatewayError } from './errors';

/** Most pins a credential may hold. */
export const MAX_PINS = 16;

const PIN_PREFIX = 'sha256/';
const SHA256_BYTES = 32;
const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const HOST_RULES = {
  subject: 'default',
  wildcards: true,
  partialWildcards: false,
  multiLabelWildcards: false,
  singleLabelSubdomains: false,
} as const;

/** The part of a peer certificate the check reads (`tls.PeerCertificate` fits). */
export interface PeerCertificateLike {
  /** The certificate DER. */
  readonly raw: Buffer;
}

/**
 * A per-request pin check. Its members are plain functions (no `this`), so
 * `checkServerIdentity` can be handed to an HTTPS agent as is.
 */
export interface PinCheck {
  /**
   * Node's `checkServerIdentity` hook: returns an Error to abort the
   * handshake (host name or pin mismatch), undefined to accept.
   */
  readonly checkServerIdentity: (host: string, cert: PeerCertificateLike) => Error | undefined;
  /** True once a handshake matched and none failed. */
  readonly wasConfirmed: () => boolean;
  /** Throws GatewayError `gateway.pin_unconfirmed` unless confirmed. */
  readonly assertConfirmed: () => void;
}

function pinOfKey(publicKey: KeyObject): string {
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  return `${PIN_PREFIX}${createHash('sha256').update(spki).digest('base64')}`;
}

function isValidPin(pin: unknown): pin is string {
  if (typeof pin !== 'string' || !pin.startsWith(PIN_PREFIX)) return false;
  const digest = attempt(() => decodeBase64(pin.slice(PIN_PREFIX.length)));
  return digest?.length === SHA256_BYTES;
}

/**
 * Parses configured pins: a list, or one string separated by commas,
 * spaces or line breaks. Duplicates are dropped; no input means no pins.
 *
 * @throws GatewayError `gateway.pin_config` for a malformed pin or more than 16
 */
export function parsePins(input: string | readonly string[]): readonly string[] {
  const items: unknown = typeof input === 'string' ? input.split(/[\s,]+/) : input;
  if (!Array.isArray(items)) throw new GatewayError('gateway.pin_config');
  const pins = (items as readonly unknown[]).filter((item) => item !== '');
  if (pins.length > MAX_PINS || !pins.every(isValidPin)) {
    throw new GatewayError('gateway.pin_config');
  }
  return Object.freeze([...new Set(pins)]);
}

/**
 * The pin of a certificate (DER bytes or PEM text), to configure one.
 *
 * @throws GatewayError `gateway.pin_config` when it is not a certificate
 */
export function spkiPinOfCertificate(certificate: Uint8Array | string): string {
  const x509 = attempt(() => new X509Certificate(certificate));
  if (x509 === undefined) throw new GatewayError('gateway.pin_config');
  return pinOfKey(x509.publicKey);
}

/** True when the certificate names the host (an IP address or a DNS name). */
function namesHost(x509: X509Certificate, host: string): boolean {
  const ip = IPV4.test(host) || host.includes(':');
  const matched = attempt(() => (ip ? x509.checkIP(host) : x509.checkHost(host, HOST_RULES)));
  return matched !== undefined;
}

/**
 * Creates the pin check for one request.
 *
 * @throws GatewayError `gateway.pin_config` for no pins or a malformed one
 */
export function createPinCheck(pins: readonly string[]): PinCheck {
  const expected = parsePins(pins);
  if (expected.length === 0) throw new GatewayError('gateway.pin_config');
  let confirmed = false;
  let failed = false;
  const refuse = (code: 'gateway.pin_mismatch' | 'gateway.hostname'): GatewayError => {
    failed = true;
    return new GatewayError(code);
  };
  const wasConfirmed = (): boolean => confirmed && !failed;
  return {
    checkServerIdentity: (host, cert) => {
      const x509 = attempt(() => new X509Certificate(cert.raw));
      if (x509 === undefined) return refuse('gateway.pin_mismatch');
      if (!namesHost(x509, host)) return refuse('gateway.hostname');
      const actual = pinOfKey(x509.publicKey);
      // Every pin is compared; no early exit on a match.
      const matched = expected.reduce(
        (found, pin) => timingSafeEqualString(pin, actual) || found,
        false,
      );
      if (!matched) return refuse('gateway.pin_mismatch');
      confirmed = true;
      return undefined;
    },
    wasConfirmed,
    assertConfirmed: () => {
      if (!wasConfirmed()) throw new GatewayError('gateway.pin_unconfirmed');
    },
  };
}
