/**
 * Test-only gateway token minting. Keys are generated per run; tokens are
 * signed with node:crypto directly (not with lib/jws), so token tests do
 * not depend on the signer they could otherwise share a bug with.
 */
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

import { exportPublicJwk, jwkThumbprint } from '../../lib/keys/jwk';
import type { GatewayKeyResolver, KeyResolution } from '../../lib/tokens/verify';

/** Our party (the token audience). */
export const SELF = 'pty-test-provider';
/** The invoking party (delivery and result `sub`). */
export const CALLER = 'pty-test-caller';
/** Any other party. */
export const OTHER = 'pty-test-other';
/** The service of the test listing. */
export const SERVICE = 'svc-test';
/** A fixed clock, in Unix seconds. */
export const NOW = 1_767_225_600;

type Members = Record<string, unknown>;

/** base64url of the UTF-8 JSON of `value` (a string is taken as is). */
export function segment(value: unknown): string {
  const text = typeof value === 'string' ? value : JSON.stringify(value);
  return Buffer.from(text, 'utf8').toString('base64url');
}

/** Signs `<header>.<claims>` with Ed25519 and returns the compact JWS. */
export function encodeJws(header: unknown, claims: unknown, privateKey: KeyObject): string {
  const input = `${segment(header)}.${segment(claims)}`;
  return `${input}.${sign(null, Buffer.from(input), privateKey).toString('base64url')}`;
}

/** base64url SHA-256 of the exact body bytes (the `body_sha256` claim). */
export function bodySha256(body: Uint8Array): string {
  return createHash('sha256').update(body).digest('base64url');
}

/** A per-run gateway signing key with a resolver that knows only its kid. */
export interface TestGateway {
  readonly kid: string;
  readonly privateKey: KeyObject;
  readonly publicKey: KeyObject;
  /** Resolves the gateway kid to its key, anything else to unknown. */
  readonly resolveKey: GatewayKeyResolver;
  /** Every kid the resolver was asked for, in order. */
  readonly asked: string[];
  /**
   * Mints a token of `typ` with these claims (an object, or raw JSON text);
   * header members can be overridden or removed (undefined).
   */
  mint(typ: string, claims: Members | string, header?: Members): string;
}

/** Creates a gateway with a fresh Ed25519 key whose kid is its RFC 7638 thumbprint. */
export function createTestGateway(): TestGateway {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const kid = jwkThumbprint(exportPublicJwk(publicKey));
  const asked: string[] = [];
  const resolveKey = (requested: string): Promise<KeyResolution> => {
    asked.push(requested);
    return Promise.resolve(
      requested === kid ? { kind: 'key', key: publicKey } : { kind: 'unknown' },
    );
  };
  return {
    kid,
    privateKey,
    publicKey,
    resolveKey,
    asked,
    mint: (typ, claims, header = {}) =>
      encodeJws({ alg: 'EdDSA', kid, typ, ...header }, claims, privateKey),
  };
}

/** A resolver that always answers `resolution`. */
export function fixedResolver(resolution: KeyResolution): GatewayKeyResolver {
  return () => Promise.resolve(resolution);
}

/** Valid ks-delivery+jwt claims for `body`, issued at NOW, with overrides. */
export function deliveryClaims(body: Uint8Array, overrides: Members = {}): Members {
  return {
    aud: SELF,
    body_sha256: bodySha256(body),
    exp: NOW + 300,
    iat: NOW,
    iss: 'gateway',
    listing_id: 'lst-test',
    mode: 'async',
    payment_id: 'pay-test',
    purpose: 'webhook-delivery',
    service: SERVICE,
    sub: CALLER,
    user_ref: 'usr-test',
    webhook_id: 'wh-test-delivery',
    ...overrides,
  };
}

/** Valid ks-event+jwt claims for `body`, issued at NOW, with overrides. */
export function eventClaims(body: Uint8Array, overrides: Members = {}): Members {
  return {
    aud: SELF,
    body_sha256: bodySha256(body),
    exp: NOW + 300,
    iat: NOW,
    iss: 'gateway',
    purpose: 'service-result',
    sub: 'gateway',
    webhook_id: 'wh-test-event',
    ...overrides,
  };
}

/** Valid ks-result+jwt claims, issued at NOW, with overrides. */
export function resultClaims(overrides: Members = {}): Members {
  return {
    aud: SELF,
    exp: NOW + 900,
    iat: NOW,
    iss: 'gateway',
    jti: 'jti-test-result',
    purpose: 'webhook-result',
    sub: CALLER,
    webhook_id: 'wh-test-delivery',
    ...overrides,
  };
}
