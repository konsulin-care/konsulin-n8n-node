/**
 * The Konsulin Gateway API credential, parsed and validated once: the
 * gateway origin (https only), our party id, the signing key for the
 * chosen algorithm and its kid (default: the RFC 7638 thumbprint), the
 * single X25519 encryption key, and optional TLS SPKI pins.
 *
 * Parsed configs are cached in memory, keyed by the SHA-256 of the raw
 * fields, so keys are not re-parsed for every request. Errors carry a
 * field code and a constant message, never any field value.
 */
import { createHash } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

import { NodeOperationError } from 'n8n-workflow';
import type { FunctionsBase } from 'n8n-workflow';

import { KonsulinError, attempt } from '../../lib/errors';
import { isSafePathId, parseGatewayOrigin } from '../../lib/gateway/request-url';
import { parsePins } from '../../lib/gateway/spki-pin';
import type { JwsAlgorithm } from '../../lib/jws/sign';
import { jwkThumbprint } from '../../lib/keys/jwk';
import type { PublicJwk } from '../../lib/keys/jwk';
import { parsePrivateKey } from '../../lib/keys/private-key';

/** The credential type name, as nodes request it. */
export const CREDENTIAL_NAME = 'konsulinGatewayApi';

/** Most parsed credentials kept in memory; the oldest goes first. */
export const CREDENTIAL_CACHE_SIZE = 64;

/** A parsed, validated credential. */
export interface GatewayCredential {
  /** Canonical https origin, e.g. `https://gateway.example.com`. */
  readonly origin: string;
  /** Our party id: the audience we accept and the issuer we sign as. */
  readonly partyId: string;
  readonly alg: JwsAlgorithm;
  /** The kid of our signing key: the override, or the RFC 7638 thumbprint. */
  readonly kid: string;
  readonly signingKey: KeyObject;
  readonly signingPublicJwk: PublicJwk;
  /** Our X25519 private key. */
  readonly encryptionKey: KeyObject;
  readonly encryptionPublicJwk: PublicJwk;
  /** `sha256/<base64>` SPKI pins; empty when none are configured. */
  readonly pins: readonly string[];
}

/** Reason codes of {@link CredentialConfigError}. */
export type CredentialConfigErrorCode =
  | 'credential.data'
  | 'credential.gateway_url'
  | 'credential.party_id'
  | 'credential.signing_algorithm'
  | 'credential.signing_key'
  | 'credential.kid'
  | 'credential.encryption_key'
  | 'credential.tls_pins';

const MESSAGES: Readonly<Record<CredentialConfigErrorCode, string>> = {
  'credential.data': 'Konsulin Gateway API credential data is missing',
  'credential.gateway_url':
    'Gateway URL must be an https origin, such as https://gateway.example.com, with no path, query or credentials',
  'credential.party_id': 'Party ID must be 1 to 128 characters of A-Z a-z 0-9 . _ : -',
  'credential.signing_algorithm': 'Signing algorithm must be EdDSA or ES256',
  'credential.signing_key':
    'Signing private key must be an unencrypted PKCS#8 PEM, private JWK or raw key of the signing algorithm',
  'credential.kid':
    'Key ID must be empty (to use the key thumbprint) or 1 to 256 printable ASCII characters',
  'credential.encryption_key':
    'Encryption private key must be an unencrypted X25519 PKCS#8 PEM, private JWK or raw key',
  'credential.tls_pins':
    'TLS pins must be up to 16 entries of sha256/<base64 of 32 bytes>, separated by commas or line breaks',
};

/** An invalid credential field. Never carries the field's value. */
export class CredentialConfigError extends KonsulinError {
  declare readonly code: CredentialConfigErrorCode;

  /** @param code - which field is invalid */
  constructor(code: CredentialConfigErrorCode) {
    super(code, MESSAGES[code]);
  }
}

const CURVE_FOR_ALG = { EdDSA: 'Ed25519', ES256: 'P-256' } as const;
const KID = /^[\x21-\x7e]{1,256}$/;

/** The raw credential fields, as strings. */
interface RawFields {
  readonly gatewayUrl: string;
  readonly partyId: string;
  readonly signingAlgorithm: string;
  readonly signingPrivateKey: string;
  readonly kid: string;
  readonly encryptionPrivateKey: string;
  readonly tlsSpkiPins: string;
}

/** Each field, its error code, and whether it may be absent (read as ''). */
const FIELDS: readonly (readonly [keyof RawFields, CredentialConfigErrorCode, boolean])[] = [
  ['gatewayUrl', 'credential.gateway_url', false],
  ['partyId', 'credential.party_id', false],
  ['signingAlgorithm', 'credential.signing_algorithm', false],
  ['signingPrivateKey', 'credential.signing_key', false],
  ['kid', 'credential.kid', true],
  ['encryptionPrivateKey', 'credential.encryption_key', false],
  ['tlsSpkiPins', 'credential.tls_pins', true],
];

/** How reading a credential ended: its config, or the first invalid field. */
export type GatewayCredentialResult =
  | { readonly ok: true; readonly config: GatewayCredential }
  | { readonly ok: false; readonly error: CredentialConfigError };

const CACHE = new Map<string, GatewayCredential>();

/** The raw fields as strings, or the code of the first field that is not one. */
function readFields(data: unknown): RawFields | CredentialConfigErrorCode {
  if (typeof data !== 'object' || data === null || Array.isArray(data)) return 'credential.data';
  const record = data as Record<string, unknown>;
  const fields: Record<string, string> = {};
  for (const [name, code, optional] of FIELDS) {
    const value = Object.hasOwn(record, name) ? record[name] : undefined;
    if (value === undefined && optional) {
      fields[name] = '';
      continue;
    }
    if (typeof value !== 'string') return code;
    fields[name] = value;
  }
  return fields as unknown as RawFields;
}

function isAlgorithm(value: string): value is JwsAlgorithm {
  return value === 'EdDSA' || value === 'ES256';
}

/** Parses every field, in form order; the first invalid one is reported. */
function parseFields(raw: RawFields): GatewayCredential | CredentialConfigErrorCode {
  const origin = attempt(() => parseGatewayOrigin(raw.gatewayUrl));
  if (origin === undefined) return 'credential.gateway_url';
  if (!isSafePathId(raw.partyId)) return 'credential.party_id';
  const alg = raw.signingAlgorithm;
  if (!isAlgorithm(alg)) return 'credential.signing_algorithm';
  const signing = attempt(() => parsePrivateKey(raw.signingPrivateKey, CURVE_FOR_ALG[alg]));
  if (signing === undefined) return 'credential.signing_key';
  const kidOverride = raw.kid.trim();
  if (kidOverride !== '' && !KID.test(kidOverride)) return 'credential.kid';
  const encryption = attempt(() => parsePrivateKey(raw.encryptionPrivateKey, 'X25519'));
  if (encryption === undefined) return 'credential.encryption_key';
  const pins = attempt(() => parsePins(raw.tlsSpkiPins));
  if (pins === undefined) return 'credential.tls_pins';
  return Object.freeze({
    origin,
    partyId: raw.partyId,
    alg,
    kid: kidOverride === '' ? jwkThumbprint(signing.publicJwk) : kidOverride,
    signingKey: signing.privateKey,
    signingPublicJwk: signing.publicJwk,
    encryptionKey: encryption.privateKey,
    encryptionPublicJwk: encryption.publicJwk,
    pins,
  });
}

/** SHA-256 of the raw fields (kept in memory only, as a cache key). */
function digestOf(raw: RawFields): string {
  const values = FIELDS.map(([name]) => raw[name]);
  return createHash('sha256').update(JSON.stringify(values)).digest('hex');
}

function refused(code: CredentialConfigErrorCode): GatewayCredentialResult {
  return { ok: false, error: new CredentialConfigError(code) };
}

/**
 * Reads decrypted credential data: a frozen, cached config (the same
 * object for the same content), or the first invalid field. Refusals are
 * never cached.
 *
 * @param data - the decrypted credential data, as n8n hands it over
 */
export function readGatewayCredential(data: unknown): GatewayCredentialResult {
  const raw = readFields(data);
  if (typeof raw === 'string') return refused(raw);
  const digest = digestOf(raw);
  const cached = CACHE.get(digest);
  if (cached !== undefined) return { ok: true, config: cached };
  const config = parseFields(raw);
  if (typeof config === 'string') return refused(config);
  CACHE.set(digest, config);
  for (const key of CACHE.keys()) {
    if (CACHE.size <= CREDENTIAL_CACHE_SIZE) break;
    CACHE.delete(key);
  }
  return { ok: true, config };
}

/**
 * Like {@link readGatewayCredential}, but throws the refusal.
 *
 * @throws CredentialConfigError for the first invalid field
 */
export function parseGatewayCredential(data: unknown): GatewayCredential {
  const result = readGatewayCredential(data);
  if (!result.ok) throw result.error;
  return result.config;
}

/**
 * Reads the node's Konsulin Gateway API credential and parses it.
 *
 * @throws NodeOperationError with the field's neutral message when the
 *   credential is invalid (errors of `getCredentials` pass through)
 */
export async function loadGatewayCredential(
  context: Pick<FunctionsBase, 'getCredentials' | 'getNode'>,
): Promise<GatewayCredential> {
  const result = readGatewayCredential(await context.getCredentials(CREDENTIAL_NAME));
  if (!result.ok) throw new NodeOperationError(context.getNode(), result.error.message);
  return result.config;
}
