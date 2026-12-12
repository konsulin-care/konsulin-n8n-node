/**
 * The credential test of Konsulin Gateway API (wired as the nodes'
 * `methods.credentialTest`, see `testedBy`). It parses the credential,
 * then fetches two public documents over the credential's TLS rules: the
 * gateway JWKS, which must hold a signing key, and our party JWKS, which
 * must publish our signing key under our kid and our single X25519
 * encryption key, both matching the credential's keys. Results carry
 * constant, neutral messages: never a key, a kid or a response body.
 */
import type {
  ICredentialTestFunctions,
  ICredentialsDecrypted,
  INodeCredentialTestResult,
} from 'n8n-workflow';

import { attempt } from '../../lib/errors';
import type { GatewayError } from '../../lib/gateway/errors';
import { buildGatewayUrl } from '../../lib/gateway/request-url';
import { DEFAULT_TIMEOUT_MS, sendAttempt } from '../../lib/gateway/transport';
import type { AttemptResult, Transport } from '../../lib/gateway/transport';
import { jwkThumbprint } from '../../lib/keys/jwk';
import type { PublicJwk } from '../../lib/keys/jwk';
import { MAX_JWKS_BYTES, parseJwks } from '../../lib/keys/jwks';
import type { Jwks } from '../../lib/keys/jwks';
import { selectSingleEncKey } from '../../lib/keys/select';
import { readGatewayCredential } from './credential-config';
import type { GatewayCredential } from './credential-config';
import { legacyRequestTransport } from './transport';

/** Which document a check fetched. */
type Document = 'gateway' | 'party';

const OK_MESSAGE =
  "Connection successful: the gateway publishes this party's signing and encryption keys";
const UNREACHABLE = 'The gateway could not be reached';

/** Neutral messages for the TLS refusals of a pinned transport. */
const TLS_MESSAGES: Readonly<Record<string, string>> = {
  'gateway.pin_mismatch': 'The gateway TLS key matches no configured pin',
  'gateway.hostname': 'The gateway TLS certificate does not match its host name',
  'gateway.pin_unconfirmed': 'The gateway TLS key could not be confirmed against the pins',
};

/** A failed check: the message to show. */
class CheckFailure {
  constructor(readonly message: string) {}
}

function result(status: 'OK' | 'Error', message: string): INodeCredentialTestResult {
  return { status, message };
}

/** The message for a request that ended without a usable response. */
function sendFailure(error: GatewayError, document: Document): CheckFailure {
  if (error.code === 'gateway.response_size') {
    return new CheckFailure(`The ${document} JWKS exceeds the size limit`);
  }
  return new CheckFailure(TLS_MESSAGES[error.code] ?? UNREACHABLE);
}

/** GETs and parses a JWKS; a failure is returned as a CheckFailure. */
async function fetchJwks(
  transport: Transport,
  url: string,
  document: Document,
): Promise<Jwks | CheckFailure> {
  const sent = await sendAttempt(transport, {
    method: 'GET',
    url,
    headers: { Accept: 'application/json' },
    timeoutMs: DEFAULT_TIMEOUT_MS,
    maxResponseBytes: MAX_JWKS_BYTES,
  }).then(
    (outcome: AttemptResult) => outcome,
    // sendAttempt rejects only with a GatewayError (it maps anything else).
    (error: unknown) => sendFailure(error as GatewayError, document),
  );
  if (sent instanceof CheckFailure) return sent;
  if (sent.kind === 'in_transit') return new CheckFailure(UNREACHABLE);
  const { status, body } = sent.response;
  if (status === 404 && document === 'party') {
    return new CheckFailure('The gateway does not know this party ID');
  }
  if (status !== 200) {
    return new CheckFailure(`The ${document} JWKS request failed with status ${String(status)}`);
  }
  return attempt(() => parseJwks(body)) ?? new CheckFailure(`The ${document} JWKS is malformed`);
}

function sameKey(a: PublicJwk, b: PublicJwk): boolean {
  return jwkThumbprint(a) === jwkThumbprint(b);
}

/** Our party JWKS must publish our signing key under our kid and our encryption key. */
function checkPartyKeys(jwks: Jwks, config: GatewayCredential): CheckFailure | undefined {
  // The enrollment contract publishes the X25519 encryption key under the
  // same kid as the signing key, so encryption keys are left out here
  // (parsing requires every X25519 key to carry `use` enc).
  const signing = jwks.keys.filter((key) => key.use !== 'enc' && key.kid === config.kid);
  const [published] = signing;
  if (signing.length !== 1 || published === undefined) {
    return new CheckFailure("The party JWKS does not publish the credential's signing key ID");
  }
  if (!sameKey(published.jwk, config.signingPublicJwk)) {
    return new CheckFailure(
      'The signing key published under this key ID does not match the credential',
    );
  }
  const enc = attempt(() => selectSingleEncKey(jwks));
  if (enc === undefined) {
    return new CheckFailure('The party JWKS does not hold exactly one X25519 encryption key');
  }
  if (!sameKey(enc.jwk, config.encryptionPublicJwk)) {
    return new CheckFailure('The published encryption key does not match the credential');
  }
  return undefined;
}

async function check(
  data: unknown,
  transportFor: (pins: readonly string[]) => Transport,
): Promise<INodeCredentialTestResult> {
  const read = readGatewayCredential(data);
  if (!read.ok) return result('Error', read.error.message);
  const { config } = read;
  const transport = transportFor(config.pins);
  const gateway = await fetchJwks(transport, `${config.origin}/.well-known/jwks`, 'gateway');
  if (gateway instanceof CheckFailure) return result('Error', gateway.message);
  const signs = gateway.keys.some(
    (key) => key.jwk.crv === 'Ed25519' && (key.use === undefined || key.use === 'sig'),
  );
  if (!signs) return result('Error', 'The gateway JWKS holds no signing key');
  const path = `/v1/parties/${encodeURIComponent(config.partyId)}/jwks`;
  const party = await fetchJwks(transport, buildGatewayUrl(config.origin, path), 'party');
  if (party instanceof CheckFailure) return result('Error', party.message);
  const refusal = checkPartyKeys(party, config);
  return refusal === undefined ? result('OK', OK_MESSAGE) : result('Error', refusal.message);
}

/**
 * Tests decrypted credential data against its gateway (see the module
 * comment). Never throws.
 *
 * @param data - the decrypted credential data
 * @param transportFor - builds the transport for the credential's pins
 */
export async function checkGatewayCredential(
  data: unknown,
  transportFor: (pins: readonly string[]) => Transport,
): Promise<INodeCredentialTestResult> {
  return await new Promise<INodeCredentialTestResult>((resolve) => {
    resolve(check(data, transportFor));
  }).catch(() => result('Error', 'The credential test failed unexpectedly'));
}

/**
 * The `konsulinGatewayApiTest` credential test method. n8n gives a
 * credential test only the legacy request helper, so the transport is
 * built on it (with the same TLS rules as every other gateway request).
 */
export async function konsulinGatewayApiTest(
  this: ICredentialTestFunctions,
  credential: ICredentialsDecrypted,
): Promise<INodeCredentialTestResult> {
  return await checkGatewayCredential(credential.data, (pins) =>
    legacyRequestTransport(this.helpers, pins),
  );
}
