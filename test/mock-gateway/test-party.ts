/**
 * Party identities for tests that talk to the mock gateway: keys are
 * generated per call, kids are RFC 7638 thumbprints unless overridden.
 */
import { generateKeyPairSync } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

import type { JwsAlgorithm } from '../../lib/jws/sign';
import { exportPublicJwk, jwkThumbprint } from '../../lib/keys/jwk';
import type { PartyRegistration } from './parties';

/** A party with a signing key pair and, optionally, an X25519 key pair. */
export interface TestParty {
  readonly partyId: string;
  readonly alg: JwsAlgorithm;
  readonly kid: string;
  readonly signingPrivateKey: KeyObject;
  readonly signingPublicKey: KeyObject;
  readonly encPrivateKey: KeyObject | undefined;
  readonly encPublicKey: KeyObject | undefined;
}

/** Options of {@link createTestParty}. */
export interface TestPartyOptions {
  readonly alg?: JwsAlgorithm;
  /** Default: the thumbprint of the signing public key. */
  readonly kid?: string;
  /** Default true. */
  readonly withEncKey?: boolean;
}

/** Generates a party: Ed25519 (EdDSA) or P-256 (ES256) signing key, X25519 encryption key. */
export function createTestParty(partyId: string, options: TestPartyOptions = {}): TestParty {
  const alg = options.alg ?? 'EdDSA';
  const signing =
    alg === 'EdDSA'
      ? generateKeyPairSync('ed25519')
      : generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const enc = options.withEncKey === false ? undefined : generateKeyPairSync('x25519');
  return {
    partyId,
    alg,
    kid: options.kid ?? jwkThumbprint(exportPublicJwk(signing.publicKey)),
    signingPrivateKey: signing.privateKey,
    signingPublicKey: signing.publicKey,
    encPrivateKey: enc?.privateKey,
    encPublicKey: enc?.publicKey,
  };
}

/** The registration the mock gateway needs for a test party (public keys only). */
export function registrationOf(party: TestParty): PartyRegistration {
  return {
    partyId: party.partyId,
    alg: party.alg,
    kid: party.kid,
    signingPublicKey: party.signingPublicKey,
    ...(party.encPublicKey === undefined ? {} : { encPublicKey: party.encPublicKey }),
  };
}
