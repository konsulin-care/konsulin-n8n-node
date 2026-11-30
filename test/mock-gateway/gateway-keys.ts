/**
 * The mock gateway's signing keys: Ed25519, generated per instance, kid =
 * RFC 7638 thumbprint (as the gateway does). Keys can be added, activated
 * and unpublished to drive rotation scenarios; an unpublished key keeps
 * its private half so tests can mint tokens that no longer verify.
 */
import { generateKeyPairSync } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

import { exportPublicJwk, jwkThumbprint } from '../../lib/keys/jwk';

/** One generated gateway signing key. */
export interface GatewayKey {
  readonly kid: string;
  readonly privateKey: KeyObject;
  readonly publicKey: KeyObject;
}

/** One published JWK, as `GET /.well-known/jwks` serves it. */
export interface GatewaySigningJwk {
  readonly kty: 'OKP';
  readonly crv: 'Ed25519';
  readonly kid: string;
  readonly x: string;
  readonly alg: 'EdDSA';
  readonly use: 'sig';
}

/** The gateway's signing keys, in order of creation. */
export class GatewayKeyRing {
  readonly #keys = new Map<string, GatewayKey>();
  #published: string[] = [];
  #active = '';

  constructor() {
    this.add();
  }

  /** Kid of the key minters sign with by default. */
  get activeKid(): string {
    return this.#active;
  }

  /** Generates and publishes a key; it becomes active unless `activate` is false. */
  add({ activate = true }: { activate?: boolean } = {}): string {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const kid = jwkThumbprint(exportPublicJwk(publicKey));
    this.#keys.set(kid, { kid, privateKey, publicKey });
    this.#published.push(kid);
    if (activate || this.#active === '') this.#active = kid;
    return kid;
  }

  /** Makes a generated key the default signer. */
  activate(kid: string): void {
    this.signer(kid);
    this.#active = kid;
  }

  /**
   * Unpublishes a key (it leaves the JWKS at once, as on a gateway key
   * change). When it was active, the newest published key takes over.
   */
  remove(kid: string): void {
    this.signer(kid);
    this.#published = this.#published.filter((published) => published !== kid);
    const newest = this.#published.at(-1);
    if (this.#active === kid && newest !== undefined) this.#active = newest;
  }

  /** Kids in the JWKS, oldest first. */
  publishedKids(): string[] {
    return [...this.#published];
  }

  /** A generated key (published or not); default the active one. */
  signer(kid: string = this.#active): GatewayKey {
    const key = this.#keys.get(kid);
    if (key === undefined) throw new Error(`mock gateway: unknown kid ${kid}`);
    return key;
  }

  /** The public key of a published kid, else undefined (what a verifier can know). */
  publicKeyFor(kid: string): KeyObject | undefined {
    return this.#published.includes(kid) ? this.#keys.get(kid)?.publicKey : undefined;
  }

  /** The JWKS document of the published keys. */
  jwks(): { keys: GatewaySigningJwk[] } {
    return {
      keys: this.#published.map((kid) => ({
        kty: 'OKP',
        crv: 'Ed25519',
        kid,
        x: exportPublicJwk(this.signer(kid).publicKey).x,
        alg: 'EdDSA',
        use: 'sig',
      })),
    };
  }
}
