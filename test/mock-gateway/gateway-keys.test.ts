import { describe, expect, it } from 'vitest';

import { exportPublicJwk, jwkThumbprint } from '../../lib/keys/jwk';
import { parseJwks } from '../../lib/keys/jwks';
import { selectGatewaySigningKey } from '../../lib/keys/select';
import { GatewayKeyRing } from './gateway-keys';

describe('GatewayKeyRing', () => {
  it('starts with one active Ed25519 key whose kid is its RFC 7638 thumbprint', () => {
    const ring = new GatewayKeyRing();
    const key = ring.signer();
    expect(key.publicKey.asymmetricKeyType).toBe('ed25519');
    expect(key.privateKey.asymmetricKeyType).toBe('ed25519');
    expect(key.kid).toBe(jwkThumbprint(exportPublicJwk(key.publicKey)));
    expect(ring.activeKid).toBe(key.kid);
    expect(ring.publishedKids()).toEqual([key.kid]);
  });

  it('generates distinct keys per ring', () => {
    expect(new GatewayKeyRing().activeKid).not.toBe(new GatewayKeyRing().activeKid);
  });

  it('serves a JWKS document lib/keys accepts, with use sig and alg EdDSA', () => {
    const ring = new GatewayKeyRing();
    const document = ring.jwks();
    expect(document.keys).toEqual([
      {
        kty: 'OKP',
        crv: 'Ed25519',
        kid: ring.activeKid,
        x: exportPublicJwk(ring.signer().publicKey).x,
        alg: 'EdDSA',
        use: 'sig',
      },
    ]);
    const jwks = parseJwks(JSON.stringify(document));
    expect(selectGatewaySigningKey(jwks, ring.activeKid)).toBeDefined();
  });

  it('adds a key that becomes active, keeping the old one published (rotation grace)', () => {
    const ring = new GatewayKeyRing();
    const old = ring.activeKid;
    const added = ring.add();
    expect(ring.activeKid).toBe(added);
    expect(ring.publishedKids()).toEqual([old, added]);
    expect(ring.jwks().keys.map((key) => key.kid)).toEqual([old, added]);
  });

  it('can add a key without activating it', () => {
    const ring = new GatewayKeyRing();
    const old = ring.activeKid;
    ring.add({ activate: false });
    expect(ring.activeKid).toBe(old);
  });

  it('removes a key from the JWKS but can still sign with it (old tokens in flight)', () => {
    const ring = new GatewayKeyRing();
    const old = ring.activeKid;
    const added = ring.add();
    ring.remove(old);
    expect(ring.publishedKids()).toEqual([added]);
    expect(ring.signer(old).kid).toBe(old);
    expect(ring.publicKeyFor(old)).toBeUndefined();
    expect(ring.publicKeyFor(added)).toBe(ring.signer(added).publicKey);
  });

  it('moves the active key to the newest published one when the active key is removed', () => {
    const ring = new GatewayKeyRing();
    const first = ring.activeKid;
    const second = ring.add({ activate: false });
    ring.remove(first);
    expect(ring.activeKid).toBe(second);
  });

  it('keeps signing with a removed active key when nothing else is published', () => {
    const ring = new GatewayKeyRing();
    const only = ring.activeKid;
    ring.remove(only);
    expect(ring.jwks().keys).toEqual([]);
    expect(ring.activeKid).toBe(only);
  });

  it('activates a known key and refuses unknown kids', () => {
    const ring = new GatewayKeyRing();
    const first = ring.activeKid;
    ring.add();
    ring.activate(first);
    expect(ring.activeKid).toBe(first);
    expect(() => {
      ring.activate('nope');
    }).toThrow(/unknown kid/);
    expect(() => ring.signer('nope')).toThrow(/unknown kid/);
    expect(() => {
      ring.remove('nope');
    }).toThrow(/unknown kid/);
  });
});
