import { generateKeyPairSync, randomBytes } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { errorCode, thrownBy } from '../../test/helpers/errors';
import { readVectorJson, vectorObject, vectorString } from '../../test/helpers/vectors';
import { KeyError } from './errors';
import { exportPublicJwk, jwkThumbprint } from './jwk';
import type { KeyCurve } from './jwk';
import { parsePrivateKey } from './private-key';

type Members = Record<string, unknown>;

/** A private JWK of a fresh key, built member by member (no committed key). */
function freshJwk(curve: KeyCurve): Members {
  const pair: { privateKey: KeyObject; publicKey: KeyObject } =
    curve === 'Ed25519'
      ? generateKeyPairSync('ed25519')
      : curve === 'X25519'
        ? generateKeyPairSync('x25519')
        : generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const { d } = pair.privateKey.export({ format: 'jwk' });
  return { ...exportPublicJwk(pair.publicKey), d };
}

const json = (members: Members): string => JSON.stringify(members);
const code = (members: Members | string, curve: KeyCurve): string =>
  errorCode(
    () => parsePrivateKey(typeof members === 'string' ? members : json(members), curve),
    KeyError,
  );
const b64u = (bytes: Buffer): string => bytes.toString('base64url');

describe('parsePrivateKey: private JWK', () => {
  it('parses the RFC 8037 A.1 Ed25519 key', () => {
    const vector = readVectorJson('rfc/rfc8037-ed25519.json');
    const parsed = parsePrivateKey(json(vectorObject(vector, 'privateJwk')), 'Ed25519');
    expect(parsed.publicJwk).toEqual({
      crv: 'Ed25519',
      kty: 'OKP',
      x: vectorString(vector, 'publicJwk', 'x'),
    });
    expect(jwkThumbprint(parsed.publicJwk)).toBe(vectorString(vector, 'thumbprint'));
  });

  it('parses the RFC 7518 Appendix C P-256 keys', () => {
    const vector = readVectorJson('rfc/rfc7518-ecdh-es.json');
    for (const name of ['ephemeralPrivateJwk', 'recipientPrivateJwk']) {
      const jwk = vectorObject(vector, name);
      const parsed = parsePrivateKey(json(jwk), 'P-256');
      expect(parsed.publicJwk).toEqual({ crv: 'P-256', kty: 'EC', x: jwk['x'], y: jwk['y'] });
    }
  });

  it.each(['Ed25519', 'X25519', 'P-256'] as const)('parses a fresh %s key', (curve) => {
    const jwk = freshJwk(curve);
    const parsed = parsePrivateKey(json(jwk), curve);
    expect(parsed.curve).toBe(curve);
    expect({ ...parsed.publicJwk, d: jwk['d'] }).toEqual(jwk);
  });

  it('ignores member order, whitespace and unrelated members', () => {
    const jwk = freshJwk('X25519');
    const reordered = { d: jwk['d'], x: jwk['x'], kid: 'k1', key_ops: ['deriveBits'], ...jwk };
    expect(parsePrivateKey(JSON.stringify(reordered, null, 2), 'X25519').publicJwk.x).toBe(
      jwk['x'],
    );
  });

  it.each([
    ['Ed25519', 'EdDSA', 'sig'],
    ['X25519', 'ECDH-ES', 'enc'],
    ['P-256', 'ES256', 'sig'],
  ] as const)('accepts %s with alg %s and use %s', (curve, alg, use) => {
    expect(parsePrivateKey(json({ ...freshJwk(curve), alg, use }), curve).curve).toBe(curve);
  });

  it('rejects public parts that do not match d', () => {
    const ed = freshJwk('Ed25519');
    expect(code({ ...ed, x: freshJwk('Ed25519')['x'] }, 'Ed25519')).toBe('keys.mismatch');
    const ec = freshJwk('P-256');
    expect(code({ ...ec, y: freshJwk('P-256')['y'] }, 'P-256')).toBe('keys.mismatch');
    expect(code({ ...ec, x: ec['y'], y: ec['x'] }, 'P-256')).toBe('keys.mismatch');
  });

  it.each([
    ['an EC key as Ed25519', 'P-256', 'Ed25519'],
    ['an Ed25519 key as X25519', 'Ed25519', 'X25519'],
    ['an X25519 key as Ed25519', 'X25519', 'Ed25519'],
    ['an Ed25519 key as P-256', 'Ed25519', 'P-256'],
  ] as const)('rejects %s with keys.algorithm', (_label, actual, expected) => {
    expect(code(freshJwk(actual), expected)).toBe('keys.algorithm');
  });

  it('rejects other kty and crv values with keys.algorithm', () => {
    expect(code({ ...freshJwk('Ed25519'), kty: 'RSA' }, 'Ed25519')).toBe('keys.algorithm');
    expect(code({ ...freshJwk('Ed25519'), crv: 'Ed448' }, 'Ed25519')).toBe('keys.algorithm');
    expect(code({ ...freshJwk('P-256'), crv: 'P-384' }, 'P-256')).toBe('keys.algorithm');
  });

  it.each([
    ['Ed25519', { alg: 'ES256' }],
    ['Ed25519', { use: 'enc' }],
    ['X25519', { alg: 'EdDSA' }],
    ['X25519', { alg: 'ECDH-ES+A256KW' }],
    ['X25519', { use: 'sig' }],
    ['P-256', { alg: 'EdDSA' }],
    ['P-256', { use: 'enc' }],
    ['P-256', { alg: 7 }],
  ] as const)('rejects %s with a conflicting %o', (curve, extra) => {
    expect(code({ ...freshJwk(curve), ...extra }, curve)).toBe('keys.algorithm');
  });

  it.each([
    ['without d (a public JWK)', 'Ed25519', 'd'],
    ['without x', 'Ed25519', 'x'],
    ['without y', 'P-256', 'y'],
    ['without kty', 'X25519', 'kty'],
    ['without crv', 'X25519', 'crv'],
  ] as const)('rejects a key %s with keys.format', (_label, curve, member) => {
    const jwk = freshJwk(curve);
    expect(code({ ...jwk, [member]: undefined }, curve)).toBe('keys.format');
    expect(code({ ...jwk, [member]: 32 }, curve)).toBe('keys.format');
  });

  it('rejects members that are not strict base64url', () => {
    const jwk = freshJwk('Ed25519');
    const d = Buffer.from(String(jwk['d']), 'base64url');
    expect(code({ ...jwk, d: d.toString('base64') }, 'Ed25519')).toBe('keys.format');
    expect(code({ ...jwk, x: `${String(jwk['x'])}=` }, 'Ed25519')).toBe('keys.format');
  });

  it('rejects members of the wrong length with keys.length', () => {
    const jwk = freshJwk('P-256');
    expect(code({ ...jwk, d: b64u(randomBytes(31)) }, 'P-256')).toBe('keys.length');
    expect(code({ ...jwk, x: b64u(randomBytes(33)) }, 'P-256')).toBe('keys.length');
    expect(code({ ...jwk, y: b64u(randomBytes(16)) }, 'P-256')).toBe('keys.length');
  });

  it('rejects an EC scalar of zero with keys.invalid', () => {
    expect(code({ ...freshJwk('P-256'), d: b64u(Buffer.alloc(32)) }, 'P-256')).toBe('keys.invalid');
  });

  it.each([
    ['invalid JSON', '{"kty":'],
    ['an empty object', '{}'],
    ['a JSON array', '[{"kty":"OKP"}]'],
  ])('rejects %s with keys.format', (_label, text) => {
    expect(code(text, 'Ed25519')).toBe('keys.format');
  });

  it('never puts d in an error', () => {
    const jwk = freshJwk('Ed25519');
    const error = thrownBy(() => parsePrivateKey(json({ ...jwk, use: 'enc' }), 'Ed25519'));
    expect((error as KeyError).message).not.toContain(String(jwk['d']).slice(0, 12));
  });
});
