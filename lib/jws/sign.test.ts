import { generateKeyPairSync, verify } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { errorCode } from '../../test/helpers/errors';
import {
  readVectorJson,
  readVectorText,
  vectorObject,
  vectorString,
} from '../../test/helpers/vectors';
import { parsePrivateKey } from '../keys/private-key';
import { privateKeyFromScalar } from '../keys/scalar';
import { parseCompactJws } from './compact';
import { JwsError } from './errors';
import { signCompactJws } from './sign';
import type { JwsHeaderInput } from './sign';

const rfc = readVectorJson('rfc/rfc8037-ed25519.json');

const decodedSegment = (token: string, index: number): string =>
  Buffer.from(token.split('.')[index] ?? '', 'base64url').toString('utf8');

describe('signCompactJws: EdDSA', () => {
  it('reproduces the RFC 8037 A.4 compact JWS byte for byte', () => {
    const key = privateKeyFromScalar(
      'Ed25519',
      Buffer.from(vectorString(rfc, 'privateKeyHex'), 'hex'),
    );
    const payload = Buffer.from(vectorString(rfc, 'jws', 'payload'), 'utf8');
    expect(signCompactJws({ alg: 'EdDSA' }, payload, key)).toBe(
      vectorString(rfc, 'jws', 'compact'),
    );
  });

  it('reproduces the SDK ks-party token from its header and claims in order', () => {
    const vector = readVectorJson('sdk-v0.1.1/ks-party.json');
    const jwt = vectorString(vector, 'jwt');
    const key = parsePrivateKey(
      readVectorText('sdk-v0.1.1/testonly-party-private.key'),
      'Ed25519',
    ).privateKey;
    const header = JSON.parse(decodedSegment(jwt, 0)) as JwsHeaderInput;
    expect(Object.keys(header)).toEqual(['alg', 'kid', 'typ']);
    expect(signCompactJws(header, vectorObject(vector, 'claims'), key)).toBe(jwt);
  });

  it('serializes header and payload members in the order given', () => {
    const { privateKey } = generateKeyPairSync('ed25519');
    const token = signCompactJws(
      { typ: 'ks-party+jwt', alg: 'EdDSA', kid: 'k' },
      { iat: 1, aud: 'gateway' },
      privateKey,
    );
    expect(decodedSegment(token, 0)).toBe('{"typ":"ks-party+jwt","alg":"EdDSA","kid":"k"}');
    expect(decodedSegment(token, 1)).toBe('{"iat":1,"aud":"gateway"}');
  });

  it('produces a token that parses and verifies over its signing input', () => {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const token = signCompactJws({ alg: 'EdDSA', kid: 'k' }, { sub: 'x' }, privateKey);
    const parsed = parseCompactJws(token);
    expect(parsed.signature).toHaveLength(64);
    expect(verify(null, parsed.signingInput, publicKey, parsed.signature)).toBe(true);
  });
});

describe('signCompactJws: ES256', () => {
  const p256 = (): { privateKey: KeyObject; publicKey: KeyObject } =>
    generateKeyPairSync('ec', { namedCurve: 'P-256' });

  it('signs with a 64-byte IEEE P1363 signature over SHA-256', () => {
    const { privateKey, publicKey } = p256();
    const token = signCompactJws({ alg: 'ES256', kid: 'k' }, { aud: 'gateway' }, privateKey);
    const parsed = parseCompactJws(token);
    expect(parsed.alg).toBe('ES256');
    expect(parsed.signature).toHaveLength(64);
    expect(
      verify(
        'sha256',
        parsed.signingInput,
        { key: publicKey, dsaEncoding: 'ieee-p1363' },
        parsed.signature,
      ),
    ).toBe(true);
  });

  it('is randomized: two signatures over the same input differ', () => {
    const { privateKey } = p256();
    const first = signCompactJws({ alg: 'ES256' }, { a: 1 }, privateKey);
    const second = signCompactJws({ alg: 'ES256' }, { a: 1 }, privateKey);
    expect(first.slice(0, first.lastIndexOf('.'))).toBe(second.slice(0, second.lastIndexOf('.')));
    expect(first).not.toBe(second);
  });
});

describe('signCompactJws: key and algorithm must fit', () => {
  const ed25519 = generateKeyPairSync('ed25519');
  const p256 = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const p384 = generateKeyPairSync('ec', { namedCurve: 'P-384' });
  const x25519 = generateKeyPairSync('x25519');

  it.each([
    ['EdDSA with a P-256 key', 'EdDSA', p256.privateKey],
    ['EdDSA with an X25519 key', 'EdDSA', x25519.privateKey],
    ['EdDSA with a public key', 'EdDSA', ed25519.publicKey],
    ['ES256 with an Ed25519 key', 'ES256', ed25519.privateKey],
    ['ES256 with a P-384 key', 'ES256', p384.privateKey],
    ['ES256 with a public key', 'ES256', p256.publicKey],
    ['an unsupported alg', 'HS256', ed25519.privateKey],
    ['alg none', 'none', ed25519.privateKey],
  ])('refuses %s', (_label, alg, key) => {
    const header = { alg } as unknown as JwsHeaderInput;
    expect(errorCode(() => signCompactJws(header, { a: 1 }, key), JwsError)).toBe('jws.key');
  });
});
