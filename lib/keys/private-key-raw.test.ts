import { generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { errorCode, thrownBy } from '../../test/helpers/errors';
import { readVectorJson, readVectorText, vectorString } from '../../test/helpers/vectors';
import { ownMember, parseJsonObject } from '../encoding/json';
import { KeyError } from './errors';
import { exportPublicJwk, jwkThumbprint } from './jwk';
import { parsePrivateKey } from './private-key';

// SDK raw format: standard padded base64 of an Ed25519 seed (32 bytes) or
// seed || public key (64 bytes), or of an X25519 private key (32 bytes).

function scalarOf(privateKey: KeyObject): Buffer {
  return Buffer.from(privateKey.export({ format: 'jwk' }).d ?? '', 'base64url');
}

function publicBytes(publicKey: KeyObject): Buffer {
  return Buffer.from(exportPublicJwk(publicKey).x, 'base64url');
}

describe('parsePrivateKey: SDK raw base64', () => {
  it('parses the SDK test-only party key and matches the ks-party vector', () => {
    const parsed = parsePrivateKey(
      readVectorText('sdk-v0.1.1/testonly-party-private.key'),
      'Ed25519',
    );
    const jwt = vectorString(readVectorJson('sdk-v0.1.1/ks-party.json'), 'jwt');
    const [header = '', payload = '', signature = ''] = jwt.split('.');
    const kid = ownMember(parseJsonObject(Buffer.from(header, 'base64url')), 'kid');
    expect(jwkThumbprint(parsed.publicJwk)).toBe(kid);
    // Ed25519 is deterministic: the parsed key reproduces the SDK signature.
    const resigned = sign(null, Buffer.from(`${header}.${payload}`), parsed.privateKey);
    expect(resigned.toString('base64url')).toBe(signature);
  });

  it('parses a 32-byte Ed25519 seed', () => {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const parsed = parsePrivateKey(scalarOf(privateKey).toString('base64'), 'Ed25519');
    expect(parsed.curve).toBe('Ed25519');
    expect(parsed.privateKey.asymmetricKeyType).toBe('ed25519');
    expect(parsed.publicKey.type).toBe('public');
    expect(parsed.publicJwk).toEqual(exportPublicJwk(publicKey));
    expect(exportPublicJwk(parsed.publicKey)).toEqual(parsed.publicJwk);
  });

  it('parses a 64-byte Ed25519 seed || public key and verifies the public half', () => {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const raw = Buffer.concat([scalarOf(privateKey), publicBytes(publicKey)]);
    expect(parsePrivateKey(raw.toString('base64'), 'Ed25519').publicJwk).toEqual(
      exportPublicJwk(publicKey),
    );
    const other = generateKeyPairSync('ed25519').publicKey;
    const forged = Buffer.concat([scalarOf(privateKey), publicBytes(other)]);
    expect(errorCode(() => parsePrivateKey(forged.toString('base64'), 'Ed25519'), KeyError)).toBe(
      'keys.mismatch',
    );
  });

  it('parses a 32-byte X25519 private key', () => {
    const { privateKey, publicKey } = generateKeyPairSync('x25519');
    const parsed = parsePrivateKey(scalarOf(privateKey).toString('base64'), 'X25519');
    expect(parsed.curve).toBe('X25519');
    expect(parsed.publicJwk).toEqual(exportPublicJwk(publicKey));
  });

  it('tolerates surrounding whitespace and line breaks', () => {
    const { privateKey, publicKey } = generateKeyPairSync('x25519');
    const text = `\r\n  ${scalarOf(privateKey).toString('base64')}\r\n\n`;
    expect(parsePrivateKey(text, 'X25519').publicJwk).toEqual(exportPublicJwk(publicKey));
  });

  it('reads hex digits as base64 and so rejects 32-byte hex by length', () => {
    const text = randomBytes(32).toString('hex');
    expect(errorCode(() => parsePrivateKey(text, 'X25519'), KeyError)).toBe('keys.length');
  });

  it.each([
    ['Ed25519', [16, 31, 33, 48, 63, 65, 96]],
    ['X25519', [16, 31, 33, 64]],
  ] as const)('rejects %s key material of the wrong length', (curve, lengths) => {
    for (const length of lengths) {
      const text = randomBytes(length).toString('base64');
      expect(
        errorCode(() => parsePrivateKey(text, curve), KeyError),
        String(length),
      ).toBe('keys.length');
    }
  });

  it.each([
    ['empty input', ''],
    ['only whitespace', ' \n\t '],
    ['unpadded base64', randomBytes(32).toString('base64').replace(/=+$/, '')],
    ['base64url alphabet', Buffer.alloc(32, 0xfb).toString('base64url')],
    [
      'inner whitespace',
      `${randomBytes(15).toString('base64')} ${randomBytes(15).toString('base64')}`,
    ],
    ['other text', 'not a key'],
  ])('rejects %s as an unsupported format', (_label, text) => {
    expect(errorCode(() => parsePrivateKey(text, 'Ed25519'), KeyError)).toBe('keys.format');
  });

  it('has no raw format for P-256', () => {
    const d = scalarOf(generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey);
    expect(errorCode(() => parsePrivateKey(d.toString('base64'), 'P-256'), KeyError)).toBe(
      'keys.format',
    );
  });

  it('never puts key material in an error', () => {
    const text = randomBytes(31).toString('base64');
    const error = thrownBy(() => parsePrivateKey(text, 'Ed25519')) as KeyError;
    expect(error.message).not.toContain(text);
    expect(error.message).not.toContain(text.slice(0, 12));
    expect(Object.keys(error)).not.toContain('cause');
  });
});
