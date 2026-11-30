import { generateKeyPairSync } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { errorCode, thrownBy } from '../../test/helpers/errors';
import { KeyError } from './errors';
import { exportPublicJwk } from './jwk';
import type { KeyCurve } from './jwk';
import { parsePrivateKey } from './private-key';

// PEM text is assembled at runtime: no key or PEM header is committed.
const DASHES = '-'.repeat(5);
const PKCS8 = ['PRIVATE', 'KEY'].join(' ');

function pem(der: Uint8Array, label = PKCS8, eol = '\n', width = 64): string {
  const body = Buffer.from(der).toString('base64');
  const lines = body.match(new RegExp(`.{1,${String(width)}}`, 'g')) ?? [];
  return [`${DASHES}BEGIN ${label}${DASHES}`, ...lines, `${DASHES}END ${label}${DASHES}`, ''].join(
    eol,
  );
}

const pkcs8 = (key: KeyObject): Buffer => key.export({ format: 'der', type: 'pkcs8' });
const ed25519 = (): ReturnType<typeof generateKeyPairSync> => generateKeyPairSync('ed25519');
const p256 = (): ReturnType<typeof generateKeyPairSync> =>
  generateKeyPairSync('ec', { namedCurve: 'P-256' });

const P256_NO_PUBLIC_PREFIX = Buffer.from(
  '308141020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420',
  'hex',
);

function code(text: string, curve: KeyCurve = 'Ed25519'): string {
  return errorCode(() => parsePrivateKey(text, curve), KeyError);
}

describe('parsePrivateKey: PKCS#8 PEM', () => {
  it.each([
    ['Ed25519', () => generateKeyPairSync('ed25519')],
    ['X25519', () => generateKeyPairSync('x25519')],
    ['P-256', () => generateKeyPairSync('ec', { namedCurve: 'P-256' })],
  ] as const)('parses an unencrypted %s key', (curve, generate) => {
    const { privateKey, publicKey } = generate();
    const text = privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();
    const parsed = parsePrivateKey(text, curve);
    expect(parsed.curve).toBe(curve);
    expect(parsed.publicJwk).toEqual(exportPublicJwk(publicKey));
    expect(exportPublicJwk(parsed.privateKey)).toEqual(exportPublicJwk(publicKey));
  });

  it('accepts CRLF, surrounding whitespace, indented lines and any line width', () => {
    const { privateKey, publicKey } = p256();
    const der = pkcs8(privateKey);
    const expected = exportPublicJwk(publicKey);
    expect(parsePrivateKey(`\n  ${pem(der, PKCS8, '\r\n')}\r\n`, 'P-256').publicJwk).toEqual(
      expected,
    );
    expect(parsePrivateKey(pem(der, PKCS8, '\n', 200), 'P-256').publicJwk).toEqual(expected);
    expect(parsePrivateKey(pem(der, PKCS8, '\n  ', 76), 'P-256').publicJwk).toEqual(expected);
  });

  it.each([
    ['an Ed25519 key as X25519', () => pkcs8(ed25519().privateKey), 'X25519'],
    ['an X25519 key as Ed25519', () => pkcs8(generateKeyPairSync('x25519').privateKey), 'Ed25519'],
    ['a P-256 key as Ed25519', () => pkcs8(p256().privateKey), 'Ed25519'],
    ['an Ed25519 key as P-256', () => pkcs8(ed25519().privateKey), 'P-256'],
    [
      'a P-384 key',
      () => pkcs8(generateKeyPairSync('ec', { namedCurve: 'P-384' }).privateKey),
      'P-256',
    ],
    ['an Ed448 key', () => pkcs8(generateKeyPairSync('ed448').privateKey), 'Ed25519'],
    [
      'an RSA key',
      () => pkcs8(generateKeyPairSync('rsa', { modulusLength: 1024 }).privateKey),
      'Ed25519',
    ],
  ] as const)('rejects %s with keys.algorithm', (_label, der, curve) => {
    expect(code(pem(der()), curve)).toBe('keys.algorithm');
  });

  it('rejects other PEM labels: SEC1, encrypted PKCS#8 and public keys', () => {
    const { privateKey, publicKey } = p256();
    const sec1 = privateKey.export({ format: 'pem', type: 'sec1' }).toString();
    expect(code(sec1, 'P-256')).toBe('keys.format');
    const encrypted = privateKey.export({
      format: 'pem',
      type: 'pkcs8',
      cipher: 'aes-256-cbc',
      passphrase: 'vector-only',
    });
    expect(code(encrypted.toString(), 'P-256')).toBe('keys.format');
    const spki = publicKey.export({ format: 'pem', type: 'spki' }).toString();
    expect(code(spki, 'P-256')).toBe('keys.format');
    expect(code(pem(pkcs8(privateKey), `RSA ${PKCS8}`), 'P-256')).toBe('keys.format');
  });

  it('rejects anything but exactly one block', () => {
    const one = pem(pkcs8(ed25519().privateKey));
    const certificate = pem(Buffer.from([0x30, 0x00]), 'CERTIFICATE');
    expect(code(`${one}${one}`)).toBe('keys.format');
    expect(code(`${one}${certificate}`)).toBe('keys.format');
    expect(code(`${certificate}${one}`)).toBe('keys.format');
  });

  it('rejects a broken frame or body', () => {
    const lines = pem(pkcs8(ed25519().privateKey)).trim().split('\n');
    const [begin = '', ...rest] = lines;
    const end = rest.pop() ?? '';
    expect(code(begin)).toBe('keys.format');
    expect(code([begin, ...rest].join('\n'))).toBe('keys.format');
    expect(code([...rest, end].join('\n'))).toBe('keys.format');
    expect(code([begin, end].join('\n'))).toBe('keys.format');
    expect(code([begin, 'Proc-Type: 4,ENCRYPTED', ...rest, end].join('\n'))).toBe('keys.format');
    const urlAlphabet = rest.map((line, index) => (index === 0 ? `_${line.slice(1)}` : line));
    expect(code([begin, ...urlAlphabet, end].join('\n'))).toBe('keys.format');
    expect(code([begin, 'MC4CAQAwBQYDK2VwBCIEI!==', end].join('\n'))).toBe('keys.format');
  });

  it('requires the body to be exactly one DER SEQUENCE', () => {
    const short = pkcs8(ed25519().privateKey); // short-form length
    const long = pkcs8(p256().privateKey); // long-form length (0x81)
    expect(long.readUInt8(1)).toBe(0x81);
    for (const der of [short, long]) {
      expect(code(pem(Buffer.concat([der, Buffer.from([0])])), 'P-256')).toBe('keys.format');
      expect(code(pem(der.subarray(0, der.length - 1)), 'P-256')).toBe('keys.format');
    }
    for (const bytes of [
      [0x30],
      [0x31, 0x00],
      [0x30, 0x80, 0x00, 0x00],
      [0x30, 0x83, 0x00, 0x00, 0x00],
      [0x30, 0x82, 0x01],
      [0x30, 0x03, 0x02, 0x01, 0x00],
    ]) {
      expect(code(pem(Buffer.from(bytes))), bytes.join(',')).toBe('keys.format');
    }
  });

  it('rejects an EC key whose embedded public key belongs to another key', () => {
    const der = pkcs8(p256().privateKey);
    const other = pkcs8(p256().privateKey);
    const spliced = Buffer.concat([der.subarray(0, -65), other.subarray(-65)]);
    expect(code(pem(spliced), 'P-256')).toBe('keys.mismatch');
  });

  it.each([
    ['zero', Buffer.alloc(32)],
    ['above the group order', Buffer.alloc(32, 0xff)],
  ])('rejects an EC scalar that is %s', (_label, d) => {
    expect(code(pem(Buffer.concat([P256_NO_PUBLIC_PREFIX, d])), 'P-256')).toBe('keys.invalid');
  });

  it('leaves Node able to load the next key after an invalid EC scalar', () => {
    // Node 24 fails a JWK export of such a key and leaves an OpenSSL error
    // queued that broke the next, unrelated key load.
    const invalid = pem(Buffer.concat([P256_NO_PUBLIC_PREFIX, Buffer.alloc(32)]));
    const valid = p256().privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();
    for (let round = 0; round < 3; round += 1) {
      expect(code(invalid, 'P-256')).toBe('keys.invalid');
      expect(parsePrivateKey(valid, 'P-256').curve).toBe('P-256');
    }
  });

  it('never puts PEM text in an error', () => {
    const text = pem(pkcs8(ed25519().privateKey));
    const error = thrownBy(() => parsePrivateKey(text, 'X25519')) as KeyError;
    const body = text.split('\n')[1] ?? '';
    expect(body.length).toBeGreaterThan(20);
    expect(error.message).not.toContain(body.slice(0, 16));
  });
});
