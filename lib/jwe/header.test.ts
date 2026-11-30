import { describe, expect, it } from 'vitest';

import { errorCode } from '../../test/helpers/errors';
import { encodeJson, epkOf, x25519Pair, x25519X } from '../../test/helpers/jwe';
import { JweError } from './errors';
import { MAX_JWE_HEADER_LENGTH, readProtectedHeader } from './header';

type Members = Record<string, unknown>;

const ephemeral = x25519Pair();

function header(overrides: Members = {}): Members {
  const members: Members = {
    alg: 'ECDH-ES',
    enc: 'A256GCM',
    kid: 'test-kid',
    epk: epkOf(ephemeral.privateKey),
    ...overrides,
  };
  for (const name of Object.keys(members)) {
    if (members[name] === undefined) Reflect.deleteProperty(members, name);
  }
  return members;
}

const codeFor = (encoded: string): string =>
  errorCode(() => readProtectedHeader(encoded), JweError);
const codeForHeader = (overrides: Members): string => codeFor(encodeJson(header(overrides)));
const xOfLength = (length: number): string => Buffer.alloc(length, 9).toString('base64url');

describe('readProtectedHeader', () => {
  it('returns the kid and the epk as an X25519 public key', () => {
    const read = readProtectedHeader(encodeJson(header()));
    expect(read.kid).toBe('test-kid');
    expect(read.epk.type).toBe('public');
    expect(read.epk.asymmetricKeyType).toBe('x25519');
    expect(x25519X(read.epk)).toBe(x25519X(ephemeral.publicKey));
    expect(Object.isFrozen(read)).toBe(true);
  });

  it('accepts the members in any order', () => {
    const { epk, kid, enc, alg } = header();
    expect(readProtectedHeader(encodeJson({ epk, kid, enc, alg })).kid).toBe('test-kid');
  });

  it('accepts typ and cty as strings and ignores them', () => {
    expect(readProtectedHeader(encodeJson(header({ typ: 'JWE', cty: 'json' }))).kid).toBe(
      'test-kid',
    );
  });

  it('refuses a header segment that is empty or not canonical base64url', () => {
    const encoded = encodeJson(header());
    for (const segment of ['', `${encoded}=`, `${encoded} `, `${encoded}+`, `/${encoded}`]) {
      expect(codeFor(segment), JSON.stringify(segment)).toBe('jwe.format');
    }
  });

  it(`refuses a header segment longer than ${String(MAX_JWE_HEADER_LENGTH)} characters`, () => {
    expect(MAX_JWE_HEADER_LENGTH).toBe(8192);
    const padded = (kid: string): string => encodeJson(header({ kid }));
    let kid = 'k'.repeat(6000);
    while (padded(kid).length < MAX_JWE_HEADER_LENGTH) kid += 'k';
    expect(padded(kid).length).toBe(MAX_JWE_HEADER_LENGTH);
    expect(readProtectedHeader(padded(kid)).kid).toBe(kid);
    expect(codeFor(padded(`${kid}kkk`))).toBe('jwe.size');
  });

  it('refuses a header that is not a JSON object', () => {
    for (const json of ['[]', '"ECDH-ES"', 'null', '{"alg":', '﻿{}']) {
      expect(codeFor(encodeJson(json)), json).toBe('jwe.header');
    }
    expect(codeFor(Buffer.from([0x7b, 0xff, 0x7d]).toString('base64url'))).toBe('jwe.header');
  });

  it.each([
    'crit',
    'zip',
    'apu',
    'apv',
    'jwk',
    'jku',
    'x5u',
    'x5c',
    'x5t',
    'x5t#S256',
    'p2s',
    'p2c',
    'iv',
    'tag',
    'url',
    'nonce',
    'b64',
    'unknown',
  ])('refuses the header member %s', (name) => {
    expect(codeForHeader({ [name]: name === 'crit' ? ['exp'] : 'value' })).toBe(
      'jwe.header_member',
    );
  });

  it('refuses a __proto__ member written in the JSON text', () => {
    const json = JSON.stringify(header()).replace(/^\{/, '{"__proto__":{},');
    expect(codeFor(encodeJson(json))).toBe('jwe.header_member');
  });

  it('refuses typ or cty that is not a string', () => {
    for (const value of [1, null, true, ['JWE'], {}]) {
      expect(codeForHeader({ typ: value }), JSON.stringify(value)).toBe('jwe.header');
      expect(codeForHeader({ cty: value }), JSON.stringify(value)).toBe('jwe.header');
    }
  });

  it('refuses any alg but exactly ECDH-ES', () => {
    for (const alg of [undefined, 'ECDH-ES+A256KW', 'ecdh-es', 'ECDH-ES ', 'dir', 'RSA-OAEP', 1]) {
      expect(codeForHeader({ alg }), String(alg)).toBe('jwe.alg');
    }
  });

  it('refuses any enc but exactly A256GCM', () => {
    for (const enc of [undefined, 'A128GCM', 'A256CBC-HS512', 'a256gcm', 'A256GCMKW', null]) {
      expect(codeForHeader({ enc }), String(enc)).toBe('jwe.enc');
    }
  });

  it('refuses a kid that is not a non-empty string', () => {
    for (const kid of [undefined, '', 1, null, ['test-kid'], {}]) {
      expect(codeForHeader({ kid }), JSON.stringify(kid)).toBe('jwe.kid');
    }
  });

  it('refuses an epk that is not exactly an OKP X25519 public key', () => {
    const x = x25519X(ephemeral.publicKey);
    const epks: unknown[] = [
      undefined,
      'key',
      null,
      [],
      [{ kty: 'OKP', crv: 'X25519', x }],
      { crv: 'X25519', x },
      { kty: 'OKP', x },
      { kty: 'OKP', crv: 'X25519' },
      { kty: 'EC', crv: 'X25519', x },
      { kty: 'OKP', crv: 'Ed25519', x },
      { kty: 'OKP', crv: 'X448', x },
      { kty: 'OKP', crv: 'x25519', x },
      { kty: 'OKP', crv: 'X25519', x: 1 },
      { kty: 'OKP', crv: 'X25519', x: `${x}=` },
      { kty: 'OKP', crv: 'X25519', x: Buffer.from(x, 'base64url').toString('base64') },
      { kty: 'OKP', crv: 'X25519', x: xOfLength(31) },
      { kty: 'OKP', crv: 'X25519', x: xOfLength(33) },
      { kty: 'OKP', crv: 'X25519', x: '' },
      { kty: 'OKP', crv: 'X25519', x, d: xOfLength(32) },
      { kty: 'OKP', crv: 'X25519', x, kid: 'eph' },
      { kty: 'OKP', crv: 'X25519', x, use: 'enc' },
    ];
    for (const epk of epks) {
      expect(codeForHeader({ epk }), JSON.stringify(epk)).toBe('jwe.epk');
    }
  });

  it('checks in a fixed order: members, alg, enc, kid, typ and cty, epk', () => {
    expect(codeForHeader({ zip: 'DEF', alg: 'dir' })).toBe('jwe.header_member');
    expect(codeForHeader({ alg: 'dir', enc: 'A128GCM' })).toBe('jwe.alg');
    expect(codeForHeader({ enc: 'A128GCM', kid: '' })).toBe('jwe.enc');
    expect(codeForHeader({ kid: '', typ: 1 })).toBe('jwe.kid');
    expect(codeForHeader({ typ: 1, epk: 'x' })).toBe('jwe.header');
  });
});
