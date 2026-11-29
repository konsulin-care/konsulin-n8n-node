import { randomBytes } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { KonsulinError } from '../errors';
import {
  decodeBase64,
  decodeBase64Url,
  decodeDataField,
  encodeBase64,
  encodeBase64Url,
} from './base64';
import { EncodingError } from './errors';

/** RFC 4648 section 10 test vectors: input, base64, base64url (unpadded). */
const RFC4648: readonly (readonly [string, string, string])[] = [
  ['', '', ''],
  ['f', 'Zg==', 'Zg'],
  ['fo', 'Zm8=', 'Zm8'],
  ['foo', 'Zm9v', 'Zm9v'],
  ['foob', 'Zm9vYg==', 'Zm9vYg'],
  ['fooba', 'Zm9vYmE=', 'Zm9vYmE'],
  ['foobar', 'Zm9vYmFy', 'Zm9vYmFy'],
];

const HIGH_BITS = Buffer.from([0xfb, 0xff, 0xbf]);

function expectEncodingError(fn: () => unknown, code: string, input: string): void {
  let caught: unknown;
  try {
    fn();
  } catch (error) {
    caught = error;
  }
  expect(caught).toBeInstanceOf(EncodingError);
  expect(caught).toBeInstanceOf(KonsulinError);
  const error = caught as EncodingError;
  expect(error.code).toBe(code);
  expect(error.name).toBe('EncodingError');
  if (input.length >= 3) expect(error.message).not.toContain(input);
}

describe('encodeBase64Url / decodeBase64Url', () => {
  it('matches the RFC 4648 vectors without padding', () => {
    for (const [plain, , url] of RFC4648) {
      expect(encodeBase64Url(Buffer.from(plain))).toBe(url);
      expect(decodeBase64Url(url).toString()).toBe(plain);
    }
    expect(encodeBase64Url(HIGH_BITS)).toBe('-_-_');
    expect(decodeBase64Url('-_-_')).toEqual(HIGH_BITS);
  });

  it('round-trips random bytes of every length up to 64', () => {
    for (let length = 0; length <= 64; length += 1) {
      const bytes = randomBytes(length);
      const text = encodeBase64Url(bytes);
      expect(text).toMatch(/^[A-Za-z0-9_-]*$/);
      expect(decodeBase64Url(text)).toEqual(bytes);
    }
  });

  it('accepts any Uint8Array view', () => {
    const view = new Uint8Array([0, 1, 2, 3]).subarray(1, 3);
    expect(encodeBase64Url(view)).toBe('AQI');
  });

  it.each([
    ['padding', 'Zg=='],
    ['single pad', 'Zm8='],
    ['standard alphabet plus', '+_-_'],
    ['standard alphabet slash', '-/-_'],
    ['leading space', ' Zm9v'],
    ['trailing newline', 'Zm9v\n'],
    ['inner space', 'Zm 9v'],
    ['tab', 'Zm9v\t'],
    ['impossible length', 'Z'],
    ['impossible length 5', 'Zm9vY'],
    ['non-canonical 2-char tail', 'Zh'],
    ['non-canonical 3-char tail', 'Zm9'],
    ['non-ASCII', 'Zm9vé'],
    ['NUL', 'Zm9v\u0000'],
    ['dot', 'Zm9v.'],
  ])('rejects %s', (_label, text) => {
    expectEncodingError(() => decodeBase64Url(text), 'encoding.base64url', text);
  });
});

describe('encodeBase64 / decodeBase64 (standard, padded)', () => {
  it('matches the RFC 4648 vectors with padding', () => {
    for (const [plain, std] of RFC4648) {
      expect(encodeBase64(Buffer.from(plain))).toBe(std);
      expect(decodeBase64(std).toString()).toBe(plain);
    }
    expect(encodeBase64(HIGH_BITS)).toBe('+/+/');
    expect(decodeBase64('+/+/')).toEqual(HIGH_BITS);
  });

  it('round-trips random bytes of every length up to 64', () => {
    for (let length = 0; length <= 64; length += 1) {
      const bytes = randomBytes(length);
      expect(decodeBase64(encodeBase64(bytes))).toEqual(bytes);
    }
  });

  it.each([
    ['missing padding', 'Zm9vYg'],
    ['missing single pad', 'Zm9vYmE'],
    ['short padding', 'Zg='],
    ['extra padding', 'Zm9vYmFy===='],
    ['triple padding', 'Z==='],
    ['padding in the middle', 'Zg==Zg=='],
    ['url alphabet minus', '-/+/'],
    ['url alphabet underscore', '+_+/'],
    ['line break', 'Zm9v\nYmFy'],
    ['CRLF', 'Zm9vYmFy\r\n'],
    ['space', 'Zm9v YmFy'],
    ['non-canonical 2-char tail', 'Zh=='],
    ['non-canonical 3-char tail', 'Zm9='],
    ['non-ASCII', 'Zm9vé==='],
  ])('rejects %s', (_label, text) => {
    expectEncodingError(() => decodeBase64(text), 'encoding.base64', text);
  });
});

describe('decodeDataField (C1: standard padded or base64url unpadded)', () => {
  it('accepts standard padded base64', () => {
    expect(decodeDataField('Zm9vYg==').toString()).toBe('foob');
    expect(decodeDataField('+/+/')).toEqual(HIGH_BITS);
    expect(decodeDataField('+/8=')).toEqual(Buffer.from([0xfb, 0xff]));
  });

  it('accepts base64url without padding', () => {
    expect(decodeDataField('Zm9vYg').toString()).toBe('foob');
    expect(decodeDataField('-_-_')).toEqual(HIGH_BITS);
    expect(decodeDataField('-_8')).toEqual(Buffer.from([0xfb, 0xff]));
  });

  it('decodes text valid in both alphabets identically', () => {
    expect(decodeDataField('Zm9vYmFy').toString()).toBe('foobar');
    expect(decodeDataField('')).toEqual(Buffer.alloc(0));
  });

  it('round-trips random bytes sealed either way', () => {
    for (let length = 0; length <= 48; length += 1) {
      const bytes = randomBytes(length);
      expect(decodeDataField(encodeBase64(bytes))).toEqual(bytes);
      expect(decodeDataField(encodeBase64Url(bytes))).toEqual(bytes);
    }
  });

  it.each([
    ['padded base64url', '-_8='],
    ['unpadded standard', '+/8'],
    ['mixed alphabets', '+_8='],
    ['mixed alphabets unpadded', '-/8'],
    ['whitespace', 'Zm9v Zm9v'],
    ['trailing newline', 'Zm9vYg==\n'],
    ['non-canonical standard', 'Zh=='],
    ['non-canonical url', 'Zh'],
    ['impossible length', 'Zm9vY'],
    ['other characters', 'Zm9v*A=='],
  ])('rejects %s', (_label, text) => {
    expectEncodingError(() => decodeDataField(text), 'encoding.data', text);
  });
});
