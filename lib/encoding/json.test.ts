import { describe, expect, it } from 'vitest';

import { EncodingError } from './errors';
import { decodeUtf8, isJsonObject, ownMember, parseJsonObject, parseJsonValue } from './json';

function codeOf(fn: () => unknown): string {
  try {
    fn();
  } catch (error) {
    expect(error).toBeInstanceOf(EncodingError);
    return (error as EncodingError).code;
  }
  throw new Error('expected an EncodingError');
}

const utf8 = (text: string): Buffer => Buffer.from(text, 'utf8');

describe('parseJsonObject', () => {
  it('parses an object from a string', () => {
    expect(parseJsonObject('{"a":1,"b":{"c":[true,null,"x"]}}')).toEqual({
      a: 1,
      b: { c: [true, null, 'x'] },
    });
  });

  it('parses an object from UTF-8 bytes, including a Uint8Array view', () => {
    expect(parseJsonObject(utf8('{"name":"café \u{1f600}"}'))).toEqual({
      name: 'café \u{1f600}',
    });
    const padded = utf8('xx{"k":"v"}yy');
    expect(parseJsonObject(new Uint8Array(padded).subarray(2, padded.length - 2))).toEqual({
      k: 'v',
    });
  });

  it('accepts JSON whitespace around the object', () => {
    expect(parseJsonObject(' \t\r\n{ "a" : 1 }\n')).toEqual({ a: 1 });
  });

  it.each([
    ['array', '[1,2]'],
    ['null', 'null'],
    ['number', '42'],
    ['string', '"text"'],
    ['boolean', 'true'],
  ])('rejects a top-level %s', (_label, text) => {
    expect(codeOf(() => parseJsonObject(text))).toBe('encoding.json_object');
    expect(codeOf(() => parseJsonObject(utf8(text)))).toBe('encoding.json_object');
  });

  it.each([
    ['empty input', ''],
    ['truncated object', '{"a":'],
    ['trailing comma', '{"a":1,}'],
    ['single quotes', "{'a':1}"],
    ['NaN', '{"a":NaN}'],
    ['trailing garbage', '{"a":1} x'],
    ['two values', '{}{}'],
    ['comment', '{"a":1 /* c */}'],
    ['byte order mark', '﻿{"a":1}'],
  ])('rejects %s as invalid JSON', (_label, text) => {
    expect(codeOf(() => parseJsonObject(text))).toBe('encoding.json');
    expect(codeOf(() => parseJsonObject(utf8(text)))).toBe('encoding.json');
  });

  it.each([
    ['invalid byte', [0x7b, 0x22, 0x61, 0x22, 0x3a, 0x22, 0xff, 0x22, 0x7d]],
    ['overlong encoding', [0x7b, 0x22, 0xc0, 0xaf, 0x22, 0x3a, 0x31, 0x7d]],
    ['encoded surrogate', [0x7b, 0x22, 0xed, 0xa0, 0x80, 0x22, 0x3a, 0x31, 0x7d]],
    ['truncated sequence', [0x7b, 0x22, 0x61, 0x22, 0x3a, 0x22, 0xe2, 0x82]],
  ])('rejects bytes with an %s as invalid UTF-8', (_label, bytes) => {
    expect(codeOf(() => parseJsonObject(Uint8Array.from(bytes)))).toBe('encoding.utf8');
  });

  it('keeps the lexically last duplicate member (RFC 7515 section 4)', () => {
    expect(parseJsonObject('{"alg":"none","alg":"EdDSA"}')).toEqual({ alg: 'EdDSA' });
  });

  it('turns a __proto__ member into plain data without touching the prototype', () => {
    const parsed = parseJsonObject('{"__proto__":{"polluted":true}}');
    expect(Object.getPrototypeOf(parsed)).toBe(Object.prototype);
    expect(ownMember(parsed, '__proto__')).toEqual({ polluted: true });
    expect(ownMember(parsed, 'polluted')).toBeUndefined();
    expect(({} as Record<string, unknown>)['polluted']).toBeUndefined();
  });

  it('never echoes the input in an error message', () => {
    const secretish = '{"d":"c2VjcmV0LXZhbHVlLW5ldmVyLWxvZ2dlZA"';
    try {
      parseJsonObject(secretish);
    } catch (error) {
      expect((error as Error).message).not.toContain('c2VjcmV0');
      return;
    }
    throw new Error('expected a failure');
  });
});

describe('decodeUtf8', () => {
  it('decodes UTF-8 bytes and keeps a byte order mark', () => {
    expect(decodeUtf8(utf8('café \u{1f600}'))).toBe('café \u{1f600}');
    expect(decodeUtf8(utf8('\u{feff}x'))).toBe('\u{feff}x');
    expect(decodeUtf8(new Uint8Array(0))).toBe('');
  });

  it.each([
    ['invalid byte', [0x61, 0xff]],
    ['overlong encoding', [0xc0, 0xaf]],
    ['encoded surrogate', [0xed, 0xa0, 0x80]],
    ['truncated sequence', [0xe2, 0x82]],
  ])('rejects an %s', (_label, bytes) => {
    expect(codeOf(() => decodeUtf8(Uint8Array.from(bytes)))).toBe('encoding.utf8');
  });
});

describe('parseJsonValue', () => {
  it.each([
    ['object', '{"a":[1]}', { a: [1] }],
    ['array', '[1,"x",null]', [1, 'x', null]],
    ['string', ' "text" ', 'text'],
    ['number', '42', 42],
    ['boolean', 'false', false],
    ['null', 'null', null],
  ])('parses a top-level %s from a string or bytes', (_label, text, value) => {
    expect(parseJsonValue(text)).toEqual(value);
    expect(parseJsonValue(utf8(text))).toEqual(value);
  });

  it.each([
    ['empty input', ''],
    ['bare word', 'text'],
    ['trailing garbage', '"a" x'],
    ['byte order mark', '\u{feff}"a"'],
  ])('rejects %s as invalid JSON', (_label, text) => {
    expect(codeOf(() => parseJsonValue(text))).toBe('encoding.json');
    expect(codeOf(() => parseJsonValue(utf8(text)))).toBe('encoding.json');
  });

  it('rejects invalid UTF-8 bytes', () => {
    expect(codeOf(() => parseJsonValue(Uint8Array.from([0x22, 0xff, 0x22])))).toBe('encoding.utf8');
  });
});

describe('ownMember', () => {
  const object = parseJsonObject('{"zero":0,"no":false,"nil":null,"text":"t"}');

  it('returns own members, including falsy values', () => {
    expect(ownMember(object, 'zero')).toBe(0);
    expect(ownMember(object, 'no')).toBe(false);
    expect(ownMember(object, 'nil')).toBeNull();
    expect(ownMember(object, 'text')).toBe('t');
  });

  it('returns undefined for absent and inherited members', () => {
    for (const name of ['missing', 'toString', 'constructor', 'hasOwnProperty', '__proto__']) {
      expect(ownMember(object, name), name).toBeUndefined();
    }
  });
});

describe('isJsonObject', () => {
  it('accepts plain objects only', () => {
    expect(isJsonObject({})).toBe(true);
    expect(isJsonObject({ a: 1 })).toBe(true);
    for (const value of [[], null, undefined, 'x', 1, true]) {
      expect(isJsonObject(value), String(value)).toBe(false);
    }
  });
});
