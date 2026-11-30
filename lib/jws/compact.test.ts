import { randomBytes } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { errorCode, thrownBy } from '../../test/helpers/errors';
import { readVectorJson, vectorObject, vectorString } from '../../test/helpers/vectors';
import { JwsError } from './errors';
import { MAX_COMPACT_JWS_LENGTH, parseCompactJws } from './compact';

const segment = (value: unknown): string =>
  Buffer.from(typeof value === 'string' ? value : JSON.stringify(value)).toString('base64url');

const signature = (): string => randomBytes(64).toString('base64url');

const compact = (header: unknown, payload: unknown, sig = signature()): string =>
  `${segment(header)}.${segment(payload)}.${sig}`;

const code = (token: string): string => errorCode(() => parseCompactJws(token), JwsError);

describe('parseCompactJws', () => {
  it('returns the header, alg, payload, exact signing input and signature bytes', () => {
    const sig = randomBytes(64);
    const header = { alg: 'EdDSA', kid: 'k1', typ: 'ks-party+jwt' };
    const payload = { aud: 'gateway', exp: 2, iat: 1 };
    const token = compact(header, payload, sig.toString('base64url'));
    const parsed = parseCompactJws(token);
    expect(parsed.header).toEqual(header);
    expect(parsed.alg).toBe('EdDSA');
    expect(parsed.payload).toEqual(payload);
    expect(parsed.signingInput.toString('ascii')).toBe(token.slice(0, token.lastIndexOf('.')));
    expect(parsed.signature.equals(sig)).toBe(true);
    expect(Object.isFrozen(parsed)).toBe(true);
  });

  it('parses the SDK ks-delivery vector into its stated claims', () => {
    const vector = readVectorJson('sdk-v0.1.1/ks-delivery.json');
    const parsed = parseCompactJws(vectorString(vector, 'jwt'));
    expect(parsed.alg).toBe('EdDSA');
    expect(parsed.header).toMatchObject({ typ: 'ks-delivery+jwt' });
    expect(parsed.payload).toEqual(vectorObject(vector, 'claims'));
    expect(parsed.signature).toHaveLength(64);
  });

  it('keeps an unknown signature length for the signature check to refuse', () => {
    const parsed = parseCompactJws(compact({ alg: 'EdDSA' }, {}, 'AA'));
    expect(parsed.signature).toHaveLength(1);
  });

  it.each([1, 2, 4, 5])('rejects %i segments', (count) => {
    const parts = [segment({ alg: 'EdDSA' }), segment({}), signature(), signature(), signature()];
    expect(code(parts.slice(0, count).join('.'))).toBe('jws.format');
  });

  it.each([0, 1, 2])('rejects an empty segment at position %i', (position) => {
    const parts = [segment({ alg: 'EdDSA' }), segment({ a: 1 }), signature()];
    parts[position] = '';
    expect(code(parts.join('.'))).toBe('jws.format');
  });

  it('rejects the empty string and a lone dot pair', () => {
    expect(code('')).toBe('jws.format');
    expect(code('..')).toBe('jws.format');
  });

  it.each([
    ['padding', (s: string) => `${s}=`],
    ['standard alphabet', (s: string) => s.replace(/.$/, '+')],
    ['slash', (s: string) => s.replace(/.$/, '/')],
    ['inner whitespace', (s: string) => `${s.slice(0, 4)} ${s.slice(4)}`],
    ['line break', (s: string) => `${s}\n`],
    ['non-ASCII', (s: string) => `${s}é`],
  ])('rejects a segment with %s', (_label, mutate) => {
    const parts = [segment({ alg: 'EdDSA' }), segment({ a: 1 }), signature()];
    for (let position = 0; position < 3; position += 1) {
      const mutated = [...parts];
      mutated[position] = mutate(parts[position] ?? '');
      expect(code(mutated.join('.')), String(position)).toBe('jws.format');
    }
  });

  it('rejects non-canonical trailing bits', () => {
    // 'AB' decodes to one byte whose canonical encoding is 'AA'.
    expect(code(compact({ alg: 'EdDSA' }, {}, 'AB'))).toBe('jws.format');
  });

  it('accepts exactly the size limit and rejects one character more', () => {
    const exact = buildOfLength(MAX_COMPACT_JWS_LENGTH);
    expect(exact).toHaveLength(MAX_COMPACT_JWS_LENGTH);
    expect(() => parseCompactJws(exact)).not.toThrow();
    expect(code(buildOfLength(MAX_COMPACT_JWS_LENGTH + 1))).toBe('jws.size');
    expect(MAX_COMPACT_JWS_LENGTH).toBe(8192);
  });

  it('checks the size before anything else', () => {
    expect(code('.'.repeat(MAX_COMPACT_JWS_LENGTH + 1))).toBe('jws.size');
  });

  it.each([
    ['not JSON', segment('not json')],
    ['an array', segment(['EdDSA'])],
    ['a string', segment('"EdDSA"')],
    ['null', segment('null')],
    ['invalid UTF-8', Buffer.from([0x7b, 0xff, 0x7d]).toString('base64url')],
  ])('rejects a header that is %s', (_label, head) => {
    expect(code(`${head}.${segment({})}.${signature()}`)).toBe('jws.header');
  });

  it.each([
    ['missing', {}],
    ['a number', { alg: 1 }],
    ['null', { alg: null }],
    ['empty', { alg: '' }],
    ['inherited only', JSON.parse('{"__proto__":{"alg":"EdDSA"}}') as unknown],
  ])('rejects a header whose alg is %s', (_label, header) => {
    expect(code(compact(header, {}))).toBe('jws.header');
  });

  it.each([[['b64']], [[]], ['exp'], [null]])('rejects a header with crit %j', (crit) => {
    expect(code(compact({ alg: 'EdDSA', crit }, {}))).toBe('jws.crit');
  });

  it.each([
    ['not JSON', 'Example of Ed25519 signing'],
    ['an array', [1]],
    ['a number', '7'],
    ['null', 'null'],
  ])('rejects a payload that is %s', (_label, payload) => {
    expect(code(compact({ alg: 'EdDSA' }, payload))).toBe('jws.payload');
  });

  it('never puts token content in an error', () => {
    const header = segment({ alg: 'EdDSA', crit: ['x'], kid: 'secret-kid-value' });
    const error = thrownBy(() => parseCompactJws(`${header}.${segment({})}.AA`)) as JwsError;
    expect(error).toBeInstanceOf(JwsError);
    expect(error.message).not.toContain(header.slice(0, 12));
    expect(error.message).not.toContain('secret-kid-value');
    expect(Object.keys(error)).not.toContain('cause');
  });
});

/** A well-formed token of exactly `length` characters (length >= 64). */
function buildOfLength(length: number): string {
  const head = segment({ alg: 'EdDSA' });
  const sig = signature();
  // Payload {"p":"<fill>"}: 8 bytes plus the fill; pick the fill so the
  // base64url payload segment has the exact length needed.
  const payloadChars = length - head.length - sig.length - 2;
  for (let fill = 0; fill < payloadChars; fill += 1) {
    const payload = segment({ p: 'x'.repeat(fill) });
    if (payload.length === payloadChars) return `${head}.${payload}.${sig}`;
    if (payload.length > payloadChars) break;
  }
  // Base64url lengths skip values congruent to 1 mod 4: adjust the signature.
  const shorter = randomBytes(63).toString('base64url');
  const chars = length - head.length - shorter.length - 2;
  for (let fill = 0; fill < chars; fill += 1) {
    const payload = segment({ p: 'x'.repeat(fill) });
    if (payload.length === chars) return `${head}.${payload}.${shorter}`;
  }
  throw new Error(`cannot build a token of length ${String(length)}`);
}
