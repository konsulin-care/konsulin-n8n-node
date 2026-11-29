import { describe, expect, it } from 'vitest';

import { errorCode } from '../../test/helpers/errors';
import { GatewayError } from './errors';
import {
  assertSameTarget,
  buildGatewayUrl,
  isSafePathId,
  parseGatewayOrigin,
  validateGatewayPath,
} from './request-url';

const S = 'https';
const ORIGIN = `${S}://gateway.example.com`;

describe('parseGatewayOrigin', () => {
  it.each([
    [ORIGIN, ORIGIN],
    [`${ORIGIN}/`, ORIGIN],
    [`${S}://Gateway.Example.COM`, ORIGIN],
    [`HTTPS://gateway.example.com`, ORIGIN],
    [`${S}://gateway.example.com:443`, ORIGIN],
    [`${S}://gateway.example.com:8443`, `${ORIGIN}:8443`],
    [`${S}://[2001:db8::1]`, `${S}://[2001:db8::1]`],
  ])('accepts %s as %s', (input, origin) => {
    expect(parseGatewayOrigin(input)).toBe(origin);
  });

  it.each([
    ['plain http', 'http://gateway.example.com'],
    ['another scheme', 'wss://gateway.example.com'],
    ['a path', `${ORIGIN}/v1`],
    ['a double trailing slash', `${ORIGIN}//`],
    ['a query', `${ORIGIN}/?x=1`],
    ['an empty query', `${ORIGIN}?`],
    ['a fragment', `${ORIGIN}#top`],
    ['user info', `${S}://user:pass@gateway.example.com`],
    ['a bare @', `${S}://@gateway.example.com`],
    ['backslashes', `${S}:\\\\gateway.example.com`],
    ['no slashes', `${S}:gateway.example.com`],
    ['leading whitespace', ` ${ORIGIN}`],
    ['trailing whitespace', `${ORIGIN} `],
    ['an inner space', `${S}://gateway .example.com`],
    ['a tab', `${S}://gateway\t.example.com`],
    ['no host', `${S}:///`],
    ['an empty port host', `${S}://:443`],
    ['a bad port', `${S}://gateway.example.com:99999`],
    ['an empty string', ''],
  ])('rejects %s', (_label, input) => {
    expect(errorCode(() => parseGatewayOrigin(input), GatewayError)).toBe('gateway.origin');
  });
});

describe('isSafePathId', () => {
  it.each([
    'pty-test-provider',
    'pty:test.1_2',
    '01JD0000000000000000000000',
    'a',
    'A'.repeat(128),
  ])('accepts %s', (id) => {
    expect(isSafePathId(id)).toBe(true);
  });

  it.each([
    ['empty', ''],
    ['a single dot', '.'],
    ['a double dot', '..'],
    ['a slash', 'pty/x'],
    ['a percent', 'pty%2e'],
    ['a space', 'pty x'],
    ['too long', 'A'.repeat(129)],
    ['non-ASCII', 'pty-ü'],
    ['a line break', 'pty\n'],
  ])('rejects %s', (_label, id) => {
    expect(isSafePathId(id)).toBe(false);
  });
});

describe('validateGatewayPath', () => {
  it.each([
    '/v1/echo',
    '/v1/parties/pty-test-provider/jwks',
    '/v1/parties/pty:test/jwks',
    '/v1/items/a%20b',
    '/v1/items/caf%C3%A9',
    '/v1/x/',
    "/v1/-._~!$&'()*+,;=:@",
    '/v1/...',
  ])('accepts %s', (path) => {
    expect(validateGatewayPath(path)).toBe(path);
  });

  it.each([
    ['empty', ''],
    ['the bare prefix', '/v1/'],
    ['no trailing slash on the prefix', '/v1'],
    ['another version', '/v2/echo'],
    ['a relative path', 'v1/echo'],
    ['an absolute URL', `${ORIGIN}/v1/echo`],
    ['a protocol-relative URL', '//evil.example.com/v1/echo'],
    ['a dot-dot segment', '/v1/../admin'],
    ['a trailing dot-dot', '/v1/echo/..'],
    ['a dot segment', '/v1/./echo'],
    ['a trailing dot', '/v1/echo/.'],
    ['an encoded dot (lower)', '/v1/%2e%2e/admin'],
    ['an encoded dot (upper)', '/v1/%2E%2E/admin'],
    ['a mixed encoded dot', '/v1/.%2e/admin'],
    ['an encoded slash', '/v1/a%2fb'],
    ['an encoded slash (upper)', '/v1/a%2Fb'],
    ['an encoded backslash', '/v1/a%5cb'],
    ['an encoded percent', '/v1/%252e%252e/admin'],
    ['an encoded NUL', '/v1/a%00b'],
    ['an encoded control', '/v1/a%0Ab'],
    ['an encoded DEL', '/v1/a%7Fb'],
    ['a truncated escape', '/v1/a%2'],
    ['a non-hex escape', '/v1/a%zzb'],
    ['a backslash', '/v1\\..\\admin'],
    ['a backslash inside', '/v1/a\\b'],
    ['a double slash', '/v1//echo'],
    ['a double slash later', '/v1/echo//x'],
    ['a query', '/v1/echo?x=1'],
    ['a fragment', '/v1/echo#x'],
    ['a space', '/v1/a b'],
    ['a tab', '/v1/a\tb'],
    ['a line break', '/v1/echo\r\nX-Injected: 1'],
    ['a NUL', '/v1/a\u0000b'],
    ['non-ASCII', '/v1/café'],
    ['a quote', '/v1/a"b'],
    ['angle brackets', '/v1/<x>'],
    ['braces', '/v1/{x}'],
    ['too long', `/v1/${'a'.repeat(2045)}`],
  ])('rejects %s', (_label, path) => {
    expect(errorCode(() => validateGatewayPath(path), GatewayError)).toBe('gateway.path');
  });

  it('accepts a path of exactly 2048 characters', () => {
    const path = `/v1/${'a'.repeat(2044)}`;
    expect(validateGatewayPath(path)).toBe(path);
  });
});

describe('buildGatewayUrl', () => {
  it('joins the origin and the path without changing either', () => {
    expect(buildGatewayUrl(ORIGIN, '/v1/echo')).toBe(`${ORIGIN}/v1/echo`);
    expect(buildGatewayUrl(`${ORIGIN}/`, '/v1/a%20b')).toBe(`${ORIGIN}/v1/a%20b`);
  });

  it('encodes query parameters, keeping order and repeats', () => {
    const url = buildGatewayUrl(ORIGIN, '/v1/echo', [
      ['b', '2'],
      ['a', 'x y&z=#'],
      ['b', '3'],
      ['empty', ''],
    ]);
    expect(url).toBe(`${ORIGIN}/v1/echo?b=2&a=x+y%26z%3D%23&b=3&empty=`);
    expect([...new URL(url).searchParams]).toEqual([
      ['b', '2'],
      ['a', 'x y&z=#'],
      ['b', '3'],
      ['empty', ''],
    ]);
  });

  it('adds no question mark for an empty query', () => {
    expect(buildGatewayUrl(ORIGIN, '/v1/echo', [])).toBe(`${ORIGIN}/v1/echo`);
  });

  it('rejects a bad origin or path before building anything', () => {
    expect(errorCode(() => buildGatewayUrl('http://x.example.com', '/v1/echo'), GatewayError)).toBe(
      'gateway.origin',
    );
    expect(errorCode(() => buildGatewayUrl(ORIGIN, '/v1/../x'), GatewayError)).toBe('gateway.path');
  });

  it.each([
    ['an empty name', [['', 'x']]],
    ['a non-string value', [['a', 1]]],
    ['a non-string name', [[1, 'a']]],
    ['a malformed pair', [['a']]],
    ['a non-array query', 'a=1'],
    ['an oversized query', [['a', 'x'.repeat(4096)]]],
  ])('rejects %s', (_label, query) => {
    expect(
      errorCode(
        () => buildGatewayUrl(ORIGIN, '/v1/echo', query as unknown as [string, string][]),
        GatewayError,
      ),
    ).toBe('gateway.input');
  });
});

describe('assertSameTarget', () => {
  it('passes a URL with exactly the origin and path', () => {
    expect(() => {
      assertSameTarget(new URL(`${ORIGIN}/v1/echo?x=1`), ORIGIN, '/v1/echo');
    }).not.toThrow();
  });

  it('refuses a URL that moved to another origin or path', () => {
    const moved = new URL(`${S}://evil.example.com/v1/echo`);
    expect(
      errorCode(() => {
        assertSameTarget(moved, ORIGIN, '/v1/echo');
      }, GatewayError),
    ).toBe('gateway.origin');
    const rewritten = new URL(`${ORIGIN}/v1/admin`);
    expect(
      errorCode(() => {
        assertSameTarget(rewritten, ORIGIN, '/v1/x/../admin');
      }, GatewayError),
    ).toBe('gateway.path');
  });
});
