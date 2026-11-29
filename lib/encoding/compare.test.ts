import { randomBytes } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { timingSafeEqualString } from './compare';

describe('timingSafeEqualString', () => {
  it('is true for identical strings', () => {
    const long = randomBytes(4096).toString('base64url');
    for (const text of ['', 'a', 'pty-test-provider', 'café \u{1f600}', long]) {
      // A separately built copy, so the strings are equal but not one instance.
      const copy = Buffer.from(text, 'utf16le').toString('utf16le');
      expect(timingSafeEqualString(text, copy), text.slice(0, 20)).toBe(true);
    }
  });

  it('is false for strings of the same length that differ', () => {
    expect(timingSafeEqualString('pty-test-caller', 'pty-test-callex')).toBe(false);
    expect(timingSafeEqualString('Gateway', 'gateway')).toBe(false);
  });

  it('is false, without throwing, for strings of different lengths', () => {
    expect(timingSafeEqualString('pty-test-provider', 'pty-test-provide')).toBe(false);
    expect(timingSafeEqualString('', 'a')).toBe(false);
    expect(timingSafeEqualString('a'.repeat(10_000), 'a')).toBe(false);
  });

  it('compares UTF-16 code units, so a lone surrogate never equals U+FFFD', () => {
    expect(timingSafeEqualString('\ud800', '�')).toBe(false);
    expect(timingSafeEqualString('x\udc00', 'x\ud800')).toBe(false);
  });

  it('does not normalize Unicode', () => {
    expect(timingSafeEqualString('é', 'é')).toBe(false);
  });
});
