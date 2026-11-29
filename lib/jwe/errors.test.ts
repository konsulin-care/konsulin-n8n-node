import { describe, expect, it } from 'vitest';

import { KonsulinError } from '../errors';
import { JweError } from './errors';
import type { JweErrorCode } from './errors';

describe('JweError', () => {
  const codes: JweErrorCode[] = [
    'jwe.kdf_input',
    'jwe.size',
    'jwe.format',
    'jwe.encrypted_key',
    'jwe.header',
    'jwe.header_member',
    'jwe.alg',
    'jwe.enc',
    'jwe.kid',
    'jwe.epk',
    'jwe.iv',
    'jwe.tag',
    'jwe.key',
    'jwe.agreement',
    'jwe.decrypt',
  ];

  it.each(codes)('%s carries its code and a constant message', (code) => {
    const error = new JweError(code);
    expect(error).toBeInstanceOf(KonsulinError);
    expect(error.name).toBe('JweError');
    expect(error.code).toBe(code);
    expect(error.message).not.toBe('');
    expect(error.message).toBe(new JweError(code).message);
  });

  it('gives every code a distinct message', () => {
    const messages = codes.map((code) => new JweError(code).message);
    expect(new Set(messages).size).toBe(codes.length);
  });
});
