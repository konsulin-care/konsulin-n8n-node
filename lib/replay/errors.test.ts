import { describe, expect, it } from 'vitest';

import { KonsulinError } from '../errors';
import { ReplayError } from './errors';
import type { ReplayErrorCode } from './errors';

describe('ReplayError', () => {
  const codes: ReplayErrorCode[] = [
    'replay.capacity',
    'replay.full',
    'replay.clock',
    'replay.input',
    'replay.rate_limit',
  ];

  it.each(codes)('%s carries its code and a constant message', (code) => {
    const error = new ReplayError(code);
    expect(error).toBeInstanceOf(KonsulinError);
    expect(error.name).toBe('ReplayError');
    expect(error.code).toBe(code);
    expect(error.message).not.toBe('');
    expect(error.message).toBe(new ReplayError(code).message);
  });

  it('gives every code a distinct message', () => {
    expect(new Set(codes.map((code) => new ReplayError(code).message)).size).toBe(codes.length);
  });
});
