import { describe, expect, it } from 'vitest';

import { errorCode } from '../../test/helpers/errors';
import { GatewayError } from './errors';
import { newIdempotencyKey, validateIdempotencyKey } from './idempotency';

const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

describe('newIdempotencyKey', () => {
  it('formats 16 random bytes as a lower-case UUIDv4', () => {
    const key = newIdempotencyKey(() => Buffer.alloc(16, 0xff));
    expect(key).toBe('ffffffff-ffff-4fff-bfff-ffffffffffff');
    expect(newIdempotencyKey(() => Buffer.alloc(16, 0))).toBe(
      '00000000-0000-4000-8000-000000000000',
    );
  });

  it('asks the random source for exactly 16 bytes', () => {
    const sizes: number[] = [];
    newIdempotencyKey((size) => {
      sizes.push(size);
      return Buffer.alloc(size);
    });
    expect(sizes).toEqual([16]);
  });

  it('uses node:crypto randomness by default: fresh, well-formed keys', () => {
    const keys = new Set(Array.from({ length: 64 }, () => newIdempotencyKey()));
    expect(keys.size).toBe(64);
    for (const key of keys) {
      expect(key).toMatch(UUID_V4);
      expect(validateIdempotencyKey(key)).toBe(key);
    }
  });

  it('refuses a random source that returns the wrong number of bytes', () => {
    expect(errorCode(() => newIdempotencyKey(() => Buffer.alloc(15)), GatewayError)).toBe(
      'gateway.input',
    );
  });
});

describe('validateIdempotencyKey', () => {
  it.each(['abcdefgh', 'webhook-result:01JD.x_y', 'A'.repeat(128)])('accepts %s', (key) => {
    expect(validateIdempotencyKey(key)).toBe(key);
  });

  it.each([
    ['too short', 'abcdefg'],
    ['too long', 'A'.repeat(129)],
    ['a space', 'abcd efgh'],
    ['a line break', 'abcdefgh\r\nX-Injected: 1'],
    ['a slash', 'abcd/efgh'],
    ['non-ASCII', 'abcdefgé'],
    ['a number', 12345678],
    ['undefined', undefined],
  ])('rejects %s', (_label, key) => {
    expect(errorCode(() => validateIdempotencyKey(key), GatewayError)).toBe(
      'gateway.idempotency_key',
    );
  });
});
