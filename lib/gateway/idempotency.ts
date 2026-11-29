/**
 * Idempotency keys for gateway writes: generated once per logical request
 * and reused unchanged on every retry of it, so the gateway applies the
 * request at most once.
 */
import { randomBytes as cryptoRandomBytes } from 'node:crypto';

import { GatewayError } from './errors';

/** A source of random bytes (injected only by tests). */
export type RandomBytes = (size: number) => Buffer;

/** Caller-provided keys: 8 to 128 characters of `A-Z a-z 0-9 . _ : -`. */
export const IDEMPOTENCY_KEY_PATTERN = /^[A-Za-z0-9._:-]{8,128}$/;

const KEY_BYTES = 16;

/**
 * A fresh key: 16 random bytes laid out as a UUIDv4 (version and variant
 * bits set), lower-case hex with dashes, like the gateway SDK's keys.
 *
 * @param randomBytes - random source; default node:crypto
 * @throws GatewayError `gateway.input` when the source returns another length
 */
export function newIdempotencyKey(randomBytes: RandomBytes = cryptoRandomBytes): string {
  const bytes = Buffer.from(randomBytes(KEY_BYTES));
  if (bytes.length !== KEY_BYTES) throw new GatewayError('gateway.input');
  bytes.writeUInt8((bytes.readUInt8(6) & 0x0f) | 0x40, 6);
  bytes.writeUInt8((bytes.readUInt8(8) & 0x3f) | 0x80, 8);
  const hex = bytes.toString('hex');
  return [
    hex.slice(0, 8),
    hex.slice(8, 12),
    hex.slice(12, 16),
    hex.slice(16, 20),
    hex.slice(20),
  ].join('-');
}

/**
 * Validates a caller-provided key and returns it unchanged.
 *
 * @throws GatewayError `gateway.idempotency_key`
 */
export function validateIdempotencyKey(key: unknown): string {
  if (typeof key !== 'string' || !IDEMPOTENCY_KEY_PATTERN.test(key)) {
    throw new GatewayError('gateway.idempotency_key');
  }
  return key;
}
