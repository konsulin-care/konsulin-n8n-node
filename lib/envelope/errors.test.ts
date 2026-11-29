import { describe, expect, it } from 'vitest';

import { KonsulinError } from '../errors';
import { EnvelopeError, ReplyHandleError } from './errors';
import type { EnvelopeErrorCode, ReplyHandleErrorCode } from './errors';

describe('EnvelopeError', () => {
  const codes: EnvelopeErrorCode[] = [
    'envelope.decrypt',
    'envelope.shape',
    'envelope.version',
    'envelope.to',
    'envelope.from',
    'envelope.service',
    'envelope.iat_stale',
    'envelope.iat_future',
    'envelope.pre_restart',
    'envelope.nonce',
    'envelope.data_size',
    'envelope.data_encoding',
    'envelope.max_age',
    'envelope.seal_input',
  ];

  it.each(codes)('%s carries its code and a constant message', (code) => {
    const error = new EnvelopeError(code);
    expect(error).toBeInstanceOf(KonsulinError);
    expect(error.name).toBe('EnvelopeError');
    expect(error.code).toBe(code);
    expect(error.message).not.toBe('');
    expect(error.message).toBe(new EnvelopeError(code).message);
  });

  it('gives every code a distinct message', () => {
    expect(new Set(codes.map((code) => new EnvelopeError(code).message)).size).toBe(codes.length);
  });
});

describe('ReplyHandleError', () => {
  const codes: ReplyHandleErrorCode[] = ['reply.invalid', 'reply.context', 'reply.key'];

  it.each(codes)('%s carries its code and a constant message', (code) => {
    const error = new ReplyHandleError(code);
    expect(error).toBeInstanceOf(KonsulinError);
    expect(error.name).toBe('ReplyHandleError');
    expect(error.code).toBe(code);
    expect(error.message).not.toBe('');
    expect(error.message).toBe(new ReplyHandleError(code).message);
  });

  it('gives every code a distinct message', () => {
    expect(new Set(codes.map((code) => new ReplyHandleError(code).message)).size).toBe(
      codes.length,
    );
  });
});
