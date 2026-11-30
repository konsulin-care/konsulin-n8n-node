import { describe, expect, it } from 'vitest';

import { EnvelopeError, ReplyHandleError } from '../envelope/errors';
import { TokenError } from '../tokens/errors';
import {
  InboundRefusal,
  envelopeRefusal,
  replyRefusal,
  ticketRefusal,
  tokenRefusal,
} from './refusal';

const summary = (refusal: InboundRefusal): [number, string] => [refusal.status, refusal.code];

describe('refusal mapping', () => {
  it('maps token errors: unavailable keys 503, every other rule 401', () => {
    expect(summary(tokenRefusal(new TokenError('token.keys_unavailable')))).toEqual([
      503,
      'token.keys_unavailable',
    ]);
    expect(summary(tokenRefusal(new TokenError('token.aud')))).toEqual([401, 'token.aud']);
  });

  it('names ticket rules ticket.<rule>', () => {
    expect(summary(ticketRefusal(new TokenError('token.keys_unavailable')))).toEqual([
      503,
      'ticket.keys_unavailable',
    ]);
    expect(summary(ticketRefusal(new TokenError('token.webhook_id')))).toEqual([
      401,
      'ticket.webhook_id',
    ]);
  });

  it.each([
    ['envelope.data_size', 413],
    ['envelope.pre_restart', 409],
    ['envelope.max_age', 500],
    ['envelope.seal_input', 500],
    ['envelope.decrypt', 400],
    ['envelope.version', 400],
  ] as const)('maps %s to %i', (code, status) => {
    expect(summary(envelopeRefusal(new EnvelopeError(code)))).toEqual([status, code]);
  });

  it('maps a reply handle over its length limit to 413', () => {
    expect(summary(replyRefusal(new ReplyHandleError('reply.context')))).toEqual([
      413,
      'reply.too_large',
    ]);
  });

  it('maps anything else to 500 internal.unexpected', () => {
    const unexpected: [number, string] = [500, 'internal.unexpected'];
    for (const error of [new Error('bug'), 'text', undefined, new EnvelopeError('envelope.to')]) {
      expect(summary(tokenRefusal(error))).toEqual(unexpected);
      expect(summary(ticketRefusal(error))).toEqual(unexpected);
      expect(summary(replyRefusal(error))).toEqual(unexpected);
    }
    expect(summary(envelopeRefusal(new TokenError('token.aud')))).toEqual(unexpected);
    expect(summary(replyRefusal(new ReplyHandleError('reply.key')))).toEqual(unexpected);
  });

  it('carries no request content in its message', () => {
    expect(new InboundRefusal(400, 'body.shape').message).toBe('inbound request refused');
  });
});
