import { describe, expect, it } from 'vitest';

import { readInboundConfig } from './config';
import type { InboundConfig } from './types';

const SELF = 'pty-test-provider';

/** A valid async invocation config with overrides; an undefined override removes the member. */
function config(overrides: Record<string, unknown> = {}): InboundConfig {
  const members: Record<string, unknown> = {
    partyId: SELF,
    accept: 'async',
    service: 'svc-test',
    senderPolicy: { mode: 'allowlist', senders: ['pty-test-caller'] },
    respond: 'immediately',
    dataFormat: 'json',
    eventPurposes: [],
    executionSavingDisabled: true,
    ...overrides,
  };
  for (const name of Object.keys(members)) {
    if (members[name] === undefined) Reflect.deleteProperty(members, name);
  }
  return members as unknown as InboundConfig;
}

describe('readInboundConfig: invocation modes', () => {
  it('normalizes an async config with the default 300 s window', () => {
    expect(readInboundConfig(config())).toEqual({
      kind: 'invocation',
      partyId: SELF,
      accept: 'async',
      service: 'svc-test',
      senders: ['pty-test-caller'],
      maxPerSenderPerMinute: undefined,
      respond: 'immediately',
      maxAgeSeconds: 300,
      dataFormat: 'json',
    });
  });

  it('keeps an explicit window, rate limit and data format', () => {
    const settings = readInboundConfig(
      config({ maxAgeSeconds: 900, maxPerSenderPerMinute: 0, dataFormat: 'binary' }),
    );
    expect(settings).toMatchObject({ maxAgeSeconds: 900, maxPerSenderPerMinute: 0 });
    expect(settings).toMatchObject({ dataFormat: 'binary' });
    expect(readInboundConfig(config({ maxAgeSeconds: 1 }))).toMatchObject({ maxAgeSeconds: 1 });
  });

  it('reads the any-sender policy as no allowlist', () => {
    expect(readInboundConfig(config({ senderPolicy: { mode: 'any' } }))).toMatchObject({
      senders: undefined,
    });
  });

  it.each(['sync', 'both'])('forces %s replies through the workflow (respond node)', (accept) => {
    expect(readInboundConfig(config({ accept, respond: 'immediately' }))).toMatchObject({
      accept,
      respond: 'node',
    });
  });

  it.each(['sync', 'both'])(
    'ignores the respond member of %s, which n8n omits as a hidden parameter',
    (accept) => {
      for (const respond of [undefined, null, 'later']) {
        expect(readInboundConfig(config({ accept, respond })), String(respond)).toMatchObject({
          accept,
          respond: 'node',
        });
      }
    },
  );

  it('keeps respond node for async', () => {
    expect(readInboundConfig(config({ respond: 'node' }))).toMatchObject({ respond: 'node' });
  });

  it('returns a frozen copy of the allowlist', () => {
    const senders = ['pty-test-caller'];
    const settings = readInboundConfig(config({ senderPolicy: { mode: 'allowlist', senders } }));
    senders.push('pty-test-other');
    expect(settings).toMatchObject({ senders: ['pty-test-caller'] });
    expect(Object.isFrozen(settings)).toBe(true);
    expect(settings?.kind === 'invocation' && Object.isFrozen(settings.senders)).toBe(true);
  });

  it.each([
    ['a missing party id', { partyId: undefined }],
    ['an empty party id', { partyId: '' }],
    ['a dot-segment party id', { partyId: '..' }],
    ['a party id with a slash', { partyId: 'pty/x' }],
    ['an unknown accept mode', { accept: 'webhook' }],
    ['a missing service', { service: undefined }],
    ['an empty service', { service: '' }],
    ['a non-string service', { service: 7 }],
    ['an empty allowlist', { senderPolicy: { mode: 'allowlist', senders: [] } }],
    ['an allowlist with an empty id', { senderPolicy: { mode: 'allowlist', senders: [''] } }],
    ['an allowlist with a non-string', { senderPolicy: { mode: 'allowlist', senders: [1] } }],
    ['an allowlist that is not an array', { senderPolicy: { mode: 'allowlist', senders: 'x' } }],
    ['an unknown sender policy', { senderPolicy: { mode: 'gateway' } }],
    ['a missing sender policy', { senderPolicy: undefined }],
    ['a null sender policy', { senderPolicy: null }],
    ['a negative rate limit', { maxPerSenderPerMinute: -1 }],
    ['a fractional rate limit', { maxPerSenderPerMinute: 1.5 }],
    ['a string rate limit', { maxPerSenderPerMinute: '5' }],
    ['an unknown respond mode', { respond: 'later' }],
    ['a missing respond mode for async', { respond: undefined }],
    ['a zero window', { maxAgeSeconds: 0 }],
    ['a window over 900 s', { maxAgeSeconds: 901 }],
    ['a fractional window', { maxAgeSeconds: 1.5 }],
    ['a string window', { maxAgeSeconds: '300' }],
    ['an unknown data format', { dataFormat: 'xml' }],
  ])('refuses %s', (_label, overrides) => {
    expect(readInboundConfig(config(overrides))).toBeUndefined();
  });

  it('refuses a config that is not an object', () => {
    expect(readInboundConfig(null)).toBeUndefined();
    expect(readInboundConfig('async')).toBeUndefined();
  });
});

describe('readInboundConfig: gateway events', () => {
  const event = (overrides: Record<string, unknown> = {}): InboundConfig =>
    config({
      accept: 'event',
      service: undefined,
      senderPolicy: undefined,
      eventPurposes: ['service-result', 'service-receipt'],
      ...overrides,
    });

  it('normalizes an event config without service or sender policy', () => {
    const settings = readInboundConfig(event());
    expect(settings).toEqual({
      kind: 'event',
      partyId: SELF,
      eventPurposes: ['service-result', 'service-receipt'],
    });
    expect(settings?.kind === 'event' && Object.isFrozen(settings.eventPurposes)).toBe(true);
  });

  it('accepts every gateway event purpose', () => {
    const eventPurposes = [
      'settlement-notification',
      'service-result',
      'payment-required',
      'service-receipt',
    ];
    expect(readInboundConfig(event({ eventPurposes }))).toMatchObject({ eventPurposes });
  });

  it.each([
    ['no purposes', { eventPurposes: [] }],
    ['an unknown purpose', { eventPurposes: ['webhook-delivery'] }],
    ['a non-string purpose', { eventPurposes: [3] }],
    ['purposes that are not an array', { eventPurposes: 'service-result' }],
    ['an empty party id', { partyId: '' }],
  ])('refuses %s', (_label, overrides) => {
    expect(readInboundConfig(event(overrides))).toBeUndefined();
  });
});
