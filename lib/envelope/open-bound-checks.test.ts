import { describe, expect, it } from 'vitest';

import { EXPECT, sealWrapper, wrapperMembers } from '../../test/helpers/envelope';
import { errorCode } from '../../test/helpers/errors';
import { NOW } from '../../test/helpers/gateway-tokens';
import { x25519Pair } from '../../test/helpers/jwe';
import { EnvelopeError } from './errors';
import { openBound } from './open-bound';
import type { OpenBoundInput, OpenedBound } from './open-bound';
import { MAX_DATA_BYTES, MAX_DATA_CHARS, MAX_NONCE_BYTES } from './wrapper';

const recipient = x25519Pair();
type Overrides = Partial<Omit<OpenBoundInput, 'compact'>>;

function open(members: Record<string, unknown>, overrides: Overrides = {}): OpenedBound {
  return openBound({
    compact: sealWrapper(recipient.publicKey, wrapperMembers(members)),
    privateKey: recipient.privateKey,
    expect: EXPECT,
    now: NOW,
    storeCreatedAt: NOW - 3600,
    ...overrides,
  });
}

const codeFor = (members: Record<string, unknown>, overrides: Overrides = {}): string =>
  errorCode(() => open(members, overrides), EnvelopeError);

describe('openBound: iat window', () => {
  it('refuses an iat that is not a safe integer', () => {
    for (const iat of [undefined, String(NOW), NOW + 0.5, null, 2 ** 53, [NOW], true]) {
      expect(codeFor({ iat }), JSON.stringify(iat)).toBe('envelope.shape');
    }
  });

  it.each([1, 60, 300, 900])(
    'accepts an iat exactly %i s old and refuses one second more',
    (maxAgeSeconds) => {
      expect(open({ iat: NOW - maxAgeSeconds }, { maxAgeSeconds }).iat).toBe(NOW - maxAgeSeconds);
      expect(codeFor({ iat: NOW - maxAgeSeconds - 1 }, { maxAgeSeconds })).toBe(
        'envelope.iat_stale',
      );
    },
  );

  it('applies a 300 s window by default', () => {
    expect(open({ iat: NOW - 300 }).iat).toBe(NOW - 300);
    expect(codeFor({ iat: NOW - 301 })).toBe('envelope.iat_stale');
  });

  it('accepts an iat exactly 60 s ahead and refuses one second more', () => {
    expect(open({ iat: NOW + 60 }).iat).toBe(NOW + 60);
    expect(codeFor({ iat: NOW + 61 })).toBe('envelope.iat_future');
  });

  it('measures against a fractional clock without rounding in the sender favour', () => {
    expect(codeFor({ iat: NOW - 300 }, { now: NOW + 0.5 })).toBe('envelope.iat_stale');
    expect(codeFor({ iat: NOW + 60 }, { now: NOW - 0.5 })).toBe('envelope.iat_future');
  });

  it('fails closed on a clock that is not a number', () => {
    expect(codeFor({}, { now: Number.NaN })).toBe('envelope.iat_stale');
    expect(codeFor({}, { storeCreatedAt: Number.NaN })).toBe('envelope.pre_restart');
  });
});

describe('openBound: restart rule', () => {
  it('accepts an iat 60 s before the store was created and refuses one second earlier', () => {
    const storeCreatedAt = NOW - 100;
    expect(open({ iat: storeCreatedAt - 60 }, { storeCreatedAt }).iat).toBe(storeCreatedAt - 60);
    expect(codeFor({ iat: storeCreatedAt - 61 }, { storeCreatedAt })).toBe('envelope.pre_restart');
  });

  it('refuses a wrapper sealed before a restart that just happened', () => {
    expect(codeFor({ iat: NOW - 61 }, { storeCreatedAt: NOW })).toBe('envelope.pre_restart');
    expect(open({ iat: NOW - 60 }, { storeCreatedAt: NOW }).iat).toBe(NOW - 60);
  });

  it('checks the window before the restart rule', () => {
    expect(codeFor({ iat: NOW - 400 }, { storeCreatedAt: NOW })).toBe('envelope.iat_stale');
    expect(codeFor({ iat: NOW + 61 }, { storeCreatedAt: NOW + 3600 })).toBe('envelope.iat_future');
  });
});

describe('openBound: nonce', () => {
  it(`accepts any nonce of 1 to ${String(MAX_NONCE_BYTES)} UTF-8 bytes`, () => {
    expect(MAX_NONCE_BYTES).toBe(64);
    for (const nonce of ['n', 'x'.repeat(64), 'é'.repeat(32), '\u{1f511}'.repeat(16), 'a b+/=']) {
      expect(open({ nonce }).nonce, nonce).toBe(nonce);
    }
  });

  it('refuses an empty nonce, one over 64 bytes, or one that is not a string', () => {
    for (const nonce of [
      '',
      'x'.repeat(65),
      'é'.repeat(33),
      '\u{1f511}'.repeat(17),
      1,
      null,
      undefined,
      ['n'],
    ]) {
      expect(codeFor({ nonce }), JSON.stringify(nonce)).toBe('envelope.nonce');
    }
  });

  it('checks the nonce after iat and before data', () => {
    expect(codeFor({ iat: NOW - 301, nonce: '' })).toBe('envelope.iat_stale');
    expect(codeFor({ nonce: '', data: '***' })).toBe('envelope.nonce');
  });
});

describe('openBound: data', () => {
  const bytes = Buffer.from([0xfb, 0xff, 0xbf, 0x00, 0x3e]);

  it('accepts standard padded base64 and unpadded base64url for the same bytes', () => {
    expect(open({ data: bytes.toString('base64') }).data.equals(bytes)).toBe(true);
    expect(open({ data: bytes.toString('base64url') }).data.equals(bytes)).toBe(true);
    expect(open({ data: '' }).data).toHaveLength(0);
  });

  it('refuses data that is not a string or not canonical base64 of either alphabet', () => {
    const invalid: unknown[] = [
      undefined,
      1,
      null,
      { b: 1 },
      '***',
      'QUJD RA==',
      'QUJDRA=',
      bytes.toString('base64').replace(/=+$/, ''),
      `${bytes.toString('base64url')}=`,
      '+_8=',
      'QUJDRB==',
      'QQ==\n',
    ];
    for (const data of invalid) {
      expect(codeFor({ data }), JSON.stringify(data)).toBe('envelope.data_encoding');
    }
  });

  it('has an encoded limit whose largest canonical text decodes to exactly the byte limit', () => {
    expect(MAX_DATA_CHARS).toBe(524_288);
    expect(MAX_DATA_BYTES).toBe(393_216);
    expect((MAX_DATA_CHARS / 4) * 3).toBe(MAX_DATA_BYTES);
  });

  it('accepts data of exactly the limits in either alphabet', () => {
    const largest = Buffer.alloc(MAX_DATA_BYTES, 0xfb);
    for (const data of [largest.toString('base64'), largest.toString('base64url')]) {
      expect(data).toHaveLength(MAX_DATA_CHARS);
      expect(open({ data }).data.equals(largest)).toBe(true);
    }
  });

  it('refuses data over the limits before decoding it', () => {
    const oversized = Buffer.alloc(MAX_DATA_BYTES + 1, 0xfb);
    const cases = [
      oversized.toString('base64'),
      oversized.toString('base64url'),
      'A'.repeat(MAX_DATA_CHARS + 1),
      '*'.repeat(MAX_DATA_CHARS + 1),
    ];
    for (const data of cases) {
      expect(codeFor({ data }), String(data.length)).toBe('envelope.data_size');
    }
  });
});
