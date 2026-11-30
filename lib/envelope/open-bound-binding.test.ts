import { generateKeyPairSync } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { EXPECT, NONCE, PAYLOAD, sealWrapper, wrapperMembers } from '../../test/helpers/envelope';
import { errorCode } from '../../test/helpers/errors';
import { CALLER, NOW, OTHER, SELF, SERVICE } from '../../test/helpers/gateway-tokens';
import { craftJwe, flipSegmentBit, SEGMENT, x25519Pair } from '../../test/helpers/jwe';
import {
  readVectorJson,
  vectorObject,
  vectorString,
  vectorValue,
} from '../../test/helpers/vectors';
import { openJwe } from '../jwe/open';
import { privateKeyFromScalar } from '../keys/scalar';
import { EnvelopeError } from './errors';
import { openBound } from './open-bound';
import type { OpenBoundInput } from './open-bound';

const recipient = x25519Pair();
const STORE_CREATED_AT = NOW - 3600;

function input(compact: string, overrides: Partial<OpenBoundInput> = {}): OpenBoundInput {
  return {
    compact,
    privateKey: recipient.privateKey,
    expect: EXPECT,
    now: NOW,
    storeCreatedAt: STORE_CREATED_AT,
    ...overrides,
  };
}

const codeFor = (compact: string, overrides: Partial<OpenBoundInput> = {}): string =>
  errorCode(() => openBound(input(compact, overrides)), EnvelopeError);
const codeForWrapper = (overrides: Record<string, unknown>): string =>
  codeFor(sealWrapper(recipient.publicKey, wrapperMembers(overrides)));

describe('openBound: SDK bound-v1 vector', () => {
  const v = readVectorJson('sdk-v0.1.1/bound-v1-decrypt.json');
  const binding = vectorObject(v, 'binding');
  const iat = Number(vectorValue(binding, 'iat'));
  const privateKey = privateKeyFromScalar(
    'X25519',
    Buffer.from(vectorString(v, 'recipientPrivate'), 'hex'),
  );

  it('opens with the expectations of its binding and returns the decoded data', () => {
    const plaintext = Buffer.from(vectorString(v, 'plaintext'), 'base64');
    const compact = vectorString(v, 'compact');
    expect(openJwe(compact, privateKey).plaintext.equals(plaintext)).toBe(true);
    const wrapperData = (JSON.parse(plaintext.toString('utf8')) as { data: string }).data;

    const opened = openBound({
      compact,
      privateKey,
      expect: {
        from: vectorString(binding, 'from'),
        to: vectorString(binding, 'to'),
        service: vectorString(binding, 'service'),
      },
      now: iat,
      storeCreatedAt: iat - 3600,
    });
    expect(opened.data.equals(Buffer.from(wrapperData, 'base64'))).toBe(true);
    expect(opened.from).toBe(vectorString(binding, 'from'));
    expect(opened.nonce).toBe(vectorString(binding, 'nonce'));
    expect(opened.iat).toBe(iat);
    expect(Object.isFrozen(opened)).toBe(true);
  });
});

describe('openBound: decryption and wrapper binding', () => {
  it('returns data, from, nonce and iat of a valid wrapper', () => {
    const opened = openBound(input(sealWrapper(recipient.publicKey, wrapperMembers())));
    expect(opened.data.equals(PAYLOAD)).toBe(true);
    expect(opened).toMatchObject({ from: CALLER, nonce: NONCE, iat: NOW });
  });

  it('ignores wrapper members it does not know', () => {
    const opened = openBound(
      input(sealWrapper(recipient.publicKey, wrapperMembers({ trace: 'x', extra: { a: 1 } }))),
    );
    expect(opened.data.equals(PAYLOAD)).toBe(true);
  });

  it('refuses a JWE that does not open: tampered, wrong key, malformed', () => {
    const compact = sealWrapper(recipient.publicKey, wrapperMembers());
    expect(codeFor(flipSegmentBit(compact, SEGMENT.ciphertext))).toBe('envelope.decrypt');
    expect(codeFor(flipSegmentBit(compact, SEGMENT.tag))).toBe('envelope.decrypt');
    expect(codeFor(compact, { privateKey: x25519Pair().privateKey })).toBe('envelope.decrypt');
    expect(codeFor('not.a.jwe')).toBe('envelope.decrypt');
    const ed = generateKeyPairSync('ed25519').privateKey;
    expect(codeFor(compact, { privateKey: ed })).toBe('envelope.decrypt');
  });

  it('refuses a wrapper that is not a JSON object', () => {
    for (const text of ['[1]', '"wrapper"', '1', 'null', '{"v":1', '']) {
      expect(codeFor(sealWrapper(recipient.publicKey, text)), text).toBe('envelope.shape');
    }
    const notUtf8 = craftJwe(recipient.publicKey, { plaintext: Buffer.from([0x7b, 0xc3, 0x7d]) });
    expect(codeFor(notUtf8)).toBe('envelope.shape');
  });

  it('refuses any wrapper version but the integer 1', () => {
    for (const v of [undefined, 2, 0, '1', 1.5, true, null, [1], -1]) {
      expect(codeForWrapper({ v }), JSON.stringify(v)).toBe('envelope.version');
    }
  });

  it('refuses a to, from or service that does not match exactly', () => {
    const cases: [string, unknown, string][] = [
      ['to', OTHER, 'envelope.to'],
      ['to', `${SELF} `, 'envelope.to'],
      ['to', SELF.toUpperCase(), 'envelope.to'],
      ['to', undefined, 'envelope.to'],
      ['to', '', 'envelope.to'],
      ['to', [SELF], 'envelope.to'],
      ['from', OTHER, 'envelope.from'],
      ['from', SELF, 'envelope.from'],
      ['from', undefined, 'envelope.from'],
      ['from', 1, 'envelope.from'],
      ['service', 'svc-other', 'envelope.service'],
      ['service', `${SERVICE}\u0000`, 'envelope.service'],
      ['service', undefined, 'envelope.service'],
      ['service', null, 'envelope.service'],
    ];
    for (const [member, value, code] of cases) {
      expect(codeForWrapper({ [member]: value }), `${member} ${JSON.stringify(value)}`).toBe(code);
    }
  });

  it('refuses when an expectation is empty, even if the wrapper member is empty too', () => {
    const compact = sealWrapper(
      recipient.publicKey,
      wrapperMembers({ to: '', from: '', service: '' }),
    );
    expect(codeFor(compact, { expect: { ...EXPECT, to: '' } })).toBe('envelope.to');
    expect(codeFor(compact, { expect: { to: '', from: '', service: '' } })).toBe('envelope.to');
    const fromEmpty = sealWrapper(recipient.publicKey, wrapperMembers({ from: '' }));
    expect(codeFor(fromEmpty, { expect: { ...EXPECT, from: '' } })).toBe('envelope.from');
    const serviceEmpty = sealWrapper(recipient.publicKey, wrapperMembers({ service: '' }));
    expect(codeFor(serviceEmpty, { expect: { ...EXPECT, service: '' } })).toBe('envelope.service');
  });

  it('accepts maxAgeSeconds from 1 to 900 and refuses anything else before decrypting', () => {
    const compact = sealWrapper(recipient.publicKey, wrapperMembers());
    for (const maxAgeSeconds of [1, 300, 900]) {
      expect(openBound(input(compact, { maxAgeSeconds })).iat).toBe(NOW);
    }
    for (const maxAgeSeconds of [0, -1, 901, 1.5, Number.NaN, Infinity]) {
      expect(codeFor('not.a.jwe', { maxAgeSeconds }), String(maxAgeSeconds)).toBe(
        'envelope.max_age',
      );
    }
  });

  it('checks in the normative order: decrypt, shape, v, to, from, service', () => {
    const all = { v: 2, to: OTHER, from: OTHER, service: 'svc-other' };
    expect(
      codeFor(
        flipSegmentBit(sealWrapper(recipient.publicKey, wrapperMembers(all)), SEGMENT.ciphertext),
      ),
    ).toBe('envelope.decrypt');
    expect(codeForWrapper(all)).toBe('envelope.version');
    expect(codeForWrapper({ ...all, v: 1 })).toBe('envelope.to');
    expect(codeForWrapper({ from: OTHER, service: 'svc-other' })).toBe('envelope.from');
    expect(codeForWrapper({ service: 'svc-other', iat: 0, nonce: '' })).toBe('envelope.service');
  });
});
