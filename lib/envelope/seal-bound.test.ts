import { createPublicKey, generateKeyPairSync } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { EXPECT } from '../../test/helpers/envelope';
import { errorCode } from '../../test/helpers/errors';
import { CALLER, NOW, SELF, SERVICE } from '../../test/helpers/gateway-tokens';
import { referenceOpen, SEGMENT, x25519Pair } from '../../test/helpers/jwe';
import {
  readVectorJson,
  vectorObject,
  vectorString,
  vectorValue,
} from '../../test/helpers/vectors';
import { JweError } from '../jwe/errors';
import { privateKeyFromScalar } from '../keys/scalar';
import { EnvelopeError } from './errors';
import { openBound } from './open-bound';
import { sealBound, sealBoundWith } from './seal-bound';
import type { SealBoundInput } from './seal-bound';
import { MAX_DATA_BYTES } from './wrapper';

const recipient = x25519Pair();
// Bytes whose standard base64 uses '+', '/' and '=' padding.
const payload = Buffer.from([0xfb, 0xff, 0xbf, 0x00, 0x3e]);

function input(overrides: Partial<SealBoundInput> = {}): SealBoundInput {
  return {
    payload,
    from: CALLER,
    to: SELF,
    service: SERVICE,
    recipient: { kid: 'enc-kid', publicKey: recipient.publicKey },
    now: NOW,
    ...overrides,
  };
}

const openSealed = (compact: string): ReturnType<typeof openBound> =>
  openBound({
    compact,
    privateKey: recipient.privateKey,
    expect: EXPECT,
    now: NOW,
    storeCreatedAt: NOW - 3600,
  });

describe('sealBound', () => {
  it('seals a wrapper that openBound accepts with the matching expectations', () => {
    const opened = openSealed(sealBound(input()));
    expect(opened.data.equals(payload)).toBe(true);
    expect(opened.from).toBe(CALLER);
    expect(opened.iat).toBe(NOW);
    expect(Buffer.from(opened.nonce, 'base64url')).toHaveLength(16);
    expect(Buffer.from(opened.nonce, 'base64url').toString('base64url')).toBe(opened.nonce);
  });

  it('writes v, from, to, service, iat, nonce, data in that order, data as padded base64', () => {
    const { plaintext } = referenceOpen(sealBound(input()), recipient.privateKey);
    const text = plaintext.toString('utf8');
    const { nonce } = JSON.parse(text) as { nonce: string };
    expect(text).toBe(
      `{"v":1,"from":"${CALLER}","to":"${SELF}","service":"${SERVICE}","iat":${String(NOW)},"nonce":"${nonce}","data":"+/+/AD4="}`,
    );
  });

  it('carries the recipient kid in the JWE header', () => {
    const { headerJson } = referenceOpen(sealBound(input()), recipient.privateKey);
    expect((JSON.parse(headerJson) as { kid: string }).kid).toBe('enc-kid');
  });

  it('uses a fresh nonce and a fresh ephemeral key for every seal', () => {
    const sealed = Array.from({ length: 16 }, () => sealBound(input()));
    const nonces = sealed.map((compact) => openSealed(compact).nonce);
    const headers = sealed.map((compact) => compact.split('.')[SEGMENT.header]);
    expect(new Set(nonces).size).toBe(16);
    expect(new Set(headers).size).toBe(16);
  });

  it('truncates a fractional clock to whole seconds for iat', () => {
    expect(openSealed(sealBound(input({ now: NOW + 0.999 }))).iat).toBe(NOW);
  });

  it('seals an empty payload and one of exactly the decoded data limit', () => {
    expect(openSealed(sealBound(input({ payload: Buffer.alloc(0) }))).data).toHaveLength(0);
    const largest = Buffer.alloc(MAX_DATA_BYTES, 0xfb);
    expect(openSealed(sealBound(input({ payload: largest }))).data.equals(largest)).toBe(true);
  });

  it('refuses a payload over the decoded data limit', () => {
    const tooLarge = Buffer.alloc(MAX_DATA_BYTES + 1);
    expect(errorCode(() => sealBound(input({ payload: tooLarge })), EnvelopeError)).toBe(
      'envelope.data_size',
    );
  });

  it('refuses an empty party id or service, or a clock that is not a positive time', () => {
    const invalid: Partial<SealBoundInput>[] = [
      { from: '' },
      { to: '' },
      { service: '' },
      { now: Number.NaN },
      { now: 0 },
      { now: 0.5 },
      { now: -1 },
      { now: 2 ** 53 },
      { now: Infinity },
    ];
    for (const overrides of invalid) {
      expect(
        errorCode(() => sealBound(input(overrides)), EnvelopeError),
        JSON.stringify(overrides),
      ).toBe('envelope.seal_input');
    }
  });

  it('refuses a recipient without a kid or without an X25519 public key', () => {
    expect(
      errorCode(
        () => sealBound(input({ recipient: { kid: '', publicKey: recipient.publicKey } })),
        JweError,
      ),
    ).toBe('jwe.kid');
    const ed = generateKeyPairSync('ed25519').publicKey;
    expect(
      errorCode(() => sealBound(input({ recipient: { kid: 'k', publicKey: ed } })), JweError),
    ).toBe('jwe.key');
  });
});

describe('sealBoundWith (deterministic seam for conformance tests)', () => {
  const v = readVectorJson('sdk-v0.1.1/bound-v1-decrypt.json');
  const binding = vectorObject(v, 'binding');
  const vectorRecipient = createPublicKey(
    privateKeyFromScalar('X25519', Buffer.from(vectorString(v, 'recipientPrivate'), 'hex')),
  );
  const rfc = readVectorJson('rfc/rfc8037-x25519.json');
  const ephemeralPrivateKey = privateKeyFromScalar(
    'X25519',
    Buffer.from(vectorString(rfc, 'ephemeralPrivateKeyHex'), 'hex'),
  );
  const iv = Buffer.from('000102030405060708090a0b', 'hex');
  const plaintext = JSON.parse(
    Buffer.from(vectorString(v, 'plaintext'), 'base64').toString('utf8'),
  ) as {
    data: string;
  };
  const vectorInput: SealBoundInput = {
    payload: Buffer.from(plaintext.data, 'base64'),
    from: vectorString(binding, 'from'),
    to: vectorString(binding, 'to'),
    service: vectorString(binding, 'service'),
    recipient: { kid: 'vector-kid', publicKey: vectorRecipient },
    now: Number(vectorValue(binding, 'iat')),
  };

  it('reproduces the SDK bound-v1 vector byte for byte from its binding and pinned inputs', () => {
    const compact = sealBoundWith(vectorInput, {
      nonce: vectorString(binding, 'nonce'),
      jwe: { ephemeralPrivateKey, iv },
    });
    expect(compact).toBe(vectorString(v, 'compact'));
  });

  it('refuses a pinned nonce outside 1 to 64 bytes', () => {
    for (const nonce of ['', 'n'.repeat(65)]) {
      expect(
        errorCode(
          () => sealBoundWith(vectorInput, { nonce, jwe: { ephemeralPrivateKey, iv } }),
          EnvelopeError,
        ),
      ).toBe('envelope.seal_input');
    }
  });
});
