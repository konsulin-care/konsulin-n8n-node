import {
  createCipheriv,
  createDecipheriv,
  createPublicKey,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
} from 'node:crypto';
import type { KeyObject } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { errorCode } from '../../test/helpers/errors';
import { CALLER, SELF, SERVICE, OTHER } from '../../test/helpers/gateway-tokens';
import { x25519Pair } from '../../test/helpers/jwe';
import { ReplyHandleError } from './errors';
import type { ReplyContext } from './reply-context';
import { MAX_REPLY_HANDLE_LENGTH, openReplyHandle, sealReplyHandle } from './reply-handle';

const encryption = x25519Pair().privateKey;
const SYNC: ReplyContext = {
  v: 1,
  to: CALLER,
  service: SERVICE,
  webhookId: 'wh-test-1',
  mode: 'sync',
  respond: 'node',
  deadline: 1_767_225_613_000,
};
const ASYNC: ReplyContext = {
  v: 1,
  to: CALLER,
  service: SERVICE,
  webhookId: 'wh-test-2',
  mode: 'async',
  respond: 'node',
  resultTicket: 'opaque-ticket',
  resultTicketExp: 1_767_226_500,
};

/** The handle key per the brief: HKDF-SHA256 over the raw X25519 private key. */
function referenceKey(privateKey: KeyObject): Buffer {
  const raw = Buffer.from(String(privateKey.export({ format: 'jwk' }).d), 'base64url');
  expect(raw.equals(privateKey.export({ format: 'der', type: 'pkcs8' }).subarray(-32))).toBe(true);
  return Buffer.from(hkdfSync('sha256', raw, 'n8n-nodes-konsulin', 'reply-handle v1', 32));
}

/** Seals any plaintext as `krh1.<b64url(iv || ciphertext || tag)>`, AAD `krh1|<party>`. */
function referenceSeal(plaintext: string, privateKey: KeyObject, partyId: string): string {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', referenceKey(privateKey), iv, { authTagLength: 16 });
  cipher.setAAD(Buffer.from(`krh1|${partyId}`, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  return `krh1.${Buffer.concat([iv, ciphertext, cipher.getAuthTag()]).toString('base64url')}`;
}

function referenceOpen(handle: string, privateKey: KeyObject, partyId: string): string {
  const bytes = Buffer.from(handle.slice('krh1.'.length), 'base64url');
  const decipher = createDecipheriv(
    'aes-256-gcm',
    referenceKey(privateKey),
    bytes.subarray(0, 12),
    {
      authTagLength: 16,
    },
  );
  decipher.setAAD(Buffer.from(`krh1|${partyId}`, 'utf8'));
  decipher.setAuthTag(bytes.subarray(-16));
  return Buffer.concat([decipher.update(bytes.subarray(12, -16)), decipher.final()]).toString(
    'utf8',
  );
}

const openCode = (handle: unknown, key = encryption, partyId = SELF): string =>
  errorCode(() => openReplyHandle(handle, key, partyId), ReplyHandleError);

/** Flips one bit of decoded byte `at` of a handle. */
function flipped(handle: string, at: number): string {
  const bytes = Buffer.from(handle.slice(5), 'base64url');
  bytes[at] = (bytes[at] ?? 0) ^ 0x01;
  return `krh1.${bytes.toString('base64url')}`;
}

describe('sealReplyHandle and openReplyHandle', () => {
  it.each([
    ['sync', SYNC],
    ['async with a result ticket', ASYNC],
    [
      'async without a result ticket',
      { v: 1, to: CALLER, service: SERVICE, webhookId: 'w', mode: 'async', respond: 'now' },
    ],
  ] as const)('round-trip a %s context', (_name, context) => {
    const handle = sealReplyHandle(context, encryption, SELF);
    const opened = openReplyHandle(handle, encryption, SELF);
    expect(opened).toEqual(context);
    expect(Object.isFrozen(opened)).toBe(true);
  });

  it('writes krh1.<base64url(iv || ciphertext || tag)> under the HKDF key with AAD krh1|party', () => {
    const handle = sealReplyHandle(SYNC, encryption, SELF);
    expect(handle.startsWith('krh1.')).toBe(true);
    const payload = handle.slice(5);
    expect(Buffer.from(payload, 'base64url').toString('base64url')).toBe(payload);
    const json = referenceOpen(handle, encryption, SELF);
    expect(json).toBe(
      `{"v":1,"to":"${CALLER}","service":"${SERVICE}","webhookId":"wh-test-1","mode":"sync","respond":"node","deadline":1767225613000}`,
    );
    expect(Buffer.from(payload, 'base64url')).toHaveLength(12 + Buffer.byteLength(json) + 16);
  });

  it('opens a handle sealed independently with the same key derivation', () => {
    const handle = referenceSeal(JSON.stringify(ASYNC), encryption, SELF);
    expect(openReplyHandle(handle, encryption, SELF)).toEqual(ASYNC);
  });

  it('seals the same context to a different handle every time (random IV)', () => {
    const handles = new Set(
      Array.from({ length: 8 }, () => sealReplyHandle(SYNC, encryption, SELF)),
    );
    expect(handles.size).toBe(8);
  });

  it('refuses a handle for another party or under another key', () => {
    const handle = sealReplyHandle(SYNC, encryption, SELF);
    expect(openCode(handle, encryption, OTHER)).toBe('reply.invalid');
    expect(openCode(handle, encryption, `${SELF} `)).toBe('reply.invalid');
    expect(openCode(handle, encryption, '')).toBe('reply.invalid');
    expect(openCode(handle, x25519Pair().privateKey)).toBe('reply.invalid');
  });

  it('refuses a handle with any altered byte', () => {
    const handle = sealReplyHandle(SYNC, encryption, SELF);
    const length = Buffer.from(handle.slice(5), 'base64url').length;
    for (const at of [0, 11, 12, 20, length - 17, length - 16, length - 1]) {
      expect(openCode(flipped(handle, at)), String(at)).toBe('reply.invalid');
    }
  });

  it('refuses a truncated, extended, re-prefixed or re-encoded handle', () => {
    const handle = sealReplyHandle(ASYNC, encryption, SELF);
    const bytes = Buffer.from(handle.slice(5), 'base64url');
    const variants = [
      handle.slice(0, -1),
      `krh1.${bytes.subarray(0, -1).toString('base64url')}`,
      `krh1.${bytes.subarray(0, 28).toString('base64url')}`,
      `krh1.${Buffer.concat([bytes, Buffer.from([0])]).toString('base64url')}`,
      handle.replace('krh1.', 'krh2.'),
      handle.slice(5),
      ` ${handle}`,
      `${handle}=`,
      `krh1.${bytes.toString('base64')}`,
      'krh1.',
      '',
    ];
    for (const variant of variants) {
      expect(openCode(variant), variant.slice(0, 12)).toBe('reply.invalid');
    }
  });

  it('refuses a handle that is not a string', () => {
    for (const value of [undefined, null, 1, {}, [sealReplyHandle(SYNC, encryption, SELF)]]) {
      expect(openCode(value), JSON.stringify(value)).toBe('reply.invalid');
    }
  });

  it(`refuses a handle longer than ${String(MAX_REPLY_HANDLE_LENGTH)} characters before decrypting`, () => {
    expect(MAX_REPLY_HANDLE_LENGTH).toBe(8192);
    expect(openCode(`krh1.${'A'.repeat(MAX_REPLY_HANDLE_LENGTH)}`)).toBe('reply.invalid');
  });

  it('refuses an authentic handle whose content is not a valid context', () => {
    const contents = [
      'not json',
      '[]',
      JSON.stringify({ ...SYNC, deadline: undefined }),
      JSON.stringify({ ...SYNC, data: 'x' }),
      JSON.stringify({ ...ASYNC, resultTicketExp: undefined }),
      // A handle without the respond member (fail closed: who answers is unknown).
      JSON.stringify({ ...ASYNC, respond: undefined }),
      JSON.stringify({ ...SYNC, respond: 'now' }),
    ];
    for (const content of contents) {
      expect(openCode(referenceSeal(content, encryption, SELF)), content).toBe('reply.invalid');
    }
  });

  it('refuses to seal an invalid context, for an empty party, or past the length limit', () => {
    const sealCode = (context: unknown, partyId = SELF): string =>
      errorCode(
        () => sealReplyHandle(context as ReplyContext, encryption, partyId),
        ReplyHandleError,
      );
    expect(sealCode({ ...SYNC, deadline: undefined })).toBe('reply.context');
    expect(sealCode({ ...SYNC, mode: 'event' })).toBe('reply.context');
    expect(sealCode({ ...ASYNC, extra: 1 })).toBe('reply.context');
    expect(sealCode(SYNC, '')).toBe('reply.context');
    const longest = { ...ASYNC, resultTicket: 't'.repeat(5900) };
    expect(sealReplyHandle(longest, encryption, SELF).length).toBeLessThanOrEqual(
      MAX_REPLY_HANDLE_LENGTH,
    );
    expect(sealCode({ ...ASYNC, resultTicket: 't'.repeat(6200) })).toBe('reply.context');
  });

  it('refuses a key that is not an X25519 private key, on both sides', () => {
    const handle = sealReplyHandle(SYNC, encryption, SELF);
    const ed = generateKeyPairSync('ed25519').privateKey;
    for (const key of [createPublicKey(encryption), ed]) {
      expect(errorCode(() => sealReplyHandle(SYNC, key, SELF), ReplyHandleError)).toBe('reply.key');
      expect(openCode(handle, key)).toBe('reply.key');
    }
  });

  it('never puts the context in an error message', () => {
    const error = (() => {
      try {
        openReplyHandle(flipped(sealReplyHandle(ASYNC, encryption, SELF), 20), encryption, SELF);
      } catch (caught) {
        return caught as Error;
      }
      throw new Error('expected a throw');
    })();
    for (const value of [CALLER, SERVICE, 'opaque-ticket', 'wh-test-2']) {
      expect(error.message).not.toContain(value);
    }
  });
});
