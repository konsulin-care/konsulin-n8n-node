/**
 * The opaque reply handle: a reply context sealed with AES-256-GCM under a
 * key derived from the credential's X25519 encryption key, so only the
 * credential that verified the invocation can read it and nothing in the
 * workflow (for example sender-controlled `data` merged over the item)
 * can forge or alter it.
 *
 * Key: HKDF-SHA256 with ikm the raw 32-byte X25519 private key, salt
 * "n8n-nodes-konsulin", info "reply-handle v1", 32 bytes. Format:
 * `krh1.` + base64url(IV (12 random bytes) || ciphertext || tag (16)),
 * with AAD "krh1|" + our party id.
 */
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

import { decodeBase64Url, encodeBase64Url } from '../encoding/base64';
import { parseJsonObject } from '../encoding/json';
import { attempt } from '../errors';
import { isX25519Key } from '../jwe/agreement';
import { ReplyHandleError } from './errors';
import { readReplyContext } from './reply-context';
import type { ReplyContext } from './reply-context';

/** Longest reply handle sealed or opened, in characters. */
export const MAX_REPLY_HANDLE_LENGTH = 8192;

const PREFIX = 'krh1.';
const AAD_PREFIX = 'krh1|';
const HKDF_SALT = 'n8n-nodes-konsulin';
const HKDF_INFO = 'reply-handle v1';
const KEY_BYTES = 32;
const IV_BYTES = 12;
const TAG_BYTES = 16;

/** Derives the handle key from the X25519 private key (its JWK `d`). */
function handleKey(encryptionKey: KeyObject): Buffer {
  if (!isX25519Key(encryptionKey, 'private')) throw new ReplyHandleError('reply.key');
  const raw = decodeBase64Url(String(encryptionKey.export({ format: 'jwk' }).d));
  try {
    return Buffer.from(hkdfSync('sha256', raw, HKDF_SALT, HKDF_INFO, KEY_BYTES));
  } finally {
    raw.fill(0);
  }
}

/** Runs `use` with the handle key, then wipes the key. */
function withHandleKey<T>(encryptionKey: KeyObject, use: (key: Buffer) => T): T {
  const key = handleKey(encryptionKey);
  try {
    return use(key);
  } finally {
    key.fill(0);
  }
}

const aad = (partyId: string): Buffer => Buffer.from(`${AAD_PREFIX}${partyId}`, 'utf8');

/** Decrypts and validates a handle string; undefined for anything not authentic and valid. */
function decryptHandle(handle: string, key: Buffer, partyId: string): ReplyContext | undefined {
  if (handle.length > MAX_REPLY_HANDLE_LENGTH || !handle.startsWith(PREFIX)) return undefined;
  const bytes = attempt(() => decodeBase64Url(handle.slice(PREFIX.length)));
  if (bytes === undefined || bytes.length <= IV_BYTES + TAG_BYTES) return undefined;
  const decipher = createDecipheriv('aes-256-gcm', key, bytes.subarray(0, IV_BYTES), {
    authTagLength: TAG_BYTES,
  });
  decipher.setAAD(aad(partyId));
  decipher.setAuthTag(bytes.subarray(-TAG_BYTES));
  const plaintext = decipher.update(bytes.subarray(IV_BYTES, -TAG_BYTES));
  const authentic = attempt(() => decipher.final()) !== undefined;
  const context = authentic ? attempt(() => parseJsonObject(plaintext)) : undefined;
  plaintext.fill(0);
  return readReplyContext(context);
}

/**
 * Seals a reply context into an opaque handle bound to our party id and
 * our encryption key. The context must pass `readReplyContext`; its
 * canonical form is what is sealed.
 *
 * @param context - the reply context of one verified invocation
 * @param encryptionKey - the credential's X25519 private key
 * @param partyId - our party id
 * @throws ReplyHandleError `reply.key` for a key that is not an X25519
 *   private key; `reply.context` for an invalid context, an empty party
 *   id, or a handle that would exceed {@link MAX_REPLY_HANDLE_LENGTH}
 */
export function sealReplyHandle(
  context: ReplyContext,
  encryptionKey: KeyObject,
  partyId: string,
): string {
  return withHandleKey(encryptionKey, (key) => {
    const canonical = readReplyContext(context);
    if (canonical === undefined || partyId === '') throw new ReplyHandleError('reply.context');
    const iv = randomBytes(IV_BYTES);
    const cipher = createCipheriv('aes-256-gcm', key, iv, { authTagLength: TAG_BYTES });
    cipher.setAAD(aad(partyId));
    const ciphertext = Buffer.concat([
      cipher.update(JSON.stringify(canonical), 'utf8'),
      cipher.final(),
    ]);
    const handle = `${PREFIX}${encodeBase64Url(Buffer.concat([iv, ciphertext, cipher.getAuthTag()]))}`;
    if (handle.length > MAX_REPLY_HANDLE_LENGTH) throw new ReplyHandleError('reply.context');
    return handle;
  });
}

/**
 * Opens a reply handle sealed by {@link sealReplyHandle} for the same
 * party id and encryption key, and returns its validated context. The
 * handle is taken as unknown because it comes from workflow item data.
 *
 * @param handle - the opaque `reply` value
 * @param encryptionKey - the credential's X25519 private key
 * @param partyId - our party id
 * @throws ReplyHandleError `reply.key` for a key that is not an X25519
 *   private key; `reply.invalid` for anything else: not a string, too
 *   long, malformed, truncated, tampered with, another party or key, or
 *   content that is not a valid context
 */
export function openReplyHandle(
  handle: unknown,
  encryptionKey: KeyObject,
  partyId: string,
): ReplyContext {
  return withHandleKey(encryptionKey, (key) => {
    const context =
      typeof handle === 'string' && partyId !== ''
        ? decryptHandle(handle, key, partyId)
        : undefined;
    if (context === undefined) throw new ReplyHandleError('reply.invalid');
    return context;
  });
}
