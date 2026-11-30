/**
 * Opening of a compact JWE envelope (RFC 7516 section 7.1; gateway "JWE
 * Envelope"): ECDH-ES with X25519, A256GCM, AAD the ASCII bytes of the
 * encoded protected header. Every structural check runs before any key
 * agreement, and nothing decrypted is returned unless the tag verifies.
 */
import { createDecipheriv } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

import { decodeBase64Url } from '../encoding/base64';
import { attempt } from '../errors';
import { deriveContentKey, isX25519Key } from './agreement';
import { JweError } from './errors';
import { readProtectedHeader } from './header';

/** Largest ciphertext accepted, in bytes (1 MiB). */
export const MAX_JWE_CIPHERTEXT_BYTES = 1024 * 1024;

/**
 * Longest ciphertext segment, in characters: the unpadded base64url length
 * of {@link MAX_JWE_CIPHERTEXT_BYTES}. Any canonical segment this long or
 * shorter decodes to at most that many bytes.
 */
const MAX_CIPHERTEXT_SEGMENT_LENGTH = Math.ceil((MAX_JWE_CIPHERTEXT_BYTES * 4) / 3);

/** A256GCM initialization vector length. */
export const JWE_IV_BYTES = 12;

/** A256GCM authentication tag length. */
export const JWE_TAG_BYTES = 16;

/** A decrypted JWE. */
export interface OpenedJwe {
  /** The protected header member a caller may use: the recipient kid. */
  readonly header: { readonly kid: string };
  /** The authenticated plaintext. */
  readonly plaintext: Buffer;
}

/** Decodes a canonical base64url segment; an empty segment is zero bytes. */
function segmentBytes(segment: string): Buffer {
  const bytes = attempt(() => decodeBase64Url(segment));
  if (bytes === undefined) throw new JweError('jwe.format');
  return bytes;
}

/**
 * A256GCM decryption with a 16-byte tag. Returns undefined when the tag
 * does not verify; bytes produced before that check are wiped.
 */
function gcmOpen(
  key: Buffer,
  iv: Buffer,
  ciphertext: Buffer,
  tag: Buffer,
  aad: Buffer,
): Buffer | undefined {
  const decipher = createDecipheriv('aes-256-gcm', key, iv, { authTagLength: JWE_TAG_BYTES });
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  const plaintext = decipher.update(ciphertext);
  if (attempt(() => decipher.final()) === undefined) {
    plaintext.fill(0);
    return undefined;
  }
  return plaintext;
}

/**
 * Opens a compact JWE with our X25519 private key. Checks, in order: the
 * key is an X25519 private key, exactly five segments, an empty
 * encrypted-key segment, the protected header (see `readProtectedHeader`),
 * a 12-byte IV, a 16-byte tag, a ciphertext of at most
 * {@link MAX_JWE_CIPHERTEXT_BYTES} (all canonical base64url), a key
 * agreement whose secret is not all zero, then GCM authentication over
 * the ciphertext with the encoded header as AAD. The header kid must be
 * non-empty but is not matched: the caller holds exactly one key.
 *
 * @throws JweError naming the first failed check; never with plaintext,
 *   keys or token content
 */
export function openJwe(compact: string, recipientPrivateKey: KeyObject): OpenedJwe {
  if (!isX25519Key(recipientPrivateKey, 'private')) throw new JweError('jwe.key');
  const segments = compact.split('.');
  if (segments.length !== 5) throw new JweError('jwe.format');
  const [
    encodedHeader = '',
    encryptedKey = '',
    encodedIv = '',
    encodedCiphertext = '',
    encodedTag = '',
  ] = segments;
  if (encryptedKey !== '') throw new JweError('jwe.encrypted_key');
  const header = readProtectedHeader(encodedHeader);
  const iv = segmentBytes(encodedIv);
  if (iv.length !== JWE_IV_BYTES) throw new JweError('jwe.iv');
  const tag = segmentBytes(encodedTag);
  if (tag.length !== JWE_TAG_BYTES) throw new JweError('jwe.tag');
  if (encodedCiphertext.length > MAX_CIPHERTEXT_SEGMENT_LENGTH) throw new JweError('jwe.size');
  const ciphertext = segmentBytes(encodedCiphertext);

  const key = deriveContentKey(recipientPrivateKey, header.epk);
  try {
    const plaintext = gcmOpen(key, iv, ciphertext, tag, Buffer.from(encodedHeader, 'ascii'));
    if (plaintext === undefined) throw new JweError('jwe.decrypt');
    return Object.freeze({ header: Object.freeze({ kid: header.kid }), plaintext });
  } finally {
    key.fill(0);
  }
}
