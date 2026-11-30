/**
 * Strict base64 codecs. Node's decoder is lenient (it skips unknown
 * characters, padding and whitespace), so every decode here first checks the
 * alphabet and then requires the bytes to re-encode to exactly the input:
 * that one round trip rejects bad padding, impossible lengths and
 * non-canonical trailing bits.
 */
import { EncodingError } from './errors';

const BASE64URL_ALPHABET = /^[A-Za-z0-9_-]*$/;
const BASE64_ALPHABET = /^[A-Za-z0-9+/]*={0,2}$/;

/** Decodes `text` in `encoding` if it is in `alphabet` and canonical; else undefined. */
function decodeCanonical(
  text: string,
  alphabet: RegExp,
  encoding: 'base64' | 'base64url',
): Buffer | undefined {
  if (!alphabet.test(text)) return undefined;
  const bytes = Buffer.from(text, encoding);
  return bytes.toString(encoding) === text ? bytes : undefined;
}

/** Encodes bytes as base64url without padding (RFC 4648 section 5). */
export function encodeBase64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('base64url');
}

/**
 * Decodes unpadded, canonical base64url. Rejects `=`, the standard alphabet
 * (`+`, `/`), whitespace, impossible lengths and non-zero trailing bits.
 *
 * @throws EncodingError `encoding.base64url`
 */
export function decodeBase64Url(text: string): Buffer {
  const bytes = decodeCanonical(text, BASE64URL_ALPHABET, 'base64url');
  if (bytes === undefined) throw new EncodingError('encoding.base64url');
  return bytes;
}

/** Encodes bytes as standard base64 with padding (RFC 4648 section 4). */
export function encodeBase64(bytes: Uint8Array): string {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('base64');
}

/**
 * Decodes padded, canonical standard base64. Rejects missing or extra
 * padding, the base64url alphabet, whitespace and line breaks, and non-zero
 * trailing bits.
 *
 * @throws EncodingError `encoding.base64`
 */
export function decodeBase64(text: string): Buffer {
  const bytes = decodeCanonical(text, BASE64_ALPHABET, 'base64');
  if (bytes === undefined) throw new EncodingError('encoding.base64');
  return bytes;
}

/**
 * Decodes the envelope `data` field (decision C1): canonical standard base64
 * with padding, or canonical base64url without padding. Mixed alphabets,
 * padded base64url, unpadded standard base64 and whitespace are rejected.
 * Text valid in both forms decodes to the same bytes either way. Size limits
 * are the caller's (decision C2).
 *
 * @throws EncodingError `encoding.data`
 */
export function decodeDataField(text: string): Buffer {
  const bytes =
    decodeCanonical(text, BASE64_ALPHABET, 'base64') ??
    decodeCanonical(text, BASE64URL_ALPHABET, 'base64url');
  if (bytes === undefined) throw new EncodingError('encoding.data');
  return bytes;
}
