/**
 * Strict PEM framing for unencrypted PKCS#8 private keys (RFC 7468 label
 * "PRIVATE KEY"). SEC1, encrypted PKCS#8, RSA-specific and public-key
 * labels, explanatory headers, several blocks and trailing DER bytes are
 * all refused.
 */
import { decodeBase64 } from '../encoding/base64';
import { attempt } from '../errors';
import { KeyError } from './errors';

// Built from parts so the source never holds a literal PEM header.
const DASHES = '-----';
const LABEL = ['PRIVATE', 'KEY'].join(' ');
const BEGIN_LINE = `${DASHES}BEGIN ${LABEL}${DASHES}`;
const END_LINE = `${DASHES}END ${LABEL}${DASHES}`;

/** Marker that starts any PEM block; used to pick the PEM parser. */
export const PEM_MARKER = `${DASHES}BEGIN`;

/** DER tag of a constructed SEQUENCE. */
const DER_SEQUENCE = 0x30;

/**
 * True when `der` is exactly one SEQUENCE with a definite length of at most
 * two length bytes: nothing may follow it.
 */
function isSingleDerSequence(der: Buffer): boolean {
  if (der.length < 2 || der.readUInt8(0) !== DER_SEQUENCE) return false;
  const first = der.readUInt8(1);
  if (first < 0x80) return der.length === 2 + first;
  const lengthBytes = first & 0x7f;
  if (lengthBytes < 1 || lengthBytes > 2 || der.length < 2 + lengthBytes) return false;
  return der.length === 2 + lengthBytes + der.readUIntBE(2, lengthBytes);
}

/**
 * Decodes one unencrypted PKCS#8 PEM block into its DER bytes. Lines may
 * end in CRLF and carry surrounding whitespace; the body must be strict
 * standard base64 once joined.
 *
 * @throws KeyError `keys.format`
 */
export function decodePkcs8Pem(text: string): Buffer {
  const lines = text
    .trim()
    .split('\n')
    .map((line) => line.trim());
  if (lines.length < 3 || lines[0] !== BEGIN_LINE || lines.at(-1) !== END_LINE) {
    throw new KeyError('keys.format');
  }
  const der = attempt(() => decodeBase64(lines.slice(1, -1).join('')));
  if (der === undefined || !isSingleDerSequence(der)) throw new KeyError('keys.format');
  return der;
}
