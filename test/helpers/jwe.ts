/**
 * Test-only compact JWE crafting. Keys are generated per run; the content
 * key is derived and the payload encrypted with node:crypto directly (not
 * with lib/jwe), so JWE tests do not share a bug with the code under test.
 */
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  randomBytes,
} from 'node:crypto';
import type { KeyObject } from 'node:crypto';

type Members = Record<string, unknown>;

/** A fresh X25519 key pair. */
export function x25519Pair(): { privateKey: KeyObject; publicKey: KeyObject } {
  return generateKeyPairSync('x25519');
}

/** base64url of the UTF-8 JSON of `value` (a string is taken as raw JSON text). */
export function encodeJson(value: unknown): string {
  const text = typeof value === 'string' ? value : JSON.stringify(value);
  return Buffer.from(text, 'utf8').toString('base64url');
}

/** The base64url `x` of an X25519 public (or private) key. */
export function x25519X(key: KeyObject): string {
  const publicKey = key.type === 'private' ? createPublicKey(key) : key;
  return publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64url');
}

/** An epk member for `ephemeral`, in the SDK member order. */
export function epkOf(ephemeral: KeyObject): Members {
  return { kty: 'OKP', crv: 'X25519', x: x25519X(ephemeral) };
}

/** The A256GCM content key for Z: one Concat KDF round, empty apu and apv. */
export function referenceContentKey(z: Uint8Array): Buffer {
  const lengthOf = (n: number): Buffer => {
    const bytes = Buffer.alloc(4);
    bytes.writeUInt32BE(n);
    return bytes;
  };
  const otherInfo = Buffer.concat([
    lengthOf(7),
    Buffer.from('A256GCM', 'ascii'),
    lengthOf(0),
    lengthOf(0),
    lengthOf(256),
  ]);
  return createHash('sha256').update(lengthOf(1)).update(z).update(otherInfo).digest();
}

/** Options of {@link craftJwe}. */
export interface CraftOptions {
  /** Plaintext bytes; default a small JSON object. */
  readonly plaintext?: Uint8Array;
  /** Header members merged over the default header; undefined removes one. */
  readonly header?: Members;
  /** Raw protected-header JSON text, replacing the default header entirely. */
  readonly headerJson?: string;
  /** Sender ephemeral private key; default a fresh one. */
  readonly ephemeral?: KeyObject;
  /** IV bytes; default 12 random bytes. */
  readonly iv?: Uint8Array;
  /** Encrypted-key segment text; default empty. */
  readonly encryptedKey?: string;
}

/**
 * Seals a compact JWE to `recipient` (X25519 public key): ECDH-ES with an
 * ephemeral key, A256GCM, AAD the encoded header. The default header is
 * `{alg, enc, kid: "test-kid", epk}`; options alter any part, and the
 * result still decrypts with the recipient key whenever the content key
 * inputs (ephemeral, recipient) are intact.
 */
export function craftJwe(recipient: KeyObject, options: CraftOptions = {}): string {
  const ephemeral = options.ephemeral ?? x25519Pair().privateKey;
  const members: Members = {
    alg: 'ECDH-ES',
    enc: 'A256GCM',
    kid: 'test-kid',
    epk: epkOf(ephemeral),
    ...options.header,
  };
  for (const name of Object.keys(members)) {
    if (members[name] === undefined) Reflect.deleteProperty(members, name);
  }
  const encodedHeader = encodeJson(options.headerJson ?? members);
  const z = diffieHellman({ privateKey: ephemeral, publicKey: recipient });
  const iv = options.iv ?? randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', referenceContentKey(z), iv, { authTagLength: 16 });
  cipher.setAAD(Buffer.from(encodedHeader, 'ascii'));
  const plaintext = options.plaintext ?? Buffer.from('{"hello":"world"}');
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return [
    encodedHeader,
    options.encryptedKey ?? '',
    Buffer.from(iv).toString('base64url'),
    ciphertext.toString('base64url'),
    cipher.getAuthTag().toString('base64url'),
  ].join('.');
}

/** What {@link referenceOpen} found in a compact JWE. */
export interface ReferenceOpened {
  /** The decoded protected header JSON text, exactly as sealed. */
  readonly headerJson: string;
  readonly ivBytes: number;
  readonly tagBytes: number;
  readonly encryptedKey: string;
  readonly plaintext: Buffer;
}

/**
 * Opens a compact JWE with node:crypto alone: the epk from the header,
 * X25519 agreement, one Concat KDF round and AES-256-GCM. No validation
 * beyond what decryption itself needs.
 */
export function referenceOpen(compact: string, recipient: KeyObject): ReferenceOpened {
  const [header = '', encryptedKey = '', iv = '', ciphertext = '', tag = ''] = compact.split('.');
  const headerJson = Buffer.from(header, 'base64url').toString('utf8');
  const { epk } = JSON.parse(headerJson) as { epk: { x: string } };
  const epkPublic = createPublicKey({
    key: Buffer.concat([
      Buffer.from('302a300506032b656e032100', 'hex'),
      Buffer.from(epk.x, 'base64url'),
    ]),
    format: 'der',
    type: 'spki',
  });
  const z = diffieHellman({ privateKey: recipient, publicKey: epkPublic });
  const ivBytes = Buffer.from(iv, 'base64url');
  const tagBytes = Buffer.from(tag, 'base64url');
  const decipher = createDecipheriv('aes-256-gcm', referenceContentKey(z), ivBytes, {
    authTagLength: 16,
  });
  decipher.setAAD(Buffer.from(header, 'ascii'));
  decipher.setAuthTag(tagBytes);
  const plaintext = Buffer.concat([
    decipher.update(Buffer.from(ciphertext, 'base64url')),
    decipher.final(),
  ]);
  return {
    headerJson,
    ivBytes: ivBytes.length,
    tagBytes: tagBytes.length,
    encryptedKey,
    plaintext,
  };
}

/** Index of each compact JWE segment. */
export const SEGMENT = { header: 0, encryptedKey: 1, iv: 2, ciphertext: 3, tag: 4 } as const;

/** Replaces segment `index` of a compact JWE with `value`. */
export function withSegment(compact: string, index: number, value: string): string {
  const parts = compact.split('.');
  parts[index] = value;
  return parts.join('.');
}

/** Flips one bit in the decoded bytes of segment `index` (byte `at`, default 0). */
export function flipSegmentBit(compact: string, index: number, at = 0): string {
  const parts = compact.split('.');
  const bytes = Buffer.from(parts[index] ?? '', 'base64url');
  bytes[at] = (bytes[at] ?? 0) ^ 0x01;
  return withSegment(compact, index, bytes.toString('base64url'));
}
