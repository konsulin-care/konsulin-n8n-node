/**
 * Strict JSON object parsing. Bytes are decoded as UTF-8 with fatal errors
 * and a byte order mark is kept (so JSON parsing rejects it). Duplicate
 * member names resolve to the lexically last one, as JSON.parse does, which
 * RFC 7515 section 4 permits. Parsed objects keep Object.prototype: read
 * their members with {@link ownMember}, never with plain indexing, so an
 * inherited name such as `constructor` can never pass for a member.
 */
import { EncodingError } from './errors';

/** A parsed JSON object; read members only through {@link ownMember}. */
export type JsonObject = Readonly<Record<string, unknown>>;

/** True for a non-null, non-array object (the JSON object shape). */
export function isJsonObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** The value of an own member of `object`, or undefined when it has none. */
export function ownMember(object: JsonObject, name: string): unknown {
  return Object.hasOwn(object, name) ? object[name] : undefined;
}

// The helpers below return undefined on failure and their callers throw:
// n8n's lint forbids throwing from a catch block, and neither TextDecoder
// nor JSON.parse can produce undefined on success.

function tryDecodeUtf8(bytes: Uint8Array): string | undefined {
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return undefined;
  }
}

function tryParseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

/**
 * Parses a JSON text whose top-level value must be an object.
 *
 * @param input - UTF-8 bytes or an already decoded string
 * @throws EncodingError `encoding.utf8`, `encoding.json` or `encoding.json_object`
 */
export function parseJsonObject(input: Uint8Array | string): JsonObject {
  const text = typeof input === 'string' ? input : tryDecodeUtf8(input);
  if (text === undefined) throw new EncodingError('encoding.utf8');
  const value = tryParseJson(text);
  if (value === undefined) throw new EncodingError('encoding.json');
  if (!isJsonObject(value)) throw new EncodingError('encoding.json_object');
  return value;
}
