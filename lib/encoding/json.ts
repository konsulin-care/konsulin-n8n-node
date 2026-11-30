/**
 * Strict UTF-8 and JSON parsing. Bytes are decoded as UTF-8 with fatal errors
 * and a byte order mark is kept (so JSON parsing rejects it). Duplicate
 * member names resolve to the lexically last one, as JSON.parse does, which
 * RFC 7515 section 4 permits. Parsed objects keep Object.prototype: read
 * their members with {@link ownMember}, never with plain indexing, so an
 * inherited name such as `constructor` can never pass for a member.
 */
import { attempt } from '../errors';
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

/**
 * Decodes UTF-8 bytes with fatal errors: any invalid, overlong, surrogate
 * or truncated sequence is refused. A byte order mark is kept as U+FEFF.
 *
 * @throws EncodingError `encoding.utf8`
 */
export function decodeUtf8(bytes: Uint8Array): string {
  // TextDecoder never yields undefined on success.
  const text = attempt(() =>
    new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes),
  );
  if (text === undefined) throw new EncodingError('encoding.utf8');
  return text;
}

/**
 * Parses a JSON text of any top-level value (object, array, string,
 * number, boolean or null). Bytes are decoded with {@link decodeUtf8}, so
 * a byte order mark makes the text invalid JSON. Objects in the result
 * must be read with {@link ownMember}.
 *
 * @param input - UTF-8 bytes or an already decoded string
 * @throws EncodingError `encoding.utf8` or `encoding.json`
 */
export function parseJsonValue(input: Uint8Array | string): unknown {
  const text = typeof input === 'string' ? input : decodeUtf8(input);
  // JSON.parse never yields undefined on success.
  const value: unknown = attempt(() => JSON.parse(text) as unknown);
  if (value === undefined) throw new EncodingError('encoding.json');
  return value;
}

/**
 * Parses a JSON text whose top-level value must be an object.
 *
 * @param input - UTF-8 bytes or an already decoded string
 * @throws EncodingError `encoding.utf8`, `encoding.json` or `encoding.json_object`
 */
export function parseJsonObject(input: Uint8Array | string): JsonObject {
  const value = parseJsonValue(input);
  if (!isJsonObject(value)) throw new EncodingError('encoding.json_object');
  return value;
}
