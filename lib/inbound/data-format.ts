/**
 * Decoding of the decrypted `data` payload into what the trigger emits.
 */
import { parseJsonValue } from '../encoding/json';

/** The emitted form of `data`. */
export interface DecodedData {
  /** The `data` member of the item. */
  readonly value: unknown;
}

/** Decodes `data` as a JSON value from UTF-8. */
export function decodeData(data: Buffer): DecodedData {
  return { value: parseJsonValue(data) };
}
