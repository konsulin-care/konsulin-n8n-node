/**
 * Decoding of the decrypted `data` payload into what the trigger emits:
 * a JSON value or text in the item, or bytes the adapter attaches as n8n
 * binary data. Decrypted bytes that are decoded here are wiped afterwards.
 */
import { decodeUtf8, parseJsonValue } from '../encoding/json';
import { attempt } from '../errors';
import { refuse } from './refusal';
import type { DataFormat } from './types';

/** The emitted form of `data`: an item value, or bytes to attach. */
export type DecodedData = { readonly value: unknown } | { readonly binary: Buffer };

/** A decoded value, wrapped so that a JSON null is told apart from a failure. */
interface Decoded {
  readonly value: unknown;
}

/**
 * Decodes `data` per the configured format: `json` parses any JSON value
 * from strict UTF-8 (400 `data.json`), `text` decodes strict UTF-8 (400
 * `data.utf8`), `binary` hands the bytes over unchanged.
 *
 * @throws InboundRefusal 400 for data the format cannot decode
 */
export function decodeData(data: Buffer, format: DataFormat): DecodedData {
  if (format === 'binary') return { binary: data };
  const decoded = attempt<Decoded>(() => ({
    value: format === 'json' ? parseJsonValue(data) : decodeUtf8(data),
  }));
  data.fill(0);
  if (decoded === undefined) refuse(400, format === 'json' ? 'data.json' : 'data.utf8');
  return decoded;
}
