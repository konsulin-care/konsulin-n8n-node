import { KonsulinError } from '../errors';

/** Reason codes of {@link EncodingError}. */
export type EncodingErrorCode =
  | 'encoding.base64url'
  | 'encoding.base64'
  | 'encoding.data'
  | 'encoding.utf8'
  | 'encoding.json'
  | 'encoding.json_object';

const MESSAGES: Readonly<Record<EncodingErrorCode, string>> = {
  'encoding.base64url': 'invalid base64url: unpadded, canonical base64url is required',
  'encoding.base64': 'invalid base64: padded, canonical standard base64 is required',
  'encoding.data': 'invalid data field: standard padded base64 or unpadded base64url is required',
  'encoding.utf8': 'invalid UTF-8',
  'encoding.json': 'invalid JSON',
  'encoding.json_object': 'JSON value is not an object',
};

/** A strict decoding failure (base64 variants, UTF-8, JSON). Never carries input. */
export class EncodingError extends KonsulinError {
  declare readonly code: EncodingErrorCode;

  /** @param code - which decoding rule failed */
  constructor(code: EncodingErrorCode) {
    super(code, MESSAGES[code]);
  }
}
