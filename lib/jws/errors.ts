import { KonsulinError } from '../errors';

/** Reason codes of {@link JwsError}. */
export type JwsErrorCode =
  'jws.size' | 'jws.format' | 'jws.header' | 'jws.payload' | 'jws.crit' | 'jws.key';

const MESSAGES: Readonly<Record<JwsErrorCode, string>> = {
  'jws.size': 'compact JWS exceeds the size limit',
  'jws.format': 'compact JWS must be three non-empty, canonical base64url segments',
  'jws.header': 'JWS protected header must be a JSON object with a string alg',
  'jws.payload': 'JWS payload must be a JSON object',
  'jws.crit': 'JWS protected header must not carry crit',
  'jws.key': 'signing key does not fit the JWS algorithm',
};

/** A compact JWS framing or signing failure. Never carries token content or keys. */
export class JwsError extends KonsulinError {
  declare readonly code: JwsErrorCode;

  /** @param code - which JWS rule failed */
  constructor(code: JwsErrorCode) {
    super(code, MESSAGES[code]);
  }
}
