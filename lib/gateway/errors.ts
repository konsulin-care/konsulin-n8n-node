import { KonsulinError } from '../errors';

/** Reason codes of {@link GatewayError} and its subclasses. */
export type GatewayErrorCode =
  | 'gateway.origin'
  | 'gateway.path'
  | 'gateway.input'
  | 'gateway.idempotency_key'
  | 'gateway.response_size'
  | 'gateway.transport'
  | 'gateway.payment_required'
  | 'gateway.request'
  | 'gateway.outcome_unknown'
  | 'gateway.party_id'
  | 'gateway.party_unknown'
  | 'gateway.party_keys_unavailable'
  | 'gateway.enc_key'
  | 'gateway.pin_config'
  | 'gateway.pin_mismatch'
  | 'gateway.pin_unconfirmed'
  | 'gateway.hostname';

const MESSAGES: Readonly<Record<GatewayErrorCode, string>> = {
  'gateway.origin': 'gateway URL must be an https origin without path, query or credentials',
  'gateway.path': 'request path must be a plain path under /v1/',
  'gateway.input': 'gateway request input is invalid',
  'gateway.idempotency_key': 'idempotency key must be 8 to 128 characters of A-Z a-z 0-9 . _ : -',
  'gateway.response_size': 'gateway response exceeds the size limit',
  'gateway.transport': 'transport failed without a classified transport error',
  'gateway.payment_required': 'gateway answered 402 payment required',
  'gateway.request': 'gateway refused the request',
  'gateway.outcome_unknown': 'gateway gave no final answer after bounded retries; outcome unknown',
  'gateway.party_id': 'party id must be 1 to 128 characters of A-Z a-z 0-9 . _ : -',
  'gateway.party_unknown': 'gateway does not know the party',
  'gateway.party_keys_unavailable': 'party keys could not be fetched from the gateway',
  'gateway.enc_key': 'party JWKS does not hold exactly one X25519 encryption key',
  'gateway.pin_config': 'TLS pins must be 1 to 16 entries of sha256/<base64 of 32 bytes>',
  'gateway.pin_mismatch': 'gateway TLS public key matches no configured pin',
  'gateway.pin_unconfirmed': 'gateway TLS public key was not confirmed against the pins',
  'gateway.hostname': 'gateway TLS certificate does not match the host',
};

/**
 * A failure talking to the gateway: bad request input, a refused or
 * unanswered request, unusable keys or a TLS pin failure. Carries reason
 * codes and status facts only, never tokens, keys, bodies or the gateway's
 * own message text.
 */
export class GatewayError extends KonsulinError {
  declare readonly code: GatewayErrorCode;

  /** @param code - which gateway rule failed */
  constructor(code: GatewayErrorCode) {
    super(code, MESSAGES[code]);
  }
}

/** The gateway answered 402: terminal, the caller has to pay first. */
export class PaymentRequiredError extends GatewayError {
  readonly status = 402;
  /** The `error.code` of the gateway's error envelope, when it had a valid one. */
  readonly gatewayCode: string | undefined;

  /** @param gatewayCode - the envelope's error code, or undefined */
  constructor(gatewayCode: string | undefined) {
    super('gateway.payment_required');
    this.gatewayCode = gatewayCode;
  }
}

/** The gateway refused the request with a terminal status (4xx other than 402 and 429). */
export class GatewayRequestError extends GatewayError {
  /** The HTTP status of the gateway's answer. */
  readonly status: number;
  /** The `error.code` of the gateway's error envelope, when it had a valid one. */
  readonly gatewayCode: string | undefined;

  /**
   * @param status - the HTTP status
   * @param gatewayCode - the envelope's error code, or undefined
   */
  constructor(status: number, gatewayCode: string | undefined) {
    super('gateway.request');
    this.status = status;
    this.gatewayCode = gatewayCode;
  }
}

/**
 * Every attempt failed in transit or with a retryable status: the gateway
 * may or may not have applied the request.
 */
export class GatewayUnavailableError extends GatewayError {
  /** How many attempts were made. */
  readonly attempts: number;
  /** The status of the last attempt; undefined when it failed in transit. */
  readonly lastStatus: number | undefined;

  /**
   * @param attempts - the number of attempts made
   * @param lastStatus - the last attempt's status, or undefined
   */
  constructor(attempts: number, lastStatus: number | undefined) {
    super('gateway.outcome_unknown');
    this.attempts = attempts;
    this.lastStatus = lastStatus;
  }
}

/** Reason codes of {@link TransportError}. */
export type TransportErrorCode = 'transport.network' | 'transport.timeout' | 'transport.too_large';

const TRANSPORT_MESSAGES: Readonly<Record<TransportErrorCode, string>> = {
  'transport.network': 'network failure before a complete response',
  'transport.timeout': 'request timed out before a complete response',
  'transport.too_large': 'response exceeded the size limit and was not read',
};

/**
 * Thrown by a {@link Transport} when no complete response arrived. A
 * network failure or a timeout is "in transit": the request may have
 * reached the gateway, so it is retried. An oversized response is not.
 */
export class TransportError extends KonsulinError {
  declare readonly code: TransportErrorCode;

  /** @param code - why no response was read */
  constructor(code: TransportErrorCode) {
    super(code, TRANSPORT_MESSAGES[code]);
  }

  /** True for a network failure or a timeout (the retryable transport failures). */
  get inTransit(): boolean {
    return this.code !== 'transport.too_large';
  }
}
